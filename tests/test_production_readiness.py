"""Production-readiness tests verifying all 10 audit gaps are closed."""
from __future__ import annotations

import time
from pathlib import Path

from app.core.config import Settings
from app.core.rate_limit import rate_limiter
from tests.conftest import auth_headers


def test_production_defaults_disable_demo_mode_and_seeding():
    prod = Settings(antiq_env="production", antiq_demo_mode=None, antiq_seed_demo_data=None)
    assert prod.is_production is True
    assert prod.demo_mode_enabled is False
    assert prod.seed_demo_enabled is False

    dev = Settings(antiq_env="development", antiq_demo_mode=None, antiq_seed_demo_data=None)
    assert dev.demo_mode_enabled is True
    assert dev.seed_demo_enabled is True


def test_auth_mode_endpoint_and_clean_login_html(client):
    r = client.get("/api/v1/auth/mode")
    assert r.status_code == 200
    assert "demo_mode" in r.json()

    html = Path("frontend/index.html").read_text(encoding="utf-8")
    # Login form inputs must never pre-fill passwords
    before_demo_box = html.split("demo-roles-box")[0]
    assert "AntiQ-Admin-2026!" not in before_demo_box
    assert 'id="demo-roles-box" class="demo-roles hidden"' in html


def test_demo_provenance_tagged_on_seeded_assets_and_findings(client):
    ah = auth_headers(client, "admin@antiq.local", "AntiQ-Admin-2026!")
    assets = client.get("/api/v1/assets", headers=ah).json()["items"]
    assert len(assets) >= 1
    assert all(a["is_demo"] is True and a["provenance"] == "demo" for a in assets)

    findings = client.get("/api/v1/findings", headers=ah).json()["items"]
    assert len(findings) >= 1
    assert any(f["is_demo"] is True and f["provenance"] == "demo" for f in findings)

    ov = client.get("/api/v1/dashboard/overview", headers=ah).json()
    assert ov["provenance_summary"]["has_demo_data"] is True
    assert isinstance(ov["scan_history_series"], list)


def test_shared_db_rate_limiter_enforces_limit_and_retry_after():
    rate_limiter.reset()
    ok1, _ = rate_limiter.check("test:shared-bucket", limit=2, window_seconds=60)
    ok2, _ = rate_limiter.check("test:shared-bucket", limit=2, window_seconds=60)
    ok3, retry = rate_limiter.check("test:shared-bucket", limit=2, window_seconds=60)
    assert ok1 is True and ok2 is True
    assert ok3 is False
    assert retry >= 1
    rate_limiter.reset()


def test_async_benchmark_job_returns_202_queued_and_completes(client):
    eh = auth_headers(client, "engineer@antiq.local", "AntiQ-Engineer-2026!")
    r = client.post("/api/v1/benchmarks", headers=eh, json={"suite": "tls", "iterations": 5, "warmup": 1})
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "queued"
    run_id = body["run_id"]

    final = None
    for _ in range(60):
        st = client.get(f"/api/v1/benchmarks/{run_id}", headers=eh)
        assert st.status_code == 200
        final = st.json()
        if final["status"] == "completed":
            break
        time.sleep(0.2)
    assert final is not None and final["status"] == "completed"
    assert len(final["records"]) == 3


def test_srs_admin_and_rbac_endpoints(client):
    """Verify API-012 (GET /users/{id}), API-014 (GET /permissions), API-022 (platform_admin /organizations)."""
    ah = auth_headers(client, "admin@antiq.local", "AntiQ-Admin-2026!")

    users = client.get("/api/v1/users", headers=ah).json()["items"]
    u0 = users[0]
    r_single = client.get(f"/api/v1/users/{u0['id']}", headers=ah)
    assert r_single.status_code == 200
    assert r_single.json()["email"] == u0["email"]

    r_perms = client.get("/api/v1/permissions", headers=ah)
    assert r_perms.status_code == 200
    perm_codes = [p["code"] for p in r_perms.json()["items"]]
    assert "scan:create" in perm_codes
    assert "org:manage" in perm_codes

    # org_admin (not platform_admin) must be forbidden from multi-tenant /organizations
    r_orgs_denied = client.get("/api/v1/organizations", headers=ah)
    assert r_orgs_denied.status_code == 403


def test_srs_certificates_detail_chain_and_migration_compare(client):
    """Verify API-060, API-061, API-052, API-093, FR-094 alert ack, and Idempotency-Key deduplication."""
    ah = auth_headers(client, "admin@antiq.local", "AntiQ-Admin-2026!")
    eh = auth_headers(client, "engineer@antiq.local", "AntiQ-Engineer-2026!")

    certs = client.get("/api/v1/certificates", headers=ah).json()["items"]
    assert len(certs) >= 1
    cid = certs[0]["id"]
    r_det = client.get(f"/api/v1/certificates/{cid}", headers=ah)
    assert r_det.status_code == 200
    assert "pem" in r_det.json()

    r_chain = client.get(f"/api/v1/certificates/{cid}/chain", headers=ah)
    assert r_chain.status_code == 200
    assert r_chain.json()["chain_length"] >= 1
    assert len(r_chain.json()["validation_notes"]) >= 1

    # Completed scan job cancel returns 409 (API-052)
    jobs = client.get("/api/v1/scan-jobs", headers=ah).json()["items"]
    jid = jobs[0]["id"]
    r_cancel = client.post(f"/api/v1/scan-jobs/{jid}/cancel", headers=eh)
    assert r_cancel.status_code == 409

    # Migration before/after posture comparison (API-093)
    r_cmp = client.get(
        f"/api/v1/migration/compare?baseline_scan_id={jid}&current_scan_id={jid}",
        headers=ah,
    )
    assert r_cmp.status_code == 200
    assert "delta" in r_cmp.json()
    assert "hybrid_pqc_kex_delta" in r_cmp.json()["delta"]
    assert "improvements" in r_cmp.json()

    # Dashboard alert acknowledgement (FR-094)
    ov = client.get("/api/v1/dashboard/overview", headers=ah).json()
    assert len(ov["alerts"]) >= 1
    ak = ov["alerts"][0]["alert_key"]
    r_ack = client.post("/api/v1/dashboard/alerts/acknowledge", headers=eh, json={"alert_key": ak})
    assert r_ack.status_code == 200
    ov2 = client.get("/api/v1/dashboard/overview", headers=ah).json()
    matched = [a for a in ov2["alerts"] if a["alert_key"] == ak]
    assert matched and matched[0]["acknowledged"] is True

    # Idempotency-Key deduplication on POST /reports (Section 19.1)
    idem_headers = {**eh, "Idempotency-Key": "test-idem-report-001"}
    rep1 = client.post("/api/v1/reports", headers=idem_headers, json={"type": "executive", "format": "csv"})
    rep2 = client.post("/api/v1/reports", headers=idem_headers, json={"type": "executive", "format": "csv"})
    assert rep1.status_code == 202 and rep2.status_code == 202
    assert rep1.json()["id"] == rep2.json()["id"]


def test_nmap_xml_parser_accepts_safe_xml_and_rejects_xxe():
    """Verify FR-002 Nmap XML parser parses open ports and blocks XXE/DOCTYPE payloads."""
    import pytest
    from app.domain.tls_scanner import parse_nmap_xml_ports

    safe_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host><ports>
        <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
        <port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
        <port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt"/></port>
      </ports></host>
    </nmaprun>"""
    ports = parse_nmap_xml_ports(safe_xml)
    assert ports == [443, 8443]

    xxe_xml = """<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun>&xxe;</nmaprun>"""
    with pytest.raises(ValueError):
        parse_nmap_xml_ports(xxe_xml)


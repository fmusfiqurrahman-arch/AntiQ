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

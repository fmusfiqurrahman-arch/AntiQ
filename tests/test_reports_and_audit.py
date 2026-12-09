"""Report Generation, CSV Formula Injection Mitigation, Secret Redaction & Audit Hash-Chain tests."""
from __future__ import annotations

from app.domain.report_generator import generate_csv_report
from tests.conftest import auth_headers


def test_csv_formula_injection_mitigation_and_secret_redaction():
    raw_bytes, sha = generate_csv_report(
        headers=["Host", "Notes"],
        rows=[
            ["=CMD|' /C calc'!A0", "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"],
            ["+1+1", "password=SuperSecretValue123"],
            ["@SUM(A1:A2)", "normal text"],
        ],
    )
    text = raw_bytes.decode("utf-8")
    assert "'=CMD" in text
    assert "'+1+1" in text
    assert "'@SUM" in text
    assert "PRIVATE KEY" not in text
    assert "SuperSecretValue123" not in text
    assert len(sha) == 64


def test_pdf_report_download_and_audit_hash_chain_verification(client):
    import time

    ah = auth_headers(client, "admin@antiq.local", "AntiQ-Admin-2026!")

    # Generate PDF Executive Report asynchronously (HTTP 202 queued -> poll until ready)
    r_gen = client.post("/api/v1/reports", headers=ah, json={"type": "executive", "format": "pdf"})
    assert r_gen.status_code == 202
    rep_id = r_gen.json()["id"]
    assert r_gen.json()["status"] == "queued"

    rep = None
    for _ in range(40):
        r_st = client.get(f"/api/v1/reports/{rep_id}", headers=ah)
        assert r_st.status_code == 200
        rep = r_st.json()
        if rep["status"] == "ready":
            break
        time.sleep(0.15)
    assert rep is not None and rep["status"] == "ready"
    assert len(rep["sha256"]) == 64

    # Download PDF with SHA-256 header and Content-Disposition: attachment (SEC-025)
    r_dl = client.get(f"/api/v1/reports/{rep['id']}/download", headers=ah)
    assert r_dl.status_code == 200
    assert r_dl.content.startswith(b"%PDF")
    assert "attachment;" in r_dl.headers.get("content-disposition", "")
    assert r_dl.headers.get("x-content-sha256") == rep["sha256"]

    # Verify tamper-evident SHA-256 audit log chain (API-122)
    r_ver = client.get("/api/v1/audit-logs/verify", headers=ah)
    assert r_ver.status_code == 200
    body = r_ver.json()
    assert body["valid"] is True
    assert body["first_broken_id"] is None
    assert body["entries_verified"] >= 4

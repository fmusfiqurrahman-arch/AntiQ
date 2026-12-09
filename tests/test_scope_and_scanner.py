"""Scope Authorization, SSRF Denylist & Layered Scanner Verification (FR-001..029, SEC-010/011)."""
from __future__ import annotations

from datetime import datetime, timezone

from app.domain.scope_guard import canonicalize_ip, is_hard_denied_ip, resolve_and_validate_target, validate_scope_cidrs
from app.domain.tls_scanner import derive_findings_from_scan
from tests.conftest import auth_headers


def test_ssrf_hard_denylist_blocks_metadata_loopback_and_ipv4_mapped_ipv6():
    for bad in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254"):
        ip = canonicalize_ip(bad)
        denied, reason = is_hard_denied_ip(ip)
        assert denied, f"Expected {bad} to be denied"
        assert reason

    errs = validate_scope_cidrs(["169.254.169.0/24", "127.0.0.0/24"])
    assert len(errs) == 2


def test_api_blocks_out_of_scope_and_metadata_scan(client):
    eh = auth_headers(client, "engineer@antiq.local", "AntiQ-Engineer-2026!")
    scopes = client.get("/api/v1/scope-authorizations", headers=eh).json()["items"]
    approved_id = next(s["id"] for s in scopes if s["status"] == "approved")

    # Cloud metadata SSRF attempt must return 403
    r_meta = client.post("/api/v1/tls-scans/quick", headers=eh, json={
        "host": "169.254.169.254",
        "port": 443,
        "scope_authorization_id": approved_id,
    })
    assert r_meta.status_code == 403

    # Out-of-scope public IP must return 403
    r_oos = client.post("/api/v1/tls-scans/quick", headers=eh, json={
        "host": "8.8.8.8",
        "port": 443,
        "scope_authorization_id": approved_id,
    })
    assert r_oos.status_code == 403


def test_scanner_enforces_layer_separation_and_never_emits_quantum_safe():
    sample = {
        "outcome": "success",
        "probe_profile": "P2",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_256_GCM_SHA384",
        "key_exchange_group": "X25519MLKEM768",
        "key_exchange_class": "hybrid",
        "hybrid_status": "Observed-Supported",
        "supported_versions": ["TLSv1.3"],
        "library_version": "OpenSSL 3.5",
        "observed_at": datetime.now(timezone.utc),
        "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519"]}},
        "certificate": {
            "sha256_fingerprint": "a" * 64,
            "subject_dn": "CN=edge.example",
            "issuer_dn": "CN=CA",
            "pubkey_algorithm": "rsa",
            "pubkey_param": "2048",
            "signature_algorithm_oid": "1.2.840.113549.1.1.11",
            "signature_algorithm_name": "sha256WithRSAEncryption",
            "not_after": datetime(2027, 6, 1, tzinfo=timezone.utc),
        },
    }
    findings = derive_findings_from_scan(sample)
    layers = {f["layer"] for f in findings}
    assert "key_exchange" in layers
    assert "authentication" in layers
    for f in findings:
        assert "quantum-safe" not in f["verdict_status"].lower()
        assert f["verdict_status"] in {
            "quantum-vulnerable-observed",
            "hybrid-key-exchange-observed",
            "pqc-key-exchange-observed",
            "partial",
            "not-determined",
        }

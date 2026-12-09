"""Quantum Risk Engine (FR-040..048) & Real NIST FIPS 203/204 PQC + Hybrid Labs (FR-050..065) tests."""
from __future__ import annotations

from app.domain.pqc_lab import CUSTOM_HYBRID_DISCLAIMER, get_pqc_provider, run_custom_hybrid_demo, run_hybrid_tls_lab_case
from app.domain.risk_engine import score_finding
from tests.conftest import auth_headers


def test_risk_engine_fr043_cert_cap_vs_long_lived_auth():
    # Standard web RSA cert alone MUST NOT exceed Medium (<= 59) per FR-043
    web_cert = score_finding(
        layer="authentication",
        rule_id="AUTH-CERT-CLASSICAL-RSA",
        verdict_status="quantum-vulnerable-observed",
        evidence={"pubkey_algorithm": "rsa", "pubkey_param": "2048", "not_after": "2027-01-01T00:00:00Z"},
        asset_exposure="internet",
        asset_confidentiality_years=15,
        asset_tags=["web"],
    )
    assert web_cert["score"] <= 59.0
    assert web_cert["classification"] in ("medium", "low")
    assert len(web_cert["factors"]) == 8

    # Firmware signing long-lived cert IS allowed to elevate above Medium
    fw_cert = score_finding(
        layer="authentication",
        rule_id="AUTH-CERT-CLASSICAL-RSA",
        verdict_status="quantum-vulnerable-observed",
        evidence={"pubkey_algorithm": "rsa", "pubkey_param": "2048", "not_after": "2036-01-01T00:00:00Z"},
        asset_exposure="internet",
        asset_confidentiality_years=20,
        asset_tags=["firmware-signing", "long-lived-auth"],
    )
    assert fw_cert["score"] >= 60.0
    assert fw_cert["classification"] in ("high", "critical")


def test_risk_engine_hybrid_kex_reduces_to_informational_or_low():
    hybrid = score_finding(
        layer="key_exchange",
        rule_id="KEX-HYBRID-OBSERVED-TLS13",
        verdict_status="hybrid-key-exchange-observed",
        evidence={"tls_version": "TLSv1.3", "selected_group": "X25519MLKEM768"},
        asset_exposure="internet",
        asset_confidentiality_years=15,
        asset_tags=["tier-0"],
    )
    assert hybrid["score"] <= 20.0
    assert hybrid["classification"] in ("informational", "low")


def test_pqc_fips203_and_fips204_self_test():
    provider = get_pqc_provider()
    res = provider.self_test()
    assert res["passed"] is True
    assert res["ml_kem_768_ok"] is True
    assert res["ml_dsa_65_ok"] is True


def test_custom_hybrid_demo_e2_and_mandatory_disclaimer(client):
    res = run_custom_hybrid_demo(kem="ML-KEM-768", classical="X25519", kdf="HKDF-SHA256", message="Hello Quantum World")
    assert res["keys_match"] is True
    assert res["aead_roundtrip_ok"] is True
    assert res["sizes_bytes"]["mlkem_public_key"] == 1184
    assert res["sizes_bytes"]["mlkem_ciphertext"] == 1088
    assert res["sizes_bytes"]["x25519_public_key"] == 32
    assert res["disclaimer"] == CUSTOM_HYBRID_DISCLAIMER

    # Also test API endpoint
    eh = auth_headers(client, "engineer@antiq.local", "AntiQ-Engineer-2026!")
    r = client.post("/api/v1/pqc/hybrid-demo/run", headers=eh, json={"kem": "ML-KEM-768", "classical": "X25519", "kdf": "HKDF-SHA256", "message": "API Test"})
    assert r.status_code == 200
    assert r.json()["keys_match"] is True


def test_hybrid_tls_lab_e1_fail_closed_on_downgrade():
    # Hybrid-required client vs classical-only server must fail closed by default (FR-065)
    res_fail = run_hybrid_tls_lab_case(server_config="classical-only", client_config="hybrid-required", allow_classical_fallback=False)
    assert res_fail["outcome"] == "handshake_failed_closed"
    assert res_fail["selected_group"] is None

    # Active MITM stripping hybrid key share must fail closed (FR-064)
    res_strip = run_hybrid_tls_lab_case(server_config="hybrid-preferred", client_config="hybrid-required", simulate_downgrade_strip=True)
    assert res_strip["outcome"] == "handshake_failed_closed"

    # Hybrid-preferred pair succeeds with X25519MLKEM768
    res_ok = run_hybrid_tls_lab_case(server_config="hybrid-preferred", client_config="hybrid-preferred")
    assert res_ok["outcome"] == "handshake_succeeded"
    assert res_ok["selected_group"] == "X25519MLKEM768"

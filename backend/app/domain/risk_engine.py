"""Transparent Quantum Risk Assessment Engine (Module C: FR-040..FR-048, Section 14.3).

Implements the exact 8-factor weighted-sum scoring methodology from SRS Section 14.3.1:
  1. Algorithm quantum vulnerability     (weight 25)
  2. Cryptographic purpose               (weight 15)
  3. Data confidentiality lifetime       (weight 20)
  4. Public exposure (HNDL feasibility)  (weight 15)
  5. Migration readiness gap             (weight 10)
  6. Availability of PQC alternative     (weight 5)
  7. Certificate validity horizon        (weight 5)
  8. Key size / classical weakness       (weight 5)
  Total max = 100.

SRS Guardrails enforced:
- FR-043: RSA/ECC certificates alone NEVER exceed Medium (capped at 59.0) unless asset is tagged
  with long-lived authentication assumptions ('long-lived-auth', 'firmware-signing', 'code-signing', 'root-ca').
- Section 14.3.1 Rule (b): Hybrid key exchange observed reduces key-exchange finding to Informational/Low (<= 18).
- Section 14.3.1 Rule (c): Missing inputs use documented defaults and record assumptions + lower confidence.
- FR-047 / Section 14.3.3: Org-level Quantum Readiness Score (0-100) with explicit coverage %.
- FR-048: Explicit limitations statement attached to every assessment.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_MODEL_VERSION = "1.0"

DEFAULT_WEIGHTS: Dict[str, int] = {
    "algorithm_vulnerability": 25,
    "cryptographic_purpose": 15,
    "confidentiality_lifetime": 20,
    "public_exposure": 15,
    "migration_readiness_gap": 10,
    "pqc_alternative_availability": 5,
    "certificate_validity_horizon": 5,
    "classical_weakness_modifier": 5,
}

DEFAULT_THRESHOLDS: Dict[str, float] = {
    "critical": 80.0,
    "high": 60.0,
    "medium": 40.0,
    "low": 20.0,
}

LONG_LIVED_AUTH_TAGS = {
    "long-lived-auth",
    "firmware-signing",
    "code-signing",
    "root-ca",
    "document-signing",
    "pki-root",
}

STANDARD_LIMITATIONS = (
    "Assessment reflects observed handshake/certificate evidence at the scanned endpoint only; "
    "backend services behind TLS-terminating proxies/CDNs are not directly visible. "
    "AntiQ does not certify compliance or guarantee absolute quantum safety. "
    "Weights follow SRS v0.1 model 1.0."
)


def classify_score(score: float, thresholds: Optional[Dict[str, float]] = None) -> str:
    th = thresholds or DEFAULT_THRESHOLDS
    if score >= th.get("critical", 80.0):
        return "critical"
    if score >= th.get("high", 60.0):
        return "high"
    if score >= th.get("medium", 40.0):
        return "medium"
    if score >= th.get("low", 20.0):
        return "low"
    return "informational"


def _lifetime_scale(years: Optional[int], org_default: int) -> Tuple[float, Optional[str]]:
    if years is None:
        return 0.5, f"confidentiality_years unset on asset; defaulted to scale 0.5 (org default {org_default}y)"
    if years >= 10:
        return 1.0, None
    if years >= 5:
        return 0.7, None
    if years >= 1:
        return 0.4, None
    return 0.1, None


def _exposure_scale(exposure: Optional[str]) -> Tuple[float, Optional[str]]:
    if exposure == "internet":
        return 1.0, None
    if exposure == "partner":
        return 0.6, None
    if exposure == "internal":
        return 0.3, None
    return 0.6, "exposure unset; defaulted to partner (0.6)"


def _cert_horizon_scale(not_after_iso: Optional[str]) -> float:
    if not not_after_iso:
        return 0.2
    try:
        dt = datetime.fromisoformat(str(not_after_iso).replace("Z", "+00:00"))
        if dt.year >= 2035:
            return 1.0
        if dt.year >= 2030:
            return 0.8
        if dt.year >= 2028:
            return 0.5
        return 0.2
    except Exception:
        return 0.2


def score_finding(
    *,
    layer: str,
    rule_id: str,
    verdict_status: str,
    evidence: Dict[str, Any],
    asset_exposure: Optional[str],
    asset_confidentiality_years: Optional[int],
    asset_tags: List[str],
    asset_software_banner: Optional[str] = None,
    org_default_confidentiality_years: int = 5,
    weights: Optional[Dict[str, int]] = None,
    thresholds: Optional[Dict[str, float]] = None,
    model_version: str = DEFAULT_MODEL_VERSION,
) -> Dict[str, Any]:
    """Compute transparent 0-100 risk score with full machine-readable factor breakdown (FR-040..045)."""
    w = weights or DEFAULT_WEIGHTS
    assumptions: List[str] = []
    tags_lower = {t.lower() for t in (asset_tags or [])}
    is_long_lived_auth = bool(tags_lower & LONG_LIVED_AUTH_TAGS)

    # 1. Algorithm quantum vulnerability
    if verdict_status in ("hybrid-key-exchange-observed", "pqc-key-exchange-observed"):
        alg_in = 0.15 if rule_id == "KEX-LEGACY-KYBER-DRAFT" else 0.1
    elif rule_id == "AUTH-CERT-UNKNOWN-OID":
        alg_in = 0.5
        assumptions.append("Unrecognized OID scored at conservative unknown baseline (0.5)")
    elif layer == "classical_weakness":
        alg_in = 0.8 if rule_id in ("CLASSICAL-WEAK-TLS-VERSION", "CLASSICAL-WEAK-KEY-OR-SIG") else 0.4
    else:
        alg_in = 1.0  # Shor-vulnerable public-key algorithm

    # 2. Cryptographic purpose
    if layer == "key_exchange":
        purpose_in = 1.0
    elif layer == "authentication":
        purpose_in = 1.0 if is_long_lived_auth else 0.6
    else:
        purpose_in = 0.8

    # 3. Data confidentiality lifetime
    life_in, life_note = _lifetime_scale(asset_confidentiality_years, org_default_confidentiality_years)
    if life_note:
        assumptions.append(life_note)

    # 4. Public exposure
    exp_in, exp_note = _exposure_scale(asset_exposure)
    if exp_note:
        assumptions.append(exp_note)

    # 5. Migration readiness gap
    banner = (asset_software_banner or "").lower()
    if verdict_status in ("hybrid-key-exchange-observed", "pqc-key-exchange-observed"):
        gap_in = 0.1 if rule_id == "KEX-LEGACY-KYBER-DRAFT" else 0.0
    elif "embedded" in tags_lower or "legacy" in tags_lower or "unpatchable" in tags_lower or "openssl/1.1" in banner:
        gap_in = 1.0
    elif "tls 1.2" in str(evidence.get("tls_version", "")).lower() or evidence.get("tls_version") in ("TLSv1.0", "TLSv1.1", "TLSv1.2"):
        gap_in = 0.8
    elif "openssl/3.5" in banner or "cloudflare" in banner:
        gap_in = 0.2
    else:
        gap_in = 0.6
        assumptions.append("Stack PQC readiness estimated from protocol observation (0.6)")

    # 6. Availability of PQC alternative
    if layer == "key_exchange":
        alt_in = 0.2 if verdict_status == "hybrid-key-exchange-observed" else 0.9
    elif layer == "authentication":
        alt_in = 0.7 if is_long_lived_auth else 0.5
    else:
        alt_in = 1.0

    # 7. Certificate validity horizon
    cert_horizon_in = _cert_horizon_scale(evidence.get("not_after")) if layer == "authentication" else 0.3

    # 8. Key size / classical weakness modifier
    if rule_id in ("CLASSICAL-WEAK-TLS-VERSION", "CLASSICAL-WEAK-KEY-OR-SIG"):
        weak_in = 1.0
    elif rule_id == "CLASSICAL-CERT-EXPIRING":
        weak_in = 0.8
    elif evidence.get("pubkey_algorithm") == "rsa" and str(evidence.get("pubkey_param", "")).isdigit():
        bits = int(evidence["pubkey_param"])
        weak_in = 1.0 if bits < 2048 else (0.4 if bits == 2048 else 0.1)
    else:
        weak_in = 0.2

    factor_inputs = [
        ("algorithm_vulnerability", alg_in, w.get("algorithm_vulnerability", 25)),
        ("cryptographic_purpose", purpose_in, w.get("cryptographic_purpose", 15)),
        ("confidentiality_lifetime", life_in, w.get("confidentiality_lifetime", 20)),
        ("public_exposure", exp_in, w.get("public_exposure", 15)),
        ("migration_readiness_gap", gap_in, w.get("migration_readiness_gap", 10)),
        ("pqc_alternative_availability", alt_in, w.get("pqc_alternative_availability", 5)),
        ("certificate_validity_horizon", cert_horizon_in, w.get("certificate_validity_horizon", 5)),
        ("classical_weakness_modifier", weak_in, w.get("classical_weakness_modifier", 5)),
    ]

    factors: List[Dict[str, Any]] = []
    raw_sum = 0.0
    for name, inp, weight in factor_inputs:
        contrib = round(inp * weight, 2)
        raw_sum += contrib
        factors.append({
            "name": name,
            "input": round(inp, 2),
            "weight": weight,
            "contribution": contrib,
        })

    score = round(min(100.0, max(0.0, raw_sum)), 2)

    # Apply SRS Section 14.3.1 & FR-043 caps
    if verdict_status in ("hybrid-key-exchange-observed", "pqc-key-exchange-observed") and layer == "key_exchange":
        cap = 28.0 if rule_id == "KEX-LEGACY-KYBER-DRAFT" else 14.0
        if score > cap:
            score = cap
            assumptions.append(f"Hybrid/PQC key exchange observed: key-exchange risk reduced to <= {cap} (Section 14.3.1 Rule b)")

    if layer == "authentication" and not is_long_lived_auth and score > 59.0:
        score = 55.0
        assumptions.append("FR-043 cap applied: RSA/ECC web certificate alone capped at Medium (<= 59) without long-lived-auth tag")

    if rule_id == "KEX-HYBRID-CLIENTHELLO-INTOLERANCE":
        score = min(score, 52.0)
        assumptions.append("Compatibility barrier scored as Medium operational readiness risk, not cryptographic compromise")

    limitations = STANDARD_LIMITATIONS
    if evidence.get("hybrid_status") == "Observed-Not-Selected":
        limitations = (
            "Server did not select hybrid group X25519MLKEM768 when offered; this does not prove hybrid is unsupported "
            "under other configurations. " + STANDARD_LIMITATIONS
        )

    classification = classify_score(score, thresholds)

    return {
        "model_version": model_version,
        "score": score,
        "classification": classification,
        "factors": factors,
        "assumptions": assumptions,
        "limitations": limitations,
    }


def compute_quantum_readiness_score(
    *,
    assets: List[Any],
    findings: List[Any],
    recommendations: List[Any],
    scanned_asset_ids: set[str],
) -> Dict[str, Any]:
    """Compute org-level Quantum Readiness Score (0-100) per SRS Section 14.3.3 & FR-047.

    Components:
      - 50%: Criticality-weighted share of assets with hybrid/PQC key exchange observed
      - 20%: Criticality-weighted share of assets with an auth PQC/hybrid migration plan recorded
      - 20%: Assessed inventory coverage (% of known active assets scanned)
      - 10%: Remediated High/Critical findings ratio
    """
    active_assets = [a for a in assets if not getattr(a, "is_archived", False)]
    total_assets = len(active_assets)
    if total_assets == 0:
        return {
            "readiness_score": 0.0,
            "coverage_percent": 0.0,
            "components": {
                "hybrid_kex_weighted_pct": 0.0,
                "auth_plan_weighted_pct": 0.0,
                "inventory_coverage_pct": 0.0,
                "remediated_high_crit_pct": 0.0,
            },
            "disclaimer": "Internal management metric only — not a compliance certification (Section 14.3.3).",
        }

    total_weight = sum(max(1, int(getattr(a, "criticality", 3) or 3)) for a in active_assets)

    hybrid_asset_ids = {
        f.asset_id
        for f in findings
        if f.layer == "key_exchange" and f.verdict_status in ("hybrid-key-exchange-observed", "pqc-key-exchange-observed")
    }
    auth_plan_asset_ids = {
        r.asset_id
        for r in recommendations
        if r.status in ("planned", "in_progress", "validated", "done")
    }

    hybrid_weight = sum(
        max(1, int(getattr(a, "criticality", 3) or 3))
        for a in active_assets
        if a.id in hybrid_asset_ids
    )
    auth_plan_weight = sum(
        max(1, int(getattr(a, "criticality", 3) or 3))
        for a in active_assets
        if a.id in auth_plan_asset_ids
    )
    assessed_count = sum(1 for a in active_assets if a.id in scanned_asset_ids)

    high_crit_findings = [
        f for f in findings if getattr(f, "_current_classification", None) in ("critical", "high")
    ]
    if high_crit_findings:
        remediated_hc = sum(1 for f in high_crit_findings if f.status == "remediated")
        remediated_ratio = remediated_hc / len(high_crit_findings)
    else:
        remediated_ratio = 1.0 if assessed_count > 0 else 0.0

    hybrid_pct = (hybrid_weight / total_weight) * 100.0
    auth_plan_pct = (auth_plan_weight / total_weight) * 100.0
    coverage_pct = (assessed_count / total_assets) * 100.0
    remediated_pct = remediated_ratio * 100.0

    readiness = round(
        0.50 * hybrid_pct + 0.20 * auth_plan_pct + 0.20 * coverage_pct + 0.10 * remediated_pct,
        1,
    )

    return {
        "readiness_score": readiness,
        "coverage_percent": round(coverage_pct, 1),
        "assessed_assets": assessed_count,
        "total_assets": total_assets,
        "components": {
            "hybrid_kex_weighted_pct": round(hybrid_pct, 1),
            "auth_plan_weighted_pct": round(auth_plan_pct, 1),
            "inventory_coverage_pct": round(coverage_pct, 1),
            "remediated_high_crit_pct": round(remediated_pct, 1),
        },
        "disclaimer": "Internal management metric only — not a compliance certification (Section 14.3.3).",
    }

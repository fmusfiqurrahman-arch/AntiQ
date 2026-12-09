"""PQC Migration Recommendation & Roadmap Engine (Module F: FR-070..FR-075)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml


MIGRATION_CATALOG_PATH = Path(__file__).resolve().parents[1] / "catalogs" / "migration_catalog.yaml"

ALLOWED_MIGRATION_STATUSES = {
    "not_started",
    "planned",
    "in_progress",
    "validated",
    "done",
    "blocked",
}


def load_migration_catalog() -> Dict[str, Any]:
    with open(MIGRATION_CATALOG_PATH, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def match_recommendation_for_finding(
    *,
    rule_id: str,
    asset_tags: List[str],
    asset_software_banner: Optional[str],
    risk_score: float,
) -> Optional[Dict[str, Any]]:
    """FR-070 & FR-071: Look up versioned catalog rule and apply context-specific overrides."""
    catalog = load_migration_catalog()
    rules = catalog.get("rules", {})
    tags_lower = {t.lower() for t in (asset_tags or [])}
    banner = (asset_software_banner or "").lower()

    # Special elevation for long-lived auth assets
    effective_rule = rule_id
    if rule_id in ("AUTH-CERT-CLASSICAL-RSA", "AUTH-CERT-CLASSICAL-ECC") and (
        tags_lower & {"long-lived-auth", "firmware-signing", "code-signing", "root-ca", "pki-root"}
    ):
        effective_rule = "AUTH-CERT-LONG-LIVED-TRUST"

    entry = rules.get(effective_rule)
    if not entry:
        return None

    rec_text = str(entry["recommendation"]).strip()
    overrides = entry.get("context_overrides") or {}
    incompatibility_note = None

    if "cdn" in tags_lower or "cloudflare" in banner or "cloudfront" in banner:
        if "cdn" in overrides:
            rec_text = f"{rec_text}\n\n[Context — CDN-Terminated TLS]: {overrides['cdn']}"
    if "embedded" in tags_lower or "unpatchable" in tags_lower or "medical-device" in tags_lower:
        if "embedded" in overrides:
            rec_text = f"{rec_text}\n\n[Context — Embedded/Legacy]: {overrides['embedded']}"
        incompatibility_note = "Incompatible/unpatchable embedded stack flagged; use PQC reverse-proxy compensating controls."
    elif "openssl/1." in banner or "openssl/3.0" in banner or "openssl/3.1" in banner:
        if "openssl_legacy" in overrides:
            rec_text = f"{rec_text}\n\n[Context — OpenSSL < 3.5 (inferred)]: {overrides['openssl_legacy']}"

    if rule_id == "KEX-HYBRID-CLIENTHELLO-INTOLERANCE":
        incompatibility_note = "Observed P2 hybrid ClientHello intolerance (~1.2 KB key share rejected)."

    # Assign wave by risk score (FR-074)
    if risk_score >= 70:
        wave = 1
        priority = 1
    elif risk_score >= 50:
        wave = 2
        priority = 2
    else:
        wave = 3
        priority = min(5, max(3, int(entry.get("priority", 3))))

    return {
        "catalog_entry_id": entry["catalog_entry_id"],
        "catalog_version": catalog.get("version", "1.0.0"),
        "title": entry["title"],
        "recommendation": rec_text,
        "candidate_replacement": entry["candidate_replacement"],
        "standard_status": entry.get("standard_status", "final"),
        "prerequisites": list(entry.get("prerequisites") or []),
        "references": list(entry.get("references") or []),
        "priority": priority,
        "wave": wave,
        "incompatibility_note": incompatibility_note,
    }


def build_wave_roadmap(recommendations: List[Dict[str, Any]], waves: int = 3) -> Dict[str, Any]:
    """FR-074: Group migration recommendations into prioritized implementation waves."""
    waves = max(1, min(6, waves))
    buckets: Dict[int, List[Dict[str, Any]]] = {w: [] for w in range(1, waves + 1)}

    sorted_recs = sorted(
        recommendations,
        key=lambda r: (r.get("priority", 3), -float(r.get("risk_score", 0.0))),
    )
    for idx, rec in enumerate(sorted_recs):
        assigned = rec.get("wave")
        if assigned is None or assigned < 1 or assigned > waves:
            # Distribute cleanly by priority
            if rec.get("priority", 3) <= 1:
                assigned = 1
            elif rec.get("priority", 3) == 2:
                assigned = min(2, waves)
            else:
                assigned = min(waves, 3 if waves >= 3 else waves)
        buckets[assigned].append(rec)

    wave_descriptions = {
        1: "Wave 1 (Immediate — 0–90 Days): High/Critical HNDL Internet-facing key exchange, classical weaknesses, and long-lived trust anchors.",
        2: "Wave 2 (Near-Term — 3–9 Months): Partner/internal hybrid TLS rollout, draft-to-FIPS-203 transitions, and automated crypto-agile PKI.",
        3: "Wave 3 (Medium-Term — 9–24 Months): Standard web certificate ML-DSA-65 readiness, legacy device proxy wrapping, and 2030 NIST IR 8547 alignment.",
    }

    return {
        "total_items": len(sorted_recs),
        "wave_count": waves,
        "waves": [
            {
                "wave": w,
                "label": wave_descriptions.get(w, f"Wave {w}"),
                "item_count": len(buckets[w]),
                "items": buckets[w],
            }
            for w in range(1, waves + 1)
        ],
    }

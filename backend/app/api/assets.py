"""Cryptographic Asset Inventory (CBOM) endpoints (API-030..API-034, FR-005..FR-009)."""
from __future__ import annotations

import csv
import io
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, require_permission
from app.domain.scope_guard import resolve_and_validate_target, validate_scope_active
from app.models.tables import (
    Certificate,
    CryptoFinding,
    NetworkAsset,
    RiskAssessment,
    ScanResult,
    ScanResultCertificate,
    ScopeAuthorization,
)

router = APIRouter(prefix="/assets", tags=["Assets (CBOM)"])


class PatchAssetRequest(BaseModel):
    owner_label: Optional[str] = Field(default=None, max_length=120)
    criticality: Optional[int] = Field(default=None, ge=1, le=5)
    exposure: Optional[str] = Field(default=None, pattern="^(internet|partner|internal)$")
    confidentiality_years: Optional[int] = Field(default=None, ge=0, le=100)
    tags: Optional[List[str]] = Field(default=None, max_length=20)
    asset_type: Optional[str] = Field(default=None, max_length=40)


def _asset_summary(db: Session, a: NetworkAsset) -> dict:
    latest_res = db.execute(
        select(ScanResult).where(ScanResult.asset_id == a.id).order_by(ScanResult.observed_at.desc()).limit(1)
    ).scalar_one_or_none()

    findings = db.execute(
        select(CryptoFinding).where(CryptoFinding.asset_id == a.id, CryptoFinding.status == "open")
    ).scalars().all()

    max_score = 0.0
    max_class = "informational"
    order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
    for f in findings:
        ra = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalar_one_or_none()
        if ra and ra.score > max_score:
            max_score = ra.score
        if ra and order.get(ra.classification, 0) > order.get(max_class, 0):
            max_class = ra.classification

    is_demo = (
        "demo-seed" in (a.tags or [])
        or bool(((latest_res.raw_summary if latest_res else {}) or {}).get("is_demo", False))
        or str(a.hostname or "").endswith(".example")
    )
    provenance = "demo" if is_demo else ("observed" if latest_res else a.asset_type_evidence)

    return {
        "id": a.id,
        "ip_address": a.ip_address,
        "hostname": a.hostname,
        "port": a.port,
        "protocol": a.protocol,
        "asset_type": a.asset_type,
        "asset_type_evidence": a.asset_type_evidence,
        "is_demo": is_demo,
        "provenance": provenance,
        "owner_label": a.owner_label,
        "criticality": a.criticality,
        "exposure": a.exposure,
        "confidentiality_years": a.confidentiality_years,
        "tags": a.tags or [],
        "software_banner": a.software_banner,
        "tls_version": latest_res.tls_version if latest_res else None,
        "cipher_suite": latest_res.cipher_suite if latest_res else None,
        "key_exchange_group": latest_res.key_exchange_group if latest_res else None,
        "key_exchange_class": latest_res.key_exchange_class if latest_res else "unknown",
        "hybrid_status": latest_res.hybrid_status if latest_res else "Not-Determined",
        "max_risk_score": round(max_score, 1),
        "risk_classification": max_class,
        "open_findings_count": len(findings),
        "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
        "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
    }


@router.get("")
def list_assets(
    q: Optional[str] = None,
    tag: Optional[str] = None,
    exposure: Optional[str] = None,
    risk: Optional[str] = None,
    algorithm: Optional[str] = None,
    owner: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user: CurrentUser = Depends(require_permission("asset:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(NetworkAsset)
        .where(NetworkAsset.organization_id == user.organization_id, NetworkAsset.is_archived == False)  # noqa: E712
        .order_by(NetworkAsset.last_seen_at.desc())
    ).scalars().all()

    summaries = [_asset_summary(db, a) for a in rows]

    filtered = []
    for item in summaries:
        if q:
            ql = q.lower()
            hay = f"{item['hostname'] or ''} {item['ip_address']} {item['owner_label'] or ''} {' '.join(item['tags'])}".lower()
            if ql not in hay:
                continue
        if tag and tag.lower() not in [t.lower() for t in item["tags"]]:
            continue
        if exposure and item["exposure"] != exposure:
            continue
        if risk and item["risk_classification"] != risk:
            continue
        if algorithm and algorithm.lower() not in str(item["key_exchange_group"] or "").lower():
            continue
        if owner and owner.lower() not in str(item["owner_label"] or "").lower():
            continue
        filtered.append(item)

    total = len(filtered)
    start = (page - 1) * page_size
    return {"items": filtered[start : start + page_size], "page": page, "page_size": page_size, "total": total}


@router.get("/{asset_id}")
def get_asset_detail(
    asset_id: str,
    user: CurrentUser = Depends(require_permission("asset:read")),
    db: Session = Depends(get_db),
):
    a = db.execute(
        select(NetworkAsset).where(NetworkAsset.id == asset_id, NetworkAsset.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="Asset not found")

    summary = _asset_summary(db, a)
    scan_results = db.execute(
        select(ScanResult).where(ScanResult.asset_id == a.id).order_by(ScanResult.observed_at.desc()).limit(10)
    ).scalars().all()

    # Certificates from latest scan result
    certs = []
    if scan_results:
        links = db.execute(
            select(ScanResultCertificate).where(ScanResultCertificate.scan_result_id == scan_results[0].id)
            .order_by(ScanResultCertificate.chain_position.asc())
        ).scalars().all()
        for lk in links:
            c = db.get(Certificate, lk.certificate_id)
            if c:
                certs.append({
                    "id": c.id,
                    "sha256_fingerprint": c.sha256_fingerprint,
                    "subject_dn": c.subject_dn,
                    "issuer_dn": c.issuer_dn,
                    "san": c.san,
                    "not_before": c.not_before.isoformat(),
                    "not_after": c.not_after.isoformat(),
                    "pubkey_algorithm": c.pubkey_algorithm,
                    "pubkey_param": c.pubkey_param,
                    "signature_algorithm_oid": c.signature_algorithm_oid,
                    "signature_algorithm_name": c.signature_algorithm_name,
                    "is_ca": c.is_ca,
                    "sct_present": c.sct_present,
                })

    findings_rows = db.execute(
        select(CryptoFinding).where(CryptoFinding.asset_id == a.id).order_by(CryptoFinding.last_seen_at.desc())
    ).scalars().all()

    findings_out = []
    for f in findings_rows:
        ra = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalar_one_or_none()
        findings_out.append({
            "id": f.id,
            "layer": f.layer,
            "verdict_status": f.verdict_status,
            "rule_id": f.rule_id,
            "title": f.title,
            "description": f.description,
            "evidence_type": f.evidence_type,
            "confidence": f.confidence,
            "status": f.status,
            "evidence": f.evidence,
            "assessment": {
                "score": ra.score,
                "classification": ra.classification,
                "model_version": ra.model_version,
                "factors": ra.factors,
                "assumptions": ra.assumptions,
                "limitations": ra.limitations,
            } if ra else None,
        })

    history = [
        {
            "id": sr.id,
            "scan_job_id": sr.scan_job_id,
            "probe_profile": sr.probe_profile,
            "outcome": sr.outcome,
            "tls_version": sr.tls_version,
            "cipher_suite": sr.cipher_suite,
            "key_exchange_group": sr.key_exchange_group,
            "key_exchange_class": sr.key_exchange_class,
            "hybrid_status": sr.hybrid_status,
            "observed_at": sr.observed_at.isoformat(),
        }
        for sr in scan_results
    ]

    return {**summary, "certificates": certs, "findings": findings_out, "scan_history": history}


@router.patch("/{asset_id}")
def patch_asset(
    asset_id: str,
    body: PatchAssetRequest,
    user: CurrentUser = Depends(require_permission("asset:write")),
    db: Session = Depends(get_db),
):
    a = db.execute(
        select(NetworkAsset).where(NetworkAsset.id == asset_id, NetworkAsset.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="Asset not found")

    if body.tags is not None:
        for t in body.tags:
            if len(t) > 40:
                raise HTTPException(status_code=422, detail="Each tag must be <= 40 characters")
        a.tags = body.tags
    if body.owner_label is not None:
        a.owner_label = body.owner_label
    if body.criticality is not None:
        a.criticality = body.criticality
    if body.exposure is not None:
        a.exposure = body.exposure
    if body.confidentiality_years is not None:
        a.confidentiality_years = body.confidentiality_years
    if body.asset_type is not None:
        a.asset_type = body.asset_type

    record_audit(
        db, action="asset.update", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="network_asset", object_id=a.id, source_ip=user.source_ip,
        details={"exposure": a.exposure, "criticality": a.criticality, "confidentiality_years": a.confidentiality_years},
    )
    db.commit()
    return _asset_summary(db, a)


@router.post("/import", status_code=202)
async def import_assets_csv(
    scope_authorization_id: str = Query(...),
    file: UploadFile = File(...),
    user: CurrentUser = Depends(require_permission("asset:write")),
    db: Session = Depends(get_db),
):
    """API-033 / FR-005: Import CSV targets validated against an approved Scope Authorization."""
    scope = db.execute(
        select(ScopeAuthorization).where(
            ScopeAuthorization.id == scope_authorization_id,
            ScopeAuthorization.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    err = validate_scope_active(scope)
    if err:
        raise HTTPException(status_code=403, detail=err)

    content = await file.read()
    if len(content) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="CSV exceeds 2 MB limit")

    reader = csv.DictReader(io.StringIO(content.decode("utf-8", errors="replace")))
    accepted = 0
    rejected = []
    for idx, row in enumerate(reader, start=1):
        if idx > 10_000:
            rejected.append({"row": idx, "reason": "Exceeds 10,000 row limit"})
            break
        target = (row.get("target") or row.get("hostname") or row.get("ip") or "").strip()
        port = int(row.get("port") or 443)
        # Reject formula chars in CSV input (API-033)
        if any(str(v or "").startswith(("=", "+", "-", "@")) for v in row.values()):
            rejected.append({"row": idx, "target": target, "reason": "Formula prefix character rejected"})
            continue
        resolved, r_err = resolve_and_validate_target(
            target, port, scope.allowed_cidrs, scope.allowed_hostnames, scope.allowed_ports
        )
        if r_err or not resolved:
            rejected.append({"row": idx, "target": target, "reason": r_err})
            continue

        existing = db.execute(
            select(NetworkAsset).where(
                NetworkAsset.organization_id == user.organization_id,
                NetworkAsset.ip_address == resolved.ip,
                NetworkAsset.port == resolved.port,
                NetworkAsset.protocol == "tls",
            )
        ).scalar_one_or_none()
        if not existing:
            db.add(
                NetworkAsset(
                    organization_id=user.organization_id,
                    ip_address=resolved.ip,
                    hostname=resolved.hostname,
                    port=resolved.port,
                    protocol="tls",
                    owner_label=(row.get("owner") or "")[:120] or None,
                    exposure=row.get("exposure") if row.get("exposure") in ("internet", "partner", "internal") else "internal",
                    criticality=max(1, min(5, int(row.get("criticality") or 3))),
                )
            )
        accepted += 1

    record_audit(
        db, action="asset.import_csv", organization_id=user.organization_id, actor_user_id=user.id,
        source_ip=user.source_ip, details={"accepted": accepted, "rejected": len(rejected)},
    )
    db.commit()
    return {"import_id": str(uuid.uuid4()), "accepted": accepted, "rejected": rejected}


@router.delete("/{asset_id}", status_code=204)
def archive_asset(
    asset_id: str,
    user: CurrentUser = Depends(require_permission("asset:delete")),
    db: Session = Depends(get_db),
):
    a = db.execute(
        select(NetworkAsset).where(NetworkAsset.id == asset_id, NetworkAsset.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not a:
        raise HTTPException(status_code=404, detail="Asset not found")
    a.is_archived = True
    record_audit(
        db, action="asset.archive", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="network_asset", object_id=a.id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(status_code=204)

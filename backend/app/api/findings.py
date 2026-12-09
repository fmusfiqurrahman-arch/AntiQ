"""Findings, Suppressions & Quantum Risk Assessment endpoints (API-070..API-076)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, require_permission
from app.domain.risk_engine import (
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    compute_quantum_readiness_score,
    score_finding,
)
from app.models.tables import (
    CryptoFinding,
    MigrationRecommendation,
    NetworkAsset,
    Organization,
    RiskAssessment,
    RiskModel,
    ScanResult,
    Suppression,
)

router = APIRouter(tags=["Findings & Risk Engine"])


class PatchFindingStatusRequest(BaseModel):
    status: str = Field(..., pattern="^(open|accepted_risk|false_positive|remediated|suppressed)$")
    reason: Optional[str] = Field(default=None, max_length=1000)
    accepted_until: Optional[datetime] = None


class CreateSuppressionRequest(BaseModel):
    rule_id: str = Field(..., min_length=2, max_length=60)
    asset_id: Optional[str] = None
    tag: Optional[str] = Field(default=None, max_length=60)
    reason: str = Field(..., min_length=10, max_length=1000)
    expires_at: datetime


class CreateRiskModelRequest(BaseModel):
    version: str = Field(..., min_length=1, max_length=20)
    weights: Dict[str, int]
    thresholds: Dict[str, float]


def _finding_dto(db: Session, f: CryptoFinding) -> dict:
    asset = db.get(NetworkAsset, f.asset_id)
    ra = db.execute(
        select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
    ).scalar_one_or_none()
    recs = db.execute(
        select(MigrationRecommendation.id).where(MigrationRecommendation.finding_id == f.id)
    ).scalars().all()
    is_demo = bool(
        asset
        and (
            "demo-seed" in (asset.tags or [])
            or str(asset.hostname or "").endswith(".example")
        )
    )
    return {
        "id": f.id,
        "asset_id": f.asset_id,
        "asset_hostname": asset.hostname if asset else None,
        "asset_ip": asset.ip_address if asset else None,
        "asset_port": asset.port if asset else None,
        "asset_exposure": asset.exposure if asset else None,
        "is_demo": is_demo,
        "provenance": "demo" if is_demo else f.evidence_type,
        "layer": f.layer,
        "verdict_status": f.verdict_status,
        "rule_id": f.rule_id,
        "title": f.title,
        "description": f.description,
        "evidence_type": f.evidence_type,
        "confidence": f.confidence,
        "status": f.status,
        "status_reason": f.status_reason,
        "evidence": f.evidence,
        "assessment": {
            "model_version": ra.model_version,
            "score": ra.score,
            "classification": ra.classification,
            "factors": ra.factors,
            "assumptions": ra.assumptions,
            "limitations": ra.limitations,
            "assessed_at": ra.assessed_at.isoformat(),
        } if ra else None,
        "recommendation_ids": recs,
        "first_seen_at": f.first_seen_at.isoformat() if f.first_seen_at else None,
        "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
    }


@router.get("/findings")
def list_findings(
    layer: Optional[str] = None,
    status: Optional[str] = None,
    classification: Optional[str] = None,
    asset_id: Optional[str] = None,
    rule_id: Optional[str] = None,
    evidence_type: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user: CurrentUser = Depends(require_permission("finding:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(CryptoFinding).where(CryptoFinding.organization_id == user.organization_id)
    ).scalars().all()

    dtos = [_finding_dto(db, f) for f in rows]
    filtered = []
    for d in dtos:
        if layer and d["layer"] != layer:
            continue
        if status and d["status"] != status:
            continue
        if classification and (d["assessment"] or {}).get("classification") != classification:
            continue
        if asset_id and d["asset_id"] != asset_id:
            continue
        if rule_id and d["rule_id"] != rule_id:
            continue
        if evidence_type and d["evidence_type"] != evidence_type:
            continue
        filtered.append(d)

    # FR-046: Ordered by score desc, then exposure
    exp_rank = {"internet": 3, "partner": 2, "internal": 1}
    filtered.sort(
        key=lambda x: (
            -(x["assessment"]["score"] if x["assessment"] else 0.0),
            -exp_rank.get(x["asset_exposure"] or "internal", 0),
        )
    )
    total = len(filtered)
    start = (page - 1) * page_size
    return {"items": filtered[start : start + page_size], "page": page, "page_size": page_size, "total": total}


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: str,
    user: CurrentUser = Depends(require_permission("finding:read")),
    db: Session = Depends(get_db),
):
    f = db.execute(
        select(CryptoFinding).where(CryptoFinding.id == finding_id, CryptoFinding.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")
    return _finding_dto(db, f)


@router.patch("/findings/{finding_id}/status")
def patch_finding_status(
    finding_id: str,
    body: PatchFindingStatusRequest,
    user: CurrentUser = Depends(require_permission("finding:write")),
    db: Session = Depends(get_db),
):
    f = db.execute(
        select(CryptoFinding).where(CryptoFinding.id == finding_id, CryptoFinding.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found")

    if body.status != "open" and (not body.reason or len(body.reason.strip()) < 10):
        raise HTTPException(status_code=422, detail="Justification reason (>= 10 characters) is mandatory when status != open (FR-030)")

    old_status = f.status
    f.status = body.status
    f.status_reason = body.reason.strip() if body.reason else None
    if body.status == "accepted_risk":
        f.accepted_until = body.accepted_until or (datetime.now(timezone.utc) + timedelta(days=90))

    record_audit(
        db, action="finding.status_change", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="crypto_finding", object_id=f.id, source_ip=user.source_ip,
        details={"from": old_status, "to": f.status, "reason": f.status_reason},
    )
    db.commit()
    return _finding_dto(db, f)


@router.get("/suppressions")
def list_suppressions(user: CurrentUser = Depends(require_permission("finding:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Suppression).where(Suppression.organization_id == user.organization_id).order_by(Suppression.created_at.desc())
    ).scalars().all()
    return {
        "items": [
            {
                "id": s.id,
                "rule_id": s.rule_id,
                "asset_id": s.asset_id,
                "tag": s.tag,
                "reason": s.reason,
                "expires_at": s.expires_at.isoformat(),
                "created_by": s.created_by,
                "approved_by": s.approved_by,
            }
            for s in rows
        ],
        "total": len(rows),
    }


@router.post("/suppressions", status_code=201)
def create_suppression(
    body: CreateSuppressionRequest,
    user: CurrentUser = Depends(require_permission("suppression:create")),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    exp = body.expires_at if body.expires_at.tzinfo else body.expires_at.replace(tzinfo=timezone.utc)
    if exp <= now or (exp - now) > timedelta(days=366):
        raise HTTPException(status_code=422, detail="Suppression expiry must be in the future and <= 12 months (FR-044)")

    sup = Suppression(
        organization_id=user.organization_id,
        created_by=user.id,
        approved_by=user.id if user.has_permission("suppression:approve") else None,
        rule_id=body.rule_id,
        asset_id=body.asset_id,
        tag=body.tag,
        reason=body.reason,
        expires_at=exp,
    )
    db.add(sup)
    db.flush()

    # Apply suppression to matching open findings
    q = select(CryptoFinding).where(
        CryptoFinding.organization_id == user.organization_id,
        CryptoFinding.rule_id == body.rule_id,
        CryptoFinding.status == "open",
    )
    if body.asset_id:
        q = q.where(CryptoFinding.asset_id == body.asset_id)
    for f in db.execute(q).scalars().all():
        if body.tag:
            asset = db.get(NetworkAsset, f.asset_id)
            if not asset or body.tag.lower() not in [t.lower() for t in (asset.tags or [])]:
                continue
        f.status = "suppressed"
        f.status_reason = f"Suppressed ({sup.id}): {body.reason}"

    record_audit(
        db, action="suppression.create", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="suppression", object_id=sup.id, source_ip=user.source_ip,
        details={"rule_id": body.rule_id, "expires_at": exp.isoformat()},
    )
    db.commit()
    return {"id": sup.id, "rule_id": sup.rule_id, "expires_at": sup.expires_at.isoformat(), "reason": sup.reason}


@router.delete("/suppressions/{suppression_id}", status_code=204)
def delete_suppression(
    suppression_id: str,
    user: CurrentUser = Depends(require_permission("suppression:approve")),
    db: Session = Depends(get_db),
):
    sup = db.execute(
        select(Suppression).where(Suppression.id == suppression_id, Suppression.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not sup:
        raise HTTPException(status_code=404, detail="Suppression not found")
    db.delete(sup)
    record_audit(
        db, action="suppression.delete", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="suppression", object_id=suppression_id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(status_code=204)


@router.post("/assessments/run", status_code=202)
def recompute_risk_assessments(
    user: CurrentUser = Depends(require_permission("risk:run")),
    db: Session = Depends(get_db),
):
    """API-074: Recompute risk assessments across all findings using active model & current asset context."""
    org = db.get(Organization, user.organization_id)
    model = db.execute(
        select(RiskModel).where(RiskModel.organization_id == org.id, RiskModel.is_active == True)  # noqa: E712
    ).scalar_one_or_none()
    weights = model.weights if model else DEFAULT_WEIGHTS
    thresholds = org.scoring_thresholds or DEFAULT_THRESHOLDS
    model_ver = model.version if model else "1.0"

    findings = db.execute(select(CryptoFinding).where(CryptoFinding.organization_id == org.id)).scalars().all()
    now = datetime.now(timezone.utc)
    recomputed = 0
    for f in findings:
        asset = db.get(NetworkAsset, f.asset_id)
        scored = score_finding(
            layer=f.layer,
            rule_id=f.rule_id,
            verdict_status=f.verdict_status,
            evidence=f.evidence or {},
            asset_exposure=asset.exposure if asset else None,
            asset_confidentiality_years=asset.confidentiality_years if asset else None,
            asset_tags=asset.tags if asset else [],
            asset_software_banner=asset.software_banner if asset else None,
            org_default_confidentiality_years=org.default_confidentiality_years,
            weights=weights,
            thresholds=thresholds,
            model_version=model_ver,
        )
        for old in db.execute(select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)).scalars().all():  # noqa: E712
            old.is_current = False
        db.add(
            RiskAssessment(
                organization_id=org.id,
                finding_id=f.id,
                model_version=scored["model_version"],
                score=scored["score"],
                classification=scored["classification"],
                factors=scored["factors"],
                assumptions=scored["assumptions"],
                limitations=scored["limitations"],
                is_current=True,
                assessed_at=now,
            )
        )
        recomputed += 1

    record_audit(
        db, action="risk.recompute", organization_id=org.id, actor_user_id=user.id,
        source_ip=user.source_ip, details={"recomputed_findings": recomputed, "model_version": model_ver},
    )
    db.commit()
    return {"status": "completed", "recomputed_findings": recomputed, "model_version": model_ver}


@router.get("/assessments/summary")
def get_risk_summary(user: CurrentUser = Depends(require_permission("risk:read")), db: Session = Depends(get_db)):
    assets = db.execute(
        select(NetworkAsset).where(NetworkAsset.organization_id == user.organization_id, NetworkAsset.is_archived == False)  # noqa: E712
    ).scalars().all()
    findings = db.execute(
        select(CryptoFinding).where(CryptoFinding.organization_id == user.organization_id)
    ).scalars().all()
    recs = db.execute(
        select(MigrationRecommendation).where(MigrationRecommendation.organization_id == user.organization_id)
    ).scalars().all()
    scanned_ids = set(db.execute(select(ScanResult.asset_id)).scalars().all())

    dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    by_layer = {"key_exchange": 0, "authentication": 0, "classical_weakness": 0, "configuration": 0}
    for f in findings:
        ra = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalar_one_or_none()
        f._current_classification = ra.classification if ra else "informational"
        if f.status == "open":
            if ra and ra.classification in dist:
                dist[ra.classification] += 1
            if f.layer in by_layer:
                by_layer[f.layer] += 1

    readiness = compute_quantum_readiness_score(
        assets=assets, findings=findings, recommendations=recs, scanned_asset_ids=scanned_ids
    )
    return {"distribution": dist, "by_layer": by_layer, "readiness": readiness}


@router.get("/risk-models")
def list_risk_models(user: CurrentUser = Depends(require_permission("risk:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(RiskModel).where(RiskModel.organization_id == user.organization_id).order_by(RiskModel.created_at.desc())
    ).scalars().all()
    return {
        "items": [
            {"id": m.id, "version": m.version, "weights": m.weights, "thresholds": m.thresholds, "is_active": m.is_active}
            for m in rows
        ]
    }


@router.post("/risk-models", status_code=201)
def create_risk_model(
    body: CreateRiskModelRequest,
    user: CurrentUser = Depends(require_permission("risk:model_manage")),
    db: Session = Depends(get_db),
):
    if sum(body.weights.values()) != 100:
        raise HTTPException(status_code=422, detail="Risk model factor weights must sum to exactly 100 (API-076)")
    for old in db.execute(select(RiskModel).where(RiskModel.organization_id == user.organization_id, RiskModel.is_active == True)).scalars().all():  # noqa: E712
        old.is_active = False
    m = RiskModel(
        organization_id=user.organization_id,
        version=body.version,
        weights=body.weights,
        thresholds=body.thresholds,
        is_active=True,
    )
    db.add(m)
    record_audit(
        db, action="risk_model.create", organization_id=user.organization_id, actor_user_id=user.id,
        source_ip=user.source_ip, details={"version": body.version},
    )
    db.commit()
    return {"id": m.id, "version": m.version, "weights": m.weights, "thresholds": m.thresholds, "is_active": m.is_active}

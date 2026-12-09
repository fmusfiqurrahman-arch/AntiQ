"""PQC Migration Recommendation & Roadmap endpoints (API-090..API-094, Module F)."""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, require_permission
from app.domain.migration_engine import (
    ALLOWED_MIGRATION_STATUSES,
    build_wave_roadmap,
    load_migration_catalog,
)
from app.models.tables import CryptoFinding, MigrationRecommendation, NetworkAsset, RiskAssessment, ScanJob, ScanResult

router = APIRouter(prefix="/migration", tags=["PQC Migration"])


class PatchMigrationRequest(BaseModel):
    status: Optional[str] = Field(default=None)
    owner_label: Optional[str] = Field(default=None, max_length=120)
    wave: Optional[int] = Field(default=None, ge=1, le=6)
    due_date: Optional[str] = Field(default=None, max_length=20)
    comments: Optional[str] = Field(default=None, max_length=2000)


class GenerateRoadmapRequest(BaseModel):
    waves: int = Field(default=3, ge=1, le=6)


def _rec_dto(db: Session, r: MigrationRecommendation) -> dict:
    asset = db.get(NetworkAsset, r.asset_id)
    finding = db.get(CryptoFinding, r.finding_id)
    ra = db.execute(
        select(RiskAssessment).where(RiskAssessment.finding_id == r.finding_id, RiskAssessment.is_current == True)  # noqa: E712
    ).scalar_one_or_none()
    return {
        "id": r.id,
        "finding_id": r.finding_id,
        "asset_id": r.asset_id,
        "asset_hostname": asset.hostname if asset else None,
        "asset_ip": asset.ip_address if asset else None,
        "asset_port": asset.port if asset else None,
        "finding_rule_id": finding.rule_id if finding else None,
        "risk_score": ra.score if ra else 0.0,
        "risk_classification": ra.classification if ra else "informational",
        "catalog_entry_id": r.catalog_entry_id,
        "catalog_version": r.catalog_version,
        "title": r.title,
        "recommendation": r.recommendation,
        "candidate_replacement": r.candidate_replacement,
        "standard_status": r.standard_status,
        "prerequisites": r.prerequisites or [],
        "references": r.references or [],
        "priority": r.priority,
        "wave": r.wave,
        "status": r.status,
        "owner_label": r.owner_label,
        "incompatibility_note": r.incompatibility_note,
        "due_date": r.due_date,
        "comments": r.comments,
        "updated_at": r.updated_at.isoformat() if r.updated_at else None,
    }


@router.get("/recommendations")
def list_recommendations(
    status: Optional[str] = None,
    priority: Optional[int] = None,
    wave: Optional[int] = None,
    asset_id: Optional[str] = None,
    user: CurrentUser = Depends(require_permission("migration:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(MigrationRecommendation).where(MigrationRecommendation.organization_id == user.organization_id)
    ).scalars().all()
    items = []
    for r in rows:
        if status and r.status != status:
            continue
        if priority is not None and r.priority != priority:
            continue
        if wave is not None and r.wave != wave:
            continue
        if asset_id and r.asset_id != asset_id:
            continue
        items.append(_rec_dto(db, r))
    items.sort(key=lambda x: (x["priority"], -x["risk_score"]))
    return {"items": items, "total": len(items)}


@router.patch("/recommendations/{rec_id}")
def patch_recommendation(
    rec_id: str,
    body: PatchMigrationRequest,
    user: CurrentUser = Depends(require_permission("migration:write")),
    db: Session = Depends(get_db),
):
    r = db.execute(
        select(MigrationRecommendation).where(
            MigrationRecommendation.id == rec_id,
            MigrationRecommendation.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if not r:
        raise HTTPException(status_code=404, detail="Migration recommendation not found")

    if body.status is not None:
        if body.status not in ALLOWED_MIGRATION_STATUSES:
            raise HTTPException(status_code=422, detail=f"Invalid status '{body.status}'")
        r.status = body.status
        if body.status == "done":
            finding = db.get(CryptoFinding, r.finding_id)
            if finding and finding.status == "open":
                finding.status = "remediated"
                finding.status_reason = "Marked remediated via PQC migration completion."
    if body.owner_label is not None:
        r.owner_label = body.owner_label
    if body.wave is not None:
        r.wave = body.wave
    if body.due_date is not None:
        r.due_date = body.due_date
    if body.comments is not None:
        r.comments = body.comments

    record_audit(
        db, action="migration.update", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="migration_recommendation", object_id=r.id, source_ip=user.source_ip,
        details={"status": r.status, "wave": r.wave, "owner_label": r.owner_label},
    )
    db.commit()
    return _rec_dto(db, r)


@router.post("/roadmap", status_code=201)
def generate_roadmap(
    body: GenerateRoadmapRequest = GenerateRoadmapRequest(),
    user: CurrentUser = Depends(require_permission("migration:write")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(MigrationRecommendation).where(MigrationRecommendation.organization_id == user.organization_id)
    ).scalars().all()
    dtos = [_rec_dto(db, r) for r in rows if r.status != "done"]
    roadmap = build_wave_roadmap(dtos, waves=body.waves)
    record_audit(
        db, action="migration.roadmap_generate", organization_id=user.organization_id, actor_user_id=user.id,
        source_ip=user.source_ip, details={"waves": body.waves, "items": roadmap["total_items"]},
    )
    db.commit()
    return roadmap


@router.get("/compare")
def compare_migration_posture(
    baseline_scan_id: str,
    current_scan_id: str,
    user: CurrentUser = Depends(require_permission("migration:read")),
    db: Session = Depends(get_db),
):
    """API-093 / FR-075: Before/after migration posture comparison between two scan jobs."""
    ja = db.execute(select(ScanJob).where(ScanJob.id == baseline_scan_id, ScanJob.organization_id == user.organization_id)).scalar_one_or_none()
    jb = db.execute(select(ScanJob).where(ScanJob.id == current_scan_id, ScanJob.organization_id == user.organization_id)).scalar_one_or_none()
    if not ja or not jb:
        raise HTTPException(status_code=404, detail="Baseline or current scan job not found")

    res_a = db.execute(select(ScanResult).where(ScanResult.scan_job_id == ja.id)).scalars().all()
    res_b = db.execute(select(ScanResult).where(ScanResult.scan_job_id == jb.id)).scalars().all()

    def _summarize(rows):
        total = len(rows)
        hybrid = sum(1 for r in rows if r.key_exchange_class in ("hybrid", "pqc"))
        classical = sum(1 for r in rows if r.key_exchange_class == "classical")
        tls13 = sum(1 for r in rows if r.tls_version == "TLSv1.3")
        return {
            "endpoints_scanned": total,
            "hybrid_pqc_kex": hybrid,
            "classical_kex": classical,
            "tls13_count": tls13,
            "hybrid_ratio_pct": round((hybrid / total) * 100, 1) if total else 0.0,
        }

    sum_a = _summarize(res_a)
    sum_b = _summarize(res_b)
    map_a = {r.asset_id: r for r in res_a}
    map_b = {r.asset_id: r for r in res_b}

    improvements = []
    regressions = []
    for aid, rb in map_b.items():
        ra = map_a.get(aid)
        asset = db.get(NetworkAsset, aid)
        label = (asset.hostname or asset.ip_address) if asset else aid
        if ra and ra.key_exchange_class == "classical" and rb.key_exchange_class in ("hybrid", "pqc"):
            improvements.append({"asset": label, "before": ra.key_exchange_group, "after": rb.key_exchange_group})
        elif ra and ra.key_exchange_class in ("hybrid", "pqc") and rb.key_exchange_class == "classical":
            regressions.append({"asset": label, "before": ra.key_exchange_group, "after": rb.key_exchange_group})

    return {
        "baseline_scan_id": baseline_scan_id,
        "current_scan_id": current_scan_id,
        "baseline": sum_a,
        "current": sum_b,
        "delta": {
            "hybrid_pqc_kex_delta": sum_b["hybrid_pqc_kex"] - sum_a["hybrid_pqc_kex"],
            "hybrid_ratio_pct_delta": round(sum_b["hybrid_ratio_pct"] - sum_a["hybrid_ratio_pct"], 1),
            "tls13_delta": sum_b["tls13_count"] - sum_a["tls13_count"],
        },
        "improvements": improvements,
        "regressions": regressions,
    }


@router.get("/catalog")
def get_migration_catalog(user: CurrentUser = Depends(require_permission("migration:read"))):
    return load_migration_catalog()

"""Dashboard Overview, Alerts & Health endpoints (API-130..API-131, FR-090..FR-094)."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, get_current_user
from app.domain.risk_engine import compute_quantum_readiness_score
from app.models.tables import (
    AlertAcknowledgement,
    AuditLog,
    Certificate,
    CryptoFinding,
    MigrationRecommendation,
    NetworkAsset,
    Organization,
    RiskAssessment,
    ScanJob,
    ScanResult,
    ScopeAuthorization,
)

router = APIRouter(tags=["Dashboard & Health"])


@router.get("/health/live")
def health_live():
    """API-131: Public liveness probe (no version disclosure)."""
    return {"status": "ok"}


@router.get("/health/ready")
def health_ready(db: Session = Depends(get_db)):
    """API-131: Readiness probe verifying DB connectivity."""
    db.execute(text("SELECT 1"))
    return {"status": "ready"}


@router.get("/dashboard/overview")
def dashboard_overview(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    org = db.get(Organization, user.organization_id)
    assets = db.execute(
        select(NetworkAsset).where(NetworkAsset.organization_id == org.id, NetworkAsset.is_archived == False)  # noqa: E712
    ).scalars().all()
    findings = db.execute(select(CryptoFinding).where(CryptoFinding.organization_id == org.id)).scalars().all()
    recs = db.execute(select(MigrationRecommendation).where(MigrationRecommendation.organization_id == org.id)).scalars().all()
    scans = db.execute(
        select(ScanJob).where(ScanJob.organization_id == org.id).order_by(ScanJob.created_at.desc()).limit(6)
    ).scalars().all()
    certs = db.execute(select(Certificate).where(Certificate.organization_id == org.id)).scalars().all()
    scopes = db.execute(select(ScopeAuthorization).where(ScopeAuthorization.organization_id == org.id)).scalars().all()
    scanned_ids = set(db.execute(select(ScanResult.asset_id)).scalars().all())

    risk_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    layer_dist = {"key_exchange": 0, "authentication": 0, "classical_weakness": 0, "configuration": 0}
    kex_classes = {"hybrid": 0, "classical": 0, "pqc": 0, "unknown": 0}
    protocol_versions: dict[str, int] = {}

    asset_map = {a.id: a for a in assets}
    for a in assets:
        sr = db.execute(
            select(ScanResult).where(ScanResult.asset_id == a.id).order_by(ScanResult.observed_at.desc()).limit(1)
        ).scalar_one_or_none()
        if sr:
            cls = sr.key_exchange_class if sr.key_exchange_class in kex_classes else "unknown"
            kex_classes[cls] += 1
            ver = sr.tls_version or "Unknown"
            protocol_versions[ver] = protocol_versions.get(ver, 0) + 1
        else:
            kex_classes["unknown"] += 1

    ack_rows = db.execute(
        select(AlertAcknowledgement).where(AlertAcknowledgement.organization_id == org.id)
    ).scalars().all()
    ack_map = {ak.alert_key: ak for ak in ack_rows}

    alerts = []
    open_critical = 0
    open_high = 0
    for f in findings:
        ra = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalar_one_or_none()
        cls = ra.classification if ra else "informational"
        f._current_classification = cls
        if f.status == "open":
            risk_dist[cls] = risk_dist.get(cls, 0) + 1
            layer_dist[f.layer] = layer_dist.get(f.layer, 0) + 1
            if cls == "critical":
                open_critical += 1
            elif cls == "high":
                open_high += 1
            if cls in ("critical", "high") and len(alerts) < 8:
                a = asset_map.get(f.asset_id)
                akey = f"finding:{f.id}"
                ack = ack_map.get(akey)
                alerts.append({
                    "alert_key": akey,
                    "severity": cls,
                    "type": "finding",
                    "title": f.title,
                    "asset": (a.hostname or a.ip_address) if a else f.asset_id,
                    "score": ra.score if ra else 0,
                    "finding_id": f.id,
                    "acknowledged": ack is not None,
                    "assigned_to": ack.assigned_to if ack else None,
                })

    # Certificate expiry alerts (30/14/7 days, FR-094)
    now = datetime.now(timezone.utc)
    for c in certs:
        na = c.not_after if c.not_after.tzinfo else c.not_after.replace(tzinfo=timezone.utc)
        days = (na - now).days
        if days <= 30:
            akey = f"cert:{c.id}"
            ack = ack_map.get(akey)
            alerts.append({
                "alert_key": akey,
                "severity": "critical" if days <= 7 else "high",
                "type": "cert_expiry",
                "title": f"Certificate {'expired' if days < 0 else f'expires in {days}d'}: {c.subject_dn}",
                "asset": (c.san[0] if c.san else c.subject_dn),
                "days_left": days,
                "acknowledged": ack is not None,
                "assigned_to": ack.assigned_to if ack else None,
            })

    # Scope violation alerts
    denied_audits = db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == org.id, AuditLog.outcome == "denied")
        .order_by(AuditLog.id.desc())
        .limit(4)
    ).scalars().all()
    for da in denied_audits:
        akey = f"audit:{da.id}"
        ack = ack_map.get(akey)
        alerts.append({
            "alert_key": akey,
            "severity": "medium",
            "type": "security_event",
            "title": f"Denied event: {da.action}",
            "asset": da.source_ip or "API",
            "occurred_at": da.occurred_at_iso,
            "acknowledged": ack is not None,
            "assigned_to": ack.assigned_to if ack else None,
        })

    readiness = compute_quantum_readiness_score(
        assets=assets, findings=findings, recommendations=recs, scanned_asset_ids=scanned_ids
    )

    mig_progress = {"not_started": 0, "planned": 0, "in_progress": 0, "validated": 0, "done": 0, "blocked": 0}
    for r in recs:
        if r.status in mig_progress:
            mig_progress[r.status] += 1

    demo_assets = sum(
        1 for a in assets if ("demo-seed" in (a.tags or []) or str(a.hostname or "").endswith(".example"))
    )
    live_assets = len(assets) - demo_assets

    # Build real historical scan-job series (no fabricated sparklines — Gap 5)
    chron_scans = list(reversed(scans))
    scan_history_series = []
    cum_assets = 0
    for sc in chron_scans:
        res_rows = db.execute(select(ScanResult).where(ScanResult.scan_job_id == sc.id)).scalars().all()
        cum_assets += len({r.asset_id for r in res_rows})
        scan_history_series.append({
            "job_id": sc.id,
            "timestamp": (sc.finished_at or sc.created_at).isoformat() if (sc.finished_at or sc.created_at) else None,
            "targets": len(sc.targets or []),
            "results": len(res_rows),
            "hybrid_observed": sum(1 for r in res_rows if r.key_exchange_class in ("hybrid", "pqc")),
            "cumulative_observed": cum_assets,
        })

    return {
        "organization": {"id": org.id, "name": org.name, "industry": org.industry},
        "readiness": readiness,
        "provenance_summary": {
            "demo_assets": demo_assets,
            "live_observed_assets": live_assets,
            "has_demo_data": demo_assets > 0,
        },
        "counts": {
            "total_assets": len(assets),
            "demo_assets": demo_assets,
            "live_assets": live_assets,
            "open_findings": sum(1 for f in findings if f.status == "open"),
            "open_critical": open_critical,
            "open_high": open_high,
            "active_scopes": sum(1 for s in scopes if s.status == "approved"),
            "certificates": len(certs),
            "hybrid_ready_assets": kex_classes["hybrid"] + kex_classes["pqc"],
        },
        "scan_history_series": scan_history_series,
        "risk_distribution": risk_dist,
        "layer_distribution": layer_dist,
        "kex_classes": kex_classes,
        "protocol_versions": protocol_versions,
        "migration_progress": mig_progress,
        "recent_scans": [
            {
                "id": s.id,
                "type": s.type,
                "status": s.status,
                "targets_count": len(s.targets or []),
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "finished_at": s.finished_at.isoformat() if s.finished_at else None,
            }
            for s in scans
        ],
        "alerts": alerts[:10],
    }


class AcknowledgeAlertRequest(BaseModel):
    alert_key: str = Field(..., min_length=3, max_length=160)
    assigned_to: str | None = Field(default=None, max_length=120)
    note: str | None = Field(default=None, max_length=500)


@router.post("/dashboard/alerts/acknowledge")
def acknowledge_alert(
    body: AcknowledgeAlertRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """FR-094: Acknowledge and optionally assign an alert in the SOC Alerts Panel."""
    existing = db.execute(
        select(AlertAcknowledgement).where(
            AlertAcknowledgement.organization_id == user.organization_id,
            AlertAcknowledgement.alert_key == body.alert_key,
        )
    ).scalar_one_or_none()
    if existing:
        existing.assigned_to = body.assigned_to or existing.assigned_to
        existing.note = body.note or existing.note
        existing.acknowledged_by = user.id
    else:
        db.add(
            AlertAcknowledgement(
                organization_id=user.organization_id,
                alert_key=body.alert_key,
                acknowledged_by=user.id,
                assigned_to=body.assigned_to,
                note=body.note,
            )
        )
    record_audit(
        db, action="alert.acknowledge", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="alert", object_id=body.alert_key, source_ip=user.source_ip,
        details={"assigned_to": body.assigned_to, "note": body.note},
    )
    db.commit()
    return {"alert_key": body.alert_key, "acknowledged": True, "assigned_to": body.assigned_to}

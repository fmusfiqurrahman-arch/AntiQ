"""Reports (PDF/CSV) & Hash-Chained Audit Log endpoints (API-110..API-122, Module I)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit, verify_audit_chain
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.job_queue import job_queue
from app.core.logging_utils import logger
from app.core.rate_limit import rate_limiter
from app.core.rbac import CurrentUser, require_permission
from app.domain.report_generator import (
    REPORT_TYPES,
    generate_csv_report,
    generate_pdf_report,
    save_report_file,
)
from app.domain.risk_engine import compute_quantum_readiness_score
from app.models.tables import (
    AuditLog,
    BenchmarkResult,
    CryptoFinding,
    IdempotencyRecord,
    MigrationRecommendation,
    NetworkAsset,
    Organization,
    Report,
    RiskAssessment,
    ScanResult,
    Suppression,
)

router = APIRouter(tags=["Reports & Audit"])


class CreateReportRequest(BaseModel):
    type: str = Field(default="executive")
    format: str = Field(default="pdf", pattern="^(pdf|csv)$")
    parameters: Dict[str, Any] = Field(default_factory=dict)


def _gather_report_dataset(db: Session, org: Organization, report_type: str):
    assets = db.execute(
        select(NetworkAsset).where(NetworkAsset.organization_id == org.id, NetworkAsset.is_archived == False)  # noqa: E712
    ).scalars().all()
    findings = db.execute(select(CryptoFinding).where(CryptoFinding.organization_id == org.id)).scalars().all()
    recs = db.execute(select(MigrationRecommendation).where(MigrationRecommendation.organization_id == org.id)).scalars().all()
    sups = db.execute(select(Suppression).where(Suppression.organization_id == org.id)).scalars().all()
    scanned_ids = set(db.execute(select(ScanResult.asset_id)).scalars().all())

    asset_map = {a.id: a for a in assets}
    ra_map: Dict[str, RiskAssessment] = {}
    for f in findings:
        ra = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == f.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalar_one_or_none()
        if ra:
            ra_map[f.id] = ra
            f._current_classification = ra.classification
        else:
            f._current_classification = "informational"

    readiness = compute_quantum_readiness_score(
        assets=assets, findings=findings, recommendations=recs, scanned_asset_ids=scanned_ids
    )
    open_findings = [f for f in findings if f.status == "open"]
    crit_cnt = sum(1 for f in open_findings if f._current_classification == "critical")
    high_cnt = sum(1 for f in open_findings if f._current_classification == "high")

    summary = {
        "quantum_readiness_score": f"{readiness['readiness_score']} / 100 (Coverage: {readiness['coverage_percent']}%)",
        "active_assets": len(assets),
        "open_findings": len(open_findings),
        "critical_and_high_open": f"{crit_cnt} Critical / {high_cnt} High",
        "migration_items_tracked": len(recs),
        "active_suppressions": len(sups),
    }

    notes = [
        f"Suppression [{s.rule_id}]: {s.reason} (expires {s.expires_at.date().isoformat()})"
        for s in sups
    ]

    if report_type == "cbom_inventory":
        headers = ["Endpoint", "IP", "Exposure", "Conf. Years", "TLS Version", "Key Exchange", "Hybrid Status", "Owner"]
        rows = []
        for a in assets:
            sr = db.execute(
                select(ScanResult).where(ScanResult.asset_id == a.id).order_by(ScanResult.observed_at.desc()).limit(1)
            ).scalar_one_or_none()
            rows.append([
                f"{a.hostname or a.ip_address}:{a.port}",
                a.ip_address,
                a.exposure,
                a.confidentiality_years if a.confidentiality_years is not None else "default",
                sr.tls_version if sr else "N/A",
                sr.key_exchange_group if sr else "N/A",
                sr.hybrid_status if sr else "Not-Determined",
                a.owner_label or "",
            ])
    elif report_type == "pqc_migration":
        headers = ["Wave", "Priority", "Asset", "Target Replacement", "Std Status", "Status", "Owner"]
        rows = [
            [
                f"Wave {r.wave or '-'}",
                f"P{r.priority}",
                (asset_map[r.asset_id].hostname or asset_map[r.asset_id].ip_address) if r.asset_id in asset_map else r.asset_id,
                r.candidate_replacement,
                r.standard_status,
                r.status,
                r.owner_label or "",
            ]
            for r in sorted(recs, key=lambda x: (x.wave or 9, x.priority))
        ]
    elif report_type == "benchmark":
        b_rows = db.execute(
            select(BenchmarkResult).where(BenchmarkResult.organization_id == org.id).order_by(BenchmarkResult.created_at.desc()).limit(30)
        ).scalars().all()
        headers = ["Category", "Algorithm", "Metric", "Mean", "Median", "p95", "p99", "Unit"]
        rows = [[b.category, b.algorithm, b.metric, b.mean, b.median, b.p95, b.p99, b.unit] for b in b_rows]
    else:
        # executive, technical_vulnerability, quantum_risk
        headers = ["Asset", "Layer", "Rule ID", "Finding", "Evidence", "Score", "Risk", "Status"]
        sorted_f = sorted(findings, key=lambda f: -(ra_map[f.id].score if f.id in ra_map else 0.0))
        rows = []
        for f in sorted_f:
            a = asset_map.get(f.asset_id)
            ra = ra_map.get(f.id)
            rows.append([
                f"{(a.hostname or a.ip_address) if a else f.asset_id}",
                f.layer,
                f.rule_id,
                f.title,
                f.evidence_type,
                ra.score if ra else 0.0,
                ra.classification.upper() if ra else "INFO",
                f.status,
            ])
    return summary, headers, rows, notes


def _generate_report_background(*, report_id: str, organization_id: str, report_type: str, report_format: str) -> None:
    db = SessionLocal()
    try:
        rep = db.get(Report, report_id)
        org = db.get(Organization, organization_id)
        if not rep or not org:
            return
        rep.status = "generating"
        db.commit()

        summary, headers, rows, notes = _gather_report_dataset(db, org, report_type)
        if report_format == "pdf":
            content, sha = generate_pdf_report(
                report_type=report_type,
                organization_name=org.name,
                summary_metrics=summary,
                table_headers=headers,
                table_rows=rows,
                notes=notes,
            )
        else:
            content, sha = generate_csv_report(headers, rows)

        settings = get_settings()
        path = save_report_file(settings.antiq_reports_dir, rep.id, report_format, content)
        now = datetime.now(timezone.utc)
        rep.status = "ready"
        rep.storage_path = path
        rep.sha256 = sha
        rep.file_size_bytes = len(content)
        rep.generated_at = now
        rep.expires_at = now + timedelta(days=30)
        db.commit()
    except Exception as exc:
        logger.exception("Report generation %s failed: %s", report_id, exc, extra={"job_id": report_id, "job_type": "report"})
        rep = db.get(Report, report_id)
        if rep:
            rep.status = "failed"
            db.commit()
    finally:
        db.close()


@router.post("/reports", status_code=202)
def create_report(
    body: CreateReportRequest,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    user: CurrentUser = Depends(require_permission("report:executive")),
    db: Session = Depends(get_db),
):
    if body.type not in REPORT_TYPES:
        raise HTTPException(status_code=422, detail=f"Invalid report type. Allowed: {sorted(REPORT_TYPES)}")
    if body.type != "executive" and not user.has_permission("report:create"):
        raise HTTPException(status_code=403, detail="Viewer role may only generate executive reports (API-110)")

    # Section 19.1: Honor Idempotency-Key
    if idempotency_key:
        prev = db.execute(
            select(IdempotencyRecord).where(
                IdempotencyRecord.organization_id == user.organization_id,
                IdempotencyRecord.endpoint == "POST /reports",
                IdempotencyRecord.idempotency_key == idempotency_key[:128],
            )
        ).scalar_one_or_none()
        if prev:
            return prev.response_body

    # SEC-009: Report generation rate limit (20/hour/org)
    ok_rl, retry_after = rate_limiter.check(f"report_gen:{user.organization_id}", limit=20, window_seconds=3600)
    if not ok_rl:
        raise HTTPException(
            status_code=429,
            detail="Report generation rate limit (20/hour/org) exceeded (SEC-009).",
            headers={"Retry-After": str(retry_after)},
        )

    rep = Report(
        organization_id=user.organization_id,
        requested_by=user.id,
        type=body.type,
        format=body.format,
        parameters=body.parameters,
        status="queued",
    )
    db.add(rep)
    db.flush()

    record_audit(
        db, action="report.queued", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="report", object_id=rep.id, source_ip=user.source_ip,
        details={"type": body.type, "format": body.format},
    )
    payload = {"id": rep.id, "type": rep.type, "format": rep.format, "status": "queued"}
    if idempotency_key:
        db.add(
            IdempotencyRecord(
                organization_id=user.organization_id,
                endpoint="POST /reports",
                idempotency_key=idempotency_key[:128],
                status_code=202,
                response_body=payload,
            )
        )
    db.commit()

    job_queue.submit(
        "report",
        rep.id,
        _generate_report_background,
        report_id=rep.id,
        organization_id=user.organization_id,
        report_type=body.type,
        report_format=body.format,
    )
    return payload


@router.get("/reports/{report_id}")
def get_report_status(
    report_id: str,
    user: CurrentUser = Depends(require_permission("report:read")),
    db: Session = Depends(get_db),
):
    rep = db.execute(
        select(Report).where(Report.id == report_id, Report.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    return {
        "id": rep.id,
        "type": rep.type,
        "format": rep.format,
        "status": rep.status,
        "sha256": rep.sha256,
        "file_size_bytes": rep.file_size_bytes,
        "generated_at": rep.generated_at.isoformat() if rep.generated_at else None,
    }


@router.get("/reports")
def list_reports(user: CurrentUser = Depends(require_permission("report:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(Report).where(Report.organization_id == user.organization_id).order_by(Report.created_at.desc())
    ).scalars().all()
    return {
        "items": [
            {
                "id": r.id,
                "type": r.type,
                "format": r.format,
                "status": r.status,
                "sha256": r.sha256,
                "file_size_bytes": r.file_size_bytes,
                "generated_at": r.generated_at.isoformat() if r.generated_at else None,
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: str,
    user: CurrentUser = Depends(require_permission("report:read")),
    db: Session = Depends(get_db),
):
    rep = db.execute(
        select(Report).where(Report.id == report_id, Report.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    if rep.status != "ready" or not rep.storage_path or not Path(rep.storage_path).exists():
        raise HTTPException(status_code=409, detail="Report file not ready")

    content = Path(rep.storage_path).read_bytes()
    media = "application/pdf" if rep.format == "pdf" else "text/csv; charset=utf-8"
    fname = f"AntiQ_{rep.type}_{rep.id[:8]}.{rep.format}"
    record_audit(
        db, action="report.download", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="report", object_id=rep.id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(
        content=content,
        media_type=media,
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "X-Content-SHA256": rep.sha256 or "",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(
    report_id: str,
    user: CurrentUser = Depends(require_permission("report:delete")),
    db: Session = Depends(get_db),
):
    rep = db.execute(
        select(Report).where(Report.id == report_id, Report.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found")
    if rep.storage_path and Path(rep.storage_path).exists():
        Path(rep.storage_path).unlink(missing_ok=True)
    db.delete(rep)
    record_audit(
        db, action="report.delete", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="report", object_id=report_id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(status_code=204)


# --- Audit Logs (API-120..122, FR-103, FR-104) ---

@router.get("/audit-logs")
def list_audit_logs(
    action: Optional[str] = None,
    outcome: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    user: CurrentUser = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.organization_id == user.organization_id)
        .order_by(AuditLog.id.desc())
    ).scalars().all()

    filtered = []
    for r in rows:
        if action and action.lower() not in r.action.lower():
            continue
        if outcome and r.outcome != outcome:
            continue
        filtered.append({
            "id": r.id,
            "occurred_at": r.occurred_at_iso,
            "actor_user_id": r.actor_user_id,
            "action": r.action,
            "object_type": r.object_type,
            "object_id": r.object_id,
            "outcome": r.outcome,
            "source_ip": r.source_ip,
            "details": r.details,
            "prev_hash": r.prev_hash[:16] + "...",
            "entry_hash": r.entry_hash[:16] + "...",
        })
    total = len(filtered)
    start = (page - 1) * page_size
    return {"items": filtered[start : start + page_size], "page": page, "page_size": page_size, "total": total}


@router.get("/audit-logs/export")
def export_audit_logs_csv(
    user: CurrentUser = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(AuditLog).where(AuditLog.organization_id == user.organization_id).order_by(AuditLog.id.desc())
    ).scalars().all()
    headers = ["id", "occurred_at", "actor_user_id", "action", "object_type", "object_id", "outcome", "source_ip", "entry_hash"]
    csv_rows = [
        [r.id, r.occurred_at_iso, r.actor_user_id, r.action, r.object_type, r.object_id, r.outcome, r.source_ip, r.entry_hash]
        for r in rows
    ]
    record_audit(
        db, action="audit.export_csv", organization_id=user.organization_id, actor_user_id=user.id,
        source_ip=user.source_ip, details={"exported_rows": len(rows)},
    )
    db.commit()
    data, sha = generate_csv_report(headers, csv_rows)
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="antiq_audit_logs.csv"',
            "X-Content-SHA256": sha,
        },
    )


@router.get("/audit-logs/verify")
def verify_audit_log_integrity(
    user: CurrentUser = Depends(require_permission("audit:verify")),
    db: Session = Depends(get_db),
):
    """API-122: Verify SHA-256 tamper-evident hash chain over audit_logs."""
    valid, broken_id, checked = verify_audit_chain(db, organization_id=user.organization_id)
    return {"valid": valid, "first_broken_id": broken_id, "entries_verified": checked}

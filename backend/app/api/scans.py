"""Scan Jobs, Quick Live TLS Scanner, Scan Diff & Certificate Analysis (API-050..API-062)."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import SessionLocal, get_db
from app.core.job_queue import job_queue
from app.core.logging_utils import logger
from app.core.rate_limit import rate_limiter
from app.core.rbac import CurrentUser, require_permission
from app.domain.scope_guard import (
    expand_targets_input,
    resolve_and_validate_target,
    validate_scope_active,
)
from app.domain.tls_scanner import (
    derive_findings_from_certificate,
    discover_tcp_ports,
    parse_x509_certificate,
    scan_tls_endpoint,
)
from app.models.tables import (
    Certificate,
    CryptoFinding,
    IdempotencyRecord,
    NetworkAsset,
    Organization,
    ScanJob,
    ScanResult,
    ScanResultCertificate,
    ScopeAuthorization,
)
from app.services.seed import persist_scan_observation

router = APIRouter(tags=["Scans & Certificates"])


class ScanProfileIn(BaseModel):
    probes: List[str] = Field(default_factory=lambda: ["P1", "P2"])
    ports: List[int] = Field(default_factory=lambda: [443])
    rate_limit_pps: int = Field(default=50, ge=1, le=200)
    max_concurrency: int = Field(default=5, ge=1, le=10)


class CreateScanJobRequest(BaseModel):
    type: str = Field(default="tls", pattern="^(discovery|tls|ssh)$")
    scope_authorization_id: str
    targets: List[str] = Field(..., min_length=1, max_length=256)
    profile: ScanProfileIn = Field(default_factory=ScanProfileIn)
    exposure: str = Field(default="internet", pattern="^(internet|partner|internal)$")
    confidentiality_years: Optional[int] = Field(default=10, ge=0, le=100)


class QuickTlsScanRequest(BaseModel):
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    scope_authorization_id: str
    exposure: str = Field(default="internet", pattern="^(internet|partner|internal)$")
    confidentiality_years: Optional[int] = Field(default=10, ge=0, le=100)


class AnalyzeCertRequest(BaseModel):
    pem: str = Field(..., min_length=32, max_length=65536)


def _run_tls_job_background(
    *,
    organization_id: str,
    scope_id: str,
    job_id: str,
    targets: List[str],
    ports: List[int],
    probes: List[str],
    exposure: str,
    confidentiality_years: Optional[int],
) -> None:
    """Execute scan asynchronously in worker pool with per-target isolation & DNS pinning (FR-002, Gap 3)."""
    db = SessionLocal()
    try:
        org = db.get(Organization, organization_id)
        scope = db.get(ScopeAuthorization, scope_id)
        job = db.get(ScanJob, job_id)
        if not org or not scope or not job:
            return
        job.status = "running"
        job.started_at = datetime.now(timezone.utc)
        db.commit()

        rate_limit_pps = int((job.profile or {}).get("rate_limit_pps", 50) or 50)
        pace_delay = min(0.5, 1.0 / max(1, rate_limit_pps))

        for raw_t in targets:
            for port in ports:
                # Cooperative kill switch check (SEC-012 / API-052)
                db.refresh(job)
                if job.status == "canceled":
                    job.finished_at = datetime.now(timezone.utc)
                    db.commit()
                    return

                resolved, err = resolve_and_validate_target(
                    raw_t, port, scope.allowed_cidrs, scope.allowed_hostnames, scope.allowed_ports
                )
                if err or not resolved:
                    continue

                if job.type == "discovery":
                    open_ports = discover_tcp_ports(resolved.ip, [port])
                    if not open_ports:
                        continue

                asset = db.execute(
                    select(NetworkAsset).where(
                        NetworkAsset.organization_id == org.id,
                        NetworkAsset.ip_address == resolved.ip,
                        NetworkAsset.port == resolved.port,
                        NetworkAsset.protocol == "tls",
                    )
                ).scalar_one_or_none()
                if not asset:
                    asset = NetworkAsset(
                        organization_id=org.id,
                        ip_address=resolved.ip,
                        hostname=resolved.hostname,
                        port=resolved.port,
                        protocol="tls",
                        asset_type="web_server" if resolved.port in (443, 8443) else "unknown",
                        asset_type_evidence="observed",
                        exposure=exposure,
                        confidentiality_years=confidentiality_years,
                        tags=["live-scanned"],
                    )
                    db.add(asset)
                    db.flush()
                elif resolved.hostname and not asset.hostname:
                    asset.hostname = resolved.hostname

                scan_data = scan_tls_endpoint(
                    ip=resolved.ip,
                    port=resolved.port,
                    hostname=resolved.hostname,
                    probes=probes,
                )
                scan_data.setdefault("raw_summary", {})["is_demo"] = False
                persist_scan_observation(db, organization=org, scan_job=job, asset=asset, scan_data=scan_data)
                db.commit()
                if len(targets) > 1:
                    time.sleep(pace_delay)

        db.refresh(job)
        if job.status != "canceled":
            job.status = "completed"
        job.finished_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:
        logger.exception("Scan job %s failed: %s", job_id, exc, extra={"job_id": job_id, "job_type": "scan"})
        job = db.get(ScanJob, job_id)
        if job:
            job.status = "failed"
            job.error_summary = str(exc)[:500]
            job.finished_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()


@router.post("/scan-jobs", status_code=202)
def create_scan_job(
    body: CreateScanJobRequest,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    user: CurrentUser = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    # Section 19.1: Honor Idempotency-Key header
    if idempotency_key:
        prev = db.execute(
            select(IdempotencyRecord).where(
                IdempotencyRecord.organization_id == user.organization_id,
                IdempotencyRecord.endpoint == "POST /scan-jobs",
                IdempotencyRecord.idempotency_key == idempotency_key[:128],
            )
        ).scalar_one_or_none()
        if prev:
            return prev.response_body

    # SEC-009: Per-user scan creation rate limit (configurable; 30/hour)
    ok_rl, retry_after = rate_limiter.check(f"scan_create:{user.id}", limit=30, window_seconds=3600)
    if not ok_rl:
        raise HTTPException(
            status_code=429,
            detail="Scan creation rate limit exceeded; try again later (SEC-009).",
            headers={"Retry-After": str(retry_after)},
        )

    # SEC-012: Global concurrent-job cap per org
    active_jobs = db.execute(
        select(ScanJob.id).where(
            ScanJob.organization_id == user.organization_id,
            ScanJob.status.in_(("queued", "running")),
        )
    ).scalars().all()
    if len(active_jobs) >= 5:
        raise HTTPException(status_code=429, detail="Maximum concurrent scan jobs (5) active for this organization (SEC-012).")

    scope = db.execute(
        select(ScopeAuthorization).where(
            ScopeAuthorization.id == body.scope_authorization_id,
            ScopeAuthorization.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    scope_err = validate_scope_active(scope)
    if scope_err:
        record_audit(
            db, action="scan.denied_scope", outcome="denied", organization_id=user.organization_id,
            actor_user_id=user.id, source_ip=user.source_ip, details={"reason": scope_err},
        )
        db.commit()
        raise HTTPException(status_code=403, detail=scope_err)

    expanded, exp_errs = expand_targets_input(body.targets, max_targets=64)
    if exp_errs:
        raise HTTPException(status_code=422, detail="; ".join(exp_errs))

    # Pre-validate ALL targets against scope before starting job (API-050, SEC-010/011)
    out_of_scope = []
    for t in expanded:
        for p in body.profile.ports:
            _res, r_err = resolve_and_validate_target(
                t, p, scope.allowed_cidrs, scope.allowed_hostnames, scope.allowed_ports
            )
            if r_err:
                out_of_scope.append({"target": t, "port": p, "message": r_err})
    if out_of_scope:
        record_audit(
            db, action="scan.denied_target", outcome="denied", organization_id=user.organization_id,
            actor_user_id=user.id, source_ip=user.source_ip, details={"out_of_scope": out_of_scope[:10]},
        )
        db.commit()
        raise HTTPException(
            status_code=403,
            detail=f"Target outside authorized scope: {out_of_scope[0]['message']}",
        )

    job = ScanJob(
        organization_id=user.organization_id,
        scope_authorization_id=scope.id,
        created_by=user.id,
        type=body.type,
        profile=body.profile.model_dump(),
        targets=expanded,
        status="queued",
    )
    db.add(job)
    db.flush()

    record_audit(
        db, action="scan.queued", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="scan_job", object_id=job.id, source_ip=user.source_ip,
        details={"targets": expanded, "ports": body.profile.ports, "status": "queued"},
    )
    response_payload = {
        "id": job.id,
        "status": "queued",
        "expected_targets": len(expanded) * len(body.profile.ports),
    }
    if idempotency_key:
        db.add(
            IdempotencyRecord(
                organization_id=user.organization_id,
                endpoint="POST /scan-jobs",
                idempotency_key=idempotency_key[:128],
                status_code=202,
                response_body=response_payload,
            )
        )
    db.commit()

    # Dispatch to non-blocking background worker pool (Gap 3)
    job_queue.submit(
        "scan",
        job.id,
        _run_tls_job_background,
        organization_id=user.organization_id,
        scope_id=scope.id,
        job_id=job.id,
        targets=expanded,
        ports=body.profile.ports,
        probes=body.profile.probes,
        exposure=body.exposure,
        confidentiality_years=body.confidentiality_years,
    )

    return response_payload


@router.post("/tls-scans/quick", status_code=202)
def quick_tls_scan(
    body: QuickTlsScanRequest,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    user: CurrentUser = Depends(require_permission("scan:create")),
    db: Session = Depends(get_db),
):
    """API-055: Single-target live P1+P2 TLS & Hybrid PQC check."""
    job_req = CreateScanJobRequest(
        type="tls",
        scope_authorization_id=body.scope_authorization_id,
        targets=[body.host],
        profile=ScanProfileIn(probes=["P1", "P2"], ports=[body.port]),
        exposure=body.exposure,
        confidentiality_years=body.confidentiality_years,
    )
    return create_scan_job(job_req, idempotency_key=idempotency_key, user=user, db=db)


@router.get("/scan-jobs")
def list_scan_jobs(
    status: Optional[str] = None,
    user: CurrentUser = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    q = select(ScanJob).where(ScanJob.organization_id == user.organization_id).order_by(ScanJob.created_at.desc())
    rows = db.execute(q).scalars().all()
    items = []
    for j in rows:
        if status and j.status != status:
            continue
        res_count = len(db.execute(select(ScanResult.id).where(ScanResult.scan_job_id == j.id)).scalars().all())
        items.append({
            "id": j.id,
            "type": j.type,
            "scope_authorization_id": j.scope_authorization_id,
            "targets": j.targets,
            "profile": j.profile,
            "status": j.status,
            "result_count": res_count,
            "scanner_version": j.scanner_version,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            "created_at": j.created_at.isoformat() if j.created_at else None,
        })
    return {"items": items, "total": len(items)}


@router.get("/scan-jobs/{job_id}")
def get_scan_job(
    job_id: str,
    user: CurrentUser = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    """API-051: Poll async scan job status and summary."""
    j = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not j:
        raise HTTPException(status_code=404, detail="Scan job not found")
    res_rows = db.execute(select(ScanResult).where(ScanResult.scan_job_id == j.id)).scalars().all()
    return {
        "id": j.id,
        "type": j.type,
        "status": j.status,
        "targets": j.targets,
        "result_count": len(res_rows),
        "error_summary": j.error_summary,
        "started_at": j.started_at.isoformat() if j.started_at else None,
        "finished_at": j.finished_at.isoformat() if j.finished_at else None,
    }


@router.post("/scan-jobs/{job_id}/cancel", status_code=202)
def cancel_scan_job(
    job_id: str,
    user: CurrentUser = Depends(require_permission("scan:cancel")),
    db: Session = Depends(get_db),
):
    """API-052 / SEC-012: Cooperative kill switch to cancel a queued or running scan job."""
    j = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not j:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if j.status not in ("queued", "running"):
        raise HTTPException(status_code=409, detail=f"Cannot cancel scan job in terminal status '{j.status}'")
    j.status = "canceled"
    j.finished_at = datetime.now(timezone.utc)
    record_audit(
        db, action="scan.cancel", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="scan_job", object_id=j.id, source_ip=user.source_ip,
    )
    db.commit()
    return {"id": j.id, "status": "canceled"}


@router.get("/scan-jobs/{job_id}/results")
def get_scan_job_results(
    job_id: str,
    user: CurrentUser = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    job = db.execute(
        select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")

    rows = db.execute(select(ScanResult).where(ScanResult.scan_job_id == job.id)).scalars().all()
    items = []
    for sr in rows:
        asset = db.get(NetworkAsset, sr.asset_id)
        items.append({
            "id": sr.id,
            "asset_id": sr.asset_id,
            "hostname": asset.hostname if asset else None,
            "ip_address": asset.ip_address if asset else None,
            "port": asset.port if asset else None,
            "probe_profile": sr.probe_profile,
            "outcome": sr.outcome,
            "tls_version": sr.tls_version,
            "cipher_suite": sr.cipher_suite,
            "key_exchange_group": sr.key_exchange_group,
            "key_exchange_class": sr.key_exchange_class,
            "hybrid_status": sr.hybrid_status,
            "supported_versions": sr.supported_versions,
            "library_version": sr.library_version,
            "observed_at": sr.observed_at.isoformat(),
            "raw_summary": sr.raw_summary,
        })
    return {"items": items, "total": len(items)}


@router.get("/scan-jobs/{job_a}/diff/{job_b}")
def diff_scan_jobs(
    job_a: str,
    job_b: str,
    user: CurrentUser = Depends(require_permission("scan:read")),
    db: Session = Depends(get_db),
):
    """API-054 / FR-011: Compare two scan jobs (new, removed, changed endpoints/groups)."""
    ja = db.execute(select(ScanJob).where(ScanJob.id == job_a, ScanJob.organization_id == user.organization_id)).scalar_one_or_none()
    jb = db.execute(select(ScanJob).where(ScanJob.id == job_b, ScanJob.organization_id == user.organization_id)).scalar_one_or_none()
    if not ja or not jb:
        raise HTTPException(status_code=404, detail="One or both scan jobs not found")

    ra = {r.asset_id: r for r in db.execute(select(ScanResult).where(ScanResult.scan_job_id == ja.id)).scalars().all()}
    rb = {r.asset_id: r for r in db.execute(select(ScanResult).where(ScanResult.scan_job_id == jb.id)).scalars().all()}

    new_items, removed_items, changed_items = [], [], []
    for aid, r in rb.items():
        if aid not in ra:
            new_items.append({"asset_id": aid, "kex": r.key_exchange_group, "tls_version": r.tls_version})
        else:
            prev = ra[aid]
            if prev.key_exchange_group != r.key_exchange_group or prev.tls_version != r.tls_version:
                changed_items.append({
                    "asset_id": aid,
                    "before": {"tls_version": prev.tls_version, "kex": prev.key_exchange_group, "hybrid_status": prev.hybrid_status},
                    "after": {"tls_version": r.tls_version, "kex": r.key_exchange_group, "hybrid_status": r.hybrid_status},
                })
    for aid, r in ra.items():
        if aid not in rb:
            removed_items.append({"asset_id": aid, "kex": r.key_exchange_group, "tls_version": r.tls_version})

    return {"baseline_job": job_a, "current_job": job_b, "new": new_items, "removed": removed_items, "changed": changed_items}


@router.get("/certificates")
def list_certificates(
    expiring_within_days: Optional[int] = Query(default=None, ge=1, le=3650),
    pubkey_algorithm: Optional[str] = None,
    user: CurrentUser = Depends(require_permission("cert:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(Certificate).where(Certificate.organization_id == user.organization_id).order_by(Certificate.not_after.asc())
    ).scalars().all()
    now = datetime.now(timezone.utc)
    items = []
    for c in rows:
        na = c.not_after if c.not_after.tzinfo else c.not_after.replace(tzinfo=timezone.utc)
        days_left = (na - now).days
        if expiring_within_days is not None and days_left > expiring_within_days:
            continue
        if pubkey_algorithm and c.pubkey_algorithm.lower() != pubkey_algorithm.lower():
            continue
        items.append({
            "id": c.id,
            "sha256_fingerprint": c.sha256_fingerprint,
            "subject_dn": c.subject_dn,
            "issuer_dn": c.issuer_dn,
            "san": c.san,
            "not_before": c.not_before.isoformat(),
            "not_after": c.not_after.isoformat(),
            "days_until_expiry": days_left,
            "pubkey_algorithm": c.pubkey_algorithm,
            "pubkey_param": c.pubkey_param,
            "signature_algorithm_oid": c.signature_algorithm_oid,
            "signature_algorithm_name": c.signature_algorithm_name,
            "is_ca": c.is_ca,
            "sct_present": c.sct_present,
        })
    return {"items": items, "total": len(items)}


@router.get("/certificates/{cert_id}")
def get_certificate_detail(
    cert_id: str,
    user: CurrentUser = Depends(require_permission("cert:read")),
    db: Session = Depends(get_db),
):
    """API-060: Inspect single X.509 certificate metadata & public PEM."""
    c = db.execute(
        select(Certificate).where(Certificate.id == cert_id, Certificate.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Certificate not found")
    now = datetime.now(timezone.utc)
    na = c.not_after if c.not_after.tzinfo else c.not_after.replace(tzinfo=timezone.utc)
    return {
        "id": c.id,
        "sha256_fingerprint": c.sha256_fingerprint,
        "subject_dn": c.subject_dn,
        "issuer_dn": c.issuer_dn,
        "san": c.san,
        "not_before": c.not_before.isoformat(),
        "not_after": c.not_after.isoformat(),
        "days_until_expiry": (na - now).days,
        "pubkey_algorithm": c.pubkey_algorithm,
        "pubkey_param": c.pubkey_param,
        "signature_algorithm_oid": c.signature_algorithm_oid,
        "signature_algorithm_name": c.signature_algorithm_name,
        "key_usage": c.key_usage,
        "eku": c.eku,
        "is_ca": c.is_ca,
        "sct_present": c.sct_present,
        "parse_warnings": c.parse_warnings,
        "pem": c.pem,
    }


@router.get("/certificates/{cert_id}/chain")
def get_certificate_chain(
    cert_id: str,
    user: CurrentUser = Depends(require_permission("cert:read")),
    db: Session = Depends(get_db),
):
    """API-061: Return observed certificate chain with validation notes."""
    c = db.execute(
        select(Certificate).where(Certificate.id == cert_id, Certificate.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not c:
        raise HTTPException(status_code=404, detail="Certificate not found")
    now = datetime.now(timezone.utc)
    na = c.not_after if c.not_after.tzinfo else c.not_after.replace(tzinfo=timezone.utc)
    nb = c.not_before if c.not_before.tzinfo else c.not_before.replace(tzinfo=timezone.utc)

    # Locate sibling chain certificates from the most recent scan result presenting this cert
    link = db.execute(
        select(ScanResultCertificate).where(ScanResultCertificate.certificate_id == c.id).limit(1)
    ).scalar_one_or_none()
    chain_entries = []
    if link:
        siblings = db.execute(
            select(ScanResultCertificate)
            .where(ScanResultCertificate.scan_result_id == link.scan_result_id)
            .order_by(ScanResultCertificate.chain_position.asc())
        ).scalars().all()
        for sib in siblings:
            sc = db.get(Certificate, sib.certificate_id)
            if sc:
                chain_entries.append({
                    "position": sib.chain_position,
                    "id": sc.id,
                    "subject_dn": sc.subject_dn,
                    "issuer_dn": sc.issuer_dn,
                    "pubkey_algorithm": sc.pubkey_algorithm,
                    "pubkey_param": sc.pubkey_param,
                    "is_ca": sc.is_ca,
                    "sha256_fingerprint": sc.sha256_fingerprint,
                })
    else:
        chain_entries.append({
            "position": 0,
            "id": c.id,
            "subject_dn": c.subject_dn,
            "issuer_dn": c.issuer_dn,
            "pubkey_algorithm": c.pubkey_algorithm,
            "pubkey_param": c.pubkey_param,
            "is_ca": c.is_ca,
            "sha256_fingerprint": c.sha256_fingerprint,
        })

    notes = []
    if na < now:
        notes.append("Certificate is expired.")
    elif (na - now).days <= 30:
        notes.append(f"Certificate expires within {(na - now).days} days.")
    if nb > now:
        notes.append("Certificate is not yet valid.")
    if c.subject_dn == c.issuer_dn:
        notes.append("Self-signed certificate / root trust anchor.")
    if len(chain_entries) == 1:
        notes.append("Leaf certificate observed; intermediate chain completeness depends on peer presentation.")

    return {
        "certificate_id": c.id,
        "chain_length": len(chain_entries),
        "chain": chain_entries,
        "validation_notes": notes or ["Validity window active; public key and signature parsed without warnings."],
    }


@router.post("/certificates/analyze")
def analyze_certificate_pem(
    body: AnalyzeCertRequest,
    user: CurrentUser = Depends(require_permission("cert:analyze")),
    db: Session = Depends(get_db),
):
    """API-062 / SEC-017: Parse uploaded public X.509 PEM certificate; explicitly reject PRIVATE KEY blocks with 400."""
    if "PRIVATE KEY" in body.pem.upper():
        record_audit(
            db, action="certificate.private_key_rejected", outcome="denied",
            organization_id=user.organization_id, actor_user_id=user.id, source_ip=user.source_ip,
            details={"reason": "SEC-017 private key upload rejected"},
        )
        db.commit()
        raise HTTPException(
            status_code=400,
            detail="Uploaded PEM contains a PRIVATE KEY block. AntiQ strictly refuses third-party private keys (SEC-017/API-062).",
        )
    try:
        parsed = parse_x509_certificate(body.pem.encode("utf-8"), is_der=False)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid X.509 PEM certificate: {exc}")

    preview_findings = derive_findings_from_certificate(parsed)
    parsed_clean = {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in parsed.items() if k != "pem"}
    return {"parsed": parsed_clean, "findings_preview": preview_findings}

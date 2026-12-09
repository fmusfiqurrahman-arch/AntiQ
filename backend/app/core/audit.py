"""Append-only, SHA-256 hash-chained Audit Logging (FR-103, SEC-024, API-120..122)."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Optional, Tuple

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.security import redact_secrets, utcnow
from app.models.tables import AuditLog


def _sanitize_details(details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not details:
        return {}
    raw = json.dumps(details, default=str, sort_keys=True)
    redacted = redact_secrets(raw)
    try:
        return json.loads(redacted)
    except Exception:
        return {"summary": redacted}


def _compute_entry_hash(
    prev_hash: str,
    occurred_at_iso: str,
    organization_id: Optional[str],
    actor_user_id: Optional[str],
    action: str,
    object_type: Optional[str],
    object_id: Optional[str],
    outcome: str,
    source_ip: Optional[str],
    details: Dict[str, Any],
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "occurred_at": occurred_at_iso,
            "organization_id": organization_id,
            "actor_user_id": actor_user_id,
            "action": action,
            "object_type": object_type,
            "object_id": object_id,
            "outcome": outcome,
            "source_ip": source_ip,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit(
    db: Session,
    *,
    action: str,
    outcome: str = "success",
    organization_id: Optional[str] = None,
    actor_user_id: Optional[str] = None,
    object_type: Optional[str] = None,
    object_id: Optional[str] = None,
    source_ip: Optional[str] = "127.0.0.1",
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Append an immutable, hash-chained audit entry."""
    last_entry = db.execute(select(AuditLog).order_by(desc(AuditLog.id)).limit(1)).scalar_one_or_none()
    prev_hash = last_entry.entry_hash if last_entry and last_entry.entry_hash else "0" * 64
    now = utcnow()
    occurred_iso = now.isoformat()
    safe_details = _sanitize_details(details)
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        occurred_at_iso=occurred_iso,
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        object_type=object_type,
        object_id=object_id,
        outcome=outcome,
        source_ip=source_ip,
        details=safe_details,
    )
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        occurred_at=now,
        occurred_at_iso=occurred_iso,
        action=action,
        object_type=object_type,
        object_id=object_id,
        outcome=outcome,
        source_ip=source_ip,
        details=safe_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session, organization_id: Optional[str] = None) -> Tuple[bool, Optional[int], int]:
    """Verify the global SHA-256 hash chain for tamper evidence (API-122)."""
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = "0" * 64
    checked = 0
    for row in rows:
        checked += 1
        if row.prev_hash != expected_prev:
            return False, row.id, checked
        recomputed = _compute_entry_hash(
            prev_hash=row.prev_hash,
            occurred_at_iso=row.occurred_at_iso,
            organization_id=row.organization_id,
            actor_user_id=row.actor_user_id,
            action=row.action,
            object_type=row.object_type,
            object_id=row.object_id,
            outcome=row.outcome,
            source_ip=row.source_ip,
            details=row.details or {},
        )
        if recomputed != row.entry_hash:
            return False, row.id, checked
        expected_prev = row.entry_hash
    return True, None, checked

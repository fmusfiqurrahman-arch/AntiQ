"""Scope Authorization endpoints (API-040..API-042, FR-001, SEC-010, SEC-011)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, get_current_user, require_permission
from app.domain.scope_guard import validate_scope_cidrs
from app.models.tables import ScopeAuthorization, User

router = APIRouter(prefix="/scope-authorizations", tags=["Scope Authorizations"])


class CreateScopeRequest(BaseModel):
    name: str = Field(..., min_length=3, max_length=200)
    allowed_cidrs: List[str] = Field(..., min_length=1, max_length=64)
    allowed_hostnames: List[str] = Field(default_factory=list, max_length=128)
    allowed_ports: List[int] = Field(default_factory=lambda: [443, 8443], min_length=1, max_length=32)
    valid_from: Optional[datetime] = None
    valid_until: Optional[datetime] = None
    attestation_text: str = Field(..., min_length=15, max_length=2000)


class DecisionRequest(BaseModel):
    comment: Optional[str] = Field(default=None, max_length=500)


def _scope_dto(s: ScopeAuthorization) -> dict:
    return {
        "id": s.id,
        "organization_id": s.organization_id,
        "name": s.name,
        "allowed_cidrs": s.allowed_cidrs,
        "allowed_hostnames": s.allowed_hostnames,
        "allowed_ports": s.allowed_ports,
        "valid_from": s.valid_from.isoformat() if s.valid_from else None,
        "valid_until": s.valid_until.isoformat() if s.valid_until else None,
        "attestation_text": s.attestation_text,
        "approval_comment": s.approval_comment,
        "status": s.status,
        "requested_by": s.requested_by,
        "approved_by": s.approved_by,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


@router.get("")
def list_scopes(user: CurrentUser = Depends(require_permission("scope:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(ScopeAuthorization)
        .where(ScopeAuthorization.organization_id == user.organization_id)
        .order_by(ScopeAuthorization.created_at.desc())
    ).scalars().all()
    return {"items": [_scope_dto(s) for s in rows], "total": len(rows)}


@router.get("/{scope_id}")
def get_scope(scope_id: str, user: CurrentUser = Depends(require_permission("scope:read")), db: Session = Depends(get_db)):
    s = db.execute(
        select(ScopeAuthorization).where(
            ScopeAuthorization.id == scope_id,
            ScopeAuthorization.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if not s:
        raise HTTPException(status_code=404, detail="Scope authorization not found")
    return _scope_dto(s)


@router.post("", status_code=201)
def create_scope(
    body: CreateScopeRequest,
    user: CurrentUser = Depends(require_permission("scope:create")),
    db: Session = Depends(get_db),
):
    cidr_errors = validate_scope_cidrs(body.allowed_cidrs, max_ipv4_prefix=16)
    if cidr_errors:
        raise HTTPException(status_code=422, detail="; ".join(cidr_errors))

    for p in body.allowed_ports:
        if not (1 <= p <= 65535):
            raise HTTPException(status_code=422, detail=f"Invalid port: {p}")

    now = datetime.now(timezone.utc)
    vf = body.valid_from or now
    vu = body.valid_until or (vf + timedelta(days=30))
    if vf.tzinfo is None:
        vf = vf.replace(tzinfo=timezone.utc)
    if vu.tzinfo is None:
        vu = vu.replace(tzinfo=timezone.utc)

    if vu <= vf:
        raise HTTPException(status_code=422, detail="valid_until must be after valid_from")
    if (vu - vf) > timedelta(days=90):
        raise HTTPException(status_code=422, detail="Scope authorization window cannot exceed 90 days (API-040)")

    scope = ScopeAuthorization(
        organization_id=user.organization_id,
        requested_by=user.id,
        name=body.name,
        allowed_cidrs=body.allowed_cidrs,
        allowed_hostnames=body.allowed_hostnames,
        allowed_ports=sorted(set(body.allowed_ports)),
        valid_from=vf,
        valid_until=vu,
        attestation_text=body.attestation_text,
        status="pending",
    )
    db.add(scope)
    db.flush()
    record_audit(
        db, action="scope.request", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="scope_authorization", object_id=scope.id, source_ip=user.source_ip,
        details={"name": scope.name, "cidrs": scope.allowed_cidrs, "hostnames": scope.allowed_hostnames},
    )
    db.commit()
    return _scope_dto(scope)


def _transition_scope(scope_id: str, target_status: str, body: DecisionRequest, user: CurrentUser, db: Session):
    scope = db.execute(
        select(ScopeAuthorization).where(
            ScopeAuthorization.id == scope_id,
            ScopeAuthorization.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if not scope:
        raise HTTPException(status_code=404, detail="Scope authorization not found")

    if target_status == "approved":
        if scope.status != "pending":
            raise HTTPException(status_code=409, detail=f"Cannot approve scope in status '{scope.status}'")
        # Separation of duties when org has >= 2 active org_admins (API-041, SEC-006)
        org_admins = [
            u for u in db.execute(select(User).where(User.organization_id == user.organization_id, User.is_active == True)).scalars().all()  # noqa: E712
            if "org_admin" in u.roles_list
        ]
        if len(org_admins) >= 2 and scope.requested_by == user.id:
            raise HTTPException(status_code=403, detail="Separation of duties: another org_admin must approve this scope (API-041)")
        scope.approved_by = user.id
    elif target_status == "rejected":
        if scope.status != "pending":
            raise HTTPException(status_code=409, detail=f"Cannot reject scope in status '{scope.status}'")
    elif target_status == "revoked":
        if scope.status != "approved":
            raise HTTPException(status_code=409, detail=f"Only approved scopes can be revoked")

    scope.status = target_status
    scope.approval_comment = body.comment
    record_audit(
        db, action=f"scope.{target_status}", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="scope_authorization", object_id=scope.id, source_ip=user.source_ip,
        details={"comment": body.comment},
    )
    db.commit()
    return _scope_dto(scope)


@router.post("/{scope_id}/approve")
def approve_scope(scope_id: str, body: DecisionRequest = DecisionRequest(), user: CurrentUser = Depends(require_permission("scope:approve")), db: Session = Depends(get_db)):
    return _transition_scope(scope_id, "approved", body, user, db)


@router.post("/{scope_id}/reject")
def reject_scope(scope_id: str, body: DecisionRequest = DecisionRequest(), user: CurrentUser = Depends(require_permission("scope:approve")), db: Session = Depends(get_db)):
    return _transition_scope(scope_id, "rejected", body, user, db)


@router.post("/{scope_id}/revoke")
def revoke_scope(scope_id: str, body: DecisionRequest = DecisionRequest(), user: CurrentUser = Depends(require_permission("scope:approve")), db: Session = Depends(get_db)):
    return _transition_scope(scope_id, "revoked", body, user, db)

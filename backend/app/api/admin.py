"""Users, RBAC & Organization settings endpoints (API-010..API-022)."""
from __future__ import annotations

import secrets
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import ALL_PERMISSIONS, ALL_ROLES, ROLE_PERMISSIONS, CurrentUser, get_current_user, require_permission
from app.core.security import hash_password
from app.models.tables import Organization, User

router = APIRouter(tags=["Administration & RBAC"])


EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class CreateUserRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254, pattern=EMAIL_PATTERN)
    display_name: str = Field(..., min_length=2, max_length=120)
    roles: List[str] = Field(..., min_length=1)
    temporary_password: Optional[str] = Field(default=None, min_length=12, max_length=128)


class PatchUserRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    is_active: Optional[bool] = None
    roles: Optional[List[str]] = None


class PatchOrgRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=200)
    industry: Optional[str] = Field(default=None, max_length=50)
    default_confidentiality_years: Optional[int] = Field(default=None, ge=0, le=100)
    scoring_thresholds: Optional[Dict[str, float]] = None


def _user_dto(u: User) -> dict:
    return {
        "id": u.id,
        "organization_id": u.organization_id,
        "email": u.email,
        "display_name": u.display_name,
        "roles": u.roles_list,
        "mfa_enabled": u.mfa_enabled,
        "is_active": u.is_active,
        "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
        "created_at": u.created_at.isoformat() if u.created_at else None,
    }


@router.get("/users")
def list_users(
    role: Optional[str] = None,
    active: Optional[bool] = None,
    q: Optional[str] = None,
    user: CurrentUser = Depends(require_permission("user:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(select(User).where(User.organization_id == user.organization_id)).scalars().all()
    items = []
    for u in rows:
        if role and role not in u.roles_list:
            continue
        if active is not None and u.is_active != active:
            continue
        if q and q.lower() not in u.email.lower() and q.lower() not in u.display_name.lower():
            continue
        items.append(_user_dto(u))
    return {"items": items, "total": len(items), "page": 1, "page_size": len(items) or 50}


@router.post("/users", status_code=201)
def create_user(
    body: CreateUserRequest,
    user: CurrentUser = Depends(require_permission("user:manage")),
    db: Session = Depends(get_db),
):
    if "platform_admin" in body.roles and "platform_admin" not in user.roles:
        raise HTTPException(status_code=422, detail="Cannot grant platform_admin role")
    invalid = [r for r in body.roles if r not in ALL_ROLES]
    if invalid:
        raise HTTPException(status_code=422, detail=f"Invalid roles: {invalid}")

    exists = db.execute(select(User).where(User.email == body.email.lower())).scalar_one_or_none()
    if exists:
        raise HTTPException(status_code=409, detail="User with this email already exists")

    temp_pw = body.temporary_password or f"AntiQ-{secrets.token_urlsafe(12)}!"
    new_u = User(
        organization_id=user.organization_id,
        email=body.email.lower(),
        display_name=body.display_name,
        password_hash=hash_password(temp_pw),
        roles_json=body.roles,
    )
    db.add(new_u)
    db.flush()
    record_audit(
        db, action="user.create", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="user", object_id=new_u.id, source_ip=user.source_ip,
        details={"email": new_u.email, "roles": body.roles},
    )
    db.commit()
    return _user_dto(new_u)


@router.get("/users/{user_id}")
def get_user_by_id(
    user_id: str,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """API-012: Get single user (org_admin or self, strictly tenant-scoped)."""
    target = db.execute(
        select(User).where(User.id == user_id, User.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.id != user.id and not user.has_permission("user:read"):
        raise HTTPException(status_code=403, detail="Forbidden")
    return _user_dto(target)


@router.patch("/users/{user_id}")
def patch_user(
    user_id: str,
    body: PatchUserRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target = db.execute(
        select(User).where(User.id == user_id, User.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="User not found")

    is_admin = user.has_permission("user:manage")
    if not is_admin and target.id != user.id:
        raise HTTPException(status_code=403, detail="Forbidden")

    if body.display_name is not None:
        target.display_name = body.display_name

    if body.roles is not None or body.is_active is not None:
        if not is_admin:
            raise HTTPException(status_code=403, detail="Only org_admin can change roles or active status")
        if body.roles is not None:
            if "platform_admin" in body.roles and "platform_admin" not in user.roles:
                raise HTTPException(status_code=403, detail="Cannot grant platform_admin")
            # Prevent removing last org_admin (API-013)
            if "org_admin" in target.roles_list and "org_admin" not in body.roles:
                org_admins = [
                    u for u in db.execute(select(User).where(User.organization_id == user.organization_id, User.is_active == True)).scalars().all()  # noqa: E712
                    if "org_admin" in u.roles_list
                ]
                if len(org_admins) <= 1:
                    raise HTTPException(status_code=409, detail="Cannot remove the last active org_admin")
            target.roles_json = body.roles
        if body.is_active is not None:
            target.is_active = body.is_active

    record_audit(
        db, action="user.update", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="user", object_id=target.id, source_ip=user.source_ip,
        details={"roles": target.roles_list, "is_active": target.is_active},
    )
    db.commit()
    return _user_dto(target)


@router.get("/roles")
def get_roles(user: CurrentUser = Depends(require_permission("rbac:read"))):
    return {
        "roles": [
            {"name": r, "permissions": sorted(ROLE_PERMISSIONS[r])}
            for r in ALL_ROLES
        ],
        "permissions": ALL_PERMISSIONS,
    }


@router.get("/permissions")
def get_permissions(user: CurrentUser = Depends(require_permission("rbac:read"))):
    """API-014: Dedicated RBAC permissions catalog endpoint."""
    return {"items": [{"code": p} for p in ALL_PERMISSIONS], "total": len(ALL_PERMISSIONS)}


class CreateOrgRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=200)
    industry: Optional[str] = Field(default=None, max_length=50)
    admin_email: str = Field(..., min_length=5, max_length=254, pattern=EMAIL_PATTERN)
    admin_password: Optional[str] = Field(default=None, min_length=12, max_length=128)


@router.get("/organizations")
def list_organizations(
    user: CurrentUser = Depends(require_permission("org:manage")),
    db: Session = Depends(get_db),
):
    """API-022: Platform Admin list all tenant organizations."""
    orgs = db.execute(select(Organization).order_by(Organization.created_at.desc())).scalars().all()
    return {
        "items": [
            {
                "id": o.id,
                "name": o.name,
                "industry": o.industry,
                "status": o.status,
                "default_confidentiality_years": o.default_confidentiality_years,
                "created_at": o.created_at.isoformat() if o.created_at else None,
            }
            for o in orgs
        ],
        "total": len(orgs),
    }


@router.post("/organizations", status_code=201)
def create_organization(
    body: CreateOrgRequest,
    user: CurrentUser = Depends(require_permission("org:manage")),
    db: Session = Depends(get_db),
):
    """API-022: Platform Admin create new tenant organization + bootstrap org_admin."""
    existing = db.execute(select(Organization).where(Organization.name == body.name)).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="Organization name already exists")
    existing_email = db.execute(select(User).where(User.email == body.admin_email.lower())).scalar_one_or_none()
    if existing_email:
        raise HTTPException(status_code=409, detail="Admin email already registered")

    org = Organization(name=body.name, industry=body.industry, status="active")
    db.add(org)
    db.flush()
    temp_pw = body.admin_password or f"AntiQ-{secrets.token_urlsafe(12)}!"
    adm = User(
        organization_id=org.id,
        email=body.admin_email.lower(),
        display_name=f"{body.name} Admin",
        password_hash=hash_password(temp_pw),
        roles_json=["org_admin"],
    )
    db.add(adm)
    db.flush()
    record_audit(
        db, action="organization.create", organization_id=org.id, actor_user_id=user.id,
        object_type="organization", object_id=org.id, source_ip=user.source_ip,
        details={"name": org.name, "admin_email": adm.email},
    )
    db.commit()
    return {"id": org.id, "name": org.name, "industry": org.industry, "status": org.status, "admin_user_id": adm.id}


@router.get("/organization")
def get_organization(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    org = db.get(Organization, user.organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {
        "id": org.id,
        "name": org.name,
        "industry": org.industry,
        "default_confidentiality_years": org.default_confidentiality_years,
        "scoring_thresholds": org.scoring_thresholds,
        "status": org.status,
    }


@router.patch("/organization")
def patch_organization(
    body: PatchOrgRequest,
    user: CurrentUser = Depends(require_permission("org:update")),
    db: Session = Depends(get_db),
):
    org = db.get(Organization, user.organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    if body.name is not None:
        org.name = body.name
    if body.industry is not None:
        org.industry = body.industry
    if body.default_confidentiality_years is not None:
        org.default_confidentiality_years = body.default_confidentiality_years
    if body.scoring_thresholds is not None:
        th = body.scoring_thresholds
        c, h, m, l = th.get("critical", 80), th.get("high", 60), th.get("medium", 40), th.get("low", 20)
        if not (100 >= c > h > m > l >= 0):
            raise HTTPException(status_code=422, detail="Scoring thresholds must be strictly monotonic (critical > high > medium > low)")
        org.scoring_thresholds = {"critical": c, "high": h, "medium": m, "low": l}

    record_audit(
        db, action="organization.update", organization_id=org.id, actor_user_id=user.id,
        object_type="organization", object_id=org.id, source_ip=user.source_ip,
        details={"default_confidentiality_years": org.default_confidentiality_years, "scoring_thresholds": org.scoring_thresholds},
    )
    db.commit()
    return {
        "id": org.id,
        "name": org.name,
        "industry": org.industry,
        "default_confidentiality_years": org.default_confidentiality_years,
        "scoring_thresholds": org.scoring_thresholds,
        "status": org.status,
    }

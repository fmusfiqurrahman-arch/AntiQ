"""Role-Based Access Control (RBAC) & Tenant Isolation (SEC-006, Section 11 & 19)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Set

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_jwt


ROLE_PERMISSIONS: dict[str, Set[str]] = {
    "platform_admin": {
        "org:manage", "org:read", "org:update",
        "user:read", "user:manage", "rbac:read",
        "scope:read", "scope:create", "scope:approve",
        "asset:read", "asset:write", "asset:delete",
        "scan:read", "scan:create", "scan:cancel",
        "cert:read", "cert:analyze",
        "finding:read", "finding:write", "suppression:create", "suppression:approve",
        "risk:read", "risk:run", "risk:model_manage",
        "pqc:read", "pqc:run",
        "migration:read", "migration:write",
        "benchmark:read", "benchmark:run",
        "report:read", "report:create", "report:executive", "report:delete",
        "audit:read", "audit:verify",
    },
    "org_admin": {
        "org:read", "org:update",
        "user:read", "user:manage", "rbac:read",
        "scope:read", "scope:create", "scope:approve",
        "asset:read", "asset:write", "asset:delete",
        "scan:read", "scan:create", "scan:cancel",
        "cert:read", "cert:analyze",
        "finding:read", "finding:write", "suppression:create", "suppression:approve",
        "risk:read", "risk:run", "risk:model_manage",
        "pqc:read", "pqc:run",
        "migration:read", "migration:write",
        "benchmark:read", "benchmark:run",
        "report:read", "report:create", "report:executive", "report:delete",
        "audit:read", "audit:verify",
    },
    "security_engineer": {
        "org:read",
        "scope:read", "scope:create",
        "asset:read", "asset:write",
        "scan:read", "scan:create", "scan:cancel",
        "cert:read", "cert:analyze",
        "finding:read", "finding:write", "suppression:create",
        "risk:read", "risk:run",
        "pqc:read", "pqc:run",
        "migration:read", "migration:write",
        "benchmark:read", "benchmark:run",
        "report:read", "report:create", "report:executive",
    },
    "analyst": {
        "org:read",
        "scope:read",
        "asset:read",
        "scan:read",
        "cert:read", "cert:analyze",
        "finding:read",
        "risk:read",
        "pqc:read",
        "migration:read",
        "benchmark:read",
        "report:read",
    },
    "auditor": {
        "org:read",
        "user:read", "rbac:read",
        "scope:read",
        "asset:read",
        "scan:read",
        "cert:read",
        "finding:read",
        "risk:read",
        "pqc:read",
        "migration:read",
        "benchmark:read",
        "report:read", "report:create", "report:executive",
        "audit:read", "audit:verify",
    },
    "viewer": {
        "org:read",
        "scope:read",
        "asset:read",
        "scan:read",
        "cert:read",
        "finding:read",
        "risk:read",
        "pqc:read",
        "migration:read",
        "benchmark:read",
        "report:read", "report:executive",
    },
}

ALL_ROLES = list(ROLE_PERMISSIONS.keys())
ALL_PERMISSIONS = sorted({p for perms in ROLE_PERMISSIONS.values() for p in perms})


@dataclass
class CurrentUser:
    id: str
    organization_id: str
    email: str
    display_name: str
    roles: list[str]
    permissions: Set[str]
    source_ip: str

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def has_any_role(self, roles: Iterable[str]) -> bool:
        return any(r in self.roles for r in roles)


_bearer = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> CurrentUser:
    from app.models.tables import User

    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    try:
        payload = decode_jwt(credentials.credentials, expected_type="access")
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
        )

    user = db.get(User, payload["sub"])
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account inactive or not found",
        )

    roles = list(user.roles_list)
    perms: Set[str] = set()
    for role in roles:
        perms.update(ROLE_PERMISSIONS.get(role, set()))

    source_ip = request.client.host if request.client else "127.0.0.1"
    return CurrentUser(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        display_name=user.display_name,
        roles=roles,
        permissions=perms,
        source_ip=source_ip,
    )


def require_permission(permission: str):
    """Deny-by-default central RBAC dependency (SEC-006)."""
    def _dep(user: CurrentUser = Depends(get_current_user)) -> CurrentUser:
        if not user.has_permission(permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {permission}",
            )
        return user
    return _dep

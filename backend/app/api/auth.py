"""Authentication & MFA endpoints (API-001..API-006, SEC-001..SEC-005)."""
from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rate_limit import rate_limiter
from app.core.rbac import CurrentUser, get_current_user
from app.core.security import (
    build_totp_uri,
    create_access_token,
    decode_jwt,
    envelope_decrypt,
    envelope_encrypt,
    generate_refresh_token,
    generate_totp_secret,
    hash_password,
    hash_refresh_token,
    utcnow,
    validate_new_password,
    verify_password,
    verify_totp_code,
)
from app.models.tables import RefreshSession, User

router = APIRouter(prefix="/auth", tags=["Authentication"])


EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254, pattern=EMAIL_PATTERN)
    password: str = Field(..., min_length=1, max_length=256)


class MfaVerifyRequest(BaseModel):
    mfa_token: str
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=256)
    new_password: str = Field(..., min_length=12, max_length=256)


class MfaConfirmRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


def _issue_session_tokens(db: Session, user: User, response: Response, request: Request) -> dict:
    settings = get_settings()
    access_token, expires_in = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        roles=user.roles_list,
    )
    raw_refresh, token_hash = generate_refresh_token()
    family_id = str(uuid.uuid4())
    session = RefreshSession(
        user_id=user.id,
        token_hash=token_hash,
        family_id=family_id,
        expires_at=utcnow() + timedelta(days=settings.antiq_refresh_token_days),
        ip=request.client.host if request.client else "127.0.0.1",
        user_agent=request.headers.get("user-agent", "")[:250],
    )
    db.add(session)
    user.last_login_at = utcnow()
    user.failed_login_count = 0
    user.locked_until = None
    db.flush()

    response.set_cookie(
        key="antiq_refresh",
        value=raw_refresh,
        httponly=True,
        secure=settings.antiq_cookie_secure,
        samesite="strict",
        max_age=settings.antiq_refresh_token_days * 86400,
        path="/api/v1/auth",
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {
            "id": user.id,
            "email": user.email,
            "display_name": user.display_name,
            "organization_id": user.organization_id,
            "roles": user.roles_list,
            "mfa_enabled": user.mfa_enabled,
        },
    }


@router.get("/mode")
def auth_mode():
    """Public non-sensitive flag indicating whether explicit Demo Mode is enabled (Gap 1)."""
    settings = get_settings()
    return {"demo_mode": settings.demo_mode_enabled}


@router.post("/login")
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "127.0.0.1"
    login_limit = 5 if get_settings().is_production else 20
    allowed, retry_after = rate_limiter.check(f"login:{ip}", limit=login_limit, window_seconds=60)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts; try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.execute(select(User).where(User.email == body.email.lower())).scalar_one_or_none()
    now = utcnow()
    if user and user.locked_until:
        lu = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=now.tzinfo)
        if lu > now:
            record_audit(
                db, action="auth.login", outcome="denied", organization_id=user.organization_id,
                actor_user_id=user.id, source_ip=ip, details={"reason": "account_locked"},
            )
            db.commit()
            raise HTTPException(status_code=423, detail="Account temporarily locked due to failed attempts.")

    if not user or not user.is_active or not verify_password(body.password, user.password_hash):
        if user:
            user.failed_login_count = (user.failed_login_count or 0) + 1
            if user.failed_login_count >= 5:
                # Exponential lockout delay (SEC-003)
                delay_sec = min(900, 30 * (2 ** (user.failed_login_count - 5)))
                user.locked_until = now + timedelta(seconds=delay_sec)
            record_audit(
                db, action="auth.login", outcome="denied", organization_id=user.organization_id,
                actor_user_id=user.id, source_ip=ip, details={"reason": "invalid_credentials"},
            )
            db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.mfa_enabled:
        mfa_token, _ = create_access_token(
            user_id=user.id,
            organization_id=user.organization_id,
            email=user.email,
            roles=user.roles_list,
            token_type="mfa_challenge",
            expires_minutes=5,
        )
        return {"mfa_required": True, "mfa_token": mfa_token}

    result = _issue_session_tokens(db, user, response, request)
    record_audit(
        db, action="auth.login", outcome="success", organization_id=user.organization_id,
        actor_user_id=user.id, object_type="user", object_id=user.id, source_ip=ip,
    )
    db.commit()
    return result


@router.post("/mfa/verify")
def verify_mfa(body: MfaVerifyRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = request.client.host if request.client else "127.0.0.1"
    try:
        payload = decode_jwt(body.mfa_token, expected_type="mfa_challenge")
    except Exception:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA token")

    user = db.get(User, payload["sub"])
    if not user or not user.mfa_secret_enc or not user.mfa_dek_wrapped:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA not configured")

    secret = envelope_decrypt(user.mfa_secret_enc, user.mfa_dek_wrapped, aad=b"antiq-mfa-v1").decode("ascii")
    if not verify_totp_code(secret, body.code):
        record_audit(
            db, action="auth.mfa_verify", outcome="denied", organization_id=user.organization_id,
            actor_user_id=user.id, source_ip=ip,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid TOTP code")

    result = _issue_session_tokens(db, user, response, request)
    record_audit(
        db, action="auth.login_mfa", outcome="success", organization_id=user.organization_id,
        actor_user_id=user.id, source_ip=ip,
    )
    db.commit()
    return result


@router.post("/refresh")
def refresh_token(
    request: Request,
    response: Response,
    antiq_refresh: Optional[str] = Cookie(default=None),
    db: Session = Depends(get_db),
):
    """API-003 / SEC-005: Rotating refresh token with reuse detection and family revocation."""
    if not antiq_refresh:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh cookie missing")

    digest = hash_refresh_token(antiq_refresh)
    sess = db.execute(select(RefreshSession).where(RefreshSession.token_hash == digest)).scalar_one_or_none()
    now = utcnow()

    if not sess:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh session")

    if sess.revoked_at is not None:
        # Reuse detected! Revoke entire token family (SEC-005)
        fam_sessions = db.execute(select(RefreshSession).where(RefreshSession.family_id == sess.family_id)).scalars().all()
        for fs in fam_sessions:
            fs.revoked_at = now
        record_audit(
            db, action="auth.refresh_reuse_detected", outcome="denied",
            actor_user_id=sess.user_id, details={"family_id": sess.family_id},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token reuse detected; session family revoked")

    exp = sess.expires_at if sess.expires_at.tzinfo else sess.expires_at.replace(tzinfo=now.tzinfo)
    if exp < now:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh session expired")

    user = db.get(User, sess.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User inactive")

    # Rotate token inside same family
    sess.revoked_at = now
    settings = get_settings()
    raw_new, hash_new = generate_refresh_token()
    db.add(
        RefreshSession(
            user_id=user.id,
            token_hash=hash_new,
            family_id=sess.family_id,
            expires_at=now + timedelta(days=settings.antiq_refresh_token_days),
            ip=request.client.host if request.client else "127.0.0.1",
            user_agent=request.headers.get("user-agent", "")[:250],
        )
    )
    access_token, expires_in = create_access_token(
        user_id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        roles=user.roles_list,
    )
    db.commit()

    response.set_cookie(
        key="antiq_refresh",
        value=raw_new,
        httponly=True,
        secure=settings.antiq_cookie_secure,
        samesite="strict",
        max_age=settings.antiq_refresh_token_days * 86400,
        path="/api/v1/auth",
    )
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {
            "id": user.id,
            "email": user.email,
            "display_name": user.display_name,
            "organization_id": user.organization_id,
            "roles": user.roles_list,
            "mfa_enabled": user.mfa_enabled,
        },
    }


@router.post("/logout", status_code=204)
def logout(
    response: Response,
    antiq_refresh: Optional[str] = Cookie(default=None),
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if antiq_refresh:
        digest = hash_refresh_token(antiq_refresh)
        sess = db.execute(select(RefreshSession).where(RefreshSession.token_hash == digest)).scalar_one_or_none()
        if sess:
            sess.revoked_at = utcnow()
    record_audit(
        db, action="auth.logout", outcome="success",
        organization_id=user.organization_id, actor_user_id=user.id, source_ip=user.source_ip,
    )
    db.commit()
    response.delete_cookie("antiq_refresh", path="/api/v1/auth")
    return Response(status_code=204)


@router.post("/password", status_code=204)
def change_password(
    body: ChangePasswordRequest,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db_user = db.get(User, user.id)
    if not db_user or not verify_password(body.current_password, db_user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password incorrect")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=422, detail="New password must differ from current password")
    err = validate_new_password(body.new_password)
    if err:
        raise HTTPException(status_code=422, detail=err)
    db_user.password_hash = hash_password(body.new_password)
    record_audit(
        db, action="auth.password_change", outcome="success",
        organization_id=user.organization_id, actor_user_id=user.id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(status_code=204)


@router.post("/mfa/enroll")
def enroll_mfa(user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    db_user = db.get(User, user.id)
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    if db_user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is already enabled")
    secret = generate_totp_secret()
    ct, dek_wrapped, _kek_id = envelope_encrypt(secret.encode("ascii"), aad=b"antiq-mfa-v1")
    db_user.mfa_secret_enc = ct
    db_user.mfa_dek_wrapped = dek_wrapped
    record_audit(
        db, action="auth.mfa_enroll_started", outcome="success",
        organization_id=user.organization_id, actor_user_id=user.id, source_ip=user.source_ip,
    )
    db.commit()
    return {
        "otpauth_uri": build_totp_uri(secret, db_user.email),
        "secret_manual_once": secret,
        "note": "Secret is displayed once only and stored envelope-encrypted (AES-256-GCM).",
    }


@router.post("/mfa/confirm", status_code=204)
def confirm_mfa(body: MfaConfirmRequest, user: CurrentUser = Depends(get_current_user), db: Session = Depends(get_db)):
    db_user = db.get(User, user.id)
    if not db_user or not db_user.mfa_secret_enc or not db_user.mfa_dek_wrapped:
        raise HTTPException(status_code=422, detail="Call /auth/mfa/enroll first")
    secret = envelope_decrypt(db_user.mfa_secret_enc, db_user.mfa_dek_wrapped, aad=b"antiq-mfa-v1").decode("ascii")
    if not verify_totp_code(secret, body.code):
        raise HTTPException(status_code=422, detail="Invalid verification code")
    db_user.mfa_enabled = True
    record_audit(
        db, action="auth.mfa_enabled", outcome="success",
        organization_id=user.organization_id, actor_user_id=user.id, source_ip=user.source_ip,
    )
    db.commit()
    return Response(status_code=204)

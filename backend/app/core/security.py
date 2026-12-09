"""Cryptographic security primitives for AntiQ (SEC-001 to SEC-020).

- Argon2id password hashing (SEC-001)
- Breached password check (common-list + length >= 12) (SEC-002)
- ES256 (ECDSA P-256) pinned JWT access tokens <= 15 min, alg: none rejected (SEC-005)
- Rotating refresh tokens stored as SHA-256 hashes with reuse detection (SEC-005)
- TOTP MFA (RFC 6238) (SEC-004)
- Envelope encryption (AES-256-GCM DEK wrapped by KEK) for MFA secrets & lab private keys (SEC-017/020)
- Automatic log/report secret redaction (SEC-018, FR-102)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import PROJECT_ROOT, get_settings


# SEC-001: Argon2id (>= 64 MiB memory, t >= 3, p = 1)
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=1,
    hash_len=32,
    salt_len=16,
)

# Representative breached-password denylist (SEC-002; extensible to HIBP k-anonymity API)
COMMON_BREACHED_PASSWORDS = {
    "password1234",
    "123456789012",
    "qwertyuiopas",
    "admin1234567",
    "letmein12345",
    "welcome12345",
    "changeme1234",
    "antiqpassword",
    "passwordpassword",
    "iloveyou1234",
}

# SEC-018 / FR-102: Patterns that must NEVER appear in logs or reports
SECRET_REDACTION_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    re.compile(r"(?i)(password|secret|token|authorization|cookie|private_key)\s*[:=]\s*['\"]?[^\s,'\"\}]+"),
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def validate_new_password(password: str) -> Optional[str]:
    if len(password) < 12:
        return "Password must be at least 12 characters long (SEC-002)."
    if len(password) > 256:
        return "Password must not exceed 256 characters."
    if password.lower() in COMMON_BREACHED_PASSWORDS:
        return "Password appears in breached-password list; choose a stronger passphrase."
    return None


# --- JWT ES256 Signing Key Management (SEC-005) ---

_JWT_PRIVATE_KEY: Optional[ec.EllipticCurvePrivateKey] = None
_JWT_PUBLIC_KEY: Optional[ec.EllipticCurvePublicKey] = None


def _load_jwt_keys() -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    global _JWT_PRIVATE_KEY, _JWT_PUBLIC_KEY
    if _JWT_PRIVATE_KEY is not None and _JWT_PUBLIC_KEY is not None:
        return _JWT_PRIVATE_KEY, _JWT_PUBLIC_KEY

    settings = get_settings()
    if settings.antiq_jwt_private_key_pem:
        priv = serialization.load_pem_private_key(
            settings.antiq_jwt_private_key_pem.encode("utf-8"),
            password=None,
        )
    else:
        key_path = PROJECT_ROOT / "data" / ".jwt_es256_dev.pem"
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            priv = ec.generate_private_key(ec.SECP256R1())
            pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            key_path.write_bytes(pem)

    assert isinstance(priv, ec.EllipticCurvePrivateKey)
    _JWT_PRIVATE_KEY = priv
    _JWT_PUBLIC_KEY = priv.public_key()
    return _JWT_PRIVATE_KEY, _JWT_PUBLIC_KEY


def create_access_token(
    *,
    user_id: str,
    organization_id: str,
    email: str,
    roles: list[str],
    token_type: str = "access",
    expires_minutes: Optional[int] = None,
) -> Tuple[str, int]:
    settings = get_settings()
    ttl_min = expires_minutes if expires_minutes is not None else settings.antiq_access_token_minutes
    now = utcnow()
    exp = now + timedelta(minutes=ttl_min)
    priv, _ = _load_jwt_keys()
    payload = {
        "sub": user_id,
        "org": organization_id,
        "email": email,
        "roles": roles,
        "typ": token_type,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": secrets.token_hex(16),
    }
    token = jwt.encode(payload, priv, algorithm="ES256")
    return token, ttl_min * 60


def decode_jwt(token: str, expected_type: str = "access") -> Dict[str, Any]:
    """Verify JWT with pinned algorithm ES256; rejects alg:none and mismatched types."""
    _, pub = _load_jwt_keys()
    # Explicitly verify header algorithm before decode
    header = jwt.get_unverified_header(token)
    if header.get("alg") != "ES256":
        raise jwt.InvalidAlgorithmError("Only ES256 tokens are accepted")
    payload = jwt.decode(
        token,
        pub,
        algorithms=["ES256"],
        options={"require": ["sub", "org", "exp", "iat", "typ"]},
    )
    if payload.get("typ") != expected_type:
        raise jwt.InvalidTokenError("Unexpected token type")
    return payload


def generate_refresh_token() -> Tuple[str, bytes]:
    raw = secrets.token_urlsafe(48)
    digest = hashlib.sha256(raw.encode("utf-8")).digest()
    return raw, digest


def hash_refresh_token(raw: str) -> bytes:
    return hashlib.sha256(raw.encode("utf-8")).digest()


# --- Envelope Encryption (AES-256-GCM DEK wrapped by KEK) (SEC-017 / SEC-020) ---

def envelope_encrypt(plaintext: bytes, aad: bytes = b"antiq-envelope-v1") -> Tuple[bytes, bytes, str]:
    """Encrypt plaintext with a random 256-bit DEK and wrap DEK with the KEK.
    Returns (ciphertext_with_nonce, wrapped_dek_with_nonce, kek_id).
    """
    settings = get_settings()
    kek = settings.kek_bytes
    dek = secrets.token_bytes(32)

    data_nonce = secrets.token_bytes(12)
    ct = AESGCM(dek).encrypt(data_nonce, plaintext, aad)

    wrap_nonce = secrets.token_bytes(12)
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, b"antiq-dek-wrap")

    return data_nonce + ct, wrap_nonce + wrapped_dek, settings.antiq_kek_id


def envelope_decrypt(ciphertext_blob: bytes, wrapped_dek_blob: bytes, aad: bytes = b"antiq-envelope-v1") -> bytes:
    settings = get_settings()
    kek = settings.kek_bytes
    wrap_nonce, wrapped_dek = wrapped_dek_blob[:12], wrapped_dek_blob[12:]
    dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, b"antiq-dek-wrap")

    data_nonce, ct = ciphertext_blob[:12], ciphertext_blob[12:]
    return AESGCM(dek).decrypt(data_nonce, ct, aad)


# --- TOTP MFA (SEC-004, RFC 6238) ---

def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="AntiQ PQC Platform")


def verify_totp_code(secret: str, code: str) -> bool:
    if not code or not code.isdigit() or len(code) != 6:
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code, valid_window=1))


# --- Secret Redaction & Formula-Injection Sanitization (SEC-018, FR-102, FR-115) ---

def redact_secrets(text: str) -> str:
    sanitized = text
    for pat in SECRET_REDACTION_PATTERNS:
        sanitized = pat.sub("[REDACTED]", sanitized)
    return sanitized


def contains_secret_pattern(text: str) -> bool:
    return any(pat.search(text) for pat in SECRET_REDACTION_PATTERNS)


def sanitize_csv_cell(value: Any) -> str:
    """FR-115 / SEC-025: Prevent CSV formula injection (=, +, -, @, tab, CR)."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))

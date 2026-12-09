"""PQC Laboratory & Hybrid Key-Establishment Lab endpoints (API-080..API-087, Modules D & E)."""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import get_db
from app.core.rbac import CurrentUser, require_permission
from app.core.security import envelope_decrypt, envelope_encrypt, utcnow
from app.domain.pqc_lab import (
    PQC_ALGORITHMS_CATALOG,
    NonceTrackedAesGcm,
    derive_symmetric_key_hkdf,
    get_pqc_provider,
    run_custom_hybrid_demo,
    run_hybrid_tls_lab_case,
)
from app.models.tables import PqcKey, PqcLabRun

router = APIRouter(tags=["PQC & Hybrid Lab"])


class GenerateKeyRequest(BaseModel):
    algorithm: str = Field(..., description="ML-KEM-512/768/1024 or ML-DSA-44/65/87")
    purpose: str = Field(default="kem", pattern="^(kem|sig)$")
    label: str = Field(..., min_length=2, max_length=120)


class EncapsulateRequest(BaseModel):
    algorithm: str = Field(default="ML-KEM-768")
    public_key_b64: str


class DecapsulateRequest(BaseModel):
    key_id: str
    ciphertext_b64: str


class SignRequest(BaseModel):
    key_id: str
    message_b64: str
    context: str = Field(default="", max_length=255)


class VerifyRequest(BaseModel):
    algorithm: str = Field(default="ML-DSA-65")
    public_key_b64: str
    message_b64: str
    signature_b64: str
    context: str = Field(default="", max_length=255)


class HybridDemoRequest(BaseModel):
    kem: str = Field(default="ML-KEM-768")
    classical: str = Field(default="X25519")
    kdf: str = Field(default="HKDF-SHA256")
    message: str = Field(default="AntiQ Post-Quantum Hybrid Communication Test", max_length=4096)


class HybridTlsLabRequest(BaseModel):
    server_config: str = Field(default="hybrid-preferred")
    client_config: str = Field(default="hybrid-required")
    allow_classical_fallback: bool = False
    simulate_downgrade_strip: bool = False


class AesGcmHkdfRequest(BaseModel):
    shared_secret_hex: Optional[str] = None
    protocol_label: str = Field(default="AntiQ-PQC-Lab-AEAD", max_length=80)
    plaintext: str = Field(..., max_length=8192)
    hash_alg: str = Field(default="SHA256", pattern="^(SHA256|SHA384)$")


@router.get("/pqc/algorithms")
def list_pqc_algorithms(user: CurrentUser = Depends(require_permission("pqc:read"))):
    provider = get_pqc_provider()
    return {
        "provider": provider.name,
        "provider_version": provider.version,
        "algorithms": provider.list_algorithms(),
    }


@router.post("/pqc/self-test")
def run_pqc_self_test(user: CurrentUser = Depends(require_permission("pqc:run"))):
    """FR-058: Run live FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65 KAT/round-trip self-test."""
    provider = get_pqc_provider()
    return provider.self_test()


@router.post("/pqc/keys", status_code=201)
def generate_lab_keypair(
    body: GenerateKeyRequest,
    user: CurrentUser = Depends(require_permission("pqc:run")),
    db: Session = Depends(get_db),
):
    """API-081 / FR-057: Generate lab-only PQC keypair; private key envelope-encrypted & NEVER returned."""
    spec = PQC_ALGORITHMS_CATALOG.get(body.algorithm)
    if not spec:
        raise HTTPException(status_code=422, detail=f"Unsupported algorithm '{body.algorithm}'. Allowed: {list(PQC_ALGORITHMS_CATALOG.keys())}")

    provider = get_pqc_provider()
    if spec["kind"] == "kem":
        pk, sk = provider.generate_kem_keypair(body.algorithm)
        purpose = "kem"
    else:
        pk, sk = provider.generate_sig_keypair(body.algorithm)
        purpose = "sig"

    sk_enc, dek_wrapped, kek_id = envelope_encrypt(sk, aad=f"antiq-pqc-key:{body.algorithm}".encode("ascii"))
    key_row = PqcKey(
        organization_id=user.organization_id,
        created_by=user.id,
        label=body.label,
        algorithm=body.algorithm,
        provider=provider.name,
        provider_version=provider.version,
        public_key=pk,
        private_key_enc=sk_enc,
        dek_wrapped=dek_wrapped,
        kek_id=kek_id,
        purpose=purpose,
        is_lab_only=True,
    )
    db.add(key_row)
    db.flush()
    record_audit(
        db, action="pqc.key_generate", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="pqc_key", object_id=key_row.id, source_ip=user.source_ip,
        details={"algorithm": body.algorithm, "purpose": purpose, "lab_only": True},
    )
    db.commit()
    return {
        "id": key_row.id,
        "label": key_row.label,
        "algorithm": key_row.algorithm,
        "purpose": key_row.purpose,
        "provider": key_row.provider,
        "provider_version": key_row.provider_version,
        "is_lab_only": True,
        "public_key_bytes": len(pk),
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
        "public_key_sha256": hashlib.sha256(pk).hexdigest(),
        "note": "Private key stored envelope-encrypted (AES-256-GCM), flagged lab-only, never exposed by API (SEC-017).",
    }


@router.get("/pqc/keys")
def list_lab_keys(user: CurrentUser = Depends(require_permission("pqc:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(PqcKey).where(PqcKey.organization_id == user.organization_id).order_by(PqcKey.created_at.desc())
    ).scalars().all()
    return {
        "items": [
            {
                "id": k.id,
                "label": k.label,
                "algorithm": k.algorithm,
                "purpose": k.purpose,
                "provider": k.provider,
                "is_lab_only": k.is_lab_only,
                "public_key_bytes": len(k.public_key),
                "public_key_b64": base64.b64encode(k.public_key).decode("ascii"),
                "public_key_sha256": hashlib.sha256(k.public_key).hexdigest(),
                "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None,
                "created_at": k.created_at.isoformat(),
            }
            for k in rows
        ]
    }


@router.post("/pqc/keys/{key_id}/revoke")
def revoke_lab_key(key_id: str, user: CurrentUser = Depends(require_permission("pqc:run")), db: Session = Depends(get_db)):
    k = db.execute(
        select(PqcKey).where(PqcKey.id == key_id, PqcKey.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not k:
        raise HTTPException(status_code=404, detail="Lab key not found")
    k.revoked_at = utcnow()
    record_audit(
        db, action="pqc.key_revoke", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="pqc_key", object_id=k.id, source_ip=user.source_ip,
    )
    db.commit()
    return {"id": k.id, "revoked_at": k.revoked_at.isoformat()}


@router.post("/pqc/kem/encapsulate")
def kem_encapsulate(
    body: EncapsulateRequest,
    reveal_lab: bool = Query(default=False),
    user: CurrentUser = Depends(require_permission("pqc:run")),
):
    try:
        pk = base64.b64decode(body.public_key_b64)
        ss, ct = get_pqc_provider().encapsulate(body.algorithm, pk)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    out = {
        "algorithm": body.algorithm,
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "ciphertext_bytes": len(ct),
        "shared_secret_fingerprint": hashlib.sha256(ss).hexdigest(),
        "note": "Shared secret MUST be passed through HKDF before symmetric encryption (FR-055).",
    }
    if reveal_lab:
        out["shared_secret_hex_lab_only"] = ss.hex()
        out["warning"] = "Lab-only display enabled — never log or use raw shared secrets in production."
    return out


@router.post("/pqc/kem/decapsulate")
def kem_decapsulate(
    body: DecapsulateRequest,
    user: CurrentUser = Depends(require_permission("pqc:run")),
    db: Session = Depends(get_db),
):
    k = db.execute(
        select(PqcKey).where(PqcKey.id == body.key_id, PqcKey.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not k or k.revoked_at is not None:
        raise HTTPException(status_code=404, detail="Active lab KEM key not found")
    if k.purpose != "kem":
        raise HTTPException(status_code=422, detail="Key is not a KEM key")
    try:
        ct = base64.b64decode(body.ciphertext_b64)
        sk = envelope_decrypt(k.private_key_enc, k.dek_wrapped, aad=f"antiq-pqc-key:{k.algorithm}".encode("ascii"))
        ss = get_pqc_provider().decapsulate(k.algorithm, sk, ct)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {
        "algorithm": k.algorithm,
        "key_id": k.id,
        "shared_secret_fingerprint": hashlib.sha256(ss).hexdigest(),
        "shared_secret_bytes": len(ss),
    }


@router.post("/pqc/sign")
def pqc_sign(
    body: SignRequest,
    user: CurrentUser = Depends(require_permission("pqc:run")),
    db: Session = Depends(get_db),
):
    k = db.execute(
        select(PqcKey).where(PqcKey.id == body.key_id, PqcKey.organization_id == user.organization_id)
    ).scalar_one_or_none()
    if not k or k.revoked_at is not None:
        raise HTTPException(status_code=404, detail="Active lab signature key not found")
    if k.purpose != "sig":
        raise HTTPException(status_code=422, detail="Key is not a signature key")
    try:
        msg = base64.b64decode(body.message_b64)
        if len(msg) > 1_048_576:
            raise ValueError("Message exceeds 1 MB limit")
        sk = envelope_decrypt(k.private_key_enc, k.dek_wrapped, aad=f"antiq-pqc-key:{k.algorithm}".encode("ascii"))
        sig = get_pqc_provider().sign(k.algorithm, sk, msg, ctx=body.context.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {
        "algorithm": k.algorithm,
        "key_id": k.id,
        "signature_b64": base64.b64encode(sig).decode("ascii"),
        "signature_bytes": len(sig),
    }


@router.post("/pqc/verify")
def pqc_verify(body: VerifyRequest, user: CurrentUser = Depends(require_permission("pqc:run"))):
    try:
        pk = base64.b64decode(body.public_key_b64)
        msg = base64.b64decode(body.message_b64)
        sig = base64.b64decode(body.signature_b64)
        valid = get_pqc_provider().verify(body.algorithm, pk, msg, sig, ctx=body.context.encode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return {"algorithm": body.algorithm, "valid": valid}


@router.post("/pqc/aead/demo")
def pqc_hkdf_aead_demo(body: AesGcmHkdfRequest, user: CurrentUser = Depends(require_permission("pqc:run"))):
    """FR-053..055: Derive key with HKDF (RFC 5869) + encrypt/decrypt with AES-256-GCM 96-bit unique nonce."""
    ss = bytes.fromhex(body.shared_secret_hex) if body.shared_secret_hex else secrets.token_bytes(32)
    salt = secrets.token_bytes(32)
    transcript_hash = hashlib.sha256(f"{body.protocol_label}:{len(body.plaintext)}".encode("utf-8")).digest()
    derived_key = derive_symmetric_key_hkdf(
        shared_secret=ss,
        salt=salt,
        protocol_label=body.protocol_label,
        algorithm_ids=f"HKDF-{body.hash_alg}+AES-256-GCM",
        transcript_hash=transcript_hash,
        hash_alg=body.hash_alg,
    )
    aead = NonceTrackedAesGcm(derived_key)
    nonce, ct = aead.encrypt(body.plaintext.encode("utf-8"), aad=transcript_hash)
    pt = aead.decrypt(nonce, ct, aad=transcript_hash).decode("utf-8")
    return {
        "kdf": f"HKDF-{body.hash_alg}",
        "cipher": "AES-256-GCM (96-bit unique nonce)",
        "derived_key_fingerprint": hashlib.sha256(derived_key).hexdigest()[:32],
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        "roundtrip_verified": pt == body.plaintext,
        "decrypted_plaintext": pt,
    }


@router.post("/pqc/hybrid-demo/run")
def run_hybrid_demo_endpoint(
    body: HybridDemoRequest,
    user: CurrentUser = Depends(require_permission("pqc:run")),
    db: Session = Depends(get_db),
):
    """API-086 / Module E2: Custom X25519 + ML-KEM-768 + HKDF-SHA256 demonstration with mandatory banner."""
    try:
        res = run_custom_hybrid_demo(
            kem=body.kem,
            classical=body.classical,
            kdf=body.kdf,
            message=body.message,
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    run = PqcLabRun(
        organization_id=user.organization_id,
        created_by=user.id,
        kind="hybrid_demo_e2",
        config=body.model_dump(),
        result=res,
        status="completed",
    )
    db.add(run)
    record_audit(
        db, action="pqc.hybrid_demo_run", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="pqc_lab_run", object_id=run.id, source_ip=user.source_ip,
        details={"kem": body.kem, "keys_match": res["keys_match"]},
    )
    db.commit()
    return {"run_id": run.id, **res}


@router.post("/lab/tls-tests")
def run_tls_lab_test(
    body: HybridTlsLabRequest,
    user: CurrentUser = Depends(require_permission("pqc:run")),
    db: Session = Depends(get_db),
):
    """API-087 / Module E1: Standards-aligned hybrid TLS lab & downgrade-resistance test."""
    try:
        res = run_hybrid_tls_lab_case(
            server_config=body.server_config,
            client_config=body.client_config,
            allow_classical_fallback=body.allow_classical_fallback,
            simulate_downgrade_strip=body.simulate_downgrade_strip,
        )
    except Exception as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    run = PqcLabRun(
        organization_id=user.organization_id,
        created_by=user.id,
        kind="hybrid_tls_lab_e1",
        config=body.model_dump(),
        result=res,
        status="completed",
    )
    db.add(run)
    record_audit(
        db, action="lab.tls_test_run", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="pqc_lab_run", object_id=run.id, source_ip=user.source_ip,
        details={"server": body.server_config, "client": body.client_config, "outcome": res["outcome"]},
    )
    db.commit()
    return {"id": run.id, **res}


@router.get("/lab/tls-tests")
def list_tls_lab_tests(user: CurrentUser = Depends(require_permission("pqc:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(PqcLabRun)
        .where(PqcLabRun.organization_id == user.organization_id)
        .order_by(PqcLabRun.created_at.desc())
        .limit(30)
    ).scalars().all()
    return {
        "items": [
            {"id": r.id, "kind": r.kind, "config": r.config, "result": r.result, "created_at": r.created_at.isoformat()}
            for r in rows
        ]
    }

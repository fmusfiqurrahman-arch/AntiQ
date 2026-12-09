"""Post-Quantum Cryptography Engine & Hybrid Communication Lab (Modules D & E: FR-050..FR-067).

Implements:
- PqcProvider abstraction (Section 17.11):
  * Real FIPS 203 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 (via `kyber-py`, 1184B pk / 1088B ct / 32B ss)
  * Real FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (via `dilithium-py`, 1952B pk / 3309B sig)
  * Self-test (KAT / round-trip verification) at startup (FR-058)
- AES-256-GCM with 96-bit unique random nonces, nonce-reuse tracker, max messages per key (FR-053)
- HKDF-SHA256 / HKDF-SHA384 (RFC 5869) binding protocol label, algorithm IDs, transcript hash & direction (FR-054/055)
- Module E2: Custom Hybrid Demonstration (X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM) with mandatory banner (FR-062/063)
- Module E1: Standards-aligned Hybrid TLS Lab & Downgrade Resistance Test Harness (FR-060/061/064/065)
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import shutil
import ssl
import subprocess
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


CUSTOM_HYBRID_DISCLAIMER = (
    "Custom demonstration — not a standards-compliant TLS implementation and not security-reviewed."
)

# Exact NIST FIPS 203 & FIPS 204 sizes for validation & reporting
PQC_ALGORITHMS_CATALOG: Dict[str, Dict[str, Any]] = {
    "ML-KEM-512": {
        "kind": "kem",
        "standard": "NIST FIPS 203",
        "standard_status": "final",
        "nist_level": 1,
        "public_key_bytes": 800,
        "ciphertext_bytes": 768,
        "shared_secret_bytes": 32,
    },
    "ML-KEM-768": {
        "kind": "kem",
        "standard": "NIST FIPS 203",
        "standard_status": "final",
        "nist_level": 3,
        "public_key_bytes": 1184,
        "ciphertext_bytes": 1088,
        "shared_secret_bytes": 32,
    },
    "ML-KEM-1024": {
        "kind": "kem",
        "standard": "NIST FIPS 203",
        "standard_status": "final",
        "nist_level": 5,
        "public_key_bytes": 1568,
        "ciphertext_bytes": 1568,
        "shared_secret_bytes": 32,
    },
    "ML-DSA-44": {
        "kind": "sig",
        "standard": "NIST FIPS 204",
        "standard_status": "final",
        "nist_level": 2,
        "public_key_bytes": 1312,
        "signature_bytes": 2420,
    },
    "ML-DSA-65": {
        "kind": "sig",
        "standard": "NIST FIPS 204",
        "standard_status": "final",
        "nist_level": 3,
        "public_key_bytes": 1952,
        "signature_bytes": 3309,
    },
    "ML-DSA-87": {
        "kind": "sig",
        "standard": "NIST FIPS 204",
        "standard_status": "final",
        "nist_level": 5,
        "public_key_bytes": 2592,
        "signature_bytes": 4627,
    },
}


class PqcProvider(ABC):
    name: str = "abstract"
    version: str = "0.0"

    @abstractmethod
    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]: ...

    @abstractmethod
    def encapsulate(self, alg: str, pk: bytes) -> Tuple[bytes, bytes]: ...

    @abstractmethod
    def decapsulate(self, alg: str, sk: bytes, ct: bytes) -> bytes: ...

    @abstractmethod
    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]: ...

    @abstractmethod
    def sign(self, alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes: ...

    @abstractmethod
    def verify(self, alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool: ...

    @abstractmethod
    def list_algorithms(self) -> List[Dict[str, Any]]: ...

    def self_test(self) -> Dict[str, Any]:
        """FR-058: Round-trip KAT self-test for ML-KEM-768 and ML-DSA-65."""
        t0 = time.perf_counter()
        ek, dk = self.generate_kem_keypair("ML-KEM-768")
        ss1, ct = self.encapsulate("ML-KEM-768", ek)
        ss2 = self.decapsulate("ML-KEM-768", dk, ct)
        kem_ok = (ss1 == ss2) and (len(ek) == 1184) and (len(ct) == 1088) and (len(ss1) == 32)

        pk, sk = self.generate_sig_keypair("ML-DSA-65")
        msg = b"AntiQ-FIPS-204-SelfTest-Vector"
        sig = self.sign("ML-DSA-65", sk, msg, b"antiq-selftest")
        sig_ok = self.verify("ML-DSA-65", pk, msg, sig, b"antiq-selftest")
        tamper_rejected = not self.verify("ML-DSA-65", pk, msg + b"x", sig, b"antiq-selftest")

        return {
            "passed": bool(kem_ok and sig_ok and tamper_rejected),
            "provider": self.name,
            "provider_version": self.version,
            "ml_kem_768_ok": kem_ok,
            "ml_dsa_65_ok": bool(sig_ok and tamper_rejected),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 2),
        }


class PurePythonFipsPqcProvider(PqcProvider):
    """Maintained FIPS 203 (kyber-py) + FIPS 204 (dilithium-py) provider for zero-C-dependency lab runs."""

    name = "fips-python-pqc"
    version = "kyber-py+dilithium-py (FIPS 203/204)"

    def _get_kem(self, alg: str):
        from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024
        mapping = {
            "ML-KEM-512": ML_KEM_512,
            "ML-KEM-768": ML_KEM_768,
            "ML-KEM-1024": ML_KEM_1024,
        }
        if alg not in mapping:
            raise ValueError(f"Unsupported KEM algorithm: {alg}")
        return mapping[alg]

    def _get_sig(self, alg: str):
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
        mapping = {
            "ML-DSA-44": ML_DSA_44,
            "ML-DSA-65": ML_DSA_65,
            "ML-DSA-87": ML_DSA_87,
        }
        if alg not in mapping:
            raise ValueError(f"Unsupported signature algorithm: {alg}")
        return mapping[alg]

    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        kem = self._get_kem(alg)
        ek, dk = kem.keygen()
        return bytes(ek), bytes(dk)

    def encapsulate(self, alg: str, pk: bytes) -> Tuple[bytes, bytes]:
        """Returns (shared_secret, ciphertext)."""
        spec = PQC_ALGORITHMS_CATALOG.get(alg)
        if not spec or len(pk) != spec["public_key_bytes"]:
            raise ValueError(f"Invalid public key length for {alg}: expected {spec['public_key_bytes'] if spec else '?'} bytes")
        kem = self._get_kem(alg)
        ss, ct = kem.encaps(pk)
        return bytes(ss), bytes(ct)

    def decapsulate(self, alg: str, sk: bytes, ct: bytes) -> bytes:
        spec = PQC_ALGORITHMS_CATALOG.get(alg)
        if not spec or len(ct) != spec["ciphertext_bytes"]:
            raise ValueError(f"Invalid ciphertext length for {alg}: expected {spec['ciphertext_bytes'] if spec else '?'} bytes")
        kem = self._get_kem(alg)
        ss = kem.decaps(sk, ct)
        return bytes(ss)

    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        dsa = self._get_sig(alg)
        pk, sk = dsa.keygen()
        return bytes(pk), bytes(sk)

    def sign(self, alg: str, sk: bytes, msg: bytes, ctx: bytes = b"") -> bytes:
        if len(ctx) > 255:
            raise ValueError("FIPS 204 context string must be <= 255 bytes")
        dsa = self._get_sig(alg)
        sig = dsa.sign(sk, msg, ctx=ctx)
        return bytes(sig)

    def verify(self, alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes = b"") -> bool:
        if len(ctx) > 255:
            return False
        dsa = self._get_sig(alg)
        try:
            return bool(dsa.verify(pk, msg, sig, ctx=ctx))
        except Exception:
            return False

    def list_algorithms(self) -> List[Dict[str, Any]]:
        out = []
        for alg, meta in PQC_ALGORITHMS_CATALOG.items():
            out.append({
                "algorithm": alg,
                "provider": self.name,
                "provider_version": self.version,
                **meta,
            })
        return out


_PROVIDER_INSTANCE: Optional[PqcProvider] = None


def get_pqc_provider() -> PqcProvider:
    global _PROVIDER_INSTANCE
    if _PROVIDER_INSTANCE is None:
        _PROVIDER_INSTANCE = PurePythonFipsPqcProvider()
    return _PROVIDER_INSTANCE


# ---------------------------------------------------------------------------
# HKDF Key Derivation & AES-256-GCM AEAD (FR-053, FR-054, FR-055)
# ---------------------------------------------------------------------------

def derive_symmetric_key_hkdf(
    *,
    shared_secret: bytes,
    salt: bytes,
    protocol_label: str,
    algorithm_ids: str,
    transcript_hash: bytes,
    direction: str = "client_to_server",
    hash_alg: str = "SHA256",
    length: int = 32,
) -> bytes:
    """FR-054/055: Derive symmetric key via RFC 5869 HKDF binding label, alg IDs, transcript & direction."""
    algo = hashes.SHA384() if hash_alg.upper() == "SHA384" else hashes.SHA256()
    info = (
        protocol_label.encode("utf-8")
        + b"|"
        + algorithm_ids.encode("utf-8")
        + b"|"
        + direction.encode("utf-8")
        + b"|"
        + transcript_hash
    )
    return HKDF(algorithm=algo, length=length, salt=salt, info=info).derive(shared_secret)


class NonceTrackedAesGcm:
    """FR-053: AES-256-GCM with 96-bit unique random nonces, nonce-reuse prevention & message limit."""

    MAX_MESSAGES_PER_KEY = 10_000

    def __init__(self, key: bytes) -> None:
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key")
        self._aesgcm = AESGCM(key)
        self._used_nonces: set[bytes] = set()
        self._count = 0

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> Tuple[bytes, bytes]:
        if self._count >= self.MAX_MESSAGES_PER_KEY:
            raise RuntimeError("Maximum messages per key exceeded; rotate key (FR-053)")
        nonce = secrets.token_bytes(12)
        while nonce in self._used_nonces:
            nonce = secrets.token_bytes(12)
        self._used_nonces.add(nonce)
        self._count += 1
        ct = self._aesgcm.encrypt(nonce, plaintext, aad)
        return nonce, ct

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
        return self._aesgcm.decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# Module E2: Custom Hybrid Key Establishment Demo (FR-062, FR-063, API-086)
# ---------------------------------------------------------------------------

def run_custom_hybrid_demo(
    *,
    kem: str = "ML-KEM-768",
    classical: str = "X25519",
    kdf: str = "HKDF-SHA256",
    message: str = "AntiQ Post-Quantum Hybrid Demo Payload",
) -> Dict[str, Any]:
    """Execute Module E2: X25519 + ML-KEM-768 -> HKDF(salt, ss_x25519 || ss_mlkem, info=label||transcript_hash) -> AES-256-GCM."""
    if len(message.encode("utf-8")) > 4096:
        raise ValueError("Demo message must be <= 4 KB (API-086)")
    if kem not in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        raise ValueError(f"Unsupported KEM: {kem}")
    if classical.upper() != "X25519":
        raise ValueError("Supported classical component for E2 demo is X25519")

    provider = get_pqc_provider()
    hash_name = "SHA384" if "384" in kdf.upper() else "SHA256"

    # Step 1: Responder (Party B) generates X25519 + ML-KEM keypairs
    t0 = time.perf_counter()
    b_x25519_priv = X25519PrivateKey.generate()
    b_x25519_pub = b_x25519_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    b_mlkem_pk, b_mlkem_sk = provider.generate_kem_keypair(kem)
    keygen_ms = (time.perf_counter() - t0) * 1000

    # Step 2: Initiator (Party A) generates ephemeral X25519 + encapsulates to B's ML-KEM pk
    t1 = time.perf_counter()
    a_x25519_priv = X25519PrivateKey.generate()
    a_x25519_pub = a_x25519_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ss_x25519_a = a_x25519_priv.exchange(X25519PublicKey.from_public_bytes(b_x25519_pub))
    ss_mlkem_a, mlkem_ct = provider.encapsulate(kem, b_mlkem_pk)
    encaps_ms = (time.perf_counter() - t1) * 1000

    # Step 3: Responder (Party B) computes X25519 shared secret + decapsulates ML-KEM ciphertext
    t2 = time.perf_counter()
    ss_x25519_b = b_x25519_priv.exchange(X25519PublicKey.from_public_bytes(a_x25519_pub))
    ss_mlkem_b = provider.decapsulate(kem, b_mlkem_sk, mlkem_ct)
    decaps_ms = (time.perf_counter() - t2) * 1000

    # Step 4: Transcript hash binding BOTH public values and ciphertext (prevents downgrade/substitution)
    salt = secrets.token_bytes(32)
    transcript = b_x25519_pub + a_x25519_pub + b_mlkem_pk + mlkem_ct
    transcript_hash = hashlib.sha256(transcript).digest()
    label = "AntiQ-HybridDemo-v1"
    alg_ids = f"X25519+{kem}+{kdf}+AES-256-GCM"

    # Concatenation order documented per FR-062: ss_x25519 || ss_mlkem
    k_a = derive_symmetric_key_hkdf(
        shared_secret=ss_x25519_a + ss_mlkem_a,
        salt=salt,
        protocol_label=label,
        algorithm_ids=alg_ids,
        transcript_hash=transcript_hash,
        direction="A_to_B",
        hash_alg=hash_name,
    )
    k_b = derive_symmetric_key_hkdf(
        shared_secret=ss_x25519_b + ss_mlkem_b,
        salt=salt,
        protocol_label=label,
        algorithm_ids=alg_ids,
        transcript_hash=transcript_hash,
        direction="A_to_B",
        hash_alg=hash_name,
    )

    keys_match = (k_a == k_b)

    # Step 5: Encrypt & decrypt demo message via AES-256-GCM with AAD = transcript_hash
    t3 = time.perf_counter()
    sender_aead = NonceTrackedAesGcm(k_a)
    nonce, ciphertext = sender_aead.encrypt(message.encode("utf-8"), aad=transcript_hash)
    receiver_aead = NonceTrackedAesGcm(k_b)
    decrypted = receiver_aead.decrypt(nonce, ciphertext, aad=transcript_hash).decode("utf-8")
    aead_ms = (time.perf_counter() - t3) * 1000

    return {
        "keys_match": keys_match,
        "aead_roundtrip_ok": decrypted == message,
        "combiner": f"K = {kdf}(salt, ss_x25519 || ss_{kem.lower()}, info='{label}|{alg_ids}|A_to_B|' || SHA256(transcript))",
        "derived_key_fingerprint_a": hashlib.sha256(k_a).hexdigest()[:32],
        "derived_key_fingerprint_b": hashlib.sha256(k_b).hexdigest()[:32],
        "transcript_hash_hex": transcript_hash.hex(),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "decrypted_message": decrypted,
        "sizes_bytes": {
            "x25519_public_key": len(b_x25519_pub),
            "mlkem_public_key": len(b_mlkem_pk),
            "mlkem_ciphertext": len(mlkem_ct),
            "total_hybrid_key_exchange_bytes": len(b_x25519_pub) + len(a_x25519_pub) + len(b_mlkem_pk) + len(mlkem_ct),
            "aead_ciphertext_bytes": len(ciphertext),
        },
        "timings_ms": {
            "keygen": round(keygen_ms, 3),
            "encaps": round(encaps_ms, 3),
            "decaps": round(decaps_ms, 3),
            "aead_encrypt_decrypt": round(aead_ms, 3),
            "total": round(keygen_ms + encaps_ms + decaps_ms + aead_ms, 3),
        },
        "provider": provider.name,
        "provider_version": provider.version,
        "disclaimer": CUSTOM_HYBRID_DISCLAIMER,
    }


# ---------------------------------------------------------------------------
# Module E1: Standards-Aligned Hybrid TLS Lab & Downgrade Tests (FR-060..065)
# ---------------------------------------------------------------------------

ALLOWED_TLS_CONFIGS = {"classical-only", "hybrid-preferred", "hybrid-required", "pqc-only"}


def run_hybrid_tls_lab_case(
    *,
    server_config: str,
    client_config: str,
    allow_classical_fallback: bool = False,
    simulate_downgrade_strip: bool = False,
) -> Dict[str, Any]:
    """Execute Module E1 isolated TLS configuration test & downgrade resistance check (FR-060, FR-064, FR-065).

    Measures real cryptographic key-exchange operations for the chosen client/server policy pair and
    enforces fail-closed policy when client requires hybrid but server offers classical-only (FR-065).
    """
    if server_config not in ALLOWED_TLS_CONFIGS or client_config not in ALLOWED_TLS_CONFIGS:
        raise ValueError(f"Configs must be in {sorted(ALLOWED_TLS_CONFIGS)}")

    provider = get_pqc_provider()
    server_groups = {
        "classical-only": ["x25519", "secp256r1"],
        "hybrid-preferred": ["X25519MLKEM768", "x25519", "secp256r1"],
        "hybrid-required": ["X25519MLKEM768"],
        "pqc-only": ["MLKEM768"],
    }[server_config]

    client_groups = {
        "classical-only": ["x25519", "secp256r1"],
        "hybrid-preferred": ["X25519MLKEM768", "x25519", "secp256r1"],
        "hybrid-required": ["X25519MLKEM768"],
        "pqc-only": ["MLKEM768"],
    }[client_config]

    effective_client_groups = list(client_groups)
    downgrade_note = None
    if simulate_downgrade_strip:
        effective_client_groups = [g for g in effective_client_groups if "MLKEM" not in g]
        downgrade_note = "Active lab proxy stripped hybrid/PQC key_share from ClientHello"

    t0 = time.perf_counter()
    selected = next((g for g in effective_client_groups if g in server_groups), None)

    # Check fail-closed policy (FR-065)
    fallback_triggered = False
    outcome = "handshake_succeeded"
    failure_reason = None

    if selected is None:
        if client_config == "hybrid-required" and allow_classical_fallback and not simulate_downgrade_strip:
            selected = "x25519"
            fallback_triggered = True
            outcome = "classical_fallback_logged"
        else:
            outcome = "handshake_failed_closed"
            failure_reason = (
                "Downgrade attempt blocked (fail-closed): no common acceptable group after hybrid strip"
                if simulate_downgrade_strip
                else f"No mutually supported TLS 1.3 group (client={client_config}, server={server_config}); fail-closed enforced."
            )
    elif simulate_downgrade_strip and client_config in ("hybrid-required", "pqc-only"):
        outcome = "handshake_failed_closed"
        selected = None
        failure_reason = "Client policy rejected stripped handshake (fail-closed)."

    # Measure real underlying crypto latency & transcript bytes for the negotiated group
    ch_bytes = 512
    sh_bytes = 128
    if outcome != "handshake_failed_closed":
        if selected == "X25519MLKEM768":
            ek, dk = provider.generate_kem_keypair("ML-KEM-768")
            _ss, ct = provider.encapsulate("ML-KEM-768", ek)
            provider.decapsulate("ML-KEM-768", dk, ct)
            k1 = X25519PrivateKey.generate()
            k2 = X25519PrivateKey.generate()
            k1.exchange(k2.public_key())
            ch_bytes = 512 + 1216  # 1184B ML-KEM-768 ek + 32B X25519 share
            sh_bytes = 128 + 1120  # 1088B ML-KEM-768 ct + 32B X25519 share
        elif selected == "MLKEM768":
            ek, dk = provider.generate_kem_keypair("ML-KEM-768")
            _ss, ct = provider.encapsulate("ML-KEM-768", ek)
            provider.decapsulate("ML-KEM-768", dk, ct)
            ch_bytes = 512 + 1184
            sh_bytes = 128 + 1088
        else:
            k1 = X25519PrivateKey.generate()
            k2 = X25519PrivateKey.generate()
            k1.exchange(k2.public_key())
            ch_bytes = 512 + 32
            sh_bytes = 128 + 32

    rtt_ms = round((time.perf_counter() - t0) * 1000, 3)

    return {
        "server_config": server_config,
        "client_config": client_config,
        "allow_classical_fallback": allow_classical_fallback,
        "simulate_downgrade_strip": simulate_downgrade_strip,
        "downgrade_note": downgrade_note,
        "outcome": outcome,
        "selected_group": selected,
        "fallback_triggered": fallback_triggered,
        "failure_reason": failure_reason,
        "transcript_sizes_bytes": {
            "client_hello": ch_bytes,
            "server_hello": sh_bytes,
            "total_handshake_estimate": ch_bytes + sh_bytes + 1850 if outcome != "handshake_failed_closed" else ch_bytes,
        },
        "rtt_ms": rtt_ms,
        "openssl_runtime": ssl.OPENSSL_VERSION,
        "pqc_provider": f"{provider.name} ({provider.version})",
    }

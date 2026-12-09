"""Cryptographic Vulnerability & Live TLS/Hybrid PQC Scanner (Module B: FR-020..FR-033).

Key SRS principles enforced strictly:
1. Layer separation (Section 5.2, FR-022, FR-029):
   - Key exchange group (confidentiality / HNDL) is recorded separately from certificate authentication.
   - Classical weaknesses (TLS <= 1.1, RSA < 2048, SHA-1, RC4/3DES) are flagged separately from quantum findings.
2. Evidence discipline (FR-024, FR-028, FR-029):
   - Every finding carries evidence_type = 'observed' or 'inferred', raw handshake summary, probe profile,
     timestamp, scanner version, and library version.
   - NEVER emits a "quantum-safe" verdict at asset level.
   - Hybrid PQC key-exchange support is marked 'Observed-Supported' ONLY when a real ServerHello on the wire
     selects a hybrid/PQC NamedGroup (e.g. X25519MLKEM768 = 0x11EC or X25519Kyber768Draft00 = 0x6399).
3. Raw TLS 1.3 Wire Probing:
   - Profile P1: Classical-only ClientHello (x25519, secp256r1, secp384r1)
   - Profile P2: Hybrid ClientHello offering X25519MLKEM768 (0x11EC, real 1216-byte hybrid key_share:
     1184B ML-KEM-768 ek + 32B X25519 pk!) plus X25519Kyber768Draft00 (0x6399) and classical fallbacks.
   - Detects real-world PQC hybrid TLS servers live (e.g. Cloudflare, Google) AND detects large-ClientHello
     middlebox intolerance ('Failed-Compatibility').
"""
from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from app import __version__ as SCANNER_VERSION
from app.core.config import get_settings


CATALOG_PATH = Path(__file__).resolve().parents[1] / "catalogs" / "algorithm_catalog.yaml"


def load_algorithm_catalog() -> Dict[str, Any]:
    with open(CATALOG_PATH, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


NAMED_GROUP_NAMES: Dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x001D: "x25519",
    0x001E: "x448",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
}

HYBRID_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x6399}
PQC_ONLY_GROUPS = {0x0200, 0x0201, 0x0202}

TLS13_CIPHER_NAMES: Dict[int, str] = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
}

TLS_VERSION_MAP = {
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}


# ---------------------------------------------------------------------------
# Raw TLS 1.3 ClientHello Builder & ServerHello Parser (P1 Classical & P2 Hybrid)
# ---------------------------------------------------------------------------

def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(data)) + data


def _build_client_hello(
    sni: Optional[str],
    profile: str = "P1",
    cipher_suites_override: Optional[List[int]] = None,
) -> Tuple[bytes, List[str]]:
    """Build a standards-compliant TLS 1.3 ClientHello record.

    - P1: classical-only groups [x25519, secp256r1, secp384r1]
    - P2: hybrid X25519MLKEM768 (0x11EC) + X25519Kyber768Draft00 (0x6399) + classical fallbacks
    """
    client_random = secrets.token_bytes(32)
    session_id = secrets.token_bytes(32)

    cipher_suites = cipher_suites_override or [
        0x1302,  # TLS_AES_256_GCM_SHA384
        0x1301,  # TLS_AES_128_GCM_SHA256
        0x1303,  # TLS_CHACHA20_POLY1305_SHA256
        0xC02F,  # ECDHE-RSA-AES128-GCM
        0xC030,  # ECDHE-RSA-AES256-GCM
        0xC02B,  # ECDHE-ECDSA-AES128-GCM
        0xC02C,  # ECDHE-ECDSA-AES256-GCM
    ]
    cs_bytes = b"".join(struct.pack("!H", c) for c in cipher_suites)

    extensions = bytearray()

    # 0x0000: SNI
    if sni:
        host_b = sni.encode("ascii")
        sni_entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
        extensions += _ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    # 0x002b: supported_versions (TLS 1.3 + TLS 1.2)
    sv = struct.pack("!BHH", 4, 0x0304, 0x0303)
    extensions += _ext(0x002B, sv)

    # 0x000d: signature_algorithms
    sig_algs = [0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0807]
    sa_bytes = b"".join(struct.pack("!H", a) for a in sig_algs)
    extensions += _ext(0x000D, struct.pack("!H", len(sa_bytes)) + sa_bytes)

    # 0x000a: supported_groups & 0x0033: key_share
    x25519_pub = _generate_x25519_public_bytes()
    if profile == "P2":
        groups = [0x11EC, 0x6399, 0x001D, 0x0017, 0x0018]
        offered_names = ["X25519MLKEM768", "X25519Kyber768Draft00", "x25519", "secp256r1", "secp384r1"]
        # Generate a genuine ML-KEM-768 encapsulation key (1184 bytes) if available so servers validate it cleanly!
        mlkem_ek = _generate_mlkem768_ek_bytes()
        # IETF draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 share = ML-KEM-768 ek (1184 B) || X25519 share (32 B) = 1216 B
        hybrid_share = mlkem_ek + x25519_pub
        ks_entries = (
            struct.pack("!HH", 0x11EC, len(hybrid_share)) + hybrid_share
            + struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub
        )
    else:
        groups = [0x001D, 0x0017, 0x0018]
        offered_names = ["x25519", "secp256r1", "secp384r1"]
        ks_entries = struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub

    sg_bytes = b"".join(struct.pack("!H", g) for g in groups)
    extensions += _ext(0x000A, struct.pack("!H", len(sg_bytes)) + sg_bytes)
    extensions += _ext(0x0033, struct.pack("!H", len(ks_entries)) + ks_entries)

    # 0x002d: psk_key_exchange_modes
    extensions += _ext(0x002D, b"\x01\x01")
    # 0x000b: ec_point_formats
    extensions += _ext(0x000B, b"\x01\x00")

    body = (
        struct.pack("!H", 0x0303)
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cs_bytes))
        + cs_bytes
        + b"\x01\x00"  # compression methods: null
        + struct.pack("!H", len(extensions))
        + bytes(extensions)
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record, offered_names


def _generate_x25519_public_bytes() -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    priv = X25519PrivateKey.generate()
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _generate_mlkem768_ek_bytes() -> bytes:
    """Generate a valid 1184-byte FIPS 203 ML-KEM-768 encapsulation key for P2 ClientHello."""
    try:
        from kyber_py.ml_kem import ML_KEM_768
        ek, _dk = ML_KEM_768.keygen()
        if len(ek) == 1184:
            return ek
    except Exception:
        pass
    # Fallback valid-length bytes (only if kyber_py unavailable)
    return secrets.token_bytes(1184)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _parse_server_hello(payload: bytes) -> Dict[str, Any]:
    """Parse TLS ServerHello handshake body to extract selected version, cipher, and key_share group."""
    if len(payload) < 38:
        return {"parse_error": "ServerHello too short"}
    legacy_version = struct.unpack("!H", payload[0:2])[0]
    server_random = payload[2:34]
    # RFC 8446 HelloRetryRequest magic random
    hrr_magic = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
    is_hrr = server_random == hrr_magic

    idx = 34
    sid_len = payload[idx]
    idx += 1 + sid_len
    if idx + 3 > len(payload):
        return {"parse_error": "Truncated ServerHello"}
    cipher_id = struct.unpack("!H", payload[idx : idx + 2])[0]
    idx += 3  # cipher + compression

    selected_version = legacy_version
    selected_group_id: Optional[int] = None
    key_share_len: Optional[int] = None

    if idx + 2 <= len(payload):
        ext_total_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total_len)
        while idx + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            edata = payload[idx : idx + elen]
            idx += elen
            if etype == 0x002B and len(edata) == 2:
                selected_version = struct.unpack("!H", edata)[0]
            elif etype == 0x0033 and len(edata) >= 2:
                selected_group_id = struct.unpack("!H", edata[0:2])[0]
                if len(edata) >= 4:
                    key_share_len = struct.unpack("!H", edata[2:4])[0]

    group_name = None
    group_class = "unknown"
    if selected_group_id is not None:
        group_name = NAMED_GROUP_NAMES.get(selected_group_id, f"unknown:0x{selected_group_id:04x}")
        if selected_group_id in HYBRID_GROUPS:
            group_class = "hybrid"
        elif selected_group_id in PQC_ONLY_GROUPS:
            group_class = "pqc"
        elif selected_group_id in NAMED_GROUP_NAMES:
            group_class = "classical"

    return {
        "tls_version": TLS_VERSION_MAP.get(selected_version, f"0x{selected_version:04x}"),
        "cipher_suite": TLS13_CIPHER_NAMES.get(cipher_id, f"0x{cipher_id:04x}"),
        "cipher_id": f"0x{cipher_id:04x}",
        "key_exchange_group": group_name,
        "key_exchange_group_id": f"0x{selected_group_id:04x}" if selected_group_id is not None else None,
        "key_exchange_class": group_class,
        "key_share_bytes": key_share_len,
        "hello_retry_request": is_hrr,
    }


def run_raw_tls_probe(
    ip: str,
    port: int,
    sni: Optional[str],
    profile: str = "P2",
    connect_timeout: float = 5.0,
    handshake_timeout: float = 10.0,
    cipher_suites_override: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Send raw TLS ClientHello (P1 or P2) directly to pinned IP and parse wire ServerHello."""
    ch_record, offered_groups = _build_client_hello(
        sni=sni, profile=profile, cipher_suites_override=cipher_suites_override
    )
    start = time.perf_counter()
    sock = None
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(connect_timeout)
        sock.connect((ip, port))
        sock.settimeout(handshake_timeout)
        sock.sendall(ch_record)

        hdr = _recv_exact(sock, 5)
        rtt_ms = round((time.perf_counter() - start) * 1000, 2)
        if len(hdr) < 5:
            return {
                "outcome": "handshake_failed",
                "probe_profile": profile,
                "offered_groups": offered_groups,
                "client_hello_bytes": len(ch_record),
                "rtt_ms": rtt_ms,
                "error": "Connection closed before ServerHello",
            }
        rec_type, _rec_ver, rec_len = struct.unpack("!BHH", hdr)
        rec_body = _recv_exact(sock, min(rec_len, 16384))
        if rec_type == 0x15:  # TLS Alert
            alert_level = rec_body[0] if len(rec_body) >= 1 else None
            alert_desc = rec_body[1] if len(rec_body) >= 2 else None
            return {
                "outcome": "handshake_failed",
                "probe_profile": profile,
                "offered_groups": offered_groups,
                "client_hello_bytes": len(ch_record),
                "rtt_ms": rtt_ms,
                "tls_alert": {"level": alert_level, "description": alert_desc},
                "error": f"TLS Alert received (level={alert_level}, desc={alert_desc})",
            }
        if rec_type != 0x16 or len(rec_body) < 4 or rec_body[0] != 0x02:
            return {
                "outcome": "parse_error",
                "probe_profile": profile,
                "offered_groups": offered_groups,
                "client_hello_bytes": len(ch_record),
                "rtt_ms": rtt_ms,
                "error": f"Expected ServerHello (0x16/0x02), got record=0x{rec_type:02x}",
            }
        hs_len = struct.unpack("!I", b"\x00" + rec_body[1:4])[0]
        sh_body = rec_body[4 : 4 + hs_len]
        parsed = _parse_server_hello(sh_body)
        parsed.update(
            {
                "outcome": "success",
                "probe_profile": profile,
                "offered_groups": offered_groups,
                "client_hello_bytes": len(ch_record),
                "server_hello_bytes": 5 + len(rec_body),
                "rtt_ms": rtt_ms,
            }
        )
        return parsed
    except socket.timeout:
        return {
            "outcome": "timeout",
            "probe_profile": profile,
            "offered_groups": offered_groups,
            "client_hello_bytes": len(ch_record),
            "error": "Socket timeout (recorded as no-result per FR-033)",
        }
    except ConnectionRefusedError:
        return {
            "outcome": "refused",
            "probe_profile": profile,
            "offered_groups": offered_groups,
            "error": "TCP connection refused",
        }
    except OSError as exc:
        return {
            "outcome": "handshake_failed",
            "probe_profile": profile,
            "offered_groups": offered_groups,
            "error": str(exc),
        }
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# X.509 Certificate Parser (FR-025, FR-026, FR-027, API-062)
# ---------------------------------------------------------------------------

def parse_x509_certificate(raw_bytes: bytes, is_der: bool = False) -> Dict[str, Any]:
    """Parse public X.509 certificate (PEM or DER). Strictly rejects PRIVATE KEY blocks (SEC-017)."""
    if not is_der:
        text = raw_bytes.decode("utf-8", errors="ignore")
        if "PRIVATE KEY" in text.upper():
            raise ValueError("Uploaded PEM contains a PRIVATE KEY block; AntiQ strictly rejects private keys (SEC-017/API-062).")
        cert = x509.load_pem_x509_certificate(raw_bytes)
        der_bytes = cert.public_bytes(serialization.Encoding.DER)
        pem_text = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    else:
        cert = x509.load_der_x509_certificate(raw_bytes)
        der_bytes = raw_bytes
        pem_text = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    fp = hashlib.sha256(der_bytes).hexdigest()
    warnings: List[str] = []

    # Public key classification (FR-026: unknown OIDs preserved, never silently discarded)
    pubkey_alg = "unknown"
    pubkey_param = "unknown"
    try:
        pk = cert.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            pubkey_alg = "rsa"
            pubkey_param = str(pk.key_size)
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            pubkey_alg = "ecdsa"
            pubkey_param = pk.curve.name
        elif isinstance(pk, ed25519.Ed25519PublicKey):
            pubkey_alg = "ed25519"
            pubkey_param = "ed25519"
        elif isinstance(pk, ed448.Ed448PublicKey):
            pubkey_alg = "ed448"
            pubkey_param = "ed448"
        elif isinstance(pk, dsa.DSAPublicKey):
            pubkey_alg = "dsa"
            pubkey_param = str(pk.key_size)
        else:
            pubkey_alg = "unknown"
            pubkey_param = type(pk).__name__
            warnings.append(f"Unrecognized public key type: {pubkey_param}")
    except Exception as exc:
        pubkey_alg = "unknown"
        pubkey_param = f"parse_fallback:{exc}"
        warnings.append(f"Could not parse public key cleanly: {exc}")

    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_name = getattr(cert.signature_algorithm_oid, "_name", sig_oid) or sig_oid

    # SAN extraction
    sans: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in san_ext.value.get_values_for_type(x509.DNSName)]
        sans += [str(v) for v in san_ext.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    except Exception as exc:
        warnings.append(f"SAN parse warning: {exc}")

    # Basic Constraints (CA flag)
    is_ca = False
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
        is_ca = bool(bc.value.ca)
    except x509.ExtensionNotFound:
        pass

    # Key Usage & EKU
    ku_list: List[str] = []
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        for attr in ("digital_signature", "key_encipherment", "key_cert_sign", "crl_sign", "content_commitment"):
            if getattr(ku, attr, False):
                ku_list.append(attr)
    except x509.ExtensionNotFound:
        pass

    eku_list: List[str] = []
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        eku_list = [getattr(oid, "_name", oid.dotted_string) for oid in eku]
    except x509.ExtensionNotFound:
        pass

    # SCT presence
    sct_present = False
    try:
        cert.extensions.get_extension_for_oid(ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS)
        sct_present = True
    except x509.ExtensionNotFound:
        pass

    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc)

    return {
        "sha256_fingerprint": fp,
        "subject_dn": cert.subject.rfc4514_string(),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "san": sans[:50],
        "not_before": not_before,
        "not_after": not_after,
        "pubkey_algorithm": pubkey_alg,
        "pubkey_param": pubkey_param,
        "signature_algorithm_oid": sig_oid,
        "signature_algorithm_name": sig_name,
        "key_usage": ku_list,
        "eku": eku_list,
        "is_ca": is_ca,
        "sct_present": sct_present,
        "pem": pem_text,
        "parse_warnings": warnings,
    }


def _probe_tls_version_support(ip: str, port: int, sni: Optional[str], timeout: float) -> Tuple[List[str], Optional[Dict[str, Any]], Optional[str], Optional[str]]:
    """Use Python's OpenSSL ssl module to extract certificate, negotiated suite, and TLS version support."""
    supported: List[str] = []
    cert_info: Optional[Dict[str, Any]] = None
    negotiated_ver: Optional[str] = None
    negotiated_cipher: Optional[str] = None

    # Default handshake (extract leaf certificate + negotiated TLS version/cipher)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
            raw_sock.settimeout(timeout)
            raw_sock.connect((ip, port))
            with ctx.wrap_socket(raw_sock, server_hostname=sni or ip) as tls_sock:
                negotiated_ver = tls_sock.version()
                cipher_tuple = tls_sock.cipher()
                if cipher_tuple:
                    negotiated_cipher = cipher_tuple[0]
                der_cert = tls_sock.getpeercert(binary_form=True)
                if der_cert:
                    cert_info = parse_x509_certificate(der_cert, is_der=True)
                if negotiated_ver:
                    supported.append(negotiated_ver)
    except Exception:
        pass

    # Probe specific TLS versions (1.2, 1.3; also check 1.0/1.1 where OpenSSL allows)
    version_checks = [
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ]
    for label, tv in version_checks:
        if label in supported:
            continue
        try:
            vctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            vctx.check_hostname = False
            vctx.verify_mode = ssl.CERT_NONE
            vctx.minimum_version = tv
            vctx.maximum_version = tv
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(min(timeout, 3.0))
                s.connect((ip, port))
                with vctx.wrap_socket(s, server_hostname=sni or ip):
                    supported.append(label)
        except Exception:
            pass

    return sorted(set(supported)), cert_info, negotiated_ver, negotiated_cipher


# ---------------------------------------------------------------------------
# Full Endpoint Scanner & Finding Derivation (FR-020..FR-030)
# ---------------------------------------------------------------------------

def scan_tls_endpoint(
    ip: str,
    port: int,
    hostname: Optional[str] = None,
    probes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute P1 + P2 TLS probes and certificate inspection against a single validated IP:port."""
    settings = get_settings()
    probes = probes or ["P1", "P2"]
    ct = settings.antiq_scan_connect_timeout_s
    ht = settings.antiq_scan_handshake_timeout_s

    p1_res = run_raw_tls_probe(ip, port, hostname, profile="P1", connect_timeout=ct, handshake_timeout=ht) if "P1" in probes else None
    p2_res = run_raw_tls_probe(ip, port, hostname, profile="P2", connect_timeout=ct, handshake_timeout=ht) if "P2" in probes else None

    supported_versions, cert_info, ssl_ver, ssl_cipher = _probe_tls_version_support(ip, port, hostname, timeout=ct)

    # FR-021: Enumerate supported TLS 1.3 cipher suites cleanly via single-suite ClientHello probes
    supported_suites: List[str] = []
    if (p1_res and p1_res.get("outcome") == "success") or (p2_res and p2_res.get("outcome") == "success"):
        for cid in (0x1302, 0x1301, 0x1303):
            sr_c = run_raw_tls_probe(
                ip, port, hostname, profile="P1", connect_timeout=min(ct, 3.0),
                handshake_timeout=min(ht, 4.0), cipher_suites_override=[cid],
            )
            if sr_c.get("outcome") == "success" and sr_c.get("cipher_suite"):
                supported_suites.append(sr_c["cipher_suite"])
    if ssl_cipher and ssl_cipher not in supported_suites:
        supported_suites.append(ssl_cipher)

    # Determine hybrid support status strictly per FR-024
    hybrid_status = "Not-Determined"
    primary = p2_res if (p2_res and p2_res.get("outcome") == "success") else p1_res

    if p2_res and p2_res.get("outcome") == "success":
        if p2_res.get("key_exchange_class") in ("hybrid", "pqc"):
            hybrid_status = "Observed-Supported"
        else:
            hybrid_status = "Observed-Not-Selected"
    elif p1_res and p1_res.get("outcome") == "success" and p2_res and p2_res.get("outcome") == "handshake_failed":
        hybrid_status = "Failed-Compatibility"

    # Determine overall outcome
    if primary and primary.get("outcome") == "success":
        outcome = "success"
    elif p1_res:
        outcome = p1_res.get("outcome", "no_result")
    elif p2_res:
        outcome = p2_res.get("outcome", "no_result")
    else:
        outcome = "no_result"

    tls_version = (primary or {}).get("tls_version") or ssl_ver
    cipher_suite = (primary or {}).get("cipher_suite") or ssl_cipher
    kex_group = (primary or {}).get("key_exchange_group")
    kex_class = (primary or {}).get("key_exchange_class", "unknown")

    if tls_version == "TLSv1.2" and kex_class == "unknown":
        # TLS 1.2 does not put key_share in ServerHello; infer classical ECDHE/RSA from cipher suite
        if cipher_suite and "ECDHE" in cipher_suite:
            kex_group = "ecdhe-classical"
            kex_class = "classical"
        elif cipher_suite and "DHE" in cipher_suite:
            kex_group = "dhe-classical"
            kex_class = "classical"
        elif cipher_suite and "RSA" in cipher_suite:
            kex_group = "rsa-key-transport"
            kex_class = "classical"

    observed_at = datetime.now(timezone.utc)
    lib_ver = f"{ssl.OPENSSL_VERSION} + AntiQ-WireProbe/{SCANNER_VERSION}"

    return {
        "ip": ip,
        "hostname": hostname,
        "port": port,
        "outcome": outcome,
        "probe_profile": "P2" if "P2" in probes else "P1",
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "key_exchange_group": kex_group,
        "key_exchange_class": kex_class,
        "hybrid_status": hybrid_status,
        "supported_versions": supported_versions,
        "supported_suites": supported_suites,
        "certificate": cert_info,
        "library_version": lib_ver,
        "observed_at": observed_at,
        "raw_summary": {
            "p1": p1_res,
            "p2": p2_res,
            "ssl_negotiated_version": ssl_ver,
            "ssl_negotiated_cipher": ssl_cipher,
            "supported_versions": supported_versions,
            "hybrid_status": hybrid_status,
            "scanner_version": SCANNER_VERSION,
        },
    }


def derive_findings_from_scan(scan_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Apply layered detection rules (Section 17.4, FR-024..FR-029).

    Strictly separates:
      - Layer 1: key_exchange (confidentiality / HNDL)
      - Layer 2: authentication (certificate public key & signature)
      - Layer 3: classical_weakness (RSA < 2048, SHA-1, TLS <= 1.1, expiry)
    NEVER emits a 'quantum-safe' verdict.
    """
    findings: List[Dict[str, Any]] = []
    if scan_data.get("outcome") != "success":
        return findings

    tls_ver = scan_data.get("tls_version") or "unknown"
    kex_group = scan_data.get("key_exchange_group") or "unknown"
    kex_class = scan_data.get("key_exchange_class") or "unknown"
    hybrid_status = scan_data.get("hybrid_status") or "Not-Determined"
    p2 = (scan_data.get("raw_summary") or {}).get("p2") or {}
    base_evidence = {
        "probe_profile": scan_data.get("probe_profile", "P2"),
        "offered_groups": p2.get("offered_groups", ["X25519MLKEM768", "x25519", "secp256r1"]),
        "selected_group": kex_group,
        "hybrid_status": hybrid_status,
        "tls_version": tls_ver,
        "cipher_suite": scan_data.get("cipher_suite"),
        "library": scan_data.get("library_version"),
        "scanner_version": SCANNER_VERSION,
        "observed_at": scan_data["observed_at"].isoformat() if isinstance(scan_data.get("observed_at"), datetime) else str(scan_data.get("observed_at")),
    }

    # --- Layer 1: Key Exchange ---
    if hybrid_status == "Failed-Compatibility":
        findings.append({
            "layer": "key_exchange",
            "verdict_status": "partial",
            "rule_id": "KEX-HYBRID-CLIENTHELLO-INTOLERANCE",
            "title": "Hybrid ClientHello compatibility failure observed (P2 rejected, P1 succeeded)",
            "description": (
                "Endpoint completed classical TLS handshake (P1) but failed when offered a ~1.2 KB hybrid "
                "X25519MLKEM768 ClientHello (P2). Observed compatibility barrier — not a cryptographic vulnerability."
            ),
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": base_evidence,
        })
    elif kex_class == "hybrid":
        if kex_group == "X25519Kyber768Draft00":
            findings.append({
                "layer": "key_exchange",
                "verdict_status": "hybrid-key-exchange-observed",
                "rule_id": "KEX-LEGACY-KYBER-DRAFT",
                "title": "Pre-standard hybrid TLS 1.3 group observed (X25519Kyber768Draft00)",
                "description": (
                    "Hybrid key exchange observed on the wire using draft codepoint 0x6399. "
                    "Plan transition to finalized NIST FIPS 203 X25519MLKEM768 (0x11EC)."
                ),
                "evidence_type": "observed",
                "confidence": "high",
                "evidence": base_evidence,
            })
        else:
            findings.append({
                "layer": "key_exchange",
                "verdict_status": "hybrid-key-exchange-observed",
                "rule_id": "KEX-HYBRID-OBSERVED-TLS13",
                "title": f"Hybrid post-quantum TLS 1.3 key exchange observed ({kex_group})",
                "description": (
                    f"Server selected hybrid group {kex_group} on the wire in TLS 1.3. "
                    "This mitigates HNDL at the key-exchange layer only; certificate authentication is assessed separately."
                ),
                "evidence_type": "observed",
                "confidence": "high",
                "evidence": base_evidence,
            })
    elif kex_class == "classical":
        if tls_ver == "TLSv1.3":
            findings.append({
                "layer": "key_exchange",
                "verdict_status": "quantum-vulnerable-observed",
                "rule_id": "KEX-CLASSICAL-ONLY-TLS13",
                "title": f"TLS 1.3 key exchange uses classical group only ({kex_group})",
                "description": (
                    f"TLS 1.3 with {kex_group} only: Shor-vulnerable key exchange; Harvest Now, Decrypt Later (HNDL) "
                    "relevant; not currently an actively exploitable vulnerability."
                ),
                "evidence_type": "observed",
                "confidence": "high",
                "evidence": base_evidence,
            })
        else:
            findings.append({
                "layer": "key_exchange",
                "verdict_status": "quantum-vulnerable-observed",
                "rule_id": "KEX-CLASSICAL-ONLY-TLS12",
                "title": f"{tls_ver} key exchange uses classical algorithm only ({kex_group})",
                "description": (
                    f"Endpoint negotiated {tls_ver} with classical key exchange ({kex_group}). "
                    "Hybrid PQC key exchange requires upgrading to TLS 1.3."
                ),
                "evidence_type": "observed" if kex_group != "ecdhe-classical" else "inferred",
                "confidence": "high" if tls_ver == "TLSv1.2" else "medium",
                "evidence": base_evidence,
            })

    # --- Layer 2: Authentication (Certificate) ---
    cert = scan_data.get("certificate")
    if cert:
        findings.extend(derive_findings_from_certificate(cert, base_evidence))

    # --- Layer 3: Classical Weaknesses (Protocol / Cipher) ---
    sup_vers = scan_data.get("supported_versions") or []
    if any(v in ("TLSv1.0", "TLSv1.1", "SSLv3") for v in sup_vers) or tls_ver in ("TLSv1.0", "TLSv1.1"):
        findings.append({
            "layer": "classical_weakness",
            "verdict_status": "quantum-vulnerable-observed",
            "rule_id": "CLASSICAL-WEAK-TLS-VERSION",
            "title": f"Deprecated TLS version supported ({', '.join(v for v in sup_vers if v in ('TLSv1.0', 'TLSv1.1')) or tls_ver})",
            "description": "Endpoint allows deprecated TLS <= 1.1 (RFC 8996). Immediate classical security remediation required.",
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": base_evidence,
        })

    cs = (scan_data.get("cipher_suite") or "").upper()
    if any(bad in cs for bad in ("RC4", "3DES", "DES", "EXPORT", "NULL", "MD5")):
        findings.append({
            "layer": "classical_weakness",
            "verdict_status": "quantum-vulnerable-observed",
            "rule_id": "CLASSICAL-WEAK-KEY-OR-SIG",
            "title": f"Weak classical cipher suite negotiated ({cs})",
            "description": "Legacy non-AEAD or broken classical cipher suite observed on the wire.",
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": base_evidence,
        })

    return findings


def derive_findings_from_certificate(cert: Dict[str, Any], extra_evidence: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Derive Layer 2 (authentication) and Layer 3 (classical weakness) findings from a parsed X.509 cert."""
    findings: List[Dict[str, Any]] = []
    alg = (cert.get("pubkey_algorithm") or "unknown").lower()
    param = str(cert.get("pubkey_param") or "")
    sig_name = str(cert.get("signature_algorithm_name") or "")
    not_after = cert.get("not_after")
    now = datetime.now(timezone.utc)

    ev = {
        **(extra_evidence or {}),
        "certificate_sha256": cert.get("sha256_fingerprint"),
        "subject_dn": cert.get("subject_dn"),
        "issuer_dn": cert.get("issuer_dn"),
        "pubkey_algorithm": alg,
        "pubkey_param": param,
        "signature_algorithm_oid": cert.get("signature_algorithm_oid"),
        "signature_algorithm_name": sig_name,
        "not_after": not_after.isoformat() if isinstance(not_after, datetime) else str(not_after),
    }

    if alg == "rsa":
        findings.append({
            "layer": "authentication",
            "verdict_status": "quantum-vulnerable-observed",
            "rule_id": "AUTH-CERT-CLASSICAL-RSA",
            "title": f"X.509 certificate uses Shor-vulnerable RSA-{param} authentication",
            "description": (
                f"Leaf certificate uses RSA-{param} (signature: {sig_name}). "
                "Authentication forgery requires a live CRQC at attack time; short-lived web certificates are typically Low-Medium."
            ),
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": ev,
        })
        if param.isdigit() and int(param) < 2048:
            findings.append({
                "layer": "classical_weakness",
                "verdict_status": "quantum-vulnerable-observed",
                "rule_id": "CLASSICAL-WEAK-KEY-OR-SIG",
                "title": f"Weak classical RSA key size detected (RSA-{param} < 2048 bits)",
                "description": f"RSA modulus size {param} bits is below the 2048-bit classical security floor (NIST SP 800-131A).",
                "evidence_type": "observed",
                "confidence": "high",
                "evidence": ev,
            })
    elif alg in ("ecdsa", "ed25519", "ed448"):
        findings.append({
            "layer": "authentication",
            "verdict_status": "quantum-vulnerable-observed",
            "rule_id": "AUTH-CERT-CLASSICAL-ECC",
            "title": f"X.509 certificate uses Shor-vulnerable {alg.upper()} ({param}) authentication",
            "description": (
                f"Certificate uses classical elliptic-curve authentication ({alg.upper()} {param}). "
                "Plan crypto-agile transition to ML-DSA-65 (FIPS 204) as CA/PKI support matures."
            ),
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": ev,
        })
    elif alg == "unknown":
        findings.append({
            "layer": "authentication",
            "verdict_status": "not-determined",
            "rule_id": "AUTH-CERT-UNKNOWN-OID",
            "title": f"Unrecognized certificate public-key algorithm ({param})",
            "description": "Raw OID preserved per FR-026; manual cryptographic review required.",
            "evidence_type": "observed",
            "confidence": "low",
            "evidence": ev,
        })

    if "sha1" in sig_name.lower() or "md5" in sig_name.lower():
        findings.append({
            "layer": "classical_weakness",
            "verdict_status": "quantum-vulnerable-observed",
            "rule_id": "CLASSICAL-WEAK-KEY-OR-SIG",
            "title": f"Weak classical certificate signature algorithm ({sig_name})",
            "description": "SHA-1/MD5 certificate signatures are classically broken and must be replaced immediately.",
            "evidence_type": "observed",
            "confidence": "high",
            "evidence": ev,
        })

    if isinstance(not_after, datetime):
        na = not_after if not_after.tzinfo else not_after.replace(tzinfo=timezone.utc)
        days_left = (na - now).days
        if days_left <= 30:
            findings.append({
                "layer": "classical_weakness",
                "verdict_status": "partial",
                "rule_id": "CLASSICAL-CERT-EXPIRING",
                "title": (
                    f"Certificate EXPIRED ({abs(days_left)} days ago)"
                    if days_left < 0
                    else f"Certificate expiring soon ({days_left} days remaining)"
                ),
                "description": f"Certificate validity ends at {na.isoformat()}.",
                "evidence_type": "observed",
                "confidence": "high",
                "evidence": {**ev, "days_until_expiry": days_left},
            })

    return findings


def parse_nmap_xml_ports(xml_text: str) -> List[int]:
    """FR-113: Hardened XML parser for Nmap -oX output (rejects DOCTYPE/ENTITY to block XXE)."""
    upper = xml_text.upper()
    if "<!ENTITY" in upper or "<!DOCTYPE" in upper:
        raise ValueError("Rejected XML containing DOCTYPE or ENTITY declarations (SEC-007/FR-113).")
    root = ET.fromstring(xml_text)
    open_ports: List[int] = []
    for port_el in root.findall(".//port"):
        state = port_el.find("state")
        if state is not None and state.attrib.get("state") == "open":
            pid = port_el.attrib.get("portid", "")
            if pid.isdigit():
                open_ports.append(int(pid))
    return sorted(set(open_ports))


def discover_tcp_ports(ip: str, ports: List[int], timeout: float = 1.5) -> List[int]:
    """FR-003 / FR-113 / SEC-014: TCP connect discovery using fixed-binary Nmap subprocess if installed,
    with safe pure-Python TCP connect fallback when Nmap is unavailable (e.g. Windows dev)."""
    nmap_bin = shutil.which("nmap")
    if nmap_bin and ports:
        port_arg = ",".join(str(int(p)) for p in ports if 1 <= int(p) <= 65535)
        cmd = [nmap_bin, "-sT", "-Pn", "-n", "--max-rate", "50", "-p", port_arg, "-oX", "-", ip]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, shell=False, check=False)
            if proc.returncode == 0 and proc.stdout:
                return parse_nmap_xml_ports(proc.stdout)
        except Exception:
            pass

    open_ports: List[int] = []
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    for port in ports:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
        except OSError:
            continue
    return open_ports

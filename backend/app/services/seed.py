"""Realistic showcase dataset seeder & scan-ingestion service."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.security import hash_password
from app.domain.migration_engine import match_recommendation_for_finding
from app.domain.risk_engine import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS, score_finding
from app.domain.tls_scanner import derive_findings_from_scan
from app.models.tables import (
    BenchmarkResult,
    Certificate,
    CryptoFinding,
    MigrationRecommendation,
    NetworkAsset,
    Organization,
    RiskAssessment,
    RiskModel,
    ScanJob,
    ScanResult,
    ScanResultCertificate,
    ScopeAuthorization,
    User,
)


def finding_fingerprint(asset_id: str, rule_id: str, extra: str = "") -> str:
    return hashlib.sha256(f"{asset_id}:{rule_id}:{extra}".encode("utf-8")).hexdigest()


def persist_scan_observation(
    db: Session,
    *,
    organization: Organization,
    scan_job: ScanJob,
    asset: NetworkAsset,
    scan_data: Dict[str, Any],
) -> Dict[str, Any]:
    """Store ScanResult, deduplicated Certificate, layered CryptoFindings, RiskAssessments, and MigrationRecommendations."""
    now = datetime.now(timezone.utc)
    asset.last_seen_at = now

    sr = ScanResult(
        scan_job_id=scan_job.id,
        asset_id=asset.id,
        probe_profile=scan_data.get("probe_profile", "P2"),
        outcome=scan_data.get("outcome", "no_result"),
        tls_version=scan_data.get("tls_version"),
        cipher_suite=scan_data.get("cipher_suite"),
        key_exchange_group=scan_data.get("key_exchange_group"),
        key_exchange_class=scan_data.get("key_exchange_class", "unknown"),
        hybrid_status=scan_data.get("hybrid_status"),
        supported_versions=scan_data.get("supported_versions"),
        supported_suites=scan_data.get("supported_suites"),
        raw_summary=scan_data.get("raw_summary") or {},
        library_version=scan_data.get("library_version", ""),
        observed_at=scan_data.get("observed_at") or now,
    )
    db.add(sr)
    db.flush()

    cert_obj: Optional[Certificate] = None
    cert_data = scan_data.get("certificate")
    if cert_data:
        existing_cert = db.execute(
            select(Certificate).where(
                Certificate.organization_id == organization.id,
                Certificate.sha256_fingerprint == cert_data["sha256_fingerprint"],
            )
        ).scalar_one_or_none()
        if existing_cert:
            cert_obj = existing_cert
        else:
            cert_obj = Certificate(
                organization_id=organization.id,
                sha256_fingerprint=cert_data["sha256_fingerprint"],
                subject_dn=cert_data["subject_dn"],
                issuer_dn=cert_data["issuer_dn"],
                san=cert_data.get("san") or [],
                not_before=cert_data["not_before"],
                not_after=cert_data["not_after"],
                pubkey_algorithm=cert_data["pubkey_algorithm"],
                pubkey_param=cert_data.get("pubkey_param"),
                signature_algorithm_oid=cert_data["signature_algorithm_oid"],
                signature_algorithm_name=cert_data.get("signature_algorithm_name"),
                key_usage=cert_data.get("key_usage") or [],
                eku=cert_data.get("eku") or [],
                is_ca=bool(cert_data.get("is_ca", False)),
                sct_present=bool(cert_data.get("sct_present", False)),
                pem=cert_data["pem"],
                parse_warnings=cert_data.get("parse_warnings") or [],
            )
            db.add(cert_obj)
            db.flush()
        db.add(ScanResultCertificate(scan_result_id=sr.id, certificate_id=cert_obj.id, chain_position=0))

    # Load active risk model
    active_model = db.execute(
        select(RiskModel).where(RiskModel.organization_id == organization.id, RiskModel.is_active == True)  # noqa: E712
    ).scalar_one_or_none()
    weights = active_model.weights if active_model else DEFAULT_WEIGHTS
    thresholds = organization.scoring_thresholds or (active_model.thresholds if active_model else DEFAULT_THRESHOLDS)
    model_ver = active_model.version if active_model else "1.0"

    derived = derive_findings_from_scan(scan_data)
    created_findings: List[CryptoFinding] = []

    for item in derived:
        fp = finding_fingerprint(asset.id, item["rule_id"], item.get("verdict_status", ""))
        existing = db.execute(
            select(CryptoFinding).where(
                CryptoFinding.organization_id == organization.id,
                CryptoFinding.asset_id == asset.id,
                CryptoFinding.rule_id == item["rule_id"],
                CryptoFinding.fingerprint == fp,
            )
        ).scalar_one_or_none()

        if existing:
            existing.last_seen_at = now
            existing.scan_result_id = sr.id
            existing.evidence = item["evidence"]
            existing.title = item["title"]
            existing.description = item["description"]
            if cert_obj and item["layer"] == "authentication":
                existing.certificate_id = cert_obj.id
            finding_obj = existing
        else:
            finding_obj = CryptoFinding(
                organization_id=organization.id,
                asset_id=asset.id,
                scan_result_id=sr.id,
                certificate_id=cert_obj.id if (cert_obj and item["layer"] in ("authentication", "classical_weakness")) else None,
                layer=item["layer"],
                verdict_status=item["verdict_status"],
                rule_id=item["rule_id"],
                title=item["title"],
                description=item["description"],
                evidence_type=item["evidence_type"],
                evidence=item["evidence"],
                confidence=item["confidence"],
                status="open",
                fingerprint=fp,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(finding_obj)
            db.flush()

        # Score finding via Module C Risk Engine
        scored = score_finding(
            layer=finding_obj.layer,
            rule_id=finding_obj.rule_id,
            verdict_status=finding_obj.verdict_status,
            evidence=finding_obj.evidence or {},
            asset_exposure=asset.exposure,
            asset_confidentiality_years=asset.confidentiality_years,
            asset_tags=asset.tags or [],
            asset_software_banner=asset.software_banner,
            org_default_confidentiality_years=organization.default_confidentiality_years,
            weights=weights,
            thresholds=thresholds,
            model_version=model_ver,
        )

        # Mark prior assessments not current
        old_assessments = db.execute(
            select(RiskAssessment).where(RiskAssessment.finding_id == finding_obj.id, RiskAssessment.is_current == True)  # noqa: E712
        ).scalars().all()
        for old in old_assessments:
            old.is_current = False

        ra = RiskAssessment(
            organization_id=organization.id,
            finding_id=finding_obj.id,
            model_version=scored["model_version"],
            score=scored["score"],
            classification=scored["classification"],
            factors=scored["factors"],
            assumptions=scored["assumptions"],
            limitations=scored["limitations"],
            is_current=True,
            assessed_at=now,
        )
        db.add(ra)
        db.flush()

        # Match migration recommendation via Module F if none exists for this finding
        existing_rec = db.execute(
            select(MigrationRecommendation).where(MigrationRecommendation.finding_id == finding_obj.id)
        ).scalar_one_or_none()
        if not existing_rec:
            matched = match_recommendation_for_finding(
                rule_id=finding_obj.rule_id,
                asset_tags=asset.tags or [],
                asset_software_banner=asset.software_banner,
                risk_score=scored["score"],
            )
            if matched:
                db.add(
                    MigrationRecommendation(
                        organization_id=organization.id,
                        finding_id=finding_obj.id,
                        asset_id=asset.id,
                        owner_label=asset.owner_label or "Platform Security",
                        catalog_entry_id=matched["catalog_entry_id"],
                        catalog_version=matched["catalog_version"],
                        title=matched["title"],
                        recommendation=matched["recommendation"],
                        candidate_replacement=matched["candidate_replacement"],
                        standard_status=matched["standard_status"],
                        prerequisites=matched["prerequisites"],
                        references=matched["references"],
                        priority=matched["priority"],
                        wave=matched["wave"],
                        status="not_started",
                        incompatibility_note=matched.get("incompatibility_note"),
                    )
                )

        created_findings.append(finding_obj)

    db.flush()
    return {"scan_result_id": sr.id, "finding_count": len(created_findings)}


def seed_initial_data(db: Session) -> None:
    """Populate realistic enterprise showcase data if database is empty."""
    existing_org = db.execute(select(Organization).limit(1)).scalar_one_or_none()
    if existing_org is not None:
        return

    now = datetime.now(timezone.utc)

    org = Organization(
        name="Meridian Financial & Cloud Systems",
        industry="Banking & Financial Services",
        default_confidentiality_years=10,
        scoring_thresholds={"critical": 80, "high": 60, "medium": 40, "low": 20},
        status="active",
    )
    db.add(org)
    db.flush()

    # Seed users across RBAC roles
    admin = User(
        organization_id=org.id,
        email="admin@antiq.local",
        display_name="Aria Vance (Org Admin)",
        password_hash=hash_password("AntiQ-Admin-2026!"),
        roles_json=["org_admin"],
    )
    engineer = User(
        organization_id=org.id,
        email="engineer@antiq.local",
        display_name="Tariq Rahman (Security Engineer)",
        password_hash=hash_password("AntiQ-Engineer-2026!"),
        roles_json=["security_engineer"],
    )
    auditor = User(
        organization_id=org.id,
        email="auditor@antiq.local",
        display_name="Elena Rostova (Security Auditor)",
        password_hash=hash_password("AntiQ-Auditor-2026!"),
        roles_json=["auditor"],
    )
    viewer = User(
        organization_id=org.id,
        email="viewer@antiq.local",
        display_name="Marcus Chen (CISO Executive)",
        password_hash=hash_password("AntiQ-Viewer-2026!"),
        roles_json=["viewer"],
    )
    db.add_all([admin, engineer, auditor, viewer])
    db.flush()

    # Seed active v1.0 Risk Model
    db.add(
        RiskModel(
            organization_id=org.id,
            version="1.0",
            weights=DEFAULT_WEIGHTS,
            thresholds=DEFAULT_THRESHOLDS,
            is_active=True,
        )
    )

    # Seed 2 Approved Scope Authorizations (one for live public PQC showcase targets, one for Meridian enterprise)
    scope_live = ScopeAuthorization(
        organization_id=org.id,
        requested_by=engineer.id,
        approved_by=admin.id,
        name="Live Public TLS PQC Showcase Scope",
        allowed_cidrs=["1.1.1.0/24", "104.16.0.0/16", "142.250.0.0/16", "140.82.112.0/20", "93.184.216.0/24"],
        allowed_hostnames=[
            "cloudflare.com",
            "www.cloudflare.com",
            "pq.cloudflareresearch.com",
            "google.com",
            "www.google.com",
            "github.com",
            "example.com",
            "badssl.com",
            "*.badssl.com",
        ],
        allowed_ports=[443, 8443],
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=60),
        attestation_text=(
            "Authorized passive/TLS-handshake PQC readiness evaluation scope for live academic showcase "
            "against public TLS endpoints (TCP connect + TLS ClientHello only, <= 5 concurrency)."
        ),
        approval_comment="Approved by Org Admin for Dec 2026 showcase",
        status="approved",
    )

    scope_corp = ScopeAuthorization(
        organization_id=org.id,
        requested_by=engineer.id,
        approved_by=admin.id,
        name="Meridian Core Banking & Healthcare Production Scope",
        allowed_cidrs=["198.51.100.0/24", "203.0.113.0/24", "10.40.0.0/16"],
        allowed_hostnames=["*.meridianbank.example", "*.medbridge.example"],
        allowed_ports=[443, 465, 636, 853, 993, 995, 8443],
        valid_from=now - timedelta(days=5),
        valid_until=now + timedelta(days=80),
        attestation_text=(
            "Written authorization signed by VP Infrastructure (Ticket CHG-2026-8841) permitting scoped "
            "TLS/certificate cryptographic discovery and CBOM inventory."
        ),
        approval_comment="Dual-party approval verified (CHG-2026-8841)",
        status="approved",
    )
    db.add_all([scope_live, scope_corp])
    db.flush()

    # Seed baseline completed scan job
    job = ScanJob(
        organization_id=org.id,
        scope_authorization_id=scope_corp.id,
        created_by=engineer.id,
        type="tls",
        profile={"probes": ["P1", "P2"], "ports": [443, 8443], "rate_limit_pps": 50, "max_concurrency": 5},
        targets=[
            "api.meridianbank.example",
            "edge.meridianbank.example",
            "legacy-pay.meridianbank.example",
            "vpn.meridianbank.example",
            "signing.meridianbank.example",
            "ehr-gateway.medbridge.example",
            "partner-swift.meridianbank.example",
            "mri-controller.medbridge.example",
        ],
        status="completed",
        started_at=now - timedelta(hours=3, minutes=12),
        finished_at=now - timedelta(hours=3, minutes=9),
        scanner_version="antiq-scanner-0.9.0",
    )
    db.add(job)
    db.flush()

    # Helper to build synthetic X.509 cert metadata for baseline assets
    def _mock_cert(cn: str, issuer: str, alg: str, param: str, sig_oid: str, sig_name: str, days_valid: int, is_ca: bool = False):
        fp = hashlib.sha256(f"{cn}:{alg}:{param}:{days_valid}".encode()).hexdigest()
        return {
            "sha256_fingerprint": fp,
            "subject_dn": f"CN={cn},O=Meridian Financial",
            "issuer_dn": issuer,
            "san": [cn],
            "not_before": now - timedelta(days=60),
            "not_after": now + timedelta(days=days_valid),
            "pubkey_algorithm": alg,
            "pubkey_param": param,
            "signature_algorithm_oid": sig_oid,
            "signature_algorithm_name": sig_name,
            "key_usage": ["digital_signature", "key_encipherment"],
            "eku": ["serverAuth"],
            "is_ca": is_ca,
            "sct_present": not is_ca,
            "pem": f"-----BEGIN CERTIFICATE-----\n# Public X.509 certificate metadata placeholder for {cn}\n-----END CERTIFICATE-----",
            "parse_warnings": [],
        }

    # 8 realistic showcase scenarios covering EVERY SRS distinction!
    scenarios = [
        {
            "ip": "203.0.113.10", "hostname": "api.meridianbank.example", "port": 443,
            "asset_type": "web_server", "owner_label": "Core Banking API Team", "criticality": 5,
            "exposure": "internet", "confidentiality_years": 15, "tags": ["banking", "pii", "tier-0"],
            "software_banner": "nginx/1.26 (OpenSSL/3.0.13)",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange_group": "x25519",
                "key_exchange_class": "classical", "hybrid_status": "Observed-Not-Selected",
                "supported_versions": ["TLSv1.2", "TLSv1.3"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("api.meridianbank.example", "CN=DigiCert Global G2", "ecdsa", "secp256r1", "1.2.840.10045.4.3.2", "ecdsa-with-SHA256", 240),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519", "secp256r1"], "selected_group": "x25519"}},
            },
        },
        {
            "ip": "203.0.113.20", "hostname": "edge.meridianbank.example", "port": 443,
            "asset_type": "web_server", "owner_label": "Cloud Edge & CDN Team", "criticality": 5,
            "exposure": "internet", "confidentiality_years": 12, "tags": ["cdn", "hybrid-enabled", "tier-0"],
            "software_banner": "cloudflare-edge (OpenSSL/3.5.0)",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange_group": "X25519MLKEM768",
                "key_exchange_class": "hybrid", "hybrid_status": "Observed-Supported",
                "supported_versions": ["TLSv1.2", "TLSv1.3"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("edge.meridianbank.example", "CN=Google Trust Services WE1", "ecdsa", "secp256r1", "1.2.840.10045.4.3.2", "ecdsa-with-SHA256", 85),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519", "secp256r1"], "selected_group": "X25519MLKEM768", "key_share_bytes": 1120}},
            },
        },
        {
            "ip": "203.0.113.34", "hostname": "legacy-pay.meridianbank.example", "port": 8443,
            "asset_type": "web_server", "owner_label": "Legacy Payments Ops", "criticality": 5,
            "exposure": "internet", "confidentiality_years": 15, "tags": ["payments", "pci-dss", "legacy"],
            "software_banner": "Apache/2.4.41 (OpenSSL/1.1.1f)",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.2",
                "cipher_suite": "TLS_RSA_WITH_AES_128_CBC_SHA", "key_exchange_group": "rsa-key-transport",
                "key_exchange_class": "classical", "hybrid_status": "Observed-Not-Selected",
                "supported_versions": ["TLSv1.0", "TLSv1.1", "TLSv1.2"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("legacy-pay.meridianbank.example", "CN=Meridian Legacy CA", "rsa", "1024", "1.2.840.113549.1.1.5", "sha1WithRSAEncryption", 12),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519"], "selected_group": "rsa-key-transport"}},
            },
        },
        {
            "ip": "198.51.100.45", "hostname": "vpn.meridianbank.example", "port": 443,
            "asset_type": "vpn_gateway", "owner_label": "Network Infrastructure", "criticality": 4,
            "exposure": "internet", "confidentiality_years": 10, "tags": ["vpn", "remote-access"],
            "software_banner": "FortiGate-SSL-VPN",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange_group": "secp256r1",
                "key_exchange_class": "classical", "hybrid_status": "Failed-Compatibility",
                "supported_versions": ["TLSv1.2", "TLSv1.3"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("vpn.meridianbank.example", "CN=DigiCert TLS RSA SHA256", "rsa", "2048", "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", 190),
                "raw_summary": {"p1": {"outcome": "success"}, "p2": {"outcome": "handshake_failed", "error": "Middlebox dropped 1.2KB ClientHello"}},
            },
        },
        {
            "ip": "10.40.2.15", "hostname": "signing.meridianbank.example", "port": 443,
            "asset_type": "management_interface", "owner_label": "PKI & Release Engineering", "criticality": 5,
            "exposure": "internal", "confidentiality_years": 20, "tags": ["firmware-signing", "long-lived-auth", "root-ca"],
            "software_banner": "EJBCA / OpenSSL/3.0.8",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange_group": "x25519",
                "key_exchange_class": "classical", "hybrid_status": "Observed-Not-Selected",
                "supported_versions": ["TLSv1.3"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("Meridian Root Firmware CA", "CN=Meridian Root Firmware CA", "rsa", "4096", "1.2.840.113549.1.1.12", "sha384WithRSAEncryption", 3650, is_ca=True),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519"], "selected_group": "x25519"}},
            },
        },
        {
            "ip": "198.51.100.88", "hostname": "ehr-gateway.medbridge.example", "port": 443,
            "asset_type": "web_server", "owner_label": "Healthcare Data Ops", "criticality": 5,
            "exposure": "partner", "confidentiality_years": 25, "tags": ["hipaa", "patient-data", "long-confidentiality"],
            "software_banner": "HAProxy/2.9 (OpenSSL/3.2.1)",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384", "key_exchange_group": "X25519Kyber768Draft00",
                "key_exchange_class": "hybrid", "hybrid_status": "Observed-Supported",
                "supported_versions": ["TLSv1.2", "TLSv1.3"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("ehr-gateway.medbridge.example", "CN=Sectigo RSA OV", "rsa", "2048", "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", 310),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "X25519Kyber768Draft00", "x25519"], "selected_group": "X25519Kyber768Draft00"}},
            },
        },
        {
            "ip": "198.51.100.120", "hostname": "partner-swift.meridianbank.example", "port": 8443,
            "asset_type": "web_server", "owner_label": "Treasury & Clearing", "criticality": 4,
            "exposure": "partner", "confidentiality_years": 10, "tags": ["swift", "partner-api"],
            "software_banner": "nginx/1.24 (OpenSSL/3.0.11)",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.2",
                "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "key_exchange_group": "ecdhe-classical",
                "key_exchange_class": "classical", "hybrid_status": "Observed-Not-Selected",
                "supported_versions": ["TLSv1.2"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("partner-swift.meridianbank.example", "CN=Entrust OV", "rsa", "3072", "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", 145),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519"], "selected_group": "ecdhe-classical"}},
            },
        },
        {
            "ip": "10.40.9.51", "hostname": "mri-controller.medbridge.example", "port": 443,
            "asset_type": "management_interface", "owner_label": "Biomedical Engineering", "criticality": 4,
            "exposure": "internal", "confidentiality_years": 20, "tags": ["embedded", "medical-device", "unpatchable"],
            "software_banner": "Embedded-TLS-Stack/1.0",
            "scan": {
                "outcome": "success", "probe_profile": "P2", "tls_version": "TLSv1.2",
                "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "key_exchange_group": "ecdhe-classical",
                "key_exchange_class": "classical", "hybrid_status": "Observed-Not-Selected",
                "supported_versions": ["TLSv1.2"], "library_version": "OpenSSL 3.5.0 + AntiQ-WireProbe/0.9.0",
                "observed_at": now - timedelta(hours=3),
                "certificate": _mock_cert("mri-controller.medbridge.example", "CN=MedBridge Internal CA", "rsa", "2048", "1.2.840.113549.1.1.11", "sha256WithRSAEncryption", 700),
                "raw_summary": {"p2": {"offered_groups": ["X25519MLKEM768", "x25519"], "selected_group": "ecdhe-classical"}},
            },
        },
    ]

    for sc in scenarios:
        asset = NetworkAsset(
            organization_id=org.id,
            ip_address=sc["ip"],
            hostname=sc["hostname"],
            port=sc["port"],
            protocol="tls",
            asset_type=sc["asset_type"],
            asset_type_evidence="inferred",
            owner_label=sc["owner_label"],
            criticality=sc["criticality"],
            exposure=sc["exposure"],
            confidentiality_years=sc["confidentiality_years"],
            tags=list(dict.fromkeys([*sc["tags"], "demo-seed"])),
            software_banner=sc["software_banner"],
            first_seen_at=now - timedelta(days=14),
            last_seen_at=now - timedelta(hours=3),
        )
        db.add(asset)
        db.flush()
        sc["scan"].setdefault("raw_summary", {})["is_demo"] = True
        persist_scan_observation(db, organization=org, scan_job=job, asset=asset, scan_data=sc["scan"])

    # Advance a few migration recommendations into realistic Kanban columns for the showcase
    recs = db.execute(select(MigrationRecommendation).where(MigrationRecommendation.organization_id == org.id)).scalars().all()
    for idx, rec in enumerate(recs):
        if idx == 0:
            rec.status = "in_progress"
            rec.due_date = (now + timedelta(days=30)).strftime("%Y-%m-%d")
            rec.comments = "Staging nginx with OpenSSL 3.5 hybrid X25519MLKEM768; testing partner API clients."
        elif idx == 1:
            rec.status = "planned"
            rec.due_date = (now + timedelta(days=45)).strftime("%Y-%m-%d")
            rec.comments = "Scheduled for Q1 maintenance window."
        elif idx == 2:
            rec.status = "blocked"
            rec.comments = "Awaiting vendor firewall firmware patch for >1.2 KB ClientHello support."
        elif idx == 3:
            rec.status = "validated"
            rec.comments = "Verified in pre-prod lab; ready for production rollout."

    # Seed baseline comparative benchmark run (Module G)
    seed_run_id = str(uuid.uuid4())
    seed_env = {
        "cpu_model": "Reference Showcase Baseline",
        "cpu_cores_logical": 8,
        "os": "Windows 11 / Docker Linux",
        "openssl_version": "OpenSSL 3.5+ / FIPS 203-204 Python Provider",
        "iterations": 30,
        "warmup": 3,
        "is_demo": True,
        "disclaimer": "Seeded DEMO baseline run; click 'Run Live Benchmark' to measure this exact machine live.",
    }
    baseline_rows = [
        ("primitive", "X25519", "keygen", "ms", 0.045, 0.042, 0.061, 0.072, 0.009, {"public_key": 32, "shared_secret": 32}),
        ("primitive", "ECDH-P256", "keygen", "ms", 0.058, 0.055, 0.078, 0.091, 0.011, {"public_key": 65, "shared_secret": 32}),
        ("primitive", "ML-KEM-768", "keygen", "ms", 0.420, 0.405, 0.510, 0.560, 0.045, {"public_key": 1184, "ciphertext": 1088, "shared_secret": 32}),
        ("primitive", "ML-KEM-768", "encaps", "ms", 0.485, 0.470, 0.590, 0.640, 0.052, {"public_key": 1184, "ciphertext": 1088, "shared_secret": 32}),
        ("primitive", "ML-KEM-768", "decaps", "ms", 0.530, 0.515, 0.640, 0.710, 0.058, {"public_key": 1184, "ciphertext": 1088, "shared_secret": 32}),
        ("primitive", "Ed25519", "sign", "ms", 0.052, 0.050, 0.068, 0.079, 0.008, {"public_key": 32, "signature": 64}),
        ("primitive", "RSA-2048", "sign", "ms", 0.910, 0.890, 1.120, 1.240, 0.095, {"public_key": 294, "signature": 256}),
        ("primitive", "ML-DSA-65", "sign", "ms", 2.850, 2.740, 3.620, 4.100, 0.390, {"public_key": 1952, "signature": 3309}),
        ("primitive", "ML-DSA-65", "verify", "ms", 1.140, 1.110, 1.380, 1.520, 0.120, {"public_key": 1952, "signature": 3309}),
    ]
    for cat, alg, met, unit, mean, med, p95, p99, std, sizes in baseline_rows:
        db.add(
            BenchmarkResult(
                organization_id=org.id,
                run_id=seed_run_id,
                run_by=engineer.id,
                category=cat,
                algorithm=alg,
                metric=met,
                unit=unit,
                sample_count=30,
                mean=mean,
                median=med,
                p95=p95,
                p99=p99,
                stddev=std,
                sizes_bytes=sizes,
                environment=seed_env,
            )
        )

    # Seed initial hash-chained audit trail
    record_audit(
        db,
        action="system.bootstrap",
        organization_id=org.id,
        actor_user_id=admin.id,
        object_type="organization",
        object_id=org.id,
        details={"organization": org.name, "seed": "showcase_v0.9"},
    )
    record_audit(
        db,
        action="scope.approve",
        organization_id=org.id,
        actor_user_id=admin.id,
        object_type="scope_authorization",
        object_id=scope_live.id,
        details={"scope_name": scope_live.name, "ports": scope_live.allowed_ports},
    )
    record_audit(
        db,
        action="scope.approve",
        organization_id=org.id,
        actor_user_id=admin.id,
        object_type="scope_authorization",
        object_id=scope_corp.id,
        details={"scope_name": scope_corp.name, "ticket": "CHG-2026-8841"},
    )
    record_audit(
        db,
        action="scan.completed",
        organization_id=org.id,
        actor_user_id=engineer.id,
        object_type="scan_job",
        object_id=job.id,
        details={"targets_scanned": len(scenarios), "probes": ["P1", "P2"]},
    )

    db.commit()

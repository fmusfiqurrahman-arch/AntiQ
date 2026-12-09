"""SQLAlchemy 2.x schema implementing SRS Section 18 (PostgreSQL 16+ & SQLite compatible)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(200), nullable=False, unique=True)
    industry: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    default_confidentiality_years: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=5)
    scoring_thresholds: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
        default=lambda: {"critical": 80, "high": 60, "medium": 40, "low": 20},
    )
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        CheckConstraint("default_confidentiality_years >= 0 AND default_confidentiality_years <= 100", name="ck_org_conf_years"),
        CheckConstraint("status IN ('active', 'suspended')", name="ck_org_status"),
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    roles_json: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: ["viewer"])
    mfa_secret_enc: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    mfa_dek_wrapped: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    @property
    def roles_list(self) -> List[str]:
        return list(self.roles_json or [])


class RefreshSession(Base):
    __tablename__ = "refresh_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False, unique=True)
    family_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ScopeAuthorization(Base):
    __tablename__ = "scope_authorizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    allowed_cidrs: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_hostnames: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    allowed_ports: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: [443, 8443])
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    attestation_text: Mapped[str] = mapped_column(Text, nullable=False)
    approval_comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        CheckConstraint("status IN ('pending','approved','rejected','revoked','expired')", name="ck_scope_status"),
        Index("ix_scope_org_status", "organization_id", "status"),
    )


class NetworkAsset(Base):
    __tablename__ = "network_assets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(20), nullable=False, default="tls")
    asset_type: Mapped[str] = mapped_column(String(40), nullable=False, default="unknown")
    asset_type_evidence: Mapped[str] = mapped_column(String(10), nullable=False, default="inferred")
    owner_user_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    owner_label: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    criticality: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=3)
    exposure: Mapped[str] = mapped_column(String(20), nullable=False, default="internal")
    confidentiality_years: Mapped[Optional[int]] = mapped_column(SmallInteger, nullable=True)
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    software_banner: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        UniqueConstraint("organization_id", "ip_address", "port", "protocol", name="uq_asset_endpoint"),
        CheckConstraint("port >= 1 AND port <= 65535", name="ck_asset_port"),
        CheckConstraint("protocol IN ('tls','ssh','other')", name="ck_asset_proto"),
        CheckConstraint("asset_type_evidence IN ('observed','inferred')", name="ck_asset_type_ev"),
        CheckConstraint("criticality >= 1 AND criticality <= 5", name="ck_asset_crit"),
        CheckConstraint("exposure IN ('internet','partner','internal')", name="ck_asset_exp"),
        Index("ix_asset_org_exposure", "organization_id", "exposure"),
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    scope_authorization_id: Mapped[str] = mapped_column(String(36), ForeignKey("scope_authorizations.id", ondelete="RESTRICT"), nullable=False)
    created_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False, default="tls")
    profile: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    targets: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    schedule_cron: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    scanner_version: Mapped[str] = mapped_column(String(40), nullable=False, default="antiq-scanner-0.9.0")
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        CheckConstraint("type IN ('discovery','tls','ssh')", name="ck_scan_type"),
        CheckConstraint("status IN ('queued','running','completed','failed','canceled','expired')", name="ck_scan_status"),
        Index("ix_scan_org_status", "organization_id", "status", "created_at"),
    )


class ScanResult(Base):
    __tablename__ = "scan_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_job_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_assets.id", ondelete="RESTRICT"), nullable=False, index=True)
    probe_profile: Mapped[str] = mapped_column(String(20), nullable=False)
    outcome: Mapped[str] = mapped_column(String(30), nullable=False)
    tls_version: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    cipher_suite: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    key_exchange_group: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    key_exchange_class: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    hybrid_status: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    supported_versions: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    supported_suites: Mapped[Optional[list]] = mapped_column(JSON, nullable=True)
    raw_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    library_version: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("probe_profile IN ('P1','P2','P3','SSH','DISCOVERY')", name="ck_res_profile"),
        CheckConstraint(
            "outcome IN ('success','handshake_failed','timeout','refused','parse_error','out_of_scope_skipped','no_result')",
            name="ck_res_outcome",
        ),
        CheckConstraint("key_exchange_class IN ('classical','hybrid','pqc','unknown')", name="ck_res_kex_cls"),
    )


class Certificate(Base):
    __tablename__ = "certificates"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    sha256_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    subject_dn: Mapped[str] = mapped_column(Text, nullable=False)
    issuer_dn: Mapped[str] = mapped_column(Text, nullable=False)
    san: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    pubkey_algorithm: Mapped[str] = mapped_column(String(40), nullable=False)
    pubkey_param: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    signature_algorithm_oid: Mapped[str] = mapped_column(String(80), nullable=False)
    signature_algorithm_name: Mapped[Optional[str]] = mapped_column(String(80), nullable=True)
    key_usage: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    eku: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    is_ca: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sct_present: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    pem: Mapped[str] = mapped_column(Text, nullable=False)
    parse_warnings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("organization_id", "sha256_fingerprint", name="uq_cert_org_fp"),
    )


class ScanResultCertificate(Base):
    __tablename__ = "scan_result_certificates"

    scan_result_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_results.id", ondelete="CASCADE"), primary_key=True)
    certificate_id: Mapped[str] = mapped_column(String(36), ForeignKey("certificates.id", ondelete="RESTRICT"), primary_key=True)
    chain_position: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)


class CryptoFinding(Base):
    __tablename__ = "crypto_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_assets.id", ondelete="RESTRICT"), nullable=False, index=True)
    scan_result_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True)
    certificate_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("certificates.id", ondelete="SET NULL"), nullable=True)
    layer: Mapped[str] = mapped_column(String(20), nullable=False)
    verdict_status: Mapped[str] = mapped_column(String(40), nullable=False, default="quantum-vulnerable-observed")
    rule_id: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_type: Mapped[str] = mapped_column(String(10), nullable=False, default="observed")
    evidence: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    confidence: Mapped[str] = mapped_column(String(10), nullable=False, default="high")
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    status_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    accepted_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        CheckConstraint("layer IN ('key_exchange','authentication','classical_weakness','configuration')", name="ck_find_layer"),
        CheckConstraint(
            "verdict_status IN ('quantum-vulnerable-observed','hybrid-key-exchange-observed','pqc-key-exchange-observed','partial','not-determined')",
            name="ck_find_verdict",
        ),
        CheckConstraint("evidence_type IN ('observed','inferred')", name="ck_find_ev_type"),
        CheckConstraint("confidence IN ('high','medium','low')", name="ck_find_conf"),
        CheckConstraint("status IN ('open','accepted_risk','false_positive','remediated','suppressed')", name="ck_find_status"),
        UniqueConstraint("organization_id", "asset_id", "rule_id", "fingerprint", name="uq_finding_dedup"),
        Index("ix_finding_org_status", "organization_id", "status"),
    )


class RiskModel(Base):
    __tablename__ = "risk_models"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(20), nullable=False)
    weights: Mapped[dict] = mapped_column(JSON, nullable=False)
    thresholds: Mapped[dict] = mapped_column(JSON, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("crypto_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0")
    score: Mapped[float] = mapped_column(Float, nullable=False)
    classification: Mapped[str] = mapped_column(String(15), nullable=False)
    factors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    assumptions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    limitations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_current: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="ck_risk_score"),
        CheckConstraint("classification IN ('critical','high','medium','low','informational')", name="ck_risk_class"),
    )


class Suppression(Base):
    __tablename__ = "suppressions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True)
    rule_id: Mapped[str] = mapped_column(String(60), nullable=False)
    asset_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("network_assets.id", ondelete="CASCADE"), nullable=True)
    tag: Mapped[Optional[str]] = mapped_column(String(60), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class PqcKey(Base):
    __tablename__ = "pqc_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(40), nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    provider_version: Mapped[str] = mapped_column(String(60), nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    private_key_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    dek_wrapped: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kek_id: Mapped[str] = mapped_column(String(60), nullable=False)
    purpose: Mapped[str] = mapped_column(String(20), nullable=False)
    is_lab_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("is_lab_only = 1", name="ck_pqc_lab_only"),
    )


class PqcLabRun(Base):
    __tablename__ = "pqc_lab_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    created_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    result: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class MigrationRecommendation(Base):
    __tablename__ = "migration_recommendations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(36), ForeignKey("crypto_findings.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id: Mapped[str] = mapped_column(String(36), ForeignKey("network_assets.id", ondelete="RESTRICT"), nullable=False, index=True)
    owner_user_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    owner_label: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    catalog_entry_id: Mapped[str] = mapped_column(String(60), nullable=False)
    catalog_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0.0")
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    candidate_replacement: Mapped[str] = mapped_column(String(120), nullable=False)
    standard_status: Mapped[str] = mapped_column(String(20), nullable=False, default="final")
    prerequisites: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    priority: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=3)
    wave: Mapped[Optional[int]] = mapped_column(SmallInteger, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="not_started")
    incompatibility_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    comments: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    due_date: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    __table_args__ = (
        CheckConstraint("standard_status IN ('final','draft','experimental')", name="ck_mig_std_status"),
        CheckConstraint("priority >= 1 AND priority <= 5", name="ck_mig_prio"),
        CheckConstraint("status IN ('not_started','planned','in_progress','validated','done','blocked')", name="ck_mig_status"),
    )


class BenchmarkResult(Base):
    __tablename__ = "benchmark_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    run_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    run_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    category: Mapped[str] = mapped_column(String(20), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(80), nullable=False)
    metric: Mapped[str] = mapped_column(String(60), nullable=False)
    unit: Mapped[str] = mapped_column(String(20), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    mean: Mapped[float] = mapped_column(Float, nullable=False)
    median: Mapped[float] = mapped_column(Float, nullable=False)
    p95: Mapped[float] = mapped_column(Float, nullable=False)
    p99: Mapped[float] = mapped_column(Float, nullable=False)
    stddev: Mapped[float] = mapped_column(Float, nullable=False)
    sizes_bytes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    environment: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("category IN ('primitive','tls_handshake','throughput')", name="ck_bench_cat"),
        CheckConstraint("sample_count >= 1", name="ck_bench_samples"),
        Index("ix_bench_org_run", "organization_id", "run_id"),
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    type: Mapped[str] = mapped_column(String(30), nullable=False)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    parameters: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="ready")
    storage_path: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    generated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        CheckConstraint("format IN ('pdf','csv')", name="ck_report_format"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    organization_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True, index=True)
    actor_user_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, index=True)
    occurred_at_iso: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    object_type: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)
    object_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(10), nullable=False, default="success")
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        CheckConstraint("outcome IN ('success','denied','error')", name="ck_audit_outcome"),
    )


class RateLimitEvent(Base):
    """Shared DB-backed rate-limit event log across workers/replicas (Gap 4, SEC-009)."""
    __tablename__ = "rate_limit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bucket_key: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, index=True)


class BenchmarkJob(Base):
    """Async job status tracker for non-blocking benchmark runs (Gap 3, API-100/101)."""
    __tablename__ = "benchmark_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True)
    run_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    suite: Mapped[str] = mapped_column(String(30), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    error_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class IdempotencyRecord(Base):
    """Idempotency-Key deduplication store for POST scan-jobs & reports (SRS Section 19.1)."""
    __tablename__ = "idempotency_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint: Mapped[str] = mapped_column(String(80), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False, default=202)
    response_body: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("organization_id", "endpoint", "idempotency_key", name="uq_idempotency_key"),
    )


class AlertAcknowledgement(Base):
    """Alert acknowledge/assign state for SOC Alerts Panel (FR-094)."""
    __tablename__ = "alert_acknowledgements"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    organization_id: Mapped[str] = mapped_column(String(36), ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    alert_key: Mapped[str] = mapped_column(String(160), nullable=False)
    acknowledged_by: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    acknowledged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    __table_args__ = (
        UniqueConstraint("organization_id", "alert_key", name="uq_alert_ack"),
    )



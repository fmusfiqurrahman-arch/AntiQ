"""Application configuration loaded from environment variables (SEC-016)."""
from __future__ import annotations

import base64
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    antiq_env: str = "development"
    antiq_app_name: str = "AntiQ"
    antiq_host: str = "0.0.0.0"
    antiq_port: int = 8000

    # Supports both SQLite (zero-setup local showcase) and PostgreSQL 16+ (Docker/Cloud)
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'antiq.db').as_posix()}"

    # Envelope encryption Key Encryption Key (32 bytes base64)
    antiq_kek_b64: str = ""
    antiq_kek_id: str = "local-kek-v1"

    # Optional persisted ES256 private key PEM for JWT signing
    antiq_jwt_private_key_pem: str = ""
    antiq_access_token_minutes: int = 15
    antiq_refresh_token_days: int = 7
    antiq_cookie_secure: bool = False

    antiq_cors_origins: str = "http://localhost:8000,http://127.0.0.1:8000,http://localhost:5173"

    # Scanner safety defaults (FR-033, NFR-020, SEC-012)
    antiq_scan_connect_timeout_s: float = 5.0
    antiq_scan_handshake_timeout_s: float = 10.0
    antiq_scan_max_concurrency: int = 5
    antiq_allow_private_scope_targets: bool = True

    # Storage for generated PDF/CSV reports
    antiq_reports_dir: str = str(PROJECT_ROOT / "reports_storage")
    # Explicit Demo Mode: disabled by default in production (Gap 1)
    antiq_demo_mode: Optional[bool] = None
    antiq_seed_demo_data: Optional[bool] = None
    redis_url: str = ""

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.antiq_cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.antiq_env.lower() == "production"

    @property
    def demo_mode_enabled(self) -> bool:
        if self.antiq_demo_mode is not None:
            return self.antiq_demo_mode
        return not self.is_production

    @property
    def seed_demo_enabled(self) -> bool:
        if self.antiq_seed_demo_data is not None:
            return self.antiq_seed_demo_data
        return self.demo_mode_enabled

    @property
    def kek_bytes(self) -> bytes:
        if self.antiq_kek_b64:
            raw = base64.b64decode(self.antiq_kek_b64)
            if len(raw) != 32:
                raise ValueError("ANTIQ_KEK_B64 must decode to exactly 32 bytes (AES-256)")
            return raw
        # Persist a local dev KEK outside git in data/.dev_kek so restarts can still decrypt lab keys
        dev_kek_path = PROJECT_ROOT / "data" / ".dev_kek"
        dev_kek_path.parent.mkdir(parents=True, exist_ok=True)
        if dev_kek_path.exists():
            raw = base64.b64decode(dev_kek_path.read_text(encoding="utf-8").strip())
            if len(raw) == 32:
                return raw
        raw = secrets.token_bytes(32)
        dev_kek_path.write_text(base64.b64encode(raw).decode("ascii"), encoding="utf-8")
        return raw


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    # Normalize Render/Heroku postgres:// URLs to SQLAlchemy postgresql+psycopg://
    if settings.database_url.startswith("postgres://"):
        settings.database_url = settings.database_url.replace("postgres://", "postgresql+psycopg://", 1)
    elif settings.database_url.startswith("postgresql://"):
        settings.database_url = settings.database_url.replace("postgresql://", "postgresql+psycopg://", 1)

    # Ensure local directories exist
    (PROJECT_ROOT / "data").mkdir(parents=True, exist_ok=True)
    Path(settings.antiq_reports_dir).mkdir(parents=True, exist_ok=True)
    return settings

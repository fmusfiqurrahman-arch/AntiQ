"""Pytest fixtures with isolated SQLite database for AntiQ release-gate tests."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

# Point tests to a dedicated temporary DB before importing app
TEST_DB = ROOT / "data" / "test_antiq.db"
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"
os.environ["ANTIQ_SEED_DEMO_DATA"] = "true"

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal, init_db
from app.core.rate_limit import rate_limiter
from app.main import app
from app.services.seed import seed_initial_data


@pytest.fixture(scope="session", autouse=True)
def _setup_test_db():
    init_db()
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    yield
    if TEST_DB.exists():
        try:
            TEST_DB.unlink()
        except OSError:
            pass


@pytest.fixture()
def client():
    rate_limiter.reset()
    with TestClient(app) as c:
        yield c


def auth_headers(client: TestClient, email: str, password: str) -> dict:
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

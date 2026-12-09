"""Security, Auth, JWT, RBAC, Private-Key Rejection & Tenant Isolation tests (SEC-001..026)."""
from __future__ import annotations

import base64
import json

import jwt
import pytest

from app.core.database import SessionLocal
from app.core.security import decode_jwt, hash_password
from app.models.tables import NetworkAsset, Organization, User
from tests.conftest import auth_headers


def test_health_endpoints_no_version_leak(client):
    r1 = client.get("/api/v1/health/live")
    assert r1.status_code == 200
    assert r1.json() == {"status": "ok"}
    r2 = client.get("/api/v1/health/ready")
    assert r2.status_code == 200
    assert r2.json() == {"status": "ready"}


def test_jwt_alg_none_rejected(client):
    # Craft an unsigned alg:none JWT and ensure decode_jwt & API both reject it (SEC-005)
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"sub": "fake", "org": "fake", "typ": "access"}).encode()).decode().rstrip("=")
    forged = f"{hdr}.{pld}."
    with pytest.raises(jwt.PyJWTError):
        decode_jwt(forged)
    r = client.get("/api/v1/organization", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_rbac_viewer_cannot_read_audit_or_create_scan(client):
    vh = auth_headers(client, "viewer@antiq.local", "AntiQ-Viewer-2026!")
    # Viewer can read dashboard & org
    assert client.get("/api/v1/dashboard/overview", headers=vh).status_code == 200
    # Viewer denied audit logs & scope creation (SEC-006)
    assert client.get("/api/v1/audit-logs", headers=vh).status_code == 403
    assert client.post("/api/v1/scope-authorizations", headers=vh, json={
        "name": "Unauthorized Scope",
        "allowed_cidrs": ["198.51.100.0/24"],
        "allowed_ports": [443],
        "attestation_text": "Should fail because viewer role cannot request scopes.",
    }).status_code == 403


def test_private_key_pem_upload_rejected_sec017(client):
    eh = auth_headers(client, "engineer@antiq.local", "AntiQ-Engineer-2026!")
    r = client.post("/api/v1/certificates/analyze", headers=eh, json={
        "pem": "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKY=\n-----END PRIVATE KEY-----"
    })
    assert r.status_code == 400
    assert "PRIVATE KEY" in r.json()["detail"].upper()


def test_cross_tenant_isolation_sec026(client):
    """SEC-026 release gate: Tenant B cannot read or modify Tenant A objects (returns 404)."""
    db = SessionLocal()
    try:
        org_b = Organization(name="Tenant B Isolated Corp", industry="Tech")
        db.add(org_b)
        db.flush()
        user_b = User(
            organization_id=org_b.id,
            email="admin@tenantb.local",
            display_name="Tenant B Admin",
            password_hash=hash_password("TenantB-Strong-2026!"),
            roles_json=["org_admin"],
        )
        db.add(user_b)
        db.commit()
    finally:
        db.close()

    ah = auth_headers(client, "admin@antiq.local", "AntiQ-Admin-2026!")
    bh = auth_headers(client, "admin@tenantb.local", "TenantB-Strong-2026!")

    assets_a = client.get("/api/v1/assets", headers=ah).json()["items"]
    assert len(assets_a) >= 1
    asset_a_id = assets_a[0]["id"]

    # Tenant B must receive 404 (no existence leak!) for Tenant A's asset
    r_get = client.get(f"/api/v1/assets/{asset_a_id}", headers=bh)
    assert r_get.status_code == 404
    r_patch = client.patch(f"/api/v1/assets/{asset_a_id}", headers=bh, json={"criticality": 1})
    assert r_patch.status_code == 404
    # Tenant B's own asset list must be empty
    assert client.get("/api/v1/assets", headers=bh).json()["total"] == 0

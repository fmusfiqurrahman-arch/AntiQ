# AntiQ — Intelligent Post-Quantum Cryptography Security Framework

**Protecting classical network infrastructure against future quantum threats (Harvest Now, Decrypt Later).**

Built faithfully to the **AntiQ Software Requirements Specification (v0.1)** covering Modules A through I, security controls `SEC-001`–`SEC-028`, RBAC, transparent 8-factor quantum risk scoring, live wire-level hybrid TLS probing, NIST FIPS 203/204 cryptography labs, performance benchmarking, and tamper-evident PDF/CSV reporting.

---

## Implemented Modules

| Module | Capability | Key Standards / Requirements |
|---|---|---|
| **A. Asset Discovery & Scope** | Scope Authorization lifecycle, CIDR/SSRF denylist, DNS-rebinding IP pinning, TCP connect discovery, CSV import, CBOM inventory | `FR-001`–`FR-009`, `SEC-010`, `SEC-011` |
| **B. Live TLS & PQC Scanner** | Raw wire **P1 (Classical)** & **P2 (Hybrid `X25519MLKEM768` `0x11EC`)** ClientHello probing, X.509 parser, classical weakness separation, public PEM analyzer (rejects `PRIVATE KEY`) | `FR-020`–`FR-033`, `API-062` |
| **C. Quantum Risk Engine** | Transparent **8-factor weighted scoring (0–100)**, `FR-043` web-cert Medium cap, hybrid reduction rule, **Quantum Readiness Score**, suppressions | `FR-040`–`FR-048`, Section 14.3 |
| **D. PQC Lab Engine** | `PqcProvider` implementing real **NIST FIPS 203 ML-KEM-512/768/1024**, **FIPS 204 ML-DSA-44/65/87**, **HKDF-SHA256/384**, **AES-256-GCM (96-bit unique nonces)**, startup KAT self-test, envelope-encrypted `lab-only` keys | `FR-050`–`FR-058`, `SEC-017` |
| **E. Hybrid Communication Lab** | **E1** Standards-aligned Hybrid TLS policy & downgrade-resistance test (fail-closed default); **E2** Custom `X25519 + ML-KEM-768 + HKDF` demo with mandatory disclaimer banner | `FR-060`–`FR-065` |
| **F. Migration Engine** | Versioned YAML catalog (`migration_catalog.yaml`), context-specific guidance (CDN, OpenSSL < 3.5, embedded), Kanban tracker, 3-Wave Roadmap generator | `FR-070`–`FR-075`, `NFR-009` |
| **G. Performance Benchmarks** | Live statistical host benchmarks (mean, median, p95, p99, stddev, byte sizes) for Primitives, TLS Handshake, and AES-256-GCM Throughput + CSV export | `FR-080`–`FR-087` |
| **H. Dark-Theme SOC Dashboard** | High-contrast WCAG 2.1 AA SPA, strict CSP (zero inline JS), in-memory JWT (never `localStorage`), `OBSERVED` vs `INFERRED` badges, SVG charts | `FR-090`–`FR-097`, Section 17.10 |
| **I. Reports & Audit Chain** | ReportLab PDF + formula-injection-safe CSV reports with SHA-256 digest & secret-redaction gate; append-only SHA-256 hash-chained `audit_logs` + integrity verifier | `FR-100`–`FR-104`, `SEC-025` |

---

## Quick Start (Local Windows Showcase — Zero Extra Setup)

```powershell
cd "F:\Fall 2026\AntiQ"
.\.venv\Scripts\python.exe run.py
```

Open **http://127.0.0.1:8000** in your browser.
- Interactive OpenAPI 3.1 Docs: **http://127.0.0.1:8000/api/v1/docs**

### Showcase Demo Accounts (Seeded Automatically)
| Role | Email | Password |
|---|---|---|
| `org_admin` | `admin@antiq.local` | `AntiQ-Admin-2026!` |
| `security_engineer` | `engineer@antiq.local` | `AntiQ-Engineer-2026!` |
| `auditor` | `auditor@antiq.local` | `AntiQ-Auditor-2026!` |
| `viewer` | `viewer@antiq.local` | `AntiQ-Viewer-2026!` |

---

## Run Automated Test Suite

```powershell
cd "F:\Fall 2026\AntiQ"
.\.venv\Scripts\python.exe -m pytest -v
```

---

## Deployment Options

### Option 1: Docker Compose + PostgreSQL 16 + Nginx TLS Reverse Proxy (On-Prem / VPS)
1. Copy `.env.example` to `.env` and generate a 32-byte KEK:
   ```bash
   python -c "import secrets, base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
   ```
2. Place TLS certificates (`fullchain.pem`, `privkey.pem`) in `deploy/certs/`.
3. Launch the hardened multi-network stack:
   ```bash
   docker compose up -d --build
   ```

### Option 2: Cloud Deployment on Render.com (One-Click Blueprint)
1. Push this repository to GitHub (`git add . && git commit -m "Initial AntiQ release" && git push`).
2. In Render Dashboard, select **New → Blueprint** and point to your repo (`render.yaml` is pre-configured with Dockerfile + managed PostgreSQL).
3. Set the `ANTIQ_KEK_B64` environment variable (32-byte base64 key) and deploy!

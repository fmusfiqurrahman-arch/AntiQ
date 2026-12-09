# AntiQ — 5-Minute Teacher Showcase Script

Use this step-by-step walkthrough during your morning presentation to demonstrate **every major SRS requirement live**.

---

### Step 0: Start AntiQ (30 seconds before demo)
```powershell
cd "F:\Fall 2026\AntiQ"
.\.venv\Scripts\python.exe run.py
```
Open **http://127.0.0.1:8000** in Chrome/Edge.

---

### Minute 1 — Security Architecture & Overview Dashboard
1. On the login screen, point out:
   - Passwords hashed with **Argon2id (64 MiB)** (`SEC-001`), JWT signed with **ES256** (`SEC-005`), tokens kept **in memory only (never `localStorage`)**, strict **CSP** with zero inline scripts.
2. Click **Org Admin** → **Sign In Securely**.
3. On **Overview & Readiness**, highlight:
   - **Quantum Readiness Score** gauge with explicit coverage % and SRS non-claim banner (*AntiQ never declares an asset "quantum-safe"*).
   - Strict separation between **Key Exchange (HNDL)**, **Authentication (Certs)**, and **Classical Weaknesses**.

### Minute 2 — Live Wire TLS & Hybrid PQC Scanner + SSRF Defense
1. Navigate to **Live TLS & PQC Scanner**.
2. Click **Preset: `cloudflare.com` (Hybrid PQC)** → **Launch Live P1 + P2 TLS Scan**.
   - Show the teacher the live ServerHello wire result: **`X25519MLKEM768` (`0x11EC`) — `Observed-Supported`**!
3. Click **Preset: `github.com` (Classical TLS 1.3)** → **Launch Live P1 + P2 TLS Scan**.
   - Show it genuinely observes classical `x25519` (`Observed-Not-Selected`) and automatically creates an HNDL finding + risk score!
4. Click **Test SSRF Block (`169.254.169.254`)** → **Launch Scan**.
   - Show the instant **HTTP 403 Forbidden** blocking cloud metadata SSRF (`SEC-011`) + creating a denied audit entry!

### Minute 3 — Transparent 8-Factor Risk Engine & CBOM
1. Navigate to **Findings & Risk Engine**.
2. Click **Risk Breakdown** on a High/Critical Key Exchange finding:
   - Show all **8 weighted factors** visually (`algorithm_vulnerability`, `confidentiality_lifetime`, `public_exposure`, etc.) + raw `OBSERVED` JSON evidence (`FR-041`).
3. Contrast with an RSA/ECC Web Certificate finding showing the **`FR-043` Medium Cap** (and compare against `signing.meridianbank.example` tagged `firmware-signing` which correctly elevates!).
4. In **Asset CBOM & Certs**, click **Test Private Key Block** in the PEM Analyzer to show `SEC-017` rejecting private keys with HTTP 400.

### Minute 4 — Real NIST FIPS 203/204 PQC & Hybrid Labs
1. Navigate to **FIPS 203/204 & Hybrid Lab**.
2. Click **Run FIPS 203/204 Self-Test** (`FR-058`) → passes live ML-KEM-768 (1184B pk / 1088B ct) & ML-DSA-65 round-trip + tamper rejection.
3. In **Module E2 (Custom Hybrid Demo)**, click **Execute Live Hybrid Key Exchange & AEAD**:
   - Point out the mandatory SRS banner (`FR-063`), `X25519 + ML-KEM-768 -> HKDF-SHA256 -> AES-256-GCM`, matching derived keys, and exact byte overhead!
4. In **Module E1 (Hybrid TLS Lab)**, check **Simulate Active MITM Downgrade** with `hybrid-required` → show **Fail-Closed (`handshake_failed_closed`)** (`FR-064/065`).

### Minute 5 — Migration Roadmap, Live Benchmarks, PDF Report & Tamper-Evident Audit Chain
1. In **PQC Migration & Roadmap**, click **Generate 3-Wave Roadmap** (`FR-074`) and show Kanban status tracking.
2. In **Performance Benchmarks**, run **TLS 1.3 Handshake Overhead** (or **Primitives**) live to show real timing & byte-size charts on your laptop (`FR-080..087`).
3. In **Reports & Audit Chain**:
   - Generate & download an **Executive PDF Report** (show SHA-256 hash + Assessment Limitations section).
   - Click **Verify SHA-256 Hash Chain** (`API-122`) → **`INTACT (NO TAMPERING DETECTED)`**!
4. Mention deployment readiness: **Docker Compose + PostgreSQL 16 + Nginx TLS 1.3 + `render.yaml`** cloud blueprint + passing `pytest` security test suite!

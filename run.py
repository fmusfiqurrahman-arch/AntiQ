"""Zero-setup local launcher for AntiQ showcase & development."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "backend"))

import uvicorn
from app.core.config import get_settings


def main() -> None:
    settings = get_settings()
    host = os.environ.get("ANTIQ_HOST", settings.antiq_host)
    port = int(os.environ.get("PORT", os.environ.get("ANTIQ_PORT", str(settings.antiq_port))))
    print("=" * 68)
    print("  AntiQ — Post-Quantum Cryptography Security Framework")
    print(f"  Dashboard URL : http://127.0.0.1:{port}")
    print(f"  OpenAPI Docs  : http://127.0.0.1:{port}/api/v1/docs")
    print("  Demo Accounts : admin@antiq.local / AntiQ-Admin-2026!")
    print("                  engineer@antiq.local / AntiQ-Engineer-2026!")
    print("                  auditor@antiq.local / AntiQ-Auditor-2026!")
    print("=" * 68)
    uvicorn.run("app.main:app", host=host, port=port, reload=False, log_level="info")


if __name__ == "__main__":
    main()

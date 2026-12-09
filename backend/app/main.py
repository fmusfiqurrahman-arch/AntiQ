"""AntiQ FastAPI Application Entrypoint (Section 17 & 19)."""
from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api import admin, assets, auth, benchmarks, dashboard, findings, migration, pqc, reports, scans, scopes
from app.core.config import PROJECT_ROOT, get_settings
from app.core.database import SessionLocal, init_db
from app.core.logging_utils import logger
from app.core.rate_limit import rate_limiter
from app.core.security import decode_jwt
from app.domain.pqc_lab import get_pqc_provider
from app.services.seed import seed_initial_data


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    init_db()
    if settings.seed_demo_enabled:
        db = SessionLocal()
        try:
            seed_initial_data(db)
            logger.info("Demo showcase data enabled and verified (ANTIQ_DEMO_MODE=true)")
        finally:
            db.close()
    else:
        logger.info("Production mode active: demo seeding disabled (ANTIQ_DEMO_MODE=false)")

    # FR-058: Startup PQC algorithm self-test (fail-closed on mismatch)
    kat = get_pqc_provider().self_test()
    if not kat.get("passed"):
        logger.error("PQC startup self-test FAILED: %s", kat)
        raise RuntimeError("PQC Lab startup KAT self-test failed (FR-058)")
    logger.info("PQC startup self-test passed in %s ms", kat.get("elapsed_ms"))
    yield


settings = get_settings()

app = FastAPI(
    title="AntiQ — Post-Quantum Cryptography Framework API",
    description=(
        "Authorized cryptographic discovery, live TLS/Hybrid PQC scanner, transparent 8-factor quantum risk engine, "
        "FIPS 203/204 PQC & Hybrid labs, migration roadmap tracker, benchmarking, and tamper-evident audit reporting."
    ),
    version=__version__,
    openapi_url="/api/v1/openapi.json",
    docs_url="/api/v1/docs",
    redoc_url="/api/v1/redoc",
    lifespan=lifespan,
)

# Strict CORS allow-list (SEC-008)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
)


# Security Headers, Production OpenAPI Auth Gate (FR-111), General Rate Limit (SEC-009) & Request-ID
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    req_id = str(uuid.uuid4())
    request.state.request_id = req_id
    path = request.url.path

    # FR-111: Require valid Bearer JWT for OpenAPI/docs in production
    if settings.is_production and path in ("/api/v1/openapi.json", "/api/v1/docs", "/api/v1/redoc"):
        auth_hdr = request.headers.get("authorization", "")
        token = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
        try:
            if not token:
                raise ValueError("missing token")
            decode_jwt(token, expected_type="access")
        except Exception:
            return JSONResponse(
                status_code=401,
                content={
                    "type": "https://antiq.local/errors/http-401",
                    "title": "Authentication required",
                    "status": 401,
                    "detail": "OpenAPI documentation requires authentication in production (FR-111).",
                    "request_id": req_id,
                },
            )

    # SEC-009: General API rate limit (120/min per client/user) excluding health & static assets
    if path.startswith("/api/v1/") and not path.startswith("/api/v1/health/") and path != "/api/v1/auth/login":
        client_ip = request.client.host if request.client else "127.0.0.1"
        ok_rl, retry_after = rate_limiter.check(f"api_general:{client_ip}", limit=120, window_seconds=60)
        if not ok_rl:
            return JSONResponse(
                status_code=429,
                content={
                    "type": "https://antiq.local/errors/http-429",
                    "title": "Rate limit exceeded",
                    "status": 429,
                    "detail": "General API rate limit (120/min) exceeded (SEC-009).",
                    "request_id": req_id,
                },
                headers={"Retry-After": str(retry_after), "X-Request-ID": req_id},
            )

    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    # Strict CSP (no inline scripts; allows Swagger UI on /api/v1/docs only)
    if not request.url.path.startswith("/api/v1/docs") and not request.url.path.startswith("/api/v1/redoc"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data:; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self';"
        )
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# RFC 9457 Problem-Details Error Handlers (Section 19.1, SEC-008: no stack traces)
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "type": f"https://antiq.local/errors/http-{exc.status_code}",
            "title": "Request failed",
            "status": exc.status_code,
            "detail": str(exc.detail),
            "request_id": req_id,
        },
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    errs = [
        {"field": ".".join(str(p) for p in e.get("loc", [])), "message": e.get("msg", "Invalid value")}
        for e in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "type": "https://antiq.local/errors/validation",
            "title": "Validation failed",
            "status": 422,
            "detail": "One or more fields failed validation.",
            "errors": errs,
            "request_id": req_id,
        },
    )


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    logger.exception(
        "Unhandled server exception on %s %s: %s",
        request.method,
        request.url.path,
        exc,
        extra={
            "request_id": req_id,
            "method": request.method,
            "path": request.url.path,
            "status_code": 500,
            "exception_type": type(exc).__name__,
        },
    )
    return JSONResponse(
        status_code=500,
        content={
            "type": "https://antiq.local/errors/internal",
            "title": "Internal server error",
            "status": 500,
            "detail": "An unexpected internal error occurred. Reference request_id for support.",
            "request_id": req_id,
        },
    )


# Register all API v1 routers
API_PREFIX = "/api/v1"
for r in (
    auth.router,
    admin.router,
    scopes.router,
    assets.router,
    scans.router,
    findings.router,
    pqc.router,
    migration.router,
    benchmarks.router,
    reports.router,
    dashboard.router,
):
    app.include_router(r, prefix=API_PREFIX)


# Serve Dark-Theme SOC Frontend SPA
FRONTEND_DIR = PROJECT_ROOT / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))

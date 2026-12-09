# AntiQ Production Container (SRS Section 17.13, SEC-013 non-root hardened runtime)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend \
    ANTIQ_HOST=0.0.0.0 \
    ANTIQ_PORT=8000

# Install system OpenSSL & Nmap for optional CLI probing (FR-003, FR-113, FR-114)
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    nmap \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root runtime user (SEC-013)
RUN groupadd -r antiq && useradd -r -g antiq -u 10001 -m antiq

WORKDIR /app

COPY requirements.txt requirements-prod.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements-prod.txt

COPY backend ./backend
COPY frontend ./frontend
COPY run.py ./run.py

RUN mkdir -p /app/data /app/reports_storage && \
    chown -R antiq:antiq /app

USER antiq

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/api/v1/health/live || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]

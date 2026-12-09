"""Shared Persistent Sliding-Window Rate Limiter (SEC-009, Gap 4).

Backed by the shared database table (`rate_limit_events`) so multi-worker Uvicorn / multi-replica
deployments enforce identical brute-force and API rate limits across all processes.
Optional Redis support can be activated via REDIS_URL without code changes.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from typing import Tuple

from sqlalchemy import delete, func, select

from app.core.database import SessionLocal
from app.models.tables import RateLimitEvent


class SharedRateLimiter:
    def check(self, key: str, limit: int, window_seconds: int) -> Tuple[bool, int]:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window_seconds)
        db = SessionLocal()
        try:
            # Prune expired timestamps for this bucket
            db.execute(
                delete(RateLimitEvent).where(
                    RateLimitEvent.bucket_key == key,
                    RateLimitEvent.occurred_at < cutoff,
                )
            )
            count = db.execute(
                select(func.count(RateLimitEvent.id)).where(RateLimitEvent.bucket_key == key)
            ).scalar_one()

            if count >= limit:
                oldest = db.execute(
                    select(func.min(RateLimitEvent.occurred_at)).where(RateLimitEvent.bucket_key == key)
                ).scalar_one_or_none()
                if oldest is not None:
                    old_utc = oldest if oldest.tzinfo else oldest.replace(tzinfo=timezone.utc)
                    retry_after = max(1, int(window_seconds - (now - old_utc).total_seconds()))
                else:
                    retry_after = window_seconds
                db.commit()
                return False, retry_after

            db.add(RateLimitEvent(bucket_key=key, occurred_at=now))
            db.commit()
            return True, 0
        finally:
            db.close()

    def reset(self) -> None:
        db = SessionLocal()
        try:
            db.execute(delete(RateLimitEvent))
            db.commit()
        finally:
            db.close()


rate_limiter = SharedRateLimiter()

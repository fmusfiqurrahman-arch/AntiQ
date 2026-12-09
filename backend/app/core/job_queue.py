"""Background job queue for non-blocking scans, benchmarks & reports (Gap 3, SRS Section 17.9).

Uses a bounded worker pool so HTTP 202 endpoints return immediately without blocking API workers,
with each job writing isolated status transitions (queued -> running -> completed/failed) to DB.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from app.core.logging_utils import logger


class BackgroundJobQueue:
    def __init__(self, max_workers: int = 4) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="antiq-worker")

    def submit(self, job_type: str, job_id: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        def _runner() -> None:
            try:
                fn(*args, **kwargs)
            except Exception as exc:
                logger.exception(
                    "Background job failed: %s",
                    exc,
                    extra={"job_type": job_type, "job_id": job_id, "exception_type": type(exc).__name__},
                )

        self._pool.submit(_runner)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False)


job_queue = BackgroundJobQueue(max_workers=4)

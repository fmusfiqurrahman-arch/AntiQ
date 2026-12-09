"""Performance Benchmarking endpoints — Async Non-Blocking Worker Execution (API-100..102, Gap 3)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import record_audit
from app.core.database import SessionLocal, get_db
from app.core.job_queue import job_queue
from app.core.logging_utils import logger
from app.core.rbac import CurrentUser, require_permission
from app.domain.benchmarks import run_benchmark_suite
from app.domain.report_generator import generate_csv_report
from app.models.tables import BenchmarkJob, BenchmarkResult

router = APIRouter(prefix="/benchmarks", tags=["Performance Benchmarks"])


class StartBenchmarkRequest(BaseModel):
    suite: str = Field(default="primitives", pattern="^(primitives|tls|throughput)$")
    algorithms: Optional[List[str]] = None
    iterations: int = Field(default=30, ge=5, le=200)
    warmup: int = Field(default=3, ge=1, le=20)


def _run_benchmark_background(
    *,
    run_id: str,
    organization_id: str,
    user_id: str,
    suite: str,
    algorithms: Optional[List[str]],
    iterations: int,
    warmup: int,
) -> None:
    db = SessionLocal()
    try:
        bj = db.get(BenchmarkJob, run_id)
        if not bj:
            return
        bj.status = "running"
        db.commit()

        out = run_benchmark_suite(
            suite=suite,
            algorithms=algorithms,
            iterations=iterations,
            warmup=warmup,
        )
        for rec in out["records"]:
            db.add(
                BenchmarkResult(
                    organization_id=organization_id,
                    run_id=run_id,
                    run_by=user_id,
                    category=rec["category"],
                    algorithm=rec["algorithm"],
                    metric=rec["metric"],
                    unit=rec["unit"],
                    sample_count=rec["sample_count"],
                    mean=rec["mean"],
                    median=rec["median"],
                    p95=rec["p95"],
                    p99=rec["p99"],
                    stddev=rec["stddev"],
                    sizes_bytes=rec.get("sizes_bytes") or {},
                    environment=out["environment"],
                )
            )
        bj.status = "completed"
        bj.finished_at = datetime.now(timezone.utc)
        db.commit()
    except Exception as exc:
        logger.exception("Benchmark %s failed: %s", run_id, exc, extra={"job_id": run_id, "job_type": "benchmark"})
        bj = db.get(BenchmarkJob, run_id)
        if bj:
            bj.status = "failed"
            bj.error_summary = str(exc)[:500]
            bj.finished_at = datetime.now(timezone.utc)
            db.commit()
    finally:
        db.close()


@router.post("", status_code=202)
def start_benchmark(
    body: StartBenchmarkRequest,
    user: CurrentUser = Depends(require_permission("benchmark:run")),
    db: Session = Depends(get_db),
):
    run_id = str(uuid.uuid4())
    bj = BenchmarkJob(
        id=run_id,
        organization_id=user.organization_id,
        run_by=user.id,
        suite=body.suite,
        status="queued",
    )
    db.add(bj)
    record_audit(
        db, action="benchmark.queued", organization_id=user.organization_id, actor_user_id=user.id,
        object_type="benchmark_run", object_id=run_id, source_ip=user.source_ip,
        details={"suite": body.suite, "iterations": body.iterations},
    )
    db.commit()

    job_queue.submit(
        "benchmark",
        run_id,
        _run_benchmark_background,
        run_id=run_id,
        organization_id=user.organization_id,
        user_id=user.id,
        suite=body.suite,
        algorithms=body.algorithms,
        iterations=body.iterations,
        warmup=body.warmup,
    )
    return {"run_id": run_id, "status": "queued", "suite": body.suite}


@router.get("")
def list_benchmarks(user: CurrentUser = Depends(require_permission("benchmark:read")), db: Session = Depends(get_db)):
    rows = db.execute(
        select(BenchmarkResult)
        .where(BenchmarkResult.organization_id == user.organization_id)
        .order_by(BenchmarkResult.created_at.desc())
    ).scalars().all()

    runs: dict[str, dict] = {}
    for r in rows:
        if r.run_id not in runs:
            runs[r.run_id] = {
                "run_id": r.run_id,
                "category": r.category,
                "status": "completed",
                "is_demo": bool((r.environment or {}).get("is_demo", False)),
                "created_at": r.created_at.isoformat(),
                "environment": r.environment,
                "records": [],
            }
        runs[r.run_id]["records"].append({
            "id": r.id,
            "category": r.category,
            "algorithm": r.algorithm,
            "metric": r.metric,
            "unit": r.unit,
            "sample_count": r.sample_count,
            "mean": r.mean,
            "median": r.median,
            "p95": r.p95,
            "p99": r.p99,
            "stddev": r.stddev,
            "sizes_bytes": r.sizes_bytes,
        })
    return {"items": list(runs.values()), "total": len(runs)}


@router.get("/{run_id}")
def get_benchmark_run(
    run_id: str,
    user: CurrentUser = Depends(require_permission("benchmark:read")),
    db: Session = Depends(get_db),
):
    """API-101: Poll async benchmark run status and results."""
    bj = db.execute(
        select(BenchmarkJob).where(BenchmarkJob.id == run_id, BenchmarkJob.organization_id == user.organization_id)
    ).scalar_one_or_none()
    rows = db.execute(
        select(BenchmarkResult).where(BenchmarkResult.run_id == run_id, BenchmarkResult.organization_id == user.organization_id)
    ).scalars().all()
    if not bj and not rows:
        raise HTTPException(status_code=404, detail="Benchmark run not found")
    return {
        "run_id": run_id,
        "status": bj.status if bj else "completed",
        "error_summary": bj.error_summary if bj else None,
        "environment": rows[0].environment if rows else {},
        "records": [
            {
                "id": r.id, "category": r.category, "algorithm": r.algorithm, "metric": r.metric,
                "unit": r.unit, "sample_count": r.sample_count, "mean": r.mean, "median": r.median,
                "p95": r.p95, "p99": r.p99, "stddev": r.stddev, "sizes_bytes": r.sizes_bytes,
            }
            for r in rows
        ],
    }


@router.get("/{run_id}/export")
def export_benchmark_csv(
    run_id: str,
    user: CurrentUser = Depends(require_permission("benchmark:read")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(BenchmarkResult).where(
            BenchmarkResult.organization_id == user.organization_id,
            BenchmarkResult.run_id == run_id,
        )
    ).scalars().all()
    if not rows:
        raise HTTPException(status_code=404, detail="Benchmark run not found")

    headers = ["run_id", "category", "algorithm", "metric", "unit", "samples", "mean", "median", "p95", "p99", "stddev", "sizes_bytes"]
    csv_rows = [
        [r.run_id, r.category, r.algorithm, r.metric, r.unit, r.sample_count, r.mean, r.median, r.p95, r.p99, r.stddev, r.sizes_bytes]
        for r in rows
    ]
    data, sha = generate_csv_report(headers, csv_rows)
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="antiq_benchmark_{run_id[:8]}.csv"',
            "X-Content-SHA256": sha,
        },
    )

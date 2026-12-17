"""Database-backed job queue shared by scheduler and worker processes."""

from __future__ import annotations

import json
import logging
import math
import socket
from datetime import datetime, timedelta, timezone
from threading import Event, Thread
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app import db
from app.models.background_job import BackgroundJob, JobStatus, ProcessHeartbeat

logger = logging.getLogger(__name__)

SUPPORTED_JOBS = {
    "ingestion",
    "enrichment",
    "ioc_enrichment",
    "scoring",
    "misp_sync",
    "opencti_sync",
    "flow_inference",
}
MAX_RETRY_DELAY_SECONDS = 15 * 60


class PermanentJobError(Exception):
    """A job input or type error that must not be retried."""


def enqueue_job(
    job_type: str,
    payload: dict[str, Any] | None = None,
    *,
    priority: int = 0,
    max_attempts: int = 5,
    available_at: datetime | None = None,
    idempotency_key: str | None = None,
) -> BackgroundJob:
    """Persist a job, returning the existing item for duplicate keys."""
    if job_type not in SUPPORTED_JOBS:
        raise ValueError(f"unsupported job type: {job_type}")
    if not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    if idempotency_key:
        existing = db.session.scalar(
            select(BackgroundJob).where(BackgroundJob.idempotency_key == idempotency_key)
        )
        if existing is not None:
            return existing

    serialized_payload = json.dumps(payload or {}, separators=(",", ":"), sort_keys=True)
    job = BackgroundJob(
        job_type=job_type,
        payload_json=serialized_payload,
        priority=priority,
        max_attempts=max_attempts,
        available_at=available_at or datetime.now(timezone.utc),
        idempotency_key=idempotency_key,
    )
    db.session.add(job)
    try:
        db.session.commit()
        return job
    except IntegrityError:
        db.session.rollback()
        if idempotency_key:
            existing = db.session.scalar(
                select(BackgroundJob).where(
                    BackgroundJob.idempotency_key == idempotency_key
                )
            )
            if existing is not None:
                return existing
        raise


def claim_next_job(worker_id: str) -> BackgroundJob | None:
    """Atomically claim the highest-priority available job."""
    now = datetime.now(timezone.utc)
    statement = select(BackgroundJob.id).where(
        BackgroundJob.status == JobStatus.PENDING,
        BackgroundJob.available_at <= now,
    ).order_by(
        BackgroundJob.priority.desc(),
        BackgroundJob.available_at.asc(),
        BackgroundJob.created_at.asc(),
    )
    if db.engine.dialect.name == "postgresql":
        statement = statement.with_for_update(skip_locked=True)
    candidate_id = db.session.scalar(statement)
    if candidate_id is None:
        return None

    result = db.session.execute(
        update(BackgroundJob)
        .where(
            BackgroundJob.id == candidate_id,
            BackgroundJob.status == JobStatus.PENDING,
        )
        .values(
            status=JobStatus.RUNNING,
            attempt_count=BackgroundJob.attempt_count + 1,
            locked_at=now,
            locked_by=worker_id,
            updated_at=now,
        )
    )
    if result.rowcount != 1:
        db.session.rollback()
        return None
    db.session.commit()
    return db.session.get(BackgroundJob, candidate_id)


def complete_job(job: BackgroundJob, result: Any) -> bool:
    """Complete a job only if this worker still owns its claim."""
    now = datetime.now(timezone.utc)
    if not job.locked_by:
        return False
    update_result = db.session.execute(
        update(BackgroundJob)
        .where(
            BackgroundJob.id == job.id,
            BackgroundJob.status == JobStatus.RUNNING,
            BackgroundJob.locked_by == job.locked_by,
        )
        .values(
            status=JobStatus.SUCCEEDED,
            result_json=json.dumps(result, default=str, separators=(",", ":")),
            completed_at=now,
            locked_at=None,
            locked_by=None,
            last_error_code=None,
            last_error_summary=None,
            updated_at=now,
            idempotency_key=(
                None if job.job_type == "ioc_enrichment" else job.idempotency_key
            ),
        )
    )
    if update_result.rowcount != 1:
        db.session.rollback()
        return False
    db.session.commit()
    return True


def fail_job(job: BackgroundJob, error: Exception) -> bool:
    """Retry or fail a job only while the caller still owns its claim."""
    now = datetime.now(timezone.utc)
    if not job.locked_by:
        return False
    if isinstance(error, PermanentJobError) or job.attempt_count >= job.max_attempts:
        values = {
            "status": JobStatus.FAILED,
            "completed_at": now,
        }
    else:
        delay = min(2 ** max(job.attempt_count - 1, 0), MAX_RETRY_DELAY_SECONDS)
        values = {
            "status": JobStatus.PENDING,
            "available_at": now + timedelta(seconds=delay),
            "completed_at": None,
        }
    values.update({
        "last_error_code": type(error).__name__[:64],
        "last_error_summary": "Job processing failed",
        "locked_at": None,
        "locked_by": None,
        "updated_at": now,
    })
    if job.job_type == "ioc_enrichment" and values["status"] == JobStatus.FAILED:
        values["idempotency_key"] = None
    update_result = db.session.execute(
        update(BackgroundJob)
        .where(
            BackgroundJob.id == job.id,
            BackgroundJob.status == JobStatus.RUNNING,
            BackgroundJob.locked_by == job.locked_by,
        )
        .values(**values)
    )
    if update_result.rowcount != 1:
        db.session.rollback()
        return False
    db.session.commit()
    return True


def _refresh_job_lock(
    app: Any,
    job_id: int,
    worker_id: str,
    stop: Event,
    interval_seconds: int,
) -> None:
    while not stop.wait(interval_seconds):
        with app.app_context():
            try:
                if not touch_job_lock(job_id, worker_id):
                    return
            except SQLAlchemyError:
                db.session.rollback()
                logger.exception("Could not refresh job lock for job %d", job_id)


def touch_job_lock(job_id: int, worker_id: str) -> bool:
    """Extend a running job claim while its worker is still the lock owner."""
    now = datetime.now(timezone.utc)
    updated = db.session.execute(
        update(BackgroundJob)
        .where(
            BackgroundJob.id == job_id,
            BackgroundJob.status == JobStatus.RUNNING,
            BackgroundJob.locked_by == worker_id,
        )
        .values(locked_at=now, updated_at=now)
    )
    if updated.rowcount != 1:
        db.session.rollback()
        return False
    db.session.commit()
    return True


def recover_stale_jobs(stale_after_seconds: int = 300) -> int:
    """Release jobs left running by a crashed worker."""
    if stale_after_seconds < 1:
        raise ValueError("stale_after_seconds must be positive")
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=stale_after_seconds)
    stale_jobs = db.session.scalars(
        select(BackgroundJob).where(
            BackgroundJob.status == JobStatus.RUNNING,
            BackgroundJob.locked_at.is_not(None),
            BackgroundJob.locked_at < cutoff,
        )
    ).all()
    for job in stale_jobs:
        job.locked_at = None
        job.locked_by = None
        job.last_error_code = "StaleJobLock"
        job.last_error_summary = "Recovered after worker heartbeat timeout"
        if job.attempt_count >= job.max_attempts:
            job.status = JobStatus.FAILED
            job.completed_at = datetime.now(timezone.utc)
        else:
            job.status = JobStatus.PENDING
            job.available_at = datetime.now(timezone.utc)
    db.session.commit()
    return len(stale_jobs)


def update_heartbeat(
    process_id: str,
    process_type: str,
    status: str,
    *,
    last_error_summary: str | None = None,
) -> None:
    now = datetime.now(timezone.utc)
    heartbeat = db.session.get(ProcessHeartbeat, process_id)
    if heartbeat is None:
        heartbeat = ProcessHeartbeat(
            process_id=process_id,
            process_type=process_type,
            status=status,
            started_at=now,
            last_seen_at=now,
        )
        db.session.add(heartbeat)
    else:
        if heartbeat.status != status and status == "running":
            heartbeat.started_at = now
        heartbeat.process_type = process_type
        heartbeat.status = status
        heartbeat.last_seen_at = now
    heartbeat.last_error_summary = last_error_summary
    db.session.commit()


def queue_health(stale_after_seconds: int = 60) -> dict[str, Any]:
    """Return bounded queue counts and process liveness for health endpoints."""
    counts = dict(db.session.execute(
        select(BackgroundJob.status, func.count(BackgroundJob.id)).group_by(
            BackgroundJob.status
        )
    ).all())
    now = datetime.now(timezone.utc)
    processes = []
    for heartbeat in ProcessHeartbeat.query.order_by(ProcessHeartbeat.process_type).all():
        last_seen = heartbeat.last_seen_at
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        age_seconds = max(0, math.floor((now - last_seen).total_seconds()))
        processes.append({
            "process_id": heartbeat.process_id,
            "process_type": heartbeat.process_type,
            "status": heartbeat.status,
            "last_seen_at": heartbeat.last_seen_at.isoformat(),
            "age_seconds": age_seconds,
            "healthy": heartbeat.status == "running" and age_seconds <= stale_after_seconds,
            "last_error": heartbeat.last_error_summary,
        })
    return {
        "jobs": {status: counts.get(status, 0) for status in (
            JobStatus.PENDING,
            JobStatus.RUNNING,
            JobStatus.SUCCEEDED,
            JobStatus.FAILED,
        )},
        "processes": processes,
    }


def _dispatch_job(app, job: BackgroundJob) -> Any:
    try:
        payload = json.loads(job.payload_json)
    except (TypeError, ValueError) as exc:
        raise PermanentJobError("job payload is invalid JSON") from exc
    if not isinstance(payload, dict):
        raise PermanentJobError("job payload must be an object")

    if job.job_type == "ingestion":
        from app.services.ingestion import run_ingestion
        return run_ingestion(app)
    if job.job_type == "enrichment":
        from app.services.enrichment_service import run_enrichment
        return run_enrichment(app)
    if job.job_type == "ioc_enrichment":
        ioc_id = payload.get("ioc_id")
        if isinstance(ioc_id, bool) or not isinstance(ioc_id, int) or ioc_id < 1:
            raise PermanentJobError("IOC enrichment job requires a positive integer ioc_id")
        from app.services.enrichment_service import run_enrichment
        return run_enrichment(app, ioc_id=ioc_id, force=True)
    if job.job_type == "scoring":
        from app.ml.ioc_scoring import score_pending_iocs
        from app.services.alerting import run_alerting
        return {
            "scoring": score_pending_iocs(app),
            "alerting": run_alerting(app),
        }
    if job.job_type in {"misp_sync", "opencti_sync"}:
        from app.services.integrations import pull_misp, pull_opencti
        if job.job_type == "misp_sync":
            return pull_misp(app.config)
        return pull_opencti(app.config)
    if job.job_type == "flow_inference":
        from app.services.inference import process_flow_inference
        return process_flow_inference(
            app,
            int(payload.get("flow_record_id", 0)),
            int(payload.get("inference_result_id", 0)),
        )
    raise PermanentJobError(f"unsupported job type: {job.job_type}")


def process_next_job(app, worker_id: str) -> bool:
    """Process one available item and leave failures available for retry."""
    with app.app_context():
        job = claim_next_job(worker_id)
        if job is None:
            return False
        lock_stop = Event()
        stale_after = max(3, int(app.config.get("JOB_STALE_SECONDS", 300)))
        lock_thread = Thread(
            target=_refresh_job_lock,
            args=(app, job.id, worker_id, lock_stop, max(1, stale_after // 3)),
            name=f"wolfeye-job-lock-{job.id}",
            daemon=True,
        )
        lock_thread.start()
        try:
            result = _dispatch_job(app, job)
        except Exception as exc:
            logger.exception("Background job %d (%s) failed", job.id, job.job_type)
            fail_job(job, exc)
        else:
            complete_job(job, result)
        finally:
            lock_stop.set()
            lock_thread.join(timeout=1)
        return True


def make_process_id(process_type: str) -> str:
    return f"{process_type}:{socket.gethostname()}:{uuid4().hex[:12]}"

"""Scheduler that enqueues durable work for the dedicated worker."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.services.jobs import enqueue_job, queue_health, update_heartbeat

logger = logging.getLogger(__name__)
_scheduler: BackgroundScheduler | None = None
_process_id: str | None = None
_scheduler_app = None


def _enqueue_scheduled(app, job_type: str, interval_minutes: int) -> None:
    with app.app_context():
        now = datetime.now(timezone.utc)
        bucket = int(now.timestamp() // (interval_minutes * 60))
        enqueue_job(
            job_type,
            idempotency_key=f"scheduled:{job_type}:{bucket}",
        )
        logger.info("Enqueued scheduled job type=%s bucket=%d", job_type, bucket)


def _heartbeat(app, process_id: str) -> None:
    with app.app_context():
        update_heartbeat(process_id, "scheduler", "running")


def get_job_status(stale_after_seconds: int = 60) -> dict:
    """Return durable queue and process health for the system endpoint."""
    return queue_health(stale_after_seconds)


def start_scheduler(app) -> BackgroundScheduler:
    """Start the single scheduler process; scheduled callbacks only enqueue work."""
    global _scheduler, _process_id, _scheduler_app
    if _scheduler is not None and _scheduler.running:
        logger.warning("Scheduler is already running, skipping start")
        return _scheduler

    interval_minutes = max(1, int(app.config.get("INGESTION_INTERVAL_MINUTES", 60)))
    _process_id = f"scheduler:{app.config.get('NODE_NAME', 'default-node')}"
    _scheduler_app = app
    _scheduler = BackgroundScheduler(daemon=True, timezone="UTC")

    schedule = (
        ("ingestion", interval_minutes),
        ("misp_sync", max(interval_minutes, 60)),
        ("opencti_sync", max(interval_minutes, 60)),
        ("enrichment", interval_minutes + 5),
        ("scoring", interval_minutes + 10),
    )
    for job_type, minutes in schedule:
        _scheduler.add_job(
            _enqueue_scheduled,
            args=[app, job_type, minutes],
            trigger=IntervalTrigger(minutes=minutes),
            id=job_type,
            replace_existing=True,
            coalesce=True,
            max_instances=1,
            misfire_grace_time=300,
        )

    _scheduler.add_job(
        _heartbeat,
        args=[app, _process_id],
        trigger=IntervalTrigger(seconds=10),
        id="scheduler-heartbeat",
        replace_existing=True,
        max_instances=1,
    )
    _scheduler.start()
    with app.app_context():
        update_heartbeat(_process_id, "scheduler", "running")
    logger.info("Scheduler started with %d job schedules", len(schedule))
    return _scheduler


def stop_scheduler() -> None:
    """Stop the scheduler and publish its final heartbeat."""
    global _scheduler, _process_id, _scheduler_app
    if _scheduler is not None and _scheduler.running:
        _scheduler.shutdown(wait=True)
    if _process_id is not None and _scheduler_app is not None:
        with _scheduler_app.app_context():
            update_heartbeat(_process_id, "scheduler", "stopped")
    _scheduler = None
    _process_id = None
    _scheduler_app = None

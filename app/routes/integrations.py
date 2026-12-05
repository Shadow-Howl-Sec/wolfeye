"""MISP and OpenCTI synchronization endpoints."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, request

from app import db
from app.models.background_job import BackgroundJob
from app.models.runtime import IntegrationSync
from app.routes.auth import admin_required, analyst_required
from app.models.ioc import IOC
from app.services.integrations import publish_misp
from app.services.jobs import enqueue_job

integrations_bp = Blueprint("integrations", __name__, url_prefix="/api/integrations")


def _queue_sync(job_type: str, provider: str):
    minute_key = datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    job = enqueue_job(
        job_type,
        idempotency_key=f"{job_type}:{minute_key}",
    )
    return jsonify({
        "message": f"{provider} synchronization queued",
        "job": {
            "id": job.id,
            "type": job.job_type,
            "status": job.status,
            "created_at": job.created_at.isoformat(),
        },
    }), 202


@integrations_bp.post("/misp/pull")
@admin_required
def misp_pull():
    return _queue_sync("misp_sync", "MISP")


@integrations_bp.post("/misp/publish/<int:ioc_id>")
@admin_required
def misp_publish(ioc_id: int):
    ioc = IOC.query.get_or_404(ioc_id)
    try:
        event_id = publish_misp(ioc, current_app.config)
        return jsonify({"published": True, "event_id": event_id}), 201
    except Exception as exc:
        current_app.logger.error("MISP publish failed for IOC %d: %s", ioc_id, exc)
        return jsonify({"error": "MISP publish failed", "detail": str(exc)}), 502


@integrations_bp.post("/opencti/pull")
@admin_required
def opencti_pull():
    return _queue_sync("opencti_sync", "OpenCTI")


@integrations_bp.get("/sync-history")
@analyst_required
def sync_history():
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    rows = (
        IntegrationSync.query
        .order_by(IntegrationSync.started_at.desc())
        .limit(limit)
        .all()
    )
    return jsonify({
        "data": [
            {
                "id": row.id,
                "provider": row.provider,
                "sync_type": row.sync_type,
                "status": row.status,
                "started_at": row.started_at.isoformat(),
                "completed_at": row.completed_at.isoformat() if row.completed_at else None,
                "records_processed": row.records_processed,
                "records_created": row.records_created,
                "records_updated": row.records_updated,
                "error_summary": row.error_summary,
            }
            for row in rows
        ]
    }), 200


@integrations_bp.get("/jobs/<int:job_id>")
@admin_required
def sync_job_status(job_id: int):
    job = db.session.get(BackgroundJob, job_id)
    if job is None or job.job_type not in {"misp_sync", "opencti_sync"}:
        return jsonify({"error": "synchronization job not found"}), 404
    try:
        result = json.loads(job.result_json) if job.result_json else None
    except ValueError:
        result = None
    return jsonify({
        "id": job.id,
        "status": job.status,
        "attempt_count": job.attempt_count,
        "created_at": job.created_at.isoformat(),
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "result": result,
        "error": job.last_error_summary,
    }), 200

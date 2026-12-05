"""
app/routes/system.py
---------------------
System health and operational endpoints.

GET /api/system/health    — scheduler job status, db connection check
GET /api/system/ping      — liveness probe (used by UptimeRobot)
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy.exc import SQLAlchemyError

from app import db
from app.models.runtime import AuditEvent, InferenceResult, ModelRegistry
from app.routes.auth import analyst_required

logger = logging.getLogger(__name__)

system_bp = Blueprint("system", __name__, url_prefix="/api/system")


@system_bp.route("/ping", methods=["GET"])
def ping():
    """
    Liveness probe — always returns 200 OK.
    UptimeRobot hits this every 5 minutes to prevent Render free-tier sleep.
    """
    return jsonify({"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()}), 200


@system_bp.route("/health", methods=["GET"])
@analyst_required
def health():
    """
    Detailed health check — reports:
        * Database connectivity
        * Scheduler job statuses (last run, last result, last error)
        * IOC / Alert counts
    """
    from app.services.scheduler import get_job_status
    from app.models.ioc import IOC
    from app.models.alert import Alert

    # DB check
    db_ok = False
    db_error = None
    try:
        db.session.execute(db.text("SELECT 1"))
        db_ok = True
    except SQLAlchemyError:
        db.session.rollback()
        db_error = "Database query failed"
        logger.exception("Database health check failed")

    # Counts and durable background service status.
    background = {"jobs": {}, "processes": []}
    ioc_count = alert_count = open_alerts = None
    active_model = None
    inference_counts = {}
    try:
        if db_ok:
            ioc_count = IOC.query.count()
            alert_count = Alert.query.count()
            open_alerts = Alert.query.filter_by(status="open").count()
            background = get_job_status(
                current_app.config.get("WORKER_HEARTBEAT_STALE_SECONDS", 60)
            )
            active_model = ModelRegistry.query.filter_by(status="active").order_by(
                ModelRegistry.activated_at.desc()
            ).first()
            inference_counts = {
                status: count
                for status, count in db.session.execute(
                    db.select(
                        InferenceResult.inference_status,
                        db.func.count(InferenceResult.id),
                    ).group_by(InferenceResult.inference_status)
                ).tuples()
            }
    except SQLAlchemyError:
        db.session.rollback()
        logger.exception("Operational health query failed")

    required_processes = {"worker", "scheduler"}
    healthy_process_types = {
        process["process_type"]
        for process in background["processes"]
        if process["healthy"]
    }
    background_ok = (
        not current_app.config.get("REQUIRE_BACKGROUND_SERVICES", False)
        or required_processes.issubset(healthy_process_types)
    )
    healthy = db_ok and background_ok
    return jsonify({
        "status": "healthy" if healthy else "degraded",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {
            "connected": db_ok,
            "error": db_error,
        },
        "counts": {
            "iocs": ioc_count,
            "alerts": alert_count,
            "open_alerts": open_alerts,
        },
        "background": background,
        "scheduler": [
            process for process in background["processes"]
            if process["process_type"] == "scheduler"
        ],
        "data_plane": {
            "node_name": current_app.config.get("NODE_NAME", "default-node"),
            "mode": current_app.config.get("NODE_MODE", "gateway"),
            "inline_enabled": bool(current_app.config.get("INLINE_ENABLED", False)),
            "blocking_enabled": bool(current_app.config.get("BLOCKING_ENABLED", True)),
            "dry_run": bool(current_app.config.get("DRY_RUN", False)),
            "capture_enabled": bool(current_app.config.get("CAPTURE_ENABLED", False)),
            "capture_interface": current_app.config.get("CAPTURE_INTERFACE", ""),
            "flow_model_mode": current_app.config.get("FLOW_MODEL_MODE", "shadow"),
            "feature_parity_validated": bool(
                current_app.config.get("FLOW_FEATURES_PARITY_VALIDATED", False)
            ),
            "model": (
                {
                    "version": active_model.model_version,
                    "artifact_checksum": active_model.artifact_checksum,
                    "feature_schema_version": active_model.feature_schema_version,
                    "preprocessing_version": active_model.preprocessing_version,
                    "status": active_model.status,
                }
                if active_model else {"status": "unavailable"}
            ),
            "inference_counts": inference_counts,
        },
    }), 200 if healthy else 503


@system_bp.route("/audit", methods=["GET"])
@analyst_required
def audit_history():
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    query = AuditEvent.query
    resource_type = request.args.get("resource_type")
    if resource_type:
        query = query.filter(AuditEvent.resource_type == resource_type)
    action = request.args.get("action")
    if action:
        query = query.filter(AuditEvent.action == action)
    events = query.order_by(AuditEvent.created_at.desc()).limit(limit).all()
    return jsonify({
        "data": [
            {
                "id": event.id,
                "actor_user_id": event.actor_user_id,
                "actor_type": event.actor_type,
                "action": event.action,
                "resource_type": event.resource_type,
                "resource_id": event.resource_id,
                "source_ip": event.source_ip,
                "before": json.loads(event.before_json) if event.before_json else None,
                "after": json.loads(event.after_json) if event.after_json else None,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ]
    }), 200

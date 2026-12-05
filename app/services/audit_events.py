"""Helpers for append-only security audit events."""

from __future__ import annotations

import json
from typing import Any

from flask import has_request_context, request, session

from app import db
from app.models.runtime import AuditEvent


def add_audit_event(
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    *,
    before: Any = None,
    after: Any = None,
    actor_type: str | None = None,
) -> AuditEvent:
    """Stage an audit event in the caller's transaction."""
    actor_user_id = session.get("user_id") if has_request_context() else None
    actor = actor_type or ("user" if actor_user_id else "system")
    event = AuditEvent(
        actor_user_id=actor_user_id,
        actor_type=actor,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        source_ip=request.remote_addr if has_request_context() else None,
        before_json=json.dumps(before, sort_keys=True, default=str) if before is not None else None,
        after_json=json.dumps(after, sort_keys=True, default=str) if after is not None else None,
    )
    db.session.add(event)
    return event

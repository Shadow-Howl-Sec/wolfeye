"""Versioned snapshots for deterministic enforcement policy."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from flask import current_app
from sqlalchemy import select

from app import db
from app.models.allow_entry import AllowEntry
from app.models.alert import Alert, AlertStatus
from app.models.audit_log import AuditAction, AuditLog
from app.models.block_entry import BlockEntry
from app.models.config_setting import ConfigSetting
from app.models.node import Node
from app.models.review_item import ReviewItem
from app.models.runtime import NodePolicyStatus, PolicyVersion
from app.services.audit_events import add_audit_event


def _emergency_disabled() -> bool:
    setting = db.session.scalar(
        select(ConfigSetting).where(ConfigSetting.key == "emergency_disable")
    )
    return bool(setting and setting.value.lower() == "true")


def build_policy_payload(version: int) -> dict:
    now = datetime.now(timezone.utc)
    blocks = BlockEntry.query.filter(
        BlockEntry.active.is_(True),
        (BlockEntry.expires_at.is_(None)) | (BlockEntry.expires_at > now),
    ).order_by(BlockEntry.id).all()
    allows = AllowEntry.query.filter(
        (AllowEntry.expires_at.is_(None)) | (AllowEntry.expires_at > now),
    ).order_by(AllowEntry.id).all()
    return {
        "version": version,
        "blocking_enabled": bool(current_app.config.get("BLOCKING_ENABLED", True))
        and not _emergency_disabled(),
        "allowlist": [entry.to_dict() for entry in allows],
        "blocklist": [entry.to_dict() for entry in blocks],
    }


def create_policy_snapshot(
    created_by: str,
    *,
    rollback_of: int | None = None,
    payload: dict | None = None,
) -> PolicyVersion:
    """Create the next immutable policy snapshot and mark nodes out of sync."""
    latest = db.session.scalar(
        select(PolicyVersion)
        .order_by(PolicyVersion.version_number.desc())
        .with_for_update()
        .limit(1)
    )
    version = (latest.version_number if latest else 0) + 1
    snapshot = payload if payload is not None else build_policy_payload(version)
    snapshot["version"] = version
    serialized = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    checksum = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    if latest is not None:
        latest.status = "superseded"
    policy = PolicyVersion(
        version_number=version,
        policy_json=serialized,
        checksum=checksum,
        created_by=created_by,
        status="active",
        rollback_of=rollback_of,
    )
    db.session.add(policy)
    db.session.flush()

    for node in db.session.scalars(select(Node).where(Node.active.is_(True))).all():
        status = db.session.scalar(
            select(NodePolicyStatus).where(NodePolicyStatus.node_id == node.id)
        )
        if status is None:
            status = NodePolicyStatus(node_id=node.id)
            db.session.add(status)
        status.desired_version = version
        status.sync_status = "pending"
        status.last_error = None
    return policy


def apply_review_block(
    item: ReviewItem,
    *,
    kind: str,
    reason: str,
    expires_at: datetime | None,
    actor: str,
) -> tuple[BlockEntry, PolicyVersion]:
    """Apply a review block and persist its policy and audit records atomically."""
    entry = BlockEntry(
        kind=kind,
        value=item.subject,
        reason=reason,
        source="expert",
        created_by=actor,
        expires_at=expires_at,
        active=True,
        related_alert_id=item.alert_id,
    )
    db.session.add(entry)
    item.status = "blocked"
    item.decided_by = actor
    item.decided_at = datetime.now(timezone.utc)
    item.decision_note = reason
    Alert.query.filter_by(id=item.alert_id).update(
        {"status": AlertStatus.INVESTIGATING}
    )
    db.session.add(
        AuditLog(
            ioc_id=item.alert.ioc_id,
            action=AuditAction.BLOCK_CREATED,
            performed_by=actor,
            actor_type="user",
            detail=f"Review item {item.id} blocked: {reason}",
        )
    )
    db.session.flush()
    policy = create_policy_snapshot(actor)
    add_audit_event(
        "review.blocked",
        "review_item",
        item.id,
        after={"status": item.status, "policy_version": policy.version_number},
    )
    db.session.commit()
    return entry, policy


def latest_policy() -> PolicyVersion | None:
    return db.session.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.status == "active")
        .order_by(PolicyVersion.version_number.desc())
        .limit(1)
    )


def make_policy_payload(
    allowlist: list[dict],
    blocklist: list[dict],
    *,
    blocking_enabled: bool,
    version: int,
) -> dict:
    """Build a rollback payload using only the schema exposed to data-plane nodes."""
    return {
        "version": version,
        "blocking_enabled": blocking_enabled,
        "allowlist": allowlist,
        "blocklist": blocklist,
    }

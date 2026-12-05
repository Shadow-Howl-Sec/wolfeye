"""Versioned enforcement policy and registered-node synchronization APIs."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from flask import Blueprint, current_app, g, jsonify, request, session
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app import csrf, db
from app.models.allow_entry import AllowEntry
from app.models.block_entry import BlockEntry
from app.models.config_setting import ConfigSetting
from app.models.node import Node
from app.models.runtime import NodePolicyStatus, PolicyVersion
from app.routes.auth import (
    admin_required,
    analyst_required,
    node_or_login_required,
    registered_node_required,
)
from app.services.audit_events import add_audit_event
from app.services.policy import create_policy_snapshot, latest_policy

logger = logging.getLogger(__name__)
enforcement_bp = Blueprint("enforcement", __name__, url_prefix="/api/enforcement")
ENTRY_KINDS = {"ip", "cidr", "domain", "url_prefix"}
MAX_TTL_SECONDS = 365 * 24 * 60 * 60


def _validate_entry(kind: object, value: object) -> tuple[str, str] | None:
    if not isinstance(kind, str) or not isinstance(value, str):
        return None
    kind, value = kind.strip().lower(), value.strip()
    if kind not in ENTRY_KINDS or not value or len(value) > 512:
        return None
    try:
        if kind == "ip":
            value = str(ipaddress.ip_address(value))
        elif kind == "cidr":
            value = str(ipaddress.ip_network(value, strict=False))
        elif kind == "domain":
            value = value.rstrip(".").encode("idna").decode("ascii").lower()
            if not value or len(value) > 253 or any(not part or len(part) > 63 for part in value.split(".")):
                return None
            if any(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in value.split(".")
            ):
                return None
        else:
            parsed = urlsplit(value)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
                return None
            value = value.rstrip("/")
    except (ValueError, UnicodeError):
        return None
    return kind, value


def _policy_or_create() -> PolicyVersion:
    policy = latest_policy()
    if policy is None:
        policy = create_policy_snapshot("system")
        db.session.commit()
    return policy


def _policy_response(policy: PolicyVersion) -> dict:
    snapshot = json.loads(policy.policy_json)
    return {**snapshot, "checksum": policy.checksum, "created_at": policy.created_at.isoformat()}


def _stage_policy_change(
    action: str,
    resource_type: str,
    resource_id: int | str,
    *,
    before: dict | None = None,
    after: dict | None = None,
    rollback_of: int | None = None,
) -> PolicyVersion:
    policy = create_policy_snapshot(
        session.get("username", "system"),
        rollback_of=rollback_of,
    )
    add_audit_event(
        action,
        resource_type,
        resource_id,
        before=before,
        after=after,
    )
    db.session.commit()
    return policy


def _parse_ttl(data: dict) -> tuple[datetime | None, str | None]:
    if "ttl" not in data or data["ttl"] is None:
        return None, None
    raw_ttl = data["ttl"]
    if isinstance(raw_ttl, bool) or not (
        isinstance(raw_ttl, int)
        or (isinstance(raw_ttl, str) and raw_ttl.isdigit())
    ):
        return None, "ttl must be an integer number of seconds"
    try:
        seconds = int(raw_ttl)
    except (TypeError, ValueError):
        return None, "ttl must be an integer number of seconds"
    if not 1 <= seconds <= MAX_TTL_SECONDS:
        return None, "ttl must be between 1 second and 365 days"
    return datetime.now(timezone.utc) + timedelta(seconds=seconds), None


@enforcement_bp.route("/lists", methods=["GET"])
@node_or_login_required
def list_entries():
    """Return the active policy snapshot for a user or authenticated node."""
    policy = _policy_or_create()
    node = g.get("wolfeye_node")
    if node is not None:
        node.last_seen = datetime.now(timezone.utc)
        status = db.session.scalar(
            select(NodePolicyStatus).where(NodePolicyStatus.node_id == node.id)
        )
        if status is None:
            status = NodePolicyStatus(node_id=node.id)
            db.session.add(status)
        status.desired_version = policy.version_number
        status.last_sync_at = node.last_seen
        if status.applied_version != policy.version_number:
            status.sync_status = "pending"
        db.session.commit()
    return jsonify(_policy_response(policy)), 200


@enforcement_bp.route("/policy", methods=["GET"])
@node_or_login_required
def get_policy():
    return jsonify(_policy_response(_policy_or_create())), 200


@enforcement_bp.route("/policy/ack", methods=["POST"])
@csrf.exempt
@registered_node_required
def acknowledge_policy():
    """Accept an acknowledgement only for the current version and checksum."""
    node = g.wolfeye_node
    data = request.get_json(silent=True) or {}
    try:
        version = int(data.get("version"))
    except (TypeError, ValueError):
        return jsonify({"error": "version must be an integer"}), 400
    policy = latest_policy()
    status = db.session.scalar(
        select(NodePolicyStatus).where(NodePolicyStatus.node_id == node.id)
    )
    if status is None:
        status = NodePolicyStatus(node_id=node.id)
        db.session.add(status)
    now = datetime.now(timezone.utc)
    node.last_seen = now
    status.last_sync_at = now
    if (
        policy is None
        or isinstance(data.get("version"), bool)
        or version != policy.version_number
        or data.get("checksum") != policy.checksum
    ):
        status.sync_status = "failed"
        status.last_error = "Acknowledgement did not match the active policy snapshot"
        db.session.commit()
        return jsonify({"error": status.last_error}), 409
    status.desired_version = version
    status.applied_version = version
    status.last_ack_at = now
    status.sync_status = "applied"
    status.last_error = None
    add_audit_event(
        "node.policy_acknowledged",
        "node",
        node.id,
        after={"version": version, "checksum": policy.checksum},
        actor_type="node",
    )
    db.session.commit()
    return jsonify({"acknowledged": True, "version": version}), 200


@enforcement_bp.route("/policy/failure", methods=["POST"])
@csrf.exempt
@registered_node_required
def report_policy_failure():
    node = g.wolfeye_node
    data = request.get_json(silent=True) or {}
    error = data.get("error")
    if not isinstance(error, str) or not error.strip():
        return jsonify({"error": "error summary is required"}), 400
    status = db.session.scalar(
        select(NodePolicyStatus).where(NodePolicyStatus.node_id == node.id)
    )
    if status is None:
        status = NodePolicyStatus(node_id=node.id)
        db.session.add(status)
    now = datetime.now(timezone.utc)
    node.last_seen = now
    status.last_sync_at = now
    status.sync_status = "failed"
    status.last_error = error.strip()[:512]
    add_audit_event(
        "node.policy_sync_failed",
        "node",
        node.id,
        after={"error_type": "sync_failure"},
        actor_type="node",
    )
    db.session.commit()
    return jsonify({"recorded": True}), 200


@enforcement_bp.route("/nodes", methods=["GET"])
@analyst_required
def list_nodes():
    nodes = Node.query.order_by(Node.name).all()
    return jsonify({
        "data": [
            {
                **node.to_dict(),
                "policy_status": (
                    {
                        "desired_version": node.policy_status.desired_version,
                        "applied_version": node.policy_status.applied_version,
                        "sync_status": node.policy_status.sync_status,
                        "last_sync_at": (
                            node.policy_status.last_sync_at.isoformat()
                            if node.policy_status.last_sync_at else None
                        ),
                        "last_ack_at": (
                            node.policy_status.last_ack_at.isoformat()
                            if node.policy_status.last_ack_at else None
                        ),
                        "last_error": node.policy_status.last_error,
                    }
                    if node.policy_status else None
                ),
            }
            for node in nodes
        ]
    }), 200


@enforcement_bp.route("/nodes", methods=["POST"])
@admin_required
def register_node():
    data = request.get_json(silent=True) or {}
    name = data.get("name")
    mode = data.get("mode", "gateway")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 128:
        return jsonify({"error": "name must be a non-empty string of at most 128 characters"}), 400
    name = name.strip()
    if mode not in {"gateway", "middleware", "host"}:
        return jsonify({"error": "unsupported node mode"}), 400
    if Node.query.filter_by(name=name).first() is not None:
        return jsonify({"error": "node name already exists"}), 409

    policy = _policy_or_create()
    token = secrets.token_urlsafe(32)
    node = Node(name=name, mode=mode, token_hash=generate_password_hash(token))
    db.session.add(node)
    try:
        db.session.flush()
        status = db.session.scalar(
            select(NodePolicyStatus).where(NodePolicyStatus.node_id == node.id)
        )
        if status is None:
            status = NodePolicyStatus(node_id=node.id)
            db.session.add(status)
        status.desired_version = policy.version_number
        status.sync_status = "pending"
        add_audit_event(
            "node.registered",
            "node",
            node.id,
            after={"name": name, "mode": mode},
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return jsonify({"error": "node name already exists"}), 409
    return jsonify({
        "node": node.to_dict(),
        "token": token,
        "token_notice": "Store this token securely; it will not be shown again.",
        "policy_version": policy.version_number,
    }), 201


@enforcement_bp.route("/nodes/<int:node_id>/rotate-token", methods=["POST"])
@admin_required
def rotate_node_token(node_id: int):
    node = Node.query.get_or_404(node_id)
    token = secrets.token_urlsafe(32)
    node.token_hash = generate_password_hash(token)
    add_audit_event(
        "node.token_rotated",
        "node",
        node.id,
        after={"name": node.name},
    )
    db.session.commit()
    return jsonify({
        "node": node.to_dict(),
        "token": token,
        "token_notice": "Store this token securely; it will not be shown again.",
    }), 200


@enforcement_bp.route("/nodes/<int:node_id>", methods=["DELETE"])
@admin_required
def disable_node(node_id: int):
    node = Node.query.get_or_404(node_id)
    node.active = False
    if node.policy_status is not None:
        node.policy_status.sync_status = "disabled"
    add_audit_event("node.disabled", "node", node.id, after={"name": node.name})
    db.session.commit()
    return jsonify({"message": "Node disabled", "node": node.to_dict()}), 200


@enforcement_bp.route("/blocks", methods=["POST"])
@analyst_required
def create_block():
    data = request.get_json(silent=True) or {}
    normalized = _validate_entry(data.get("kind", "ip"), data.get("value"))
    if normalized is None:
        return jsonify({"error": "kind or value is invalid"}), 400
    expires_at, error = _parse_ttl(data)
    if error:
        return jsonify({"error": error}), 400
    kind, value = normalized
    entry = BlockEntry(
        kind=kind,
        value=value,
        reason=str(data.get("reason") or "manual block").strip()[:255],
        source="expert",
        created_by=session.get("username", "analyst"),
        expires_at=expires_at,
        active=True,
    )
    db.session.add(entry)
    db.session.flush()
    policy = _stage_policy_change(
        "policy.block_created",
        "block_entry",
        entry.id,
        after=entry.to_dict(),
    )
    logger.info("Created block entry %s for %s by %s", kind, value, entry.created_by)
    return jsonify({
        "message": "Block entry created",
        "entry": entry.to_dict(),
        "policy_version": policy.version_number,
    }), 201


@enforcement_bp.route("/blocks/<int:block_id>", methods=["DELETE"])
@analyst_required
def remove_block(block_id: int):
    entry = BlockEntry.query.get_or_404(block_id)
    before = entry.to_dict()
    entry.active = False
    policy = _stage_policy_change(
        "policy.block_removed",
        "block_entry",
        entry.id,
        before=before,
        after=entry.to_dict(),
    )
    return jsonify({
        "message": "Block entry removed",
        "entry": entry.to_dict(),
        "policy_version": policy.version_number,
    }), 200


@enforcement_bp.route("/allows", methods=["POST"])
@analyst_required
def create_allow():
    data = request.get_json(silent=True) or {}
    normalized = _validate_entry(data.get("kind", "ip"), data.get("value"))
    if normalized is None:
        return jsonify({"error": "kind or value is invalid"}), 400
    expires_at, error = _parse_ttl(data)
    if error:
        return jsonify({"error": error}), 400
    kind, value = normalized
    entry = AllowEntry(
        kind=kind,
        value=value,
        reason=str(data.get("reason") or "manual allow").strip()[:255],
        created_by=session.get("username", "analyst"),
        expires_at=expires_at,
    )
    db.session.add(entry)
    db.session.flush()
    policy = _stage_policy_change(
        "policy.allow_created",
        "allow_entry",
        entry.id,
        after=entry.to_dict(),
    )
    logger.info("Created allow entry %s for %s by %s", kind, value, entry.created_by)
    return jsonify({
        "message": "Allow entry created",
        "entry": entry.to_dict(),
        "policy_version": policy.version_number,
    }), 201


@enforcement_bp.route("/allows/<int:allow_id>", methods=["DELETE"])
@analyst_required
def remove_allow(allow_id: int):
    entry = AllowEntry.query.get_or_404(allow_id)
    before = entry.to_dict()
    db.session.delete(entry)
    policy = _stage_policy_change(
        "policy.allow_removed",
        "allow_entry",
        allow_id,
        before=before,
        after=None,
    )
    return jsonify({
        "message": "Allow entry removed",
        "policy_version": policy.version_number,
    }), 200


def _set_emergency_disable(disabled: bool) -> PolicyVersion:
    setting = ConfigSetting.query.filter_by(key="emergency_disable").first()
    before = setting.value if setting else "false"
    if setting is None:
        setting = ConfigSetting(key="emergency_disable", value=str(disabled).lower())
        db.session.add(setting)
    else:
        setting.value = str(disabled).lower()
    policy = create_policy_snapshot(
        session.get("username", "system"),
    )
    add_audit_event(
        "policy.emergency_disabled" if disabled else "policy.emergency_enabled",
        "policy",
        policy.version_number,
        before={"emergency_disable": before},
        after={"emergency_disable": str(disabled).lower()},
    )
    db.session.commit()
    return policy


@enforcement_bp.route("/policy/emergency-disable", methods=["POST"])
@admin_required
def emergency_disable():
    policy = _set_emergency_disable(True)
    return jsonify({
        "message": "Emergency enforcement disable is active",
        "policy_version": policy.version_number,
    }), 200


@enforcement_bp.route("/policy/emergency-enable", methods=["POST"])
@admin_required
def emergency_enable():
    policy = _set_emergency_disable(False)
    return jsonify({
        "message": "Emergency enforcement disable is cleared",
        "policy_version": policy.version_number,
    }), 200


@enforcement_bp.route("/policy/rollback/<int:version>", methods=["POST"])
@admin_required
def rollback_policy(version: int):
    previous = db.session.scalar(
        select(PolicyVersion).where(PolicyVersion.version_number == version)
    )
    if previous is None:
        return jsonify({"error": "policy version not found"}), 404
    try:
        payload = json.loads(previous.policy_json)
    except (TypeError, ValueError):
        return jsonify({"error": "policy snapshot is invalid"}), 409
    if not isinstance(payload, dict) or not isinstance(payload.get("allowlist"), list) or not isinstance(payload.get("blocklist"), list):
        return jsonify({"error": "policy snapshot has an invalid schema"}), 409
    if len(payload["allowlist"]) + len(payload["blocklist"]) > 10000:
        return jsonify({"error": "policy snapshot exceeds the entry limit"}), 409

    restored: dict[str, list[dict]] = {"allowlist": [], "blocklist": []}
    for collection in restored:
        for item in payload[collection]:
            if not isinstance(item, dict):
                return jsonify({"error": "policy snapshot contains an invalid entry"}), 409
            normalized = _validate_entry(item.get("kind"), item.get("value"))
            if normalized is None:
                return jsonify({"error": "policy snapshot contains an invalid entry"}), 409
            if item.get("expires_at") and _snapshot_datetime(item.get("expires_at")) is None:
                return jsonify({"error": "policy snapshot contains an invalid expiry"}), 409
            restored[collection].append({**item, "kind": normalized[0], "value": normalized[1]})

    before_policy = latest_policy()
    BlockEntry.query.update({"active": False})
    AllowEntry.query.delete(synchronize_session=False)
    for item in restored["blocklist"]:
        db.session.add(BlockEntry(
            kind=item["kind"],
            value=item["value"],
            reason=str(item.get("reason") or "policy rollback")[:255],
            source=str(item.get("source") or "expert")[:32],
            created_by=session.get("username", "admin"),
            expires_at=_snapshot_datetime(item.get("expires_at")),
            active=True,
            related_alert_id=item.get("related_alert_id"),
        ))
    for item in restored["allowlist"]:
        db.session.add(AllowEntry(
            kind=item["kind"],
            value=item["value"],
            reason=str(item.get("reason") or "policy rollback")[:255],
            created_by=session.get("username", "admin"),
            expires_at=_snapshot_datetime(item.get("expires_at")),
        ))
    setting = ConfigSetting.query.filter_by(key="emergency_disable").first()
    disable_value = not bool(payload.get("blocking_enabled", False))
    if setting is None:
        db.session.add(ConfigSetting(
            key="emergency_disable",
            value=str(disable_value).lower(),
        ))
    else:
        setting.value = str(disable_value).lower()
    policy = create_policy_snapshot(
        session.get("username", "admin"),
        rollback_of=previous.version_number,
    )
    add_audit_event(
        "policy.rolled_back",
        "policy",
        policy.version_number,
        before={"version": before_policy.version_number if before_policy else None},
        after={"version": policy.version_number, "rollback_of": previous.version_number},
    )
    db.session.commit()
    return jsonify({
        "message": "Policy rollback created",
        "policy_version": policy.version_number,
        "rollback_of": previous.version_number,
    }), 200


def _snapshot_datetime(value: object) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

"""Periodic control-plane policy polling for an inline data-plane node."""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any
from urllib.parse import urljoin

import requests
from sqlalchemy.exc import SQLAlchemyError

from app.services.inline_middleware import refresh_lists
from core.lists import EnforcementLists

logger = logging.getLogger(__name__)
REQUEST_TIMEOUT = 10


def sync_policy_once(config: Any, lists: EnforcementLists) -> int:
    control_plane = str(config.get("CONTROL_PLANE_URL", "")).rstrip("/") + "/"
    if not control_plane.strip("/"):
        raise ValueError("CONTROL_PLANE_URL is required for node synchronization")
    node_name = config.get("NODE_NAME", "")
    token = config.get("NODE_TOKEN", "")
    if not node_name or not token:
        raise ValueError("NODE_NAME and NODE_TOKEN are required for node synchronization")
    headers = {
        "X-WolfEye-Node": node_name,
        "X-WolfEye-Node-Token": token,
    }

    response = requests.get(
        urljoin(control_plane, "api/enforcement/lists"),
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("control plane returned an invalid policy response")
    refresh_lists(lists, payload)

    acknowledgement = requests.post(
        urljoin(control_plane, "api/enforcement/policy/ack"),
        json={"version": payload["version"], "checksum": payload["checksum"]},
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )
    if acknowledgement.status_code != 200:
        raise RuntimeError(
            f"control plane rejected policy acknowledgement ({acknowledgement.status_code})"
        )
    return payload["version"]


def _report_failure(config: Any, error: Exception) -> None:
    control_plane = str(config.get("CONTROL_PLANE_URL", "")).rstrip("/") + "/"
    try:
        requests.post(
            urljoin(control_plane, "api/enforcement/policy/failure"),
            json={"error": f"policy synchronization failed ({type(error).__name__})"},
            headers={
                "X-WolfEye-Node": config.get("NODE_NAME", ""),
                "X-WolfEye-Node-Token": config.get("NODE_TOKEN", ""),
            },
            timeout=REQUEST_TIMEOUT,
        )
    except requests.RequestException:
        logger.warning("Unable to report node policy synchronization failure")


def _sync_loop(config: Any, lists: EnforcementLists) -> None:
    interval = max(1, int(config.get("ENFORCEMENT_POLL_SECONDS", 5)))
    while True:
        try:
            version = sync_policy_once(config, lists)
            logger.info("Node policy synchronized to version %d", version)
        except (requests.RequestException, ValueError, RuntimeError) as exc:
            logger.error("Node policy synchronization failed (%s)", type(exc).__name__)
            _report_failure(config, exc)
        time.sleep(interval)


def start_policy_sync(app: Any, lists: EnforcementLists) -> threading.Thread | None:
    """Start one daemon polling thread when remote node credentials are configured."""
    if not app.config.get("CONTROL_PLANE_URL") or not app.config.get("NODE_TOKEN"):
        return None
    thread = app.extensions.get("wolfeye_policy_sync_thread")
    if thread is not None:
        return thread
    thread = threading.Thread(
        target=_sync_loop,
        args=(app.config, lists),
        name=f"wolfeye-policy-sync-{app.config.get('NODE_NAME', 'node')}",
        daemon=True,
    )
    app.extensions["wolfeye_policy_sync_thread"] = thread
    thread.start()
    return thread


def _local_sync_loop(app: Any, lists: EnforcementLists) -> None:
    interval = max(1, int(app.config.get("ENFORCEMENT_POLL_SECONDS", 5)))
    while True:
        try:
            sync_local_policy_once(app, lists)
        except (SQLAlchemyError, ValueError, TypeError):
            logger.exception("Local policy synchronization failed")
        time.sleep(interval)


def sync_local_policy_once(app: Any, lists: EnforcementLists) -> int | None:
    """Load the latest database policy into this process's in-memory lists."""
    with app.app_context():
        from app.services.policy import latest_policy

        policy = latest_policy()
        if policy is None:
            return None
        payload = json.loads(policy.policy_json)
        payload["checksum"] = policy.checksum
        refresh_lists(lists, payload)
        return policy.version_number


def start_local_policy_sync(app: Any, lists: EnforcementLists) -> threading.Thread | None:
    """Poll local policy snapshots so worker updates reach this node."""
    thread = app.extensions.get("wolfeye_local_policy_sync_thread")
    if thread is not None:
        return thread
    thread = threading.Thread(
        target=_local_sync_loop,
        args=(app, lists),
        name=f"wolfeye-local-policy-sync-{app.config.get('NODE_NAME', 'node')}",
        daemon=True,
    )
    app.extensions["wolfeye_local_policy_sync_thread"] = thread
    thread.start()
    return thread

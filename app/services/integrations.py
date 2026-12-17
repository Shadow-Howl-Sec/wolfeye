"""Optional MISP and OpenCTI connectors.

The connectors are intentionally isolated from ingestion. An unavailable
sharing platform is recorded and reported without stopping public-feed jobs.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urljoin

from app import db
from app.models.audit_log import AuditAction, AuditLog
from app.models.intel_context import IntelContext
from app.models.ioc import IOC, IOCType
from app.services.ingestion import ingest_iocs
from app.services.provider_client import (
    begin_provider_sync,
    fail_provider_sync,
    finish_provider_sync,
    provider_client,
)

logger = logging.getLogger(__name__)


def _track_sync(provider: str, sync_type: str, operation: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    sync = begin_provider_sync(provider, sync_type)
    try:
        result = operation()
    except Exception as exc:
        fail_provider_sync(sync, exc)
        raise
    finish_provider_sync(
        sync,
        status=result.get("status", "succeeded"),
        processed=int(result.get("fetched", 0)),
        created=int(result.get("inserted", 0)),
        updated=int(result.get("updated", 0)),
    )
    return result


def _provider_json(
    provider: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    verify: bool = True,
    retry: bool = True,
    **kwargs: Any,
) -> Any:
    response = provider_client.request(
        provider,
        method,
        url,
        headers=headers,
        verify=verify,
        retry=retry,
        timeout=30,
        **kwargs,
    )
    response.raise_for_status()
    payload = response.json()
    if isinstance(payload, dict) and payload.get("errors"):
        raise RuntimeError(f"{provider} returned an API error")
    return payload


def _misp_request(
    config: dict[str, Any],
    endpoint: str,
    payload: dict[str, Any],
    *,
    retry: bool = True,
) -> Any:
    base_url = config["MISP_URL"].rstrip("/") + "/"
    return _provider_json(
        "misp",
        "POST",
        urljoin(base_url, endpoint),
        headers={
            "Authorization": config["MISP_KEY"],
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        verify=config.get("MISP_VERIFY_SSL", True),
        retry=retry,
        json=payload,
    )


def _pull_misp(config: dict[str, Any], limit: int = 100) -> dict[str, Any]:
    if not config.get("MISP_URL") or not config.get("MISP_KEY"):
        return {"status": "skipped", "fetched": 0, "inserted": 0, "duplicates": 0, "skipped": 0}
    response = _misp_request(config, "events/restSearch", {
        "returnFormat": "json",
        "limit": limit,
    })
    events = response.get("response", response) if isinstance(response, dict) else response
    if isinstance(events, dict):
        events = [events]
    if not isinstance(events, list):
        raise ValueError("MISP returned an invalid events response")
    entries: list[dict[str, Any]] = []
    contexts: list[dict[str, Any]] = []
    for event in events or []:
        event_id = str(event.get("Event", event).get("id", ""))
        for attribute in event.get("Event", event).get("Attribute", []):
            value = attribute.get("value", "").strip()
            kind = _misp_type(attribute.get("type", ""), value)
            if not value or not kind:
                continue
            entries.append({
                "value": value,
                "type": kind,
                "source": "misp",
                "first_seen": datetime.now(timezone.utc),
            })
            contexts.append({"value": value, "external_id": event_id, "data": event})
    inserted, duplicates = ingest_iocs(entries)
    _store_contexts("misp", contexts)
    return {"fetched": len(entries), "inserted": inserted, "duplicates": duplicates,
            "skipped": len(entries) - inserted - duplicates}


def pull_misp(config: dict[str, Any], limit: int = 100) -> dict[str, Any]:
    return _track_sync("misp", "pull", lambda: _pull_misp(config, limit))


def publish_misp(ioc: IOC, config: dict[str, Any]) -> str:
    if not config.get("MISP_URL") or not config.get("MISP_KEY"):
        raise RuntimeError("MISP_URL and MISP_KEY are required")
    created = _misp_request(config, "events/add", {
        "Event": {
            "info": f"WolfEye high-confidence finding: {ioc.value}",
            "distribution": 0,
            "Attribute": [{"type": ioc.type, "value": ioc.value, "to_ids": True}],
        },
    }, retry=False)
    event = created.get("Event", created) if isinstance(created, dict) else {}
    event_id = str(event.get("id", ""))
    if not event_id:
        raise ValueError("MISP did not return the created event ID")
    db.session.add(AuditLog(ioc_id=ioc.id, action=AuditAction.STATUS_CHANGED,
                            performed_by="system", detail=f"published_to_misp:{event_id}"))
    db.session.commit()
    return event_id


def _pull_opencti(config: dict[str, Any], limit: int = 100) -> dict[str, Any]:
    if not config.get("OPENCTI_URL") or not config.get("OPENCTI_TOKEN"):
        return {"status": "skipped", "fetched": 0, "inserted": 0, "duplicates": 0, "skipped": 0}
    base_url = config["OPENCTI_URL"].rstrip("/") + "/"
    response = _provider_json(
        "opencti",
        "POST",
        urljoin(base_url, "graphql"),
        headers={
            "Authorization": f"Bearer {config['OPENCTI_TOKEN']}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        json={
            "query": (
                "query WolfEyeIndicators($first: Int!) { "
                "indicators(first: $first) { edges { node { id pattern pattern_type } } } "
                "}"
            ),
            "variables": {"first": limit},
        },
    )
    try:
        edges = response["data"]["indicators"]["edges"]
        indicators = [edge["node"] for edge in edges]
    except (KeyError, TypeError) as exc:
        raise ValueError("OpenCTI returned an invalid indicators response") from exc
    entries: list[dict[str, Any]] = []
    contexts: list[dict[str, Any]] = []
    for indicator in indicators:
        value = _stix_value(indicator.get("pattern", ""))
        kind = _misp_type(indicator.get("pattern_type", ""), value)
        if value and kind:
            entries.append({
                "value": value,
                "type": kind,
                "source": "opencti",
                "first_seen": datetime.now(timezone.utc),
            })
            contexts.append({"value": value, "external_id": indicator.get("id"), "data": indicator})
    inserted, duplicates = ingest_iocs(entries)
    _store_contexts("opencti", contexts)
    return {"fetched": len(entries), "inserted": inserted, "duplicates": duplicates,
            "skipped": len(entries) - inserted - duplicates}


def pull_opencti(config: dict[str, Any], limit: int = 100) -> dict[str, Any]:
    return _track_sync("opencti", "pull", lambda: _pull_opencti(config, limit))


def _store_contexts(provider: str, contexts: list[dict[str, Any]]) -> None:
    for item in contexts:
        ioc = IOC.query.filter_by(value=item["value"]).first()
        if not ioc:
            continue
        exists = IntelContext.query.filter_by(
            ioc_id=ioc.id, provider=provider, external_id=item.get("external_id")
        ).first()
        if exists:
            continue
        db.session.add(IntelContext(
            ioc_id=ioc.id, provider=provider, external_id=item.get("external_id"),
            context_json=json.dumps(item.get("data", {}), default=str),
        ))
    db.session.commit()


def _misp_type(raw_type: str, value: str) -> str | None:
    raw = raw_type.lower()
    if "ip" in raw:
        return IOCType.IP
    if "domain" in raw:
        return IOCType.DOMAIN
    if "url" in raw:
        return IOCType.URL
    if "hash" in raw or raw in {"md5", "sha1", "sha256"}:
        return IOCType.HASH
    if "email" in raw:
        return IOCType.EMAIL
    return None


def _stix_value(pattern: str) -> str:
    marker = " = '"
    if marker in pattern:
        return pattern.split(marker, 1)[1].split("'", 1)[0]
    return ""

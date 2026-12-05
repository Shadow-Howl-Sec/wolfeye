"""
app/services/ingestion.py
--------------------------
Pulls Indicators of Compromise from public threat feeds and persists
deduplicated, normalised records into the IOC table.

Supported feeds:
    * URLhaus  (abuse.ch) — no API key required
    * ThreatFox (abuse.ch) — API key optional (higher rate limit with key)
    * MalwareBazaar (abuse.ch) — recent malware hashes, no API key required
    * Feodo Tracker (abuse.ch) — active botnet command-and-control IPs

The service is called directly by the APScheduler job in scheduler.py.
"""

from __future__ import annotations

import logging
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests
from sqlalchemy.exc import IntegrityError

from app import db
from app.models.ioc import IOC, IOCType
from app.models.audit_log import AuditLog, AuditAction
from app.models.runtime import IntegrationSync

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

URLHAUS_RECENT_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_API_URL = "https://mb-api.abuse.ch/api/v1/"
FEODO_IP_BLOCKLIST_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"

REQUEST_TIMEOUT = 15  # seconds


class FeedSyncError(RuntimeError):
    """A provider sync failed and should be retried by the durable worker."""


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

def _normalize_ioc(
    value: str,
    ioc_type: str,
    source: str,
    first_seen: datetime | None = None,
) -> dict[str, Any]:
    """Validate and canonicalize an IOC before persistence."""
    if not isinstance(value, str):
        raise ValueError("IOC value must be text")
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("IOC value must contain 1-2048 characters")
    if ioc_type == IOCType.IP:
        value = str(ipaddress.ip_address(value))
    elif ioc_type == IOCType.DOMAIN:
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        if (
            not value
            or len(value) > 253
            or any(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) is None
                for label in value.split(".")
            )
        ):
            raise ValueError("invalid domain IOC")
    elif ioc_type == IOCType.URL:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL IOC must use HTTP or HTTPS and include a host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URL IOC must not contain credentials")
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower()
            port = parsed.port
        except (UnicodeError, ValueError) as exc:
            raise ValueError("invalid URL host or port") from exc
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{port}" if port is not None else host
        value = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))
    elif ioc_type == IOCType.HASH:
        if len(value) not in {32, 40, 64, 128} or re.fullmatch(r"[0-9a-fA-F]+", value) is None:
            raise ValueError("hash IOC must be an MD5, SHA-1, SHA-256, or SHA-512 hex digest")
        value = value.lower()
    elif ioc_type == IOCType.EMAIL:
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("invalid email IOC")
        local, domain = value.rsplit("@", 1)
        value = f"{local}@{domain.encode('idna').decode('ascii').lower()}"
    else:
        raise ValueError(f"unsupported IOC type: {ioc_type}")
    if first_seen is not None and first_seen.tzinfo is None:
        first_seen = first_seen.replace(tzinfo=timezone.utc)
    return {
        "value": value,
        "type": ioc_type,
        "source": source,
        "first_seen": first_seen or datetime.now(timezone.utc),
    }


# ---------------------------------------------------------------------------
# URLhaus feed
# ---------------------------------------------------------------------------

def fetch_urlhaus(limit: int = 100) -> list[dict[str, Any]]:
    """
    Fetch recent malicious URLs from URLhaus.

    Returns:
        List of normalised IOC dicts.
    """
    logger.info("Fetching URLhaus recent URLs (limit=%d)", limit)
    try:
        resp = requests.post(
            URLHAUS_RECENT_URL,
            data={"limit": limit},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("URLhaus fetch failed (%s)", type(exc).__name__)
        raise FeedSyncError("URLhaus fetch failed") from exc
    if not isinstance(data, dict) or not isinstance(data.get("urls", []), list):
        raise FeedSyncError("URLhaus response has an invalid shape")

    iocs: list[dict] = []
    for entry in data.get("urls", []):
        url = entry.get("url")
        if not url:
            continue
        first_seen_raw = entry.get("date_added")
        try:
            first_seen = datetime.fromisoformat(first_seen_raw.replace(" ", "T"))
        except (TypeError, ValueError):
            first_seen = None

        try:
            iocs.append(_normalize_ioc(url, IOCType.URL, "urlhaus", first_seen))
        except ValueError:
            logger.warning("URLhaus returned an invalid URL IOC")

    logger.info("URLhaus: fetched %d URLs", len(iocs))
    return iocs


# ---------------------------------------------------------------------------
# ThreatFox feed
# ---------------------------------------------------------------------------

def fetch_threatfox(days: int = 1, api_key: str = "") -> list[dict[str, Any]]:
    """
    Fetch recent IOCs from ThreatFox.

    Args:
        days: Look-back window in days (1–7).
        api_key: Optional API key for higher rate limits.

    Returns:
        List of normalised IOC dicts.
    """
    logger.info("Fetching ThreatFox IOCs (days=%d)", days)
    payload: dict[str, Any] = {"query": "get_iocs", "days": days}
    headers = {"Auth-Key": api_key} if api_key else {}

    try:
        resp = requests.post(
            THREATFOX_API_URL,
            json=payload,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("ThreatFox fetch failed (%s)", type(exc).__name__)
        raise FeedSyncError("ThreatFox fetch failed") from exc

    if not isinstance(data, dict):
        raise FeedSyncError("ThreatFox response has an invalid shape")
    if data.get("query_status") == "no_result":
        return []
    if data.get("query_status") != "ok" or not isinstance(data.get("data"), list):
        raise FeedSyncError("ThreatFox returned an unsuccessful response")

    type_map = {
        "ip:port": IOCType.IP,
        "domain": IOCType.DOMAIN,
        "url": IOCType.URL,
        "md5_hash": IOCType.HASH,
        "sha256_hash": IOCType.HASH,
    }

    iocs: list[dict] = []
    for entry in data.get("data", []):
        raw_type = entry.get("ioc_type", "")
        ioc_type = type_map.get(raw_type)
        if ioc_type is None:
            continue
        value = entry.get("ioc", "")
        if not value:
            continue

        # Strip port suffix for IP:port indicators
        if raw_type == "ip:port" and ":" in value:
            value = value.rsplit(":", 1)[0]

        first_seen_raw = entry.get("first_seen")
        try:
            first_seen = datetime.fromisoformat(first_seen_raw.replace(" ", "T"))
        except (TypeError, ValueError):
            first_seen = None

        try:
            iocs.append(_normalize_ioc(value, ioc_type, "threatfox", first_seen))
        except ValueError:
            logger.warning("ThreatFox returned an invalid IOC (type=%s)", raw_type)

    logger.info("ThreatFox: fetched %d IOCs", len(iocs))
    return iocs


# ---------------------------------------------------------------------------
# MalwareBazaar and Feodo Tracker feeds
# ---------------------------------------------------------------------------

def fetch_malwarebazaar(limit: int = 100) -> list[dict[str, Any]]:
    """Fetch recent malware SHA-256 indicators from MalwareBazaar."""
    try:
        resp = requests.post(
            MALWAREBAZAAR_API_URL,
            data={"query": "get_recent", "selector": "time"},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError) as exc:
        logger.error("MalwareBazaar fetch failed (%s)", type(exc).__name__)
        raise FeedSyncError("MalwareBazaar fetch failed") from exc
    if not isinstance(data, dict) or data.get("query_status") not in {"ok", "no_results"}:
        raise FeedSyncError("MalwareBazaar returned an unsuccessful response")

    iocs: list[dict[str, Any]] = []
    for entry in (data.get("data") or [])[:limit]:
        value = entry.get("sha256_hash")
        if not value:
            continue
        first_seen = None
        raw_date = entry.get("first_seen")
        if raw_date:
            try:
                first_seen = datetime.fromisoformat(raw_date.replace(" ", "T"))
            except ValueError:
                pass
        try:
            iocs.append(_normalize_ioc(value, IOCType.HASH, "malwarebazaar", first_seen))
        except ValueError:
            logger.warning("MalwareBazaar returned an invalid hash IOC")
    logger.info("MalwareBazaar: fetched %d hashes", len(iocs))
    return iocs


def fetch_feodo_tracker(limit: int = 200) -> list[dict[str, Any]]:
    """Fetch active botnet C2 IPs from Feodo Tracker's public blocklist."""
    try:
        resp = requests.get(FEODO_IP_BLOCKLIST_URL, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as exc:
        logger.error("Feodo Tracker fetch failed (%s)", type(exc).__name__)
        raise FeedSyncError("Feodo Tracker fetch failed") from exc

    iocs: list[dict[str, Any]] = []
    for line in resp.text.splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        # The recommended list is one IP per line; ignore malformed rows.
        try:
            normalized = _normalize_ioc(value, IOCType.IP, "feodo_tracker")
        except ValueError:
            continue
        iocs.append(normalized)
        if len(iocs) >= limit:
            break
    logger.info("Feodo Tracker: fetched %d IPs", len(iocs))
    return iocs


# ---------------------------------------------------------------------------
# Persist & deduplicate
# ---------------------------------------------------------------------------

def ingest_iocs(ioc_dicts: list[dict[str, Any]], app_context=None) -> tuple[int, int]:
    """
    Persist a list of normalised IOC dicts into the database.

    Uses INSERT-then-catch-IntegrityError for deduplication (unique constraint
    on value+type). This is more efficient than SELECT-first for large batches.

    Returns:
        (inserted_count, duplicate_count)
    """
    inserted = 0
    duplicates = 0

    for entry in ioc_dicts:
        # Isolate duplicate violations so one repeated IOC cannot roll back
        # valid indicators already staged in this batch.
        savepoint = db.session.begin_nested()
        try:
            ioc = IOC(
                value=entry["value"],
                type=entry["type"],
                source=entry["source"],
                first_seen=entry["first_seen"],
            )
            db.session.add(ioc)
            db.session.flush()  # get the id without full commit

            log = AuditLog(
                ioc_id=ioc.id,
                action=AuditAction.INGESTED,
                performed_by="system",
                detail=f"Source: {entry['source']}",
            )
            db.session.add(log)
            savepoint.commit()
            inserted += 1
        except IntegrityError:
            savepoint.rollback()
            duplicates += 1
        except Exception:
            savepoint.rollback()
            logger.exception("Unexpected error persisting normalized IOC")
            raise

    db.session.commit()
    logger.info("Ingestion complete — inserted=%d duplicates=%d", inserted, duplicates)
    return inserted, duplicates


# ---------------------------------------------------------------------------
# Orchestration (called by the scheduler)
# ---------------------------------------------------------------------------

def run_ingestion(app) -> dict[str, Any]:
    """
    Full ingestion run: fetch from all feeds then persist.

    Args:
        app: The Flask application instance (used for app context).

    Returns:
        Summary dict with counts per source.
    """
    with app.app_context():
        tf_key = app.config.get("THREATFOX_API_KEY", "")
        providers = (
            ("urlhaus", lambda: fetch_urlhaus(limit=200)),
            ("threatfox", lambda: fetch_threatfox(days=1, api_key=tf_key)),
            ("malwarebazaar", lambda: fetch_malwarebazaar(limit=100)),
            ("feodo_tracker", lambda: fetch_feodo_tracker(limit=200)),
        )
        summary: dict[str, Any] = {"total_fetched": 0, "inserted": 0, "duplicates": 0}
        failures = []
        for provider, fetch in providers:
            sync = IntegrationSync(
                provider=provider,
                sync_type="feed_ingestion",
                status="running",
            )
            db.session.add(sync)
            db.session.commit()
            try:
                entries = fetch()
                inserted, duplicates = ingest_iocs(entries)
            except Exception as exc:
                db.session.rollback()
                sync = db.session.get(IntegrationSync, sync.id)
                if sync is None:
                    raise
                sync.status = "failed"
                sync.completed_at = datetime.now(timezone.utc)
                sync.error_summary = f"{provider} sync failed ({type(exc).__name__})"
                db.session.commit()
                logger.error("%s sync failed (%s)", provider, type(exc).__name__)
                failures.append(provider)
                continue
            sync.status = "succeeded"
            sync.completed_at = datetime.now(timezone.utc)
            sync.records_processed = len(entries)
            sync.records_created = inserted
            sync.records_updated = 0
            summary[f"{provider}_fetched"] = len(entries)
            summary["total_fetched"] += len(entries)
            summary["inserted"] += inserted
            summary["duplicates"] += duplicates
            db.session.commit()
        if failures:
            raise FeedSyncError(f"feed synchronization failed for: {', '.join(failures)}")
        logger.info("Ingestion summary: %s", summary)
        return summary

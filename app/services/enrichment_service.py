"""
app/services/enrichment.py
---------------------------
Enriches IOCs by querying external reputation APIs:

    * VirusTotal v3 — malicious detection counts, reputation score
    * AbuseIPDB v2  — abuse confidence score, country, ISP
    * Shodan        — open ports, org, country

Design decisions:
    * Caching: an IOC is not re-queried if its Enrichment row was updated
      within the last CACHE_HOURS hours, respecting free-tier rate limits.
    * Graceful fallback: if an API is down or rate-limited, that source is
      skipped and the others still run (feed-only mode).
    * Raw JSON is stored alongside parsed fields for later reprocessing.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from app import db
from app.models.ioc import IOC, IOCType
from app.models.enrichment_model import Enrichment
from app.models.audit_log import AuditLog, AuditAction
from app.models.runtime import IntegrationSync
from app.services.provider_client import (
    begin_provider_sync,
    fail_provider_sync,
    finish_provider_sync,
    provider_client,
)

logger = logging.getLogger(__name__)

CACHE_HOURS = 24       # skip re-enrichment within this window
REQUEST_TIMEOUT = 10   # seconds per API call


class ProviderEnrichmentError(RuntimeError):
    """A reputation provider failed; the worker should retain and retry work."""


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

def _enrich_virustotal(
    value: str,
    ioc_type: str,
    api_key: str,
    *,
    use_cache: bool = True,
) -> dict[str, Any] | None:
    """Query VirusTotal v3 for a URL, domain, IP, or file hash."""
    if not api_key:
        return None

    headers = {"x-apikey": api_key}

    try:
        if ioc_type == IOCType.URL:
            import base64
            url_id = base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        elif ioc_type == IOCType.IP:
            endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        elif ioc_type == IOCType.DOMAIN:
            endpoint = f"https://www.virustotal.com/api/v3/domains/{value}"
        elif ioc_type == IOCType.HASH:
            endpoint = f"https://www.virustotal.com/api/v3/files/{value}"
        else:
            return None

        resp = provider_client.get(
            "virustotal",
            endpoint,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
            use_cache=use_cache,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ProviderEnrichmentError("VirusTotal returned an invalid response")

        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        reputation = (
            data.get("data", {})
            .get("attributes", {})
            .get("reputation", None)
        )

        return {
            "vt_reputation": reputation,
            "vt_detections": stats.get("malicious", 0),
            "vt_total_engines": sum(stats.values()) if stats else None,
            "raw_vt_json": json.dumps(data),
        }
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 404:
            return None
        logger.warning("VirusTotal request failed with HTTP %s", status)
        raise ProviderEnrichmentError("VirusTotal request failed") from exc
    except (requests.RequestException, ValueError) as exc:
        logger.warning("VirusTotal request failed (%s)", type(exc).__name__)
        raise ProviderEnrichmentError("VirusTotal request failed") from exc


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

def _enrich_abuseipdb(
    value: str,
    ioc_type: str,
    api_key: str,
    *,
    use_cache: bool = True,
) -> dict[str, Any] | None:
    """Query AbuseIPDB v2. Only works for IP indicators."""
    if not api_key or ioc_type != IOCType.IP:
        return None

    try:
        resp = provider_client.get(
            "abuseipdb",
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": value, "maxAgeInDays": 90, "verbose": True},
            timeout=REQUEST_TIMEOUT,
            use_cache=use_cache,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ProviderEnrichmentError("AbuseIPDB returned an invalid response")
        attrs = data.get("data", {})

        return {
            "abuseipdb_score": attrs.get("abuseConfidenceScore"),
            "abuseipdb_country": attrs.get("countryCode"),
            "abuseipdb_isp": attrs.get("isp"),
            "raw_abuseipdb_json": json.dumps(data),
        }
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 404:
            return None
        logger.warning("AbuseIPDB request failed with HTTP %s", status)
        raise ProviderEnrichmentError("AbuseIPDB request failed") from exc
    except (requests.RequestException, ValueError) as exc:
        logger.warning("AbuseIPDB request failed (%s)", type(exc).__name__)
        raise ProviderEnrichmentError("AbuseIPDB request failed") from exc


# ---------------------------------------------------------------------------
# Shodan
# ---------------------------------------------------------------------------

def _enrich_shodan(
    value: str,
    ioc_type: str,
    api_key: str,
    *,
    use_cache: bool = True,
) -> dict[str, Any] | None:
    """Query Shodan host info. Only works for IP indicators."""
    if not api_key or ioc_type != IOCType.IP:
        return None

    try:
        resp = provider_client.get(
            "shodan",
            f"https://api.shodan.io/shodan/host/{value}",
            params={"key": api_key},
            timeout=REQUEST_TIMEOUT,
            use_cache=use_cache,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ProviderEnrichmentError("Shodan returned an invalid response")

        ports = data.get("ports", [])
        org = data.get("org") or data.get("isp")
        country = data.get("country_code")

        return {
            "shodan_ports": json.dumps(ports),
            "shodan_org": org,
            "shodan_country": country,
            "raw_shodan_json": json.dumps(data),
        }
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        if status == 404:
            return None
        logger.warning("Shodan request failed with HTTP %s", status)
        raise ProviderEnrichmentError("Shodan request failed") from exc
    except (requests.RequestException, ValueError) as exc:
        logger.warning("Shodan request failed (%s)", type(exc).__name__)
        raise ProviderEnrichmentError("Shodan request failed") from exc


# ---------------------------------------------------------------------------
# Main enrichment entry point
# ---------------------------------------------------------------------------

def enrich_ioc(
    ioc: IOC,
    config: dict[str, str],
    provider_counts: dict[str, dict[str, int]] | None = None,
    *,
    force: bool = False,
) -> bool:
    """
    Enrich a single IOC using all configured APIs.

    Args:
        ioc:    The IOC ORM object (must be in session).
        config: App config dict with API keys.

    Returns:
        True if any enrichment data was saved, False otherwise.
    """
    # Cache check: skip if recently enriched
    if not force and ioc.enrichment and ioc.enrichment.last_updated:
        age = datetime.now(timezone.utc) - ioc.enrichment.last_updated.replace(tzinfo=timezone.utc)
        if age < timedelta(hours=CACHE_HOURS):
            logger.debug("Skipping enrichment for IOC %d (cached)", ioc.id)
            if provider_counts is not None:
                for counts in provider_counts.values():
                    counts["skipped"] += 1
            return False

    vt_key = config.get("VIRUSTOTAL_API_KEY", "")
    abuse_key = config.get("ABUSEIPDB_API_KEY", "")
    shodan_key = config.get("SHODAN_API_KEY", "")

    provider_calls = (
        ("virustotal", lambda: _enrich_virustotal(
            ioc.value, ioc.type, vt_key, use_cache=not force
        )),
        ("abuseipdb", lambda: _enrich_abuseipdb(
            ioc.value, ioc.type, abuse_key, use_cache=not force
        )),
        ("shodan", lambda: _enrich_shodan(
            ioc.value, ioc.type, shodan_key, use_cache=not force
        )),
    )
    provider_data: dict[str, dict[str, Any] | None] = {}
    for provider, call in provider_calls:
        try:
            data = call()
        except ProviderEnrichmentError:
            if provider_counts is not None:
                provider_counts[provider]["failed"] += 1
            logger.warning("%s enrichment failed for IOC %d", provider, ioc.id)
            continue
        provider_data[provider] = data
        if provider_counts is not None:
            provider_counts[provider]["succeeded" if data else "skipped"] += 1

    vt_data = provider_data.get("virustotal")
    abuse_data = provider_data.get("abuseipdb")
    shodan_data = provider_data.get("shodan")

    if not any([vt_data, abuse_data, shodan_data]):
        logger.debug("No enrichment data for IOC %d %r", ioc.id, ioc.value)
        return False

    # Merge results
    enrichment = ioc.enrichment
    if enrichment is None:
        enrichment = Enrichment()
        enrichment.ioc_id = ioc.id

    now = datetime.now(timezone.utc)
    for source_data, timestamp_field in (
        (vt_data, "vt_updated_at"),
        (abuse_data, "abuseipdb_updated_at"),
        (shodan_data, "shodan_updated_at"),
    ):
        if source_data:
            for key, val in source_data.items():
                if hasattr(enrichment, key) and val is not None:
                    setattr(enrichment, key, val)
            setattr(enrichment, timestamp_field, now)

    # Best-effort country resolution
    country = (
        (abuse_data or {}).get("abuseipdb_country")
        or (shodan_data or {}).get("shodan_country")
    )
    if country:
        enrichment.country = country
    enrichment.last_updated = now

    db.session.add(enrichment)

    log = AuditLog()
    log.ioc_id = ioc.id
    log.action = AuditAction.ENRICHED
    log.performed_by = "system"
    log.detail = (
        f"VT={'ok' if vt_data else 'skip'} "
        f"Abuse={'ok' if abuse_data else 'skip'} "
        f"Shodan={'ok' if shodan_data else 'skip'}"
    )
    db.session.add(log)
    db.session.commit()
    return True


def run_enrichment(
    app,
    batch_size: int = 50,
    *,
    ioc_id: int | None = None,
    force: bool = False,
) -> dict[str, int]:
    """
    Enrich all un-enriched (or stale) IOCs in batches.

    Args:
        app:        Flask application instance.
        batch_size: Max IOCs to process per scheduler run.
        ioc_id:     Optional IOC to refresh immediately.
        force:      Bypass IOC and HTTP response caches for a live lookup.

    Returns:
        Summary dict.
    """
    with app.app_context():
        config = app.config

        # Pick IOCs with no enrichment or stale enrichment
        stale_cutoff = datetime.now(timezone.utc) - timedelta(hours=CACHE_HOURS)
        if ioc_id is not None:
            ioc = db.session.get(IOC, ioc_id)
            if ioc is None:
                raise ValueError(f"IOC with id={ioc_id} not found")
            iocs = [ioc]
        else:
            iocs = (
                IOC.query
                .outerjoin(Enrichment)
                .filter(
                    db.or_(
                        Enrichment.id.is_(None),
                        Enrichment.last_updated < stale_cutoff,
                    )
                )
                .limit(batch_size)
                .all()
            )

        provider_counts = {
            provider: {"succeeded": 0, "failed": 0, "skipped": 0}
            for provider in ("virustotal", "abuseipdb", "shodan")
        }
        sync_records: dict[str, IntegrationSync] = {}
        for provider in provider_counts:
            sync_records[provider] = begin_provider_sync(provider, "enrichment")

        enriched = 0
        skipped = 0
        for ioc in iocs:
            try:
                result = enrich_ioc(ioc, config, provider_counts, force=force)
            except Exception as exc:
                for sync in sync_records.values():
                    fail_provider_sync(sync, exc)
                raise
            if result:
                enriched += 1
            else:
                skipped += 1

        total_failures = 0
        total_successes = 0
        for provider, sync in sync_records.items():
            counts = provider_counts[provider]
            failures = counts["failed"]
            successes = counts["succeeded"]
            total_failures += failures
            total_successes += successes
            status = (
                "failed" if failures and not successes
                else "partial" if failures
                else "succeeded" if successes
                else "skipped"
            )
            finish_provider_sync(
                sync,
                status=status,
                processed=sum(counts.values()),
                updated=successes,
                error=f"{failures} provider requests failed" if failures else None,
            )

        if total_failures and not total_successes:
            raise ProviderEnrichmentError("all configured enrichment requests failed")

        if ioc_id is not None:
            from app.ml.ioc_scoring import score_ioc
            from app.models.audit_log import AuditAction, AuditLog
            from app.models.ioc import ScoreMethod
            from app.services.alerting import run_alerting

            ioc = iocs[0]
            ioc.risk_score = score_ioc(ioc)
            ioc.score_method = ScoreMethod.HEURISTIC
            db.session.add(AuditLog(
                ioc_id=ioc.id,
                action=AuditAction.SCORED,
                performed_by="system",
                detail=f"risk_score={ioc.risk_score:.4f}; live enrichment",
            ))
            db.session.commit()
            run_alerting(app, ioc_id=ioc.id)

        summary = {"iocs_processed": len(iocs), "enriched": enriched, "skipped": skipped}
        logger.info("Enrichment run: %s", summary)
        return summary

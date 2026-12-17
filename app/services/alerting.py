"""
app/services/alerting.py
-------------------------
Converts risk scores into Alert records and optionally sends email
notifications for high-severity alerts.

Severity banding:
    score >= 0.90  → Critical
    score >= 0.80  → High
    score >= 0.70  → Medium
    score >= 0.60  → Low
    score <  0.60  → no alert generated
"""

from __future__ import annotations

import ipaddress
import json
import logging
import smtplib
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText
from typing import Any

from app import db
from core.lists import EnforcementLists, ListEntry
from app.models.allow_entry import AllowEntry
from app.models.alert import Alert, AlertSeverity, AlertStatus
from app.models.audit_log import AuditAction, AuditLog
from app.models.block_entry import BlockEntry
from app.models.ioc import IOC, IOCType
from app.models.review_item import ReviewItem
from app.ml.ioc_scoring import score_ioc
from app.services.audit_events import add_audit_event
from app.services.policy import create_policy_snapshot

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Alert creation
# ---------------------------------------------------------------------------

def create_alert_if_needed(
    ioc: IOC,
    score: float,
    threshold: float = 0.60,
) -> Alert | None:
    """Create an alert from the IOC's risk score when it crosses the configured threshold."""
    risk_score = float(score if score is not None else 0.0)
    if risk_score < threshold:
        return None

    existing = Alert.query.filter_by(ioc_id=ioc.id, status=AlertStatus.OPEN).first()
    if existing:
        logger.debug("IOC %d already has an open alert, skipping", ioc.id)
        return None

    severity = AlertSeverity.from_score(risk_score)
    alert = Alert(
        ioc_id=ioc.id,
        risk_score=risk_score,
        anomaly_score=getattr(ioc, "anomaly_score", risk_score) or risk_score,
        severity=severity,
        status=AlertStatus.OPEN,
        created_at=datetime.now(timezone.utc),
    )
    db.session.add(alert)

    log = AuditLog(
        ioc_id=ioc.id,
        action=AuditAction.ALERT_CREATED,
        performed_by="system",
        detail=f"score={score:.4f} severity={severity}",
    )
    db.session.add(log)
    db.session.commit()

    logger.info(
        "Alert created: IOC %d (%s) score=%.4f severity=%s",
        ioc.id, ioc.value, score, severity,
    )
    return alert


# ---------------------------------------------------------------------------
# Bulk alerting run (called by scheduler / after scoring)
# ---------------------------------------------------------------------------

def _review_evidence(alert: Alert) -> dict[str, Any]:
    ioc = alert.ioc
    return {
        "ioc_id": ioc.id,
        "ioc_value": ioc.value,
        "ioc_type": ioc.type,
        "risk_score": ioc.risk_score,
        "anomaly_score": ioc.anomaly_score,
        "score_method": ioc.score_method,
        "severity": alert.severity,
        "status": alert.status,
        "created_at": alert.created_at.isoformat(),
        "source": ioc.source,
        "enrichment": ioc.enrichment.to_dict() if ioc.enrichment else None,
        "intel_context": [item.to_dict() for item in ioc.intel_context],
    }


def _ensure_review_item(alert: Alert) -> bool:
    item = ReviewItem.query.filter_by(alert_id=alert.id).first()
    evidence = _review_evidence(alert)
    if item is not None:
        if item.status == "open":
            try:
                previous = json.loads(item.evidence_json or "{}")
            except (TypeError, ValueError):
                previous = {"previous_evidence_raw": item.evidence_json}
            if not isinstance(previous, dict):
                previous = {"previous_evidence": previous}
            item.evidence_json = json.dumps({**previous, **evidence})
            return True
        return False
    db.session.add(ReviewItem(
        alert_id=alert.id,
        subject=alert.ioc.value,
        evidence_json=json.dumps(evidence),
        status="open",
    ))
    return True


def _normalize_entries(entries: list[Any]) -> list[ListEntry]:
    return [
        ListEntry(
            kind=entry.kind,
            value=entry.value,
            expires_at=(
                entry.expires_at.replace(tzinfo=timezone.utc)
                if entry.expires_at is not None and entry.expires_at.tzinfo is None
                else entry.expires_at
            ),
        )
        for entry in entries
    ]


def _auto_block_ioc(
    ioc: IOC,
    *,
    risk_score: float,
    ttl_seconds: int,
    now: datetime,
    protected_networks: tuple[str, ...],
    allowlist: EnforcementLists,
    blocklist: EnforcementLists,
    active_block_entries: list[ListEntry],
) -> tuple[BlockEntry | None, bool]:
    kind = {
        IOCType.IP: "ip",
        IOCType.DOMAIN: "domain",
        IOCType.URL: "url_prefix",
    }.get(ioc.type)
    if kind is None or len(ioc.value) > 512:
        return None, False
    if ioc.type == IOCType.IP:
        try:
            address = ipaddress.ip_address(ioc.value)
            if not address.is_global or any(
                address in ipaddress.ip_network(network, strict=False)
                for network in protected_networks
            ):
                return None, False
        except ValueError:
            return None, False

    if allowlist.is_allowed(ioc.value, kind=kind):
        return None, False

    if blocklist.is_blocked(ioc.value, kind=kind):
        return None, True

    entry = BlockEntry(
        kind=kind,
        value=ioc.value,
        reason=f"Automated threat-intel block (risk score {risk_score:.2f})",
        source="auto_intel",
        created_by="system",
        expires_at=now + timedelta(seconds=ttl_seconds),
        active=True,
    )
    db.session.add(entry)
    db.session.flush()
    db.session.add(AuditLog(
        ioc_id=ioc.id,
        action=AuditAction.BLOCK_CREATED,
        performed_by="system",
        detail=f"Automated threat-intel block; fresh_risk_score={risk_score:.4f}",
    ))
    add_audit_event(
        "policy.auto_block_created",
        "block_entry",
        entry.id,
        after=entry.to_dict(),
    )
    active_block_entries.append(ListEntry(
        kind=kind,
        value=ioc.value,
        expires_at=entry.expires_at,
    ))
    blocklist.replace(
        allowlist=[],
        blocklist=active_block_entries,
        version=blocklist.version,
    )
    return entry, False


def run_alerting(app, *, ioc_id: int | None = None) -> dict[str, Any]:
    """
    Scan all scored IOCs and create alerts for those above threshold.

    Args:
        app: Flask application instance.

    Returns:
        Summary dict with counts.
    """
    with app.app_context():
        threshold: float = app.config.get("ALERT_MIN_SCORE", app.config.get("ANOMALY_ALERT_THRESHOLD", 0.60))
        auto_block_threshold = float(app.config.get("AUTO_BLOCK_MIN_SCORE", 0.75))
        auto_block_ttl = int(app.config.get("AUTO_BLOCK_TTL_SECONDS", 3600))

        scored_query = IOC.query.filter(IOC.risk_score.isnot(None))
        if ioc_id is not None:
            scored_query = scored_query.filter(IOC.id == ioc_id)
        scored_iocs = scored_query.all()
        created = 0
        skipped = 0
        blocks_created = 0
        reviewed = 0
        policy_changed = False
        now = datetime.now(timezone.utc)
        allow_entries = _normalize_entries(AllowEntry.query.filter(
            (AllowEntry.expires_at.is_(None)) | (AllowEntry.expires_at > now)
        ).all())
        allowlist = EnforcementLists()
        allowlist.replace(allowlist=allow_entries, blocklist=[], version=1)
        active_block_entries = _normalize_entries(BlockEntry.query.filter(
            BlockEntry.active.is_(True),
            (BlockEntry.expires_at.is_(None)) | (BlockEntry.expires_at > now),
        ).all())
        blocklist = EnforcementLists()
        blocklist.replace(
            allowlist=[],
            blocklist=active_block_entries,
            version=1,
        )

        for ioc in scored_iocs:
            fresh_risk_score = score_ioc(ioc, fresh_only=True, now=now)
            alert = create_alert_if_needed(ioc, ioc.risk_score, threshold)
            if alert:
                created += 1
                if alert.severity in (AlertSeverity.HIGH, AlertSeverity.CRITICAL):
                    _send_email_alert(alert, ioc, app.config)
            else:
                skipped += 1

            if (
                fresh_risk_score >= auto_block_threshold
                and app.config.get("BLOCKING_ENABLED", True)
            ):
                entry, already_blocked = _auto_block_ioc(
                    ioc,
                    risk_score=fresh_risk_score,
                    ttl_seconds=auto_block_ttl,
                    now=now,
                    protected_networks=tuple(app.config.get("PROTECTED_NETWORKS", ())),
                    allowlist=allowlist,
                    blocklist=blocklist,
                    active_block_entries=active_block_entries,
                )
                if entry is not None:
                    blocks_created += 1
                    policy_changed = True
                    continue
                if already_blocked:
                    continue

            if ioc.risk_score >= threshold:
                open_alert = Alert.query.filter_by(
                    ioc_id=ioc.id,
                    status=AlertStatus.OPEN,
                ).first()
                if open_alert is not None and _ensure_review_item(open_alert):
                    reviewed += 1

        policy_version = None
        if policy_changed:
            policy = create_policy_snapshot("system")
            policy_version = policy.version_number
            db.session.commit()
        elif reviewed:
            db.session.commit()

        summary = {
            "checked": len(scored_iocs),
            "alerts_created": created,
            "review_items_open": reviewed,
            "auto_blocks_created": blocks_created,
            "policy_version": policy_version,
            "skipped": skipped,
        }
        logger.info("Alerting run: %s", summary)
        return summary


# ---------------------------------------------------------------------------
# Email notification
# ---------------------------------------------------------------------------

def _send_email_alert(alert: Alert, ioc: IOC, config: dict) -> bool:
    """
    Send an email notification for a high/critical alert.

    Silently returns False if SMTP credentials are not configured.
    """
    smtp_user = config.get("SMTP_USER", "")
    smtp_pass = config.get("SMTP_PASSWORD", "")
    to_addr = config.get("ALERT_EMAIL_TO", "")

    if not all([smtp_user, smtp_pass, to_addr]):
        return False  # email not configured

    subject = f"[WolfEye] {alert.severity.upper()} Alert — {ioc.type.upper()}: {ioc.value[:80]}"
    body = (
        f"WolfEye has detected a {alert.severity.upper()} severity threat:\n\n"
        f"  Indicator : {ioc.value}\n"
        f"  Type      : {ioc.type}\n"
        f"  Source    : {ioc.source}\n"
        f"  Risk score: {alert.risk_score if alert.risk_score is not None else alert.anomaly_score:.4f}\n"
        f"  Severity  : {alert.severity}\n"
        f"  Detected  : {alert.created_at.isoformat()}\n\n"
        f"Log in to the WolfEye dashboard to investigate."
    )

    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = smtp_user
    msg["To"] = to_addr

    try:
        with smtplib.SMTP(config.get("SMTP_HOST", "smtp.gmail.com"), int(config.get("SMTP_PORT", 587))) as smtp:
            smtp.ehlo()
            smtp.starttls()
            smtp.login(smtp_user, smtp_pass)
            smtp.sendmail(smtp_user, [to_addr], msg.as_string())
        logger.info("Alert email sent to %s for IOC %d", to_addr, ioc.id)
        return True
    except Exception as exc:
        logger.error("Failed to send alert email: %s", exc)
        return False

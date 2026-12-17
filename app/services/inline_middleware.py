"""Inline adapters for Flask middleware and reverse-proxy deployments."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import threading
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

import requests
from werkzeug.wrappers import Request, Response
from werkzeug.wsgi import ClosingIterator

from core.inline_policy import InlinePolicy, InlineRequest, InlineResult
from core.lists import EnforcementLists, ListEntry
from core.rate import RateEngine

logger = logging.getLogger(__name__)
HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


def build_policy(config: Any, *, lists: EnforcementLists | None = None) -> InlinePolicy:
    """Build a policy from application configuration.

    The caller may replace the list snapshot periodically from
    ``/api/enforcement/lists`` when running a separate data-plane process.
    """
    enforcement_lists = lists or EnforcementLists()
    if config.get("CONTROL_PLANE_URL"):
        enforcement_lists.blocking_enabled = False
    rate_engine = RateEngine(
        requests_limit=config.get("RATE_LIMIT_REQUESTS", 100),
        connections_limit=config.get("RATE_LIMIT_CONNECTIONS", 50),
        window_seconds=config.get("RATE_WINDOW_SECONDS", 10),
        escalation_minutes=tuple(config.get("BLOCK_ESCALATION", [10, 60, 1440])),
        own_networks=tuple(config.get("OWN_NETWORKS", ())),
    )
    model_scorer = None
    if config.get("FLOW_MODEL_MODE", "shadow") in {"shadow", "advisory"}:
        from app.services.flow_model import LiveFlowModel

        model_scorer = LiveFlowModel(
            config.get("FLOW_MODEL_MODE", "shadow"),
            feature_parity_validated=config.get("FLOW_FEATURES_PARITY_VALIDATED", False),
        )
    return InlinePolicy(
        lists=enforcement_lists,
        rate_engine=rate_engine,
        model_scorer=model_scorer,
        blocking_enabled=(
            config.get("BLOCKING_ENABLED", True) and enforcement_lists.blocking_enabled
        ),
        dry_run=config.get("DRY_RUN", False),
        protected_networks=tuple(config.get("PROTECTED_NETWORKS", ())),
    )


class FlaskInlineMiddleware:
    """WSGI middleware for Mode 2 and as the request side of Mode 1.

    Suspicious requests are never rejected here. Only an active blocklist match
    or the rule-based rate engine can produce a rejecting response.
    """

    def __init__(
        self,
        application: Callable,
        policy: InlinePolicy,
        *,
        mode: str = "middleware",
        node_id: str = "default-node",
        on_review: Callable[[InlineRequest, InlineResult], None] | None = None,
        upstream_urls: tuple[str, ...] = (),
        upstream_timeout: float = 30,
    ) -> None:
        if mode not in {"gateway", "middleware", "host"}:
            raise ValueError("mode must be gateway, middleware or host")
        if mode == "gateway" and not upstream_urls:
            raise ValueError("gateway mode requires at least one UPSTREAM_URLS entry")
        for upstream_url in upstream_urls:
            parsed = urlsplit(upstream_url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "UPSTREAM_URLS entries must be absolute HTTP(S) URLs without a query or fragment"
                )
        if not math.isfinite(upstream_timeout) or upstream_timeout <= 0:
            raise ValueError("upstream timeout must be positive")
        self.application = application
        self.policy = policy
        self.mode = mode
        self.node_id = node_id
        self.on_review = on_review
        self.upstream_urls = tuple(upstream_urls)
        self.upstream_timeout = upstream_timeout
        self._upstream_index = 0
        self._upstream_lock = threading.Lock()

    def __call__(self, environ: dict[str, Any], start_response: Callable) -> Any:
        request = Request(environ)
        source_ip = request.remote_addr or "0.0.0.0"
        observation = InlineRequest(
            source_ip=source_ip,
            host=request.host,
            url=request.url,
            new_connection=request.headers.get("Connection", "").lower() == "upgrade",
            metadata={
                "method": request.method,
                "path": request.path,
                "user_agent": request.user_agent.string if request.user_agent else None,
                "flow_features": environ.get("wolfeye.flow_features"),
            },
        )
        result = self.policy.evaluate(observation)
        if result.decision.value == "blocked":
            status = "429 Too Many Requests" if result.rate.exceeded else "403 Forbidden"
            response = Response(
                "Request blocked by WolfEye\n",
                status=status,
                content_type="text/plain",
                headers={"X-WolfEye-Decision": result.decision.value},
            )
            return response(environ, start_response)
        if result.decision.value == "review" and self.on_review is not None:
            self.on_review(observation, result)
        environ["wolfeye.result"] = result
        environ["wolfeye.node_id"] = self.node_id
        if self.mode == "gateway":
            return self._proxy_request(request, start_response, source_ip)
        return self.application(environ, start_response)

    def _proxy_request(
        self,
        request: Request,
        start_response: Callable,
        source_ip: str,
    ) -> Any:
        if request.headers.get("Upgrade"):
            response = Response(
                "WebSocket upgrades are not supported by this gateway\n",
                status=501,
                content_type="text/plain",
            )
            return response(request.environ, start_response)

        with self._upstream_lock:
            upstream = self.upstream_urls[self._upstream_index]
            self._upstream_index = (self._upstream_index + 1) % len(self.upstream_urls)

        raw_uri = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI")
        if raw_uri:
            parsed_uri = urlsplit(raw_uri)
            path = parsed_uri.path
            query = parsed_uri.query
        else:
            path = request.path
            query = request.query_string.decode("latin-1")
        target_url = f"{upstream.rstrip('/')}/{path.lstrip('/')}"
        if query:
            target_url = f"{target_url}?{query}"

        connection_headers = {
            token.strip().lower()
            for token in request.headers.get("Connection", "").split(",")
            if token.strip()
        }
        headers = {
            name: value
            for name, value in request.headers.items()
            if name.lower() not in HOP_BY_HOP_HEADERS | connection_headers
            and name.lower() != "host"
            and not name.lower().startswith("x-forwarded-")
        }
        headers["X-Forwarded-For"] = source_ip
        headers["X-Forwarded-Host"] = request.host
        headers["X-Forwarded-Proto"] = request.scheme

        try:
            upstream_response = requests.request(
                request.method,
                target_url,
                headers=headers,
                data=request.stream,
                timeout=self.upstream_timeout,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException as exc:
            logger.warning("Gateway upstream failed (%s)", type(exc).__name__)
            response = Response(
                "WolfEye upstream unavailable\n",
                status=502,
                content_type="text/plain",
            )
            return response(request.environ, start_response)

        response_connection_headers = {
            token.strip().lower()
            for token in upstream_response.headers.get("Connection", "").split(",")
            if token.strip()
        }
        response_headers = [
            (name, value)
            for name, value in upstream_response.headers.items()
            if name.lower() not in (
                HOP_BY_HOP_HEADERS
                | response_connection_headers
                | {"content-encoding", "content-length"}
            )
        ]
        start_response(
            f"{upstream_response.status_code} {upstream_response.reason or 'Upstream'}",
            response_headers,
        )
        return ClosingIterator(
            upstream_response.iter_content(chunk_size=64 * 1024),
            upstream_response.close,
        )


def refresh_lists(target: EnforcementLists, payload: dict[str, Any]) -> None:
    """Atomically load the JSON shape returned by the enforcement API."""
    def entries(values: Any) -> list[ListEntry]:
        if not isinstance(values, list):
            raise ValueError("enforcement list must be an array")
        parsed = []
        for item in values:
            if not isinstance(item, dict) or not item.get("kind") or not item.get("value"):
                raise ValueError("enforcement list contains an invalid entry")
            parsed.append(ListEntry(
                kind=str(item["kind"]),
                value=str(item["value"]),
                expires_at=(
                    datetime.fromisoformat(str(item["expires_at"]).replace("Z", "+00:00"))
                    if item.get("expires_at")
                    else None
                ),
            ))
        return parsed

    raw_version = payload.get("version")
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise ValueError("enforcement policy version must be an integer")
    version = raw_version
    if version < 1:
        raise ValueError("enforcement policy version must be positive")
    if version < target.version:
        raise ValueError("stale enforcement policy snapshot")
    blocking_enabled = payload.get("blocking_enabled", True)
    if not isinstance(blocking_enabled, bool):
        raise ValueError("blocking_enabled must be a boolean")
    if not isinstance(payload.get("allowlist"), list) or not isinstance(payload.get("blocklist"), list):
        raise ValueError("enforcement snapshot must include allowlist and blocklist arrays")
    checksum = payload.get("checksum")
    if checksum is not None:
        content = {
            "version": version,
            "blocking_enabled": blocking_enabled,
            "allowlist": payload.get("allowlist"),
            "blocklist": payload.get("blocklist"),
        }
        serialized = json.dumps(content, sort_keys=True, separators=(",", ":"))
        actual = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        if not isinstance(checksum, str) or not hmac.compare_digest(checksum, actual):
            raise ValueError("enforcement policy checksum mismatch")
    if version == target.version and target.checksum and checksum != target.checksum:
        raise ValueError("same-version enforcement policy checksum mismatch")
    target.replace(
        allowlist=entries(payload.get("allowlist", [])),
        blocklist=entries(payload.get("blocklist", [])),
        version=version,
        blocking_enabled=blocking_enabled,
        checksum=checksum,
    )
    if target.version != version:
        raise ValueError("stale enforcement policy snapshot")

"""Shared HTTP transport and sync-history helpers for provider adapters."""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from app import db
from app.models.runtime import IntegrationSync

logger = logging.getLogger(__name__)


class ProviderClient:
    """HTTP transport with bounded retries, rate-limit backoff, and GET caching."""

    def __init__(
        self,
        *,
        cache_seconds: int = 60,
        cache_size: int = 512,
        retries: int = 3,
    ) -> None:
        retry = Retry(
            total=retries,
            connect=retries,
            read=retries,
            status=retries,
            backoff_factor=0.25,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "POST"}),
            respect_retry_after_header=True,
        )
        self._session = requests.Session()
        self._session.mount("http://", HTTPAdapter(max_retries=retry))
        self._session.mount("https://", HTTPAdapter(max_retries=retry))
        self._no_retry_session = requests.Session()
        self._no_retry_session.mount("http://", HTTPAdapter(max_retries=0))
        self._no_retry_session.mount("https://", HTTPAdapter(max_retries=0))
        self._cache_seconds = cache_seconds
        self._cache_size = cache_size
        self._cache: OrderedDict[str, tuple[float, int, dict, bytes, str, str]] = (
            OrderedDict()
        )
        self._lock = threading.RLock()
        self._last_request: dict[str, float] = {}

    def request(
        self,
        provider: str,
        method: str,
        url: str,
        *,
        use_cache: bool = True,
        retry: bool = True,
        **kwargs: Any,
    ) -> requests.Response:
        method = method.upper()
        cache_key = (
            self._cache_key(method, url, kwargs)
            if method == "GET" and use_cache
            else None
        )
        now = time.monotonic()
        if cache_key is not None:
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached is not None and cached[0] > now:
                    self._cache.move_to_end(cache_key)
                    return self._response_from_cache(url, cached)
                self._cache.pop(cache_key, None)

        with self._lock:
            previous = self._last_request.get(provider)
            if previous is not None:
                delay = 0.1 - (now - previous)
                if delay > 0:
                    time.sleep(delay)
            self._last_request[provider] = time.monotonic()
        session = self._session if retry else self._no_retry_session
        response = session.request(method, url, **kwargs)
        if cache_key is not None and response.ok and self._cache_seconds > 0:
            cached = (
                time.monotonic() + self._cache_seconds,
                response.status_code,
                dict(response.headers),
                response.content,
                response.encoding or "utf-8",
                response.url,
            )
            with self._lock:
                self._cache[cache_key] = cached
                self._cache.move_to_end(cache_key)
                while len(self._cache) > self._cache_size:
                    self._cache.popitem(last=False)
        return response

    def get(self, provider: str, url: str, **kwargs: Any) -> requests.Response:
        return self.request(provider, "GET", url, **kwargs)

    def post(self, provider: str, url: str, **kwargs: Any) -> requests.Response:
        return self.request(provider, "POST", url, **kwargs)

    @staticmethod
    def _cache_key(method: str, url: str, kwargs: dict[str, Any]) -> str:
        headers = kwargs.get("headers") or {}
        material = json.dumps(
            {
                "method": method,
                "url": url,
                "params": kwargs.get("params"),
                "headers": headers,
            },
            sort_keys=True,
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _response_from_cache(url: str, cached: tuple) -> requests.Response:
        _, status, headers, content, encoding, response_url = cached
        response = requests.Response()
        response.status_code = status
        response.headers.update(headers)
        response._content = content
        response.encoding = encoding
        response.url = response_url or url
        response.reason = "Cached"
        return response


provider_client = ProviderClient()


def begin_provider_sync(provider: str, sync_type: str) -> IntegrationSync:
    sync = IntegrationSync(provider=provider, sync_type=sync_type, status="running")
    db.session.add(sync)
    db.session.commit()
    return sync


def finish_provider_sync(
    sync: IntegrationSync,
    *,
    status: str,
    processed: int = 0,
    created: int = 0,
    updated: int = 0,
    error: str | None = None,
) -> None:
    sync.status = status
    sync.completed_at = datetime.now(timezone.utc)
    sync.records_processed = processed
    sync.records_created = created
    sync.records_updated = updated
    sync.error_summary = error
    db.session.commit()


def fail_provider_sync(sync: IntegrationSync, error: Exception) -> IntegrationSync:
    sync_id = sync.id
    db.session.rollback()
    persisted = db.session.get(IntegrationSync, sync_id)
    if persisted is None:
        raise RuntimeError("provider sync history row disappeared") from error
    finish_provider_sync(
        persisted,
        status="failed",
        error=f"{persisted.provider} {persisted.sync_type} failed ({type(error).__name__})",
    )
    logger.error(
        "%s %s failed (%s)",
        persisted.provider,
        persisted.sync_type,
        type(error).__name__,
    )
    return persisted

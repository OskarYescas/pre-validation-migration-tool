"""Async HTTP client protocol and pooled aiohttp implementation with adaptive throttling."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlparse

from validator.core.rate_limiter import AdaptiveThrottle, compute_backoff_seconds

_LOG = logging.getLogger(__name__)
RETRYABLE_STATUS_CODES = {429, 502, 503, 504}
_QUOTA_403_MARKERS = (
    "quota exceeded",
    "ratelimitexceeded",
    "userratelimitexceeded",
    "queries per minute",
)
_NON_RETRYABLE_403_MARKERS = (
    "accessnotconfigured",
    "has not been used in project",
)


def is_quota_exceeded_403(status: int, body: str) -> bool:
    """Returns True for Google-style HTTP 403 rate/quota limit responses safe to retry."""
    if status != 403 or not body:
        return False
    lower = body.lower()
    if any(marker in lower for marker in _NON_RETRYABLE_403_MARKERS):
        return False
    return any(marker in lower for marker in _QUOTA_403_MARKERS)


@dataclass(slots=True)
class HttpResponse:
    status: int
    body: str
    headers: dict[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        if not self.body:
            return {}
        return json.loads(self.body)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


class HttpClient(Protocol):
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any | None = None,
        data: dict[str, str] | str | None = None,
        timeout: float = 30.0,
        max_retries: int | None = None,
    ) -> HttpResponse: ...


class AiohttpClient:
    """Async HTTP client backed by pooled aiohttp with Retry-After and adaptive 429 throttling."""

    def __init__(
        self,
        *,
        max_retries: int = 4,
        pool_limit: int = 120,
        limit_per_host: int = 60,
    ) -> None:
        self._max_retries = max_retries
        self._pool_limit = pool_limit
        self._limit_per_host = limit_per_host
        self._session: Any = None
        self._throttle = AdaptiveThrottle()

    async def __aenter__(self) -> AiohttpClient:  # noqa: PYI034
        try:
            import aiohttp  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "aiohttp is required for live API calls. Run: pip install aiohttp"
            ) from exc
        connector = aiohttp.TCPConnector(
            limit=self._pool_limit,
            limit_per_host=self._limit_per_host,
            ttl_dns_cache=300,
            enable_cleanup_closed=True,
        )
        self._session = aiohttp.ClientSession(connector=connector)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    def record_throttle(self, url: str, retry_after_s: float = 0.0) -> None:
        """Records an external throttle signal (e.g. from Graph $batch inner 429) for adaptive pacing."""
        self._throttle.record_429(urlparse(url).netloc.lower(), retry_after_s)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any | None = None,
        data: dict[str, str] | str | None = None,
        timeout: float = 30.0,
        max_retries: int | None = None,
    ) -> HttpResponse:
        if self._session is None:
            raise RuntimeError("AiohttpClient must be used inside 'async with'.")
        import aiohttp  # type: ignore[import-not-found]

        retries = self._max_retries if max_retries is None else max(0, max_retries)
        host = urlparse(url).netloc.lower()
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            await self._throttle.wait_if_needed(host)
            try:
                async with self._session.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json_body,
                    data=data,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                ) as resp:
                    text = await resp.text()
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    is_quota_403 = is_quota_exceeded_403(resp.status, text)
                    if resp.status == 429 or is_quota_403:
                        delay = compute_backoff_seconds(
                            attempt,
                            resp_headers.get("retry-after"),
                            base=2.0 if is_quota_403 else 1.0,
                        )
                        self._throttle.record_429(host, delay)
                        _LOG.warning(
                            "HTTP %d (%s) from %s (attempt %d/%d, retry_after=%s, backoff=%.2fs)",
                            resp.status,
                            "quota/rate-limit" if is_quota_403 else "429",
                            host,
                            attempt + 1,
                            retries + 1,
                            resp_headers.get("retry-after"),
                            delay,
                        )
                        if attempt < retries:
                            await asyncio.sleep(delay)
                            continue
                    elif resp.status in RETRYABLE_STATUS_CODES and attempt < retries:
                        delay = compute_backoff_seconds(
                            attempt, resp_headers.get("retry-after")
                        )
                        await asyncio.sleep(delay)
                        continue
                    elif 200 <= resp.status < 300:
                        self._throttle.record_success(host)
                    return HttpResponse(
                        status=resp.status, body=text, headers=resp_headers
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_exc = exc
                if attempt < retries:
                    await asyncio.sleep(compute_backoff_seconds(attempt))
                    continue
                raise
        raise RuntimeError(f"HTTP request failed after retries: {last_exc}")

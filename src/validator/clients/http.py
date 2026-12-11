"""Async HTTP client protocol and pooled aiohttp implementation with JSON/form support."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any, Protocol

from validator.core.rate_limiter import compute_backoff_seconds

RETRYABLE_STATUS_CODES = {429, 502, 503, 504}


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
    ) -> HttpResponse: ...


class AiohttpClient:
    """Async HTTP client backed by pooled aiohttp with Retry-After and exponential backoff."""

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
    ) -> HttpResponse:
        if self._session is None:
            raise RuntimeError("AiohttpClient must be used inside 'async with'.")
        import aiohttp  # type: ignore[import-not-found]

        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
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
                    if (
                        resp.status in RETRYABLE_STATUS_CODES
                        and attempt < self._max_retries
                    ):
                        delay = compute_backoff_seconds(
                            attempt, resp_headers.get("retry-after")
                        )
                        await asyncio.sleep(delay)
                        continue
                    return HttpResponse(
                        status=resp.status, body=text, headers=resp_headers
                    )
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    await asyncio.sleep(compute_backoff_seconds(attempt))
                    continue
                raise
        raise RuntimeError(f"HTTP request failed after retries: {last_exc}")

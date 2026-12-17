"""Shared Microsoft Graph helpers (safe pagination, JSON $batch, error extraction, OData escaping)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode, urlparse

from validator.clients.http import RETRYABLE_STATUS_CODES, HttpClient, HttpResponse
from validator.core.rate_limiter import compute_backoff_seconds

DEFAULT_MAX_PAGES = 50
GRAPH_BATCH_LIMIT = 20


@dataclass(slots=True)
class BatchSubrequest:
    id: str
    url: str  # Relative to Graph base URL (e.g., "/users/u1/mailFolders?$top=1")
    method: str = "GET"
    headers: dict[str, str] | None = None


def build_relative_url(path: str, params: dict[str, str] | None = None) -> str:
    """Formats a Graph-relative path + optional query parameters for JSON $batch."""
    if not params:
        return path
    return f"{path}?{urlencode(params)}"


def extract_graph_error(resp: HttpResponse) -> tuple[str, str]:
    """Extracts Graph error code and message from an HTTP response."""
    try:
        payload = resp.json()
        err = payload.get("error") or {}
        return str(err.get("code", "")), str(err.get("message", ""))
    except ValueError:
        return "", resp.body[:300]


def escape_odata_string(value: str) -> str:
    """Escapes a string literal for safe embedding inside single-quoted OData expressions."""
    return value.replace("'", "''")


def _is_same_origin(base_url: str, next_url: str) -> bool:
    """Ensures @odata.nextLink stays on the same scheme and host before sending Bearer tokens."""
    base = urlparse(base_url)
    nxt = urlparse(next_url)
    if nxt.scheme.lower() != base.scheme.lower():
        return False
    return nxt.netloc.lower() == base.netloc.lower()


async def fetch_graph_pages(
    http: HttpClient,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, str] | None = None,
    max_pages: int = DEFAULT_MAX_PAGES,
    get_headers: Callable[[], Awaitable[dict[str, str]]] | None = None,
    cancel_event: asyncio.Event | None = None,
    require_complete: bool = False,
    on_page: Callable[[int, int], None] | None = None,
) -> tuple[list[dict[str, Any]] | None, HttpResponse]:
    """Fetches a Microsoft Graph collection following `@odata.nextLink` pagination.

    Returns `(items, last_response)`. If any page fails — or when `require_complete=True`
    and pagination is cancelled, truncated at `max_pages`, or rejected — returns `(None, last_response)`.
    """
    items: list[dict[str, Any]] = []
    next_url: str | None = url
    next_params = params
    seen_urls: set[str] = set()
    last_resp = HttpResponse(status=200, body="{}")
    completed_cleanly = False

    for _ in range(max(1, max_pages)):
        if cancel_event is not None and cancel_event.is_set():
            if require_complete:
                return None, last_resp
            break
        if not next_url or next_url in seen_urls:
            if require_complete and next_url in seen_urls:
                return None, last_resp
            completed_cleanly = not next_url
            break
        seen_urls.add(next_url)

        req_headers = await get_headers() if get_headers is not None else headers
        resp = await http.request(
            "GET",
            next_url,
            headers=req_headers,
            params=next_params,
        )
        last_resp = resp
        if not resp.ok:
            return None, resp

        try:
            payload = resp.json()
        except ValueError:
            return (None if require_complete else items), resp

        page_items = payload.get("value") or []
        if isinstance(page_items, list):
            items.extend(item for item in page_items if isinstance(item, dict))
        if on_page is not None:
            on_page(len(seen_urls), len(items))

        raw_next = payload.get("@odata.nextLink")
        if isinstance(raw_next, str) and raw_next.strip():
            candidate = raw_next.strip()
            if not _is_same_origin(url, candidate):
                if require_complete:
                    return None, last_resp
                break
            next_url = candidate
            next_params = None
        else:
            completed_cleanly = True
            break

    if require_complete and not completed_cleanly:
        return None, last_resp

    return items, last_resp


async def execute_graph_batch(
    http: HttpClient,
    base_url: str,
    get_headers: Callable[[], Awaitable[dict[str, str]]],
    subrequests: list[BatchSubrequest],
    *,
    max_retries: int = 3,
    cancel_event: asyncio.Event | None = None,
) -> dict[str, HttpResponse]:
    """Executes up to 20 sub-requests per POST {base_url}/$batch call with sub-request 429 retries."""
    if not subrequests:
        return {}

    results: dict[str, HttpResponse] = {}
    batch_url = f"{base_url.rstrip('/')}/$batch"

    for start in range(0, len(subrequests), GRAPH_BATCH_LIMIT):
        if cancel_event is not None and cancel_event.is_set():
            break
        pending = list(subrequests[start : start + GRAPH_BATCH_LIMIT])

        for attempt in range(max_retries + 1):
            if cancel_event is not None and cancel_event.is_set():
                break
            req_headers = {**(await get_headers()), "Content-Type": "application/json"}
            body = {
                "requests": [
                    {
                        "id": sub.id,
                        "method": sub.method,
                        "url": sub.url,
                        **({"headers": sub.headers} if sub.headers else {}),
                    }
                    for sub in pending
                ]
            }
            # Pass max_retries=0 to the outer HTTP client so execute_graph_batch owns ONE unified
            # retry budget (eliminating outer * inner retry multiplication under 429 bursts).
            try:
                resp = await http.request(
                    "POST",
                    batch_url,
                    headers=req_headers,
                    json_body=body,
                    max_retries=0,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                if attempt < max_retries:
                    await asyncio.sleep(compute_backoff_seconds(attempt))
                    continue
                err_resp = HttpResponse(
                    status=503, body=json.dumps({"error": {"code": "TransportError", "message": str(exc)}})
                )
                for sub in pending:
                    results[sub.id] = err_resp
                break
            if not resp.ok:
                if resp.status in RETRYABLE_STATUS_CODES and attempt < max_retries:
                    delay = compute_backoff_seconds(
                        attempt, resp.headers.get("retry-after")
                    )
                    if resp.status == 429:
                        rec = getattr(http, "record_throttle", None)
                        if callable(rec):
                            rec(batch_url, delay)
                    await asyncio.sleep(delay)
                    continue
                # Batch call failed permanently or exhausted retries; return error for remaining items.
                for sub in pending:
                    results[sub.id] = resp
                break

            try:
                payload = resp.json()
            except ValueError:
                for sub in pending:
                    results[sub.id] = HttpResponse(status=502, body=resp.body)
                break

            sub_responses = payload.get("responses") or []
            by_id = {
                str(r.get("id", "")): r for r in sub_responses if isinstance(r, dict)
            }
            retry_next: list[BatchSubrequest] = []
            max_retry_after: float = 0.0

            for sub in pending:
                raw_sub = by_id.get(sub.id)
                if raw_sub is None:
                    results[sub.id] = HttpResponse(
                        status=502, body='{"error":{"code":"MissingBatchResponse"}}'
                    )
                    continue
                status = int(raw_sub.get("status", 500))
                raw_headers = {
                    str(k).lower(): str(v)
                    for k, v in (raw_sub.get("headers") or {}).items()
                }
                sub_body_obj = raw_sub.get("body")
                if isinstance(sub_body_obj, str):
                    sub_body = sub_body_obj
                elif sub_body_obj is None:
                    sub_body = ""
                else:
                    sub_body = json.dumps(sub_body_obj)

                if status in RETRYABLE_STATUS_CODES and attempt < max_retries:
                    retry_next.append(sub)
                    delay = compute_backoff_seconds(attempt, raw_headers.get("retry-after"))
                    if status == 429:
                        rec = getattr(http, "record_throttle", None)
                        if callable(rec):
                            rec(batch_url, delay)
                    max_retry_after = max(max_retry_after, delay)
                else:
                    results[sub.id] = HttpResponse(
                        status=status, body=sub_body, headers=raw_headers
                    )

            if not retry_next:
                break
            pending = retry_next
            await asyncio.sleep(max_retry_after)

    return results

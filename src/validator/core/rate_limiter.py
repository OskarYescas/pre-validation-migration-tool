"""Async worker-pool concurrency, Retry-After / HTTP-date backoff, and adaptive throttling."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import TypeVar

T = TypeVar("T")

MAX_SERVER_RETRY_AFTER_SECONDS = 120.0


async def run_bounded(
    items: list[T],
    worker: Callable[[T], Awaitable[None]],
    *,
    concurrency: int = 24,
    cancel_event: asyncio.Event | None = None,
) -> None:
    """Runs an async worker across items using a fixed worker pool (O(concurrency) tasks, not O(N))."""
    if not items:
        return
    num_workers = min(len(items), max(1, concurrency))
    index = 0
    total = len(items)

    async def _worker_loop() -> None:
        nonlocal index
        while True:
            if cancel_event is not None and cancel_event.is_set():
                return
            if index >= total:
                return
            item = items[index]
            index += 1
            await worker(item)

    await asyncio.gather(*(_worker_loop() for _ in range(num_workers)))


def parse_retry_after_seconds(
    retry_after_header: str | None,
    *,
    now: datetime | None = None,
) -> float | None:
    """Parses a Retry-After header as either delta-seconds or an RFC 7231 HTTP-date."""
    if not retry_after_header:
        return None
    raw = retry_after_header.strip()
    if not raw:
        return None

    # 1) Delta-seconds (e.g., "15" or "1.5")
    try:
        return max(0.0, float(raw))
    except ValueError:
        pass

    # 2) HTTP-date (e.g., "Fri, 11 Dec 2026 19:20:00 GMT")
    try:
        target = parsedate_to_datetime(raw)
        if target is None:
            return None
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        ref = now if now is not None else datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        return max(0.0, (target - ref).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def compute_backoff_seconds(
    attempt: int,
    retry_after_header: str | None = None,
    *,
    base: float = 1.0,
    cap: float = 30.0,
    retry_after_cap: float = MAX_SERVER_RETRY_AFTER_SECONDS,
    now: datetime | None = None,
) -> float:
    """Computes retry backoff, honoring explicit Retry-After (seconds or HTTP-date) up to 120s."""
    parsed = parse_retry_after_seconds(retry_after_header, now=now)
    if parsed is not None:
        clamped = min(retry_after_cap, parsed)
        if clamped <= 0.0:
            return 0.0
        # Slight positive jitter (up to 1s) prevents concurrent workers waking in lockstep.
        jitter = random.uniform(0.0, min(1.0, 0.1 * clamped))
        return min(retry_after_cap, clamped + jitter)

    exp = min(cap, base * (2**attempt))
    return exp + random.uniform(0.0, 0.25 * exp)


class AdaptiveThrottle:
    """Lightweight per-host adaptive pacing when HTTP 429 bursts occur.

    - On HTTP 429: ramps up a gentle per-host pacing delay (up to `max_delay_s`) and records
      a shared host cooldown window if the server supplied a Retry-After delay.
    - On 2xx responses: decays the pacing delay smoothly back to 0 so normal throughput resumes.
    """

    def __init__(
        self,
        *,
        step_s: float = 0.15,
        max_delay_s: float = 2.0,
        decay: float = 0.8,
        max_shared_cooldown_s: float = 30.0,
    ) -> None:
        self._step_s = step_s
        self._max_delay_s = max_delay_s
        self._decay = decay
        self._max_shared_cooldown_s = max_shared_cooldown_s
        self._delay_by_host: dict[str, float] = {}
        self._cooldown_until: dict[str, float] = {}

    def current_delay(self, host: str) -> float:
        return self._delay_by_host.get(host.lower(), 0.0)

    def record_429(self, host: str, retry_after_s: float = 0.0) -> None:
        key = host.lower()
        cur = self._delay_by_host.get(key, 0.0)
        self._delay_by_host[key] = min(self._max_delay_s, cur + self._step_s)
        if retry_after_s > 0.0:
            cooldown = min(self._max_shared_cooldown_s, retry_after_s)
            deadline = time.monotonic() + cooldown
            if deadline > self._cooldown_until.get(key, 0.0):
                self._cooldown_until[key] = deadline

    def record_success(self, host: str) -> None:
        key = host.lower()
        cur = self._delay_by_host.get(key, 0.0)
        if cur > 0.0:
            nxt = cur * self._decay
            if nxt < 0.02:
                self._delay_by_host.pop(key, None)
            else:
                self._delay_by_host[key] = nxt

    async def wait_if_needed(self, host: str) -> float:
        """Waits for any active shared cooldown or adaptive pacing delay; returns seconds slept."""
        key = host.lower()
        now = time.monotonic()
        rem_cooldown = max(0.0, self._cooldown_until.get(key, 0.0) - now)
        pacing = self._delay_by_host.get(key, 0.0)
        wait_s = max(rem_cooldown, pacing)
        if wait_s > 0.0:
            await asyncio.sleep(wait_s)
        return wait_s

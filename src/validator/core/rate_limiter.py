"""Async worker-pool concurrency and exponential backoff utilities (scales to 100K+ rows)."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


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


def compute_backoff_seconds(
    attempt: int,
    retry_after_header: str | None = None,
    *,
    base: float = 1.0,
    cap: float = 30.0,
) -> float:
    """Computes backoff honoring Retry-After headers when present."""
    if retry_after_header:
        try:
            return min(cap, max(0.0, float(retry_after_header.strip())))
        except ValueError:
            pass
    exp = min(cap, base * (2**attempt))
    return exp + random.uniform(0.0, 0.25 * exp)

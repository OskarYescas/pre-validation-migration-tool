"""Background asyncio worker thread with thread-safe progress queue and cancellation."""

from __future__ import annotations

import asyncio
import logging
import queue
import threading
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

_LOG = logging.getLogger(__name__)


@dataclass(slots=True)
class WorkerEvent:
    kind: str  # "progress" | "log" | "done" | "error"
    payload: Any = None


class AsyncTaskHandle:
    """Runs an async coroutine in a background daemon thread with cancel & event polling."""

    def __init__(self) -> None:
        self.events: queue.Queue[WorkerEvent] = queue.Queue()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._cancel_event: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._running = False
        self._lock = threading.Lock()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def has_pending_work(self) -> bool:
        """Atomically returns True while the task is running or still has unread events."""
        with self._lock:
            return self._running or not self.events.empty()

    def start(
        self,
        coro_factory: Callable[[asyncio.Event, Callable[[WorkerEvent], None]], Awaitable[Any]],
    ) -> None:
        with self._lock:
            if self._running:
                raise RuntimeError("A validation task is already running.")
            self._running = True
            while True:
                try:
                    self.events.get_nowait()
                except queue.Empty:
                    break

        def _emit(event: WorkerEvent) -> None:
            self.events.put(event)

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            cancel_event = asyncio.Event()
            with self._lock:
                self._loop = loop
                self._cancel_event = cancel_event
            terminal_event: WorkerEvent = WorkerEvent(kind="error", payload="Task terminated unexpectedly.")
            _LOG.info("Background worker started")
            try:
                result = loop.run_until_complete(coro_factory(cancel_event, _emit))
                terminal_event = WorkerEvent(kind="done", payload=result)
                _LOG.info("Background worker completed cleanly")
            except Exception as exc:  # noqa: BLE001
                _LOG.exception("Background worker failed with unhandled exception")
                terminal_event = WorkerEvent(kind="error", payload=str(exc))
            finally:
                with self._lock:
                    self._loop = None
                    self._cancel_event = None
                with suppress(Exception):
                    loop.close()
                # Atomically enqueue terminal event AND clear _running under the same lock so:
                # 1) has_pending_work() can never see (_running=False, events empty) before "done" lands.
                # 2) Once drain_events() yields "done", is_running is already False for immediate re-runs.
                with self._lock:
                    self.events.put(terminal_event)
                    self._running = False

        self._thread = threading.Thread(target=_runner, daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        with self._lock:
            loop = self._loop
            cancel_event = self._cancel_event
        if loop is not None and cancel_event is not None and not loop.is_closed():
            _LOG.info("Background worker cancellation requested")
            loop.call_soon_threadsafe(cancel_event.set)

    def drain_events(self) -> list[WorkerEvent]:
        items: list[WorkerEvent] = []
        with self._lock:
            while True:
                try:
                    items.append(self.events.get_nowait())
                except queue.Empty:
                    break
        return items

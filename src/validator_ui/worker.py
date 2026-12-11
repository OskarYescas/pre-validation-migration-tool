"""Background asyncio worker thread with thread-safe progress queue and cancellation."""

from __future__ import annotations

import asyncio
import queue
import threading
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any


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

    def start(
        self,
        coro_factory: Callable[[asyncio.Event, Callable[[WorkerEvent], None]], Awaitable[Any]],
    ) -> None:
        with self._lock:
            if self._running:
                raise RuntimeError("A validation task is already running.")
            self._running = True
        self.drain_events()

        def _emit(event: WorkerEvent) -> None:
            self.events.put(event)

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            cancel_event = asyncio.Event()
            with self._lock:
                self._loop = loop
                self._cancel_event = cancel_event
            terminal_event: WorkerEvent
            try:
                result = loop.run_until_complete(coro_factory(cancel_event, _emit))
                terminal_event = WorkerEvent(kind="done", payload=result)
            except Exception as exc:  # noqa: BLE001
                terminal_event = WorkerEvent(kind="error", payload=str(exc))
            finally:
                with self._lock:
                    self._running = False
                    self._loop = None
                    self._cancel_event = None
                loop.close()
            # Emit terminal event AFTER _running is False so immediate re-runs never hit a race.
            _emit(terminal_event)

        self._thread = threading.Thread(target=_runner, daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        with self._lock:
            loop = self._loop
            cancel_event = self._cancel_event
        if loop is not None and cancel_event is not None and not loop.is_closed():
            loop.call_soon_threadsafe(cancel_event.set)

    def drain_events(self) -> list[WorkerEvent]:
        items: list[WorkerEvent] = []
        while True:
            try:
                items.append(self.events.get_nowait())
            except queue.Empty:
                break
        return items

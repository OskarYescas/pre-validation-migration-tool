"""Unit tests for progress callbacks, cancellation, row-subset re-runs, and AsyncTaskHandle."""

from __future__ import annotations

import asyncio
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fakes import FakeGoogleAuth, FakeHttpClient, FakeMsftAuth, json_response
from validator.core.config import AppConfig, GoogleConfig, MsftConfig
from validator.core.models import ValidationProgress
from validator.workloads.mcct.runner import run_mcct_validation
from validator_ui.worker import AsyncTaskHandle, WorkerEvent


class RunnerProgressAndWorkerTests(unittest.TestCase):
    def _build_handler(self, *, fail_row2: bool = True):
        def handler(method, url, headers, params):
            if url.endswith("/users/u1%40contoso.com"):
                return json_response(
                    200,
                    {
                        "id": "u1",
                        "accountEnabled": True,
                        "proxyAddresses": ["SMTP:u1@contoso.com"],
                        "assignedLicenses": [{"skuId": "sku-1"}],
                        "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                    },
                )
            if url.endswith("/users/u2%40contoso.com"):
                return json_response(
                    200,
                    {
                        "id": "u2",
                        "accountEnabled": True,
                        "proxyAddresses": ["SMTP:u2@contoso.com"],
                        "assignedLicenses": [] if fail_row2 else [{"skuId": "sku-1"}],
                        "assignedPlans": (
                            []
                            if fail_row2
                            else [{"service": "exchange", "capabilityStatus": "Enabled"}]
                        ),
                    },
                )
            if url.endswith("/users/u3%40contoso.com"):
                return json_response(
                    200,
                    {
                        "id": "u3",
                        "accountEnabled": True,
                        "proxyAddresses": ["SMTP:u3@contoso.com"],
                        "assignedLicenses": [{"skuId": "sku-1"}],
                        "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                    },
                )
            if "admin.googleapis.com" in url:
                return json_response(200, {"suspended": False, "archived": False})
            if "licensing.googleapis.com" in url:
                return json_response(404, {})
            return json_response(200, {"value": []})

        return handler

    def test_progress_callback_and_only_row_numbers_rerun(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "batch.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "u1@contoso.com,u1@example.com\n"
                "u2@contoso.com,u2@example.com\n"
                "u3@contoso.com,u3@example.com\n",
                encoding="utf-8",
            )
            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", concurrency=1),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com", concurrency=1
                ),
            )
            events: list[ValidationProgress] = []
            report = asyncio.run(
                run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(self._build_handler(fail_row2=True)),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    on_progress=events.append,
                )
            )
            self.assertFalse(report.cancelled)
            self.assertEqual(len(events), 4)  # initial + 3 rows
            self.assertEqual(events[-1].completed, 3)
            self.assertEqual(events[-1].passed, 2)
            self.assertEqual(events[-1].failed, 1)

            # Re-validate only the failed row (row 3 in CSV).
            failed_rows = {r.row_number for r in report.rows if r.status == "FAIL"}
            self.assertEqual(failed_rows, {3})
            rerun = asyncio.run(
                run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(self._build_handler(fail_row2=False)),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    only_row_numbers=failed_rows,
                )
            )
            self.assertEqual([r.row_number for r in rerun.rows], [3])
            self.assertEqual(rerun.rows[0].status, "PASS")

    def test_cancellation_stops_remaining_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "cancel.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "u1@contoso.com,u1@example.com\n"
                "u2@contoso.com,u2@example.com\n"
                "u3@contoso.com,u3@example.com\n",
                encoding="utf-8",
            )
            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", concurrency=1),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com", concurrency=1
                ),
            )

            async def _run_and_cancel():
                cancel_event = asyncio.Event()
                completed_counts: list[int] = []

                def _on_progress(p: ValidationProgress) -> None:
                    completed_counts.append(p.completed)
                    if p.completed >= 1:
                        cancel_event.set()

                return await run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(self._build_handler(fail_row2=True)),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    on_progress=_on_progress,
                    cancel_event=cancel_event,
                )

            report = asyncio.run(_run_and_cancel())
            self.assertTrue(report.cancelled)
            # Row 2 (u1) was checked and passed; rows 3 & 4 (u2, u3) must be SKIPPED, NEVER PASS.
            self.assertEqual(report.rows[0].status, "PASS")
            self.assertEqual(report.rows[1].findings, [])
            self.assertEqual(report.rows[1].status, "SKIPPED")
            self.assertEqual(report.rows[2].status, "SKIPPED")
            self.assertEqual(report.summary()["skipped_rows"], 2)

    def test_async_task_handle_progress_and_done(self) -> None:
        handle = AsyncTaskHandle()

        async def _coro(cancel_event: asyncio.Event, emit):
            emit(WorkerEvent(kind="log", payload="starting"))
            await asyncio.sleep(0.01)
            return {"ok": True, "cancelled": cancel_event.is_set()}

        handle.start(_coro)
        deadline = time.monotonic() + 2.0
        collected: list[WorkerEvent] = []
        while time.monotonic() < deadline:
            collected.extend(handle.drain_events())
            if any(e.kind == "done" for e in collected):
                break
            time.sleep(0.01)

        kinds = [e.kind for e in collected]
        self.assertIn("log", kinds)
        self.assertIn("done", kinds)
        done_ev = next(e for e in collected if e.kind == "done")
        self.assertEqual(done_ev.payload, {"ok": True, "cancelled": False})

    def test_async_task_handle_supports_immediate_back_to_back_reruns(self) -> None:
        handle = AsyncTaskHandle()
        results: list[int] = []

        for run_num in (1, 2, 3):

            async def _coro(cancel_event: asyncio.Event, emit, n: int = run_num):
                await asyncio.sleep(0.005)
                return n

            handle.start(_coro)
            deadline = time.monotonic() + 2.0
            got_done = False
            while time.monotonic() < deadline:
                for ev in handle.drain_events():
                    if ev.kind == "done":
                        # Crucial: is_running must ALREADY be False when done is received.
                        self.assertFalse(handle.is_running)
                        results.append(ev.payload)
                        got_done = True
                if got_done:
                    break
                time.sleep(0.005)
            self.assertTrue(got_done)

        self.assertEqual(results, [1, 2, 3])

    def test_async_task_handle_never_drops_done_during_slow_loop_close(self) -> None:
        """Regression test: slow loop.close() (e.g. Windows aiohttp shutdown) must not drop 'done'."""
        real_new_loop = asyncio.new_event_loop

        def _slow_close_loop() -> asyncio.AbstractEventLoop:
            loop = real_new_loop()
            orig_close = loop.close

            def _delayed_close() -> None:
                time.sleep(0.08)
                orig_close()

            loop.close = _delayed_close  # type: ignore[method-assign]
            return loop

        handle = AsyncTaskHandle()
        got_done = False
        payload = None

        async def _coro(cancel_event: asyncio.Event, emit):
            emit(WorkerEvent(kind="progress", payload="100%"))
            return "final-report"

        with mock.patch("validator_ui.worker.asyncio.new_event_loop", side_effect=_slow_close_loop):
            handle.start(_coro)
            # Mimic BaseWorkloadView._poll_worker strictly: stop polling once has_pending_work() is False.
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                for ev in handle.drain_events():
                    if ev.kind == "done":
                        self.assertFalse(handle.is_running)
                        got_done = True
                        payload = ev.payload
                if got_done:
                    break
                if not handle.has_pending_work():
                    break
                time.sleep(0.005)

        self.assertTrue(got_done, "Poller stopped before receiving terminal 'done' event!")
        self.assertEqual(payload, "final-report")
        self.assertFalse(handle.has_pending_work())


if __name__ == "__main__":
    unittest.main()

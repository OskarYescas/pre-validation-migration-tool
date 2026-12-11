"""Unit tests for MCCT (Exchange Online <-> Google Workspace) validator."""

from __future__ import annotations

import asyncio
import tempfile
import threading
import time
import unittest
from pathlib import Path

from fakes import FakeGoogleAuth, FakeHttpClient, FakeMsftAuth, json_response
from validator.core.config import AppConfig, GoogleConfig, MsftConfig
from validator.core.models import IssueCode
from validator.workloads.mcct.runner import run_mcct_validation


class McctValidatorTests(unittest.TestCase):
    def test_detects_alias_unlicensed_and_google_ou_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "alias@contoso.com,user1@example.com\n"
                "nomailbox@contoso.com,archived@example.com\n"
                "healthy@contoso.com,healthy@example.com\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                # MSFT Graph users
                if "/users/alias%40contoso.com" in url and url.endswith("alias%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u1",
                            "accountEnabled": True,
                            "mail": "primary@contoso.com",
                            "proxyAddresses": ["SMTP:primary@contoso.com", "smtp:alias@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if "/users/nomailbox%40contoso.com" in url and url.endswith("nomailbox%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u2",
                            "accountEnabled": True,
                            "mail": "nomailbox@contoso.com",
                            "proxyAddresses": ["SMTP:nomailbox@contoso.com"],
                            "assignedLicenses": [],
                            "assignedPlans": [],
                        },
                    )
                if "/users/u2/mailFolders" in url:
                    return json_response(
                        404,
                        {"error": {"code": "MailboxNotEnabledForRESTAPI", "message": "Inactive"}},
                    )
                if "/users/healthy%40contoso.com" in url and url.endswith("healthy%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u3",
                            "accountEnabled": True,
                            "mail": "healthy@contoso.com",
                            "proxyAddresses": ["SMTP:healthy@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                # Google Admin Directory
                if "admin.googleapis.com" in url:
                    if "archived%40example.com" in url:
                        return json_response(200, {"suspended": False, "archived": True})
                    return json_response(200, {"suspended": False, "archived": False})
                # Google Licensing (AU check)
                if "licensing.googleapis.com" in url:
                    if "archived%40example.com" in url:
                        return json_response(200, {"skuId": "1010340001"})
                    return json_response(404, {})
                # Google Gmail deep probe: disable mail for user1
                if "gmail.googleapis.com" in url:
                    token = (headers or {}).get("Authorization", "")
                    if "user1@example.com" in token:
                        return json_response(403, {"error": {"message": "Mail service not enabled"}})
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@example.com"),
            )
            report = asyncio.run(
                run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe=True,
                )
            )

            row1_codes = {f.code for f in report.rows[0].findings}
            row2_codes = {f.code for f in report.rows[1].findings}
            row3_status = report.rows[2].status

            self.assertIn(IssueCode.ALIAS_NOT_PRIMARY_SMTP, row1_codes)
            self.assertIn(IssueCode.SERVICE_DISABLED_IN_OU, row1_codes)
            self.assertIn(IssueCode.UNLICENSED_SOURCE, row2_codes)
            self.assertIn(IssueCode.MAILBOX_NOT_ENABLED, row2_codes)
            self.assertIn(IssueCode.TARGET_USER_ARCHIVED, row2_codes)
            self.assertEqual(row3_status, "PASS")

    def test_tasks_probes_use_valid_msft_and_google_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct_tasks.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "alice@contoso.com,alice@example.com\n",
                encoding="utf-8",
            )
            msft_tasks_calls: list[tuple[str, dict[str, str] | None]] = []
            google_tasks_urls: list[str] = []

            def handler(method, url, headers, params):
                if url.endswith("/users/alice%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u-alice",
                            "accountEnabled": True,
                            "proxyAddresses": ["SMTP:alice@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if "/todo/lists" in url:
                    msft_tasks_calls.append((url, params))
                    # Real Graph To Do rejects $select on /todo/lists.
                    self.assertNotIn("$select", params or {})
                    return json_response(200, {"value": []})
                if "tasks.googleapis.com" in url:
                    google_tasks_urls.append(url)
                    self.assertIn("/users/@me/lists", url)
                    return json_response(200, {"items": []})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe=True,
                )
            )
            self.assertEqual(len(msft_tasks_calls), 1)
            self.assertEqual(len(google_tasks_urls), 1)
            self.assertEqual(report.rows[0].status, "PASS")

    def test_calendar_disabled_in_ou_classified_as_service_disabled_in_ou(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct_cal_off.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "alice@contoso.com,caloff@example.com\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if url.endswith("/users/alice%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u-alice",
                            "accountEnabled": True,
                            "proxyAddresses": ["SMTP:alice@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "calendar/v3/users/me/calendarList" in url:
                    return json_response(
                        403,
                        {
                            "error": {
                                "code": 403,
                                "message": "The user must be signed up for Google Calendar.",
                                "errors": [
                                    {
                                        "domain": "calendar",
                                        "reason": "notACalendarUser",
                                        "message": "The user must be signed up for Google Calendar.",
                                    }
                                ],
                            }
                        },
                    )
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_mcct_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe=True,
                )
            )
            self.assertEqual(len(report.rows[0].findings), 1)
            finding = report.rows[0].findings[0]
            self.assertEqual(finding.code, IssueCode.SERVICE_DISABLED_IN_OU)
            self.assertEqual(finding.service, "calendar")
            self.assertNotIn("\n", finding.message)

    def test_alias_lookup_falls_back_to_proxy_addresses_on_404(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct_alias_404.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "alias@contoso.com,user1@example.com\n"
                "primary.mail@contoso.com,user2@example.com\n"
                "o'brien@contoso.com,user3@example.com\n"
                "missing@contoso.com,user4@example.com\n",
                encoding="utf-8",
            )

            seen_fallback_headers: list[dict[str, str]] = []
            seen_filters: list[str] = []

            def handler(method, url, headers, params):
                # Real Graph returns 404 on /users/{alias} or /users/{mail != UPN}.
                if "/users/alias%40contoso.com" in url:
                    return json_response(404, {"error": {"code": "Request_ResourceNotFound"}})
                if "/users/primary.mail%40contoso.com" in url:
                    return json_response(404, {"error": {"code": "Request_ResourceNotFound"}})
                if "/users/o%27brien%40contoso.com" in url:
                    return json_response(404, {"error": {"code": "Request_ResourceNotFound"}})
                if "/users/missing%40contoso.com" in url:
                    return json_response(404, {"error": {"code": "Request_ResourceNotFound"}})

                # Fallback filter endpoint: GET /v1.0/users?$filter=...
                if url.endswith("/users") and params and "$filter" in params:
                    seen_fallback_headers.append(dict(headers or {}))
                    flt = params["$filter"]
                    seen_filters.append(flt)
                    self.assertEqual(params.get("$count"), "true")
                    if "alias@contoso.com" in flt:
                        return json_response(
                            200,
                            {
                                "value": [
                                    {
                                        "id": "u-alias",
                                        "accountEnabled": True,
                                        "mail": "primary@contoso.com",
                                        "proxyAddresses": [
                                            "SMTP:primary@contoso.com",
                                            "smtp:alias@contoso.com",
                                        ],
                                        "assignedLicenses": [{"skuId": "sku-1"}],
                                        "assignedPlans": [
                                            {"service": "exchange", "capabilityStatus": "Enabled"}
                                        ],
                                    }
                                ]
                            },
                        )
                    if "primary.mail@contoso.com" in flt:
                        return json_response(
                            200,
                            {
                                "value": [
                                    {
                                        "id": "u-primary",
                                        "accountEnabled": True,
                                        "userPrincipalName": "jdoe@contoso.onmicrosoft.com",
                                        "mail": "primary.mail@contoso.com",
                                        "proxyAddresses": ["SMTP:primary.mail@contoso.com"],
                                        "assignedLicenses": [{"skuId": "sku-1"}],
                                        "assignedPlans": [
                                            {"service": "exchange", "capabilityStatus": "Enabled"}
                                        ],
                                    }
                                ]
                            },
                        )
                    if "o''brien@contoso.com" in flt:
                        return json_response(
                            200,
                            {
                                "value": [
                                    {
                                        "id": "u-obrien",
                                        "accountEnabled": True,
                                        "mail": "real.obrien@contoso.com",
                                        "proxyAddresses": [
                                            "SMTP:real.obrien@contoso.com",
                                            "smtp:o'brien@contoso.com",
                                        ],
                                        "assignedLicenses": [{"skuId": "sku-1"}],
                                        "assignedPlans": [
                                            {"service": "exchange", "capabilityStatus": "Enabled"}
                                        ],
                                    }
                                ]
                            },
                        )
                    return json_response(200, {"value": []})

                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_mcct_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )

            self.assertTrue(all(h.get("ConsistencyLevel") == "eventual" for h in seen_fallback_headers))
            self.assertTrue(any("o''brien@contoso.com" in f for f in seen_filters))

            row1_codes = {f.code for f in report.rows[0].findings}
            self.assertIn(IssueCode.ALIAS_NOT_PRIMARY_SMTP, row1_codes)
            self.assertNotIn(IssueCode.SOURCE_USER_NOT_FOUND, row1_codes)

            self.assertEqual(report.rows[1].status, "PASS")

            row3_codes = {f.code for f in report.rows[2].findings}
            self.assertIn(IssueCode.ALIAS_NOT_PRIMARY_SMTP, row3_codes)

            row4_codes = {f.code for f in report.rows[3].findings}
            self.assertIn(IssueCode.SOURCE_USER_NOT_FOUND, row4_codes)

    def test_mail_folder_path_follows_odata_next_link_and_detects_cross_page_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct_folders.csv"
            csv_path.write_text(
                "Source Exchange Email,Source MailFolder,Target GUser\n"
                "alice@contoso.com,Archive/Unique,alice@example.com\n"
                "bob@contoso.com,Archive/DupFolder,bob@example.com\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if url.endswith("/users/alice%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u-alice",
                            "accountEnabled": True,
                            "proxyAddresses": ["SMTP:alice@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if url.endswith("/users/bob%40contoso.com"):
                    return json_response(
                        200,
                        {
                            "id": "u-bob",
                            "accountEnabled": True,
                            "proxyAddresses": ["SMTP:bob@contoso.com"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                # Top-level mailFolders: Archive is only on page 2.
                if url.endswith("/mailFolders") and (params or {}).get("$top") == "250":
                    return json_response(
                        200,
                        {
                            "value": [{"id": "f-inbox", "displayName": "Inbox"}],
                            "@odata.nextLink": f"{url}?$skiptoken=page2",
                        },
                    )
                if "/mailFolders?$skiptoken=page2" in url:
                    return json_response(
                        200,
                        {"value": [{"id": "f-archive", "displayName": "Archive"}]},
                    )
                # childFolders for Archive: split across 2 pages; bob has DupFolder on both pages.
                if "/mailFolders/f-archive/childFolders" in url and "skiptoken=c2" not in url:
                    return json_response(
                        200,
                        {
                            "value": [{"id": "c1", "displayName": "DupFolder"}],
                            "@odata.nextLink": f"{url}?$skiptoken=c2",
                        },
                    )
                if "/mailFolders/f-archive/childFolders?$skiptoken=c2" in url:
                    if "/u-alice/" in url:
                        return json_response(
                            200, {"value": [{"id": "c2", "displayName": "Unique"}]}
                        )
                    return json_response(
                        200, {"value": [{"id": "c2", "displayName": "DupFolder"}]}
                    )
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_mcct_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            self.assertEqual(report.rows[0].status, "PASS")
            bob_codes = {f.code for f in report.rows[1].findings}
            self.assertIn(IssueCode.SOURCE_DUPLICATE_FOLDER_NAME, bob_codes)

    def test_deep_dwd_token_refresh_runs_off_event_loop(self) -> None:
        main_thread_id = threading.get_ident()
        auth_thread_ids: list[int] = []

        class SlowGoogleAuth:
            def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str:
                auth_thread_ids.append(threading.get_ident())
                time.sleep(0.04)
                return f"tok:{subject_email}"

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct_async.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "u1@contoso.com,u1@example.com\n"
                "u2@contoso.com,u2@example.com\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if "/users/u1%40contoso.com" in url or "/users/u2%40contoso.com" in url:
                    email = "u1@contoso.com" if "u1" in url else "u2@contoso.com"
                    return json_response(
                        200,
                        {
                            "id": email,
                            "accountEnabled": True,
                            "proxyAddresses": [f"SMTP:{email}"],
                            "assignedLicenses": [{"skuId": "sku-1"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )

            async def _run_with_heartbeat() -> tuple[int, int]:
                ticks = 0
                done = asyncio.Event()

                async def _heartbeat() -> None:
                    nonlocal ticks
                    while not done.is_set():
                        ticks += 1
                        await asyncio.sleep(0.01)

                hb_task = asyncio.create_task(_heartbeat())
                try:
                    report = await run_mcct_validation(
                        csv_path,
                        cfg,
                        FakeHttpClient(handler),
                        FakeMsftAuth(),
                        SlowGoogleAuth(),
                        deep_probe=True,
                    )
                finally:
                    done.set()
                    await hb_task
                return ticks, len(report.rows)

            ticks, row_count = asyncio.run(_run_with_heartbeat())
            self.assertEqual(row_count, 2)
            # Event loop kept ticking while blocking get_access_token slept in worker threads.
            self.assertGreaterEqual(ticks, 3)
            self.assertTrue(auth_thread_ids)
            self.assertTrue(all(tid != main_thread_id for tid in auth_thread_ids))


if __name__ == "__main__":
    unittest.main()

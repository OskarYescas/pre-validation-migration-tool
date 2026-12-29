"""Unit & scale tests for high-performance features ($batch, prefetch, Smart OU, caching, async DWD)."""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fakes import FakeGoogleAuth, FakeHttpClient, FakeMsftAuth, json_response
from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.clients.http import HttpResponse
from validator.core.checkpoint import CheckpointWriter, load_checkpoint
from validator.core.config import AppConfig, GoogleConfig, McctConfig, MsftConfig, SpOdConfig
from validator.core.models import IssueCode
from validator.core.rate_limiter import (
    AdaptiveThrottle,
    compute_backoff_seconds,
    parse_retry_after_seconds,
    run_bounded,
)
from validator.workloads.mcct.google_mcct import GoogleMcctValidator
from validator.workloads.mcct.runner import run_mcct_validation
from validator.workloads.msft_common import BatchSubrequest, execute_graph_batch
from validator.workloads.prefetch import (
    GoogleUserDirectory,
    compute_prefetch_page_budget,
    prefetch_google_directory,
    prefetch_msft_users,
)
from validator.workloads.preflight import run_preflight
from validator.workloads.sharepoint_onedrive.runner import run_sp_od_validation


def _b64url_decode_json(segment: str) -> dict[str, Any]:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))


class PerformanceTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounded_worker_pool_bounds_concurrency_and_tasks(self) -> None:
        active = 0
        peak = 0
        peak_tasks = 0
        seen: list[int] = []

        async def worker(item: int) -> None:
            nonlocal active, peak, peak_tasks
            active += 1
            peak = max(peak, active)
            peak_tasks = max(peak_tasks, len(asyncio.all_tasks()))
            await asyncio.sleep(0.002)
            seen.append(item * 10)
            active -= 1

        items = list(range(120))
        await run_bounded(items, worker, concurrency=8)
        self.assertEqual(sorted(seen), [i * 10 for i in items])
        self.assertLessEqual(peak, 8)
        self.assertGreaterEqual(peak, 2)
        # Fixed worker pool: total asyncio tasks stay O(concurrency), never O(N)=120.
        self.assertLess(peak_tasks, 25)

    async def test_graph_batch_chunks_and_retries_429_subrequests(self) -> None:
        batch_sizes: list[int] = []
        retried_once = False

        def handler(
            method: str,
            url: str,
            headers: dict[str, str] | None,
            params: dict[str, str] | None,
            json_body: dict[str, Any] | None = None,
        ) -> HttpResponse:
            nonlocal retried_once
            self.assertEqual(method, "POST")
            self.assertTrue(url.endswith("/$batch"))
            reqs = (json_body or {}).get("requests") or []
            batch_sizes.append(len(reqs))
            responses = []
            for req in reqs:
                rid = str(req["id"])
                if rid == "3" and not retried_once:
                    retried_once = True
                    responses.append(
                        {
                            "id": rid,
                            "status": 429,
                            "headers": {"Retry-After": "0"},
                            "body": {"error": {"code": "TooManyRequests"}},
                        }
                    )
                else:
                    responses.append(
                        {
                            "id": rid,
                            "status": 200,
                            "headers": {},
                            "body": {"ok_id": rid},
                        }
                    )
            return json_response(200, {"responses": responses})

        http = FakeHttpClient(handler)  # type: ignore[arg-type]
        subreqs = [BatchSubrequest(id=str(i), url=f"/users/u{i}/mailFolders/inbox") for i in range(25)]

        async def _headers() -> dict[str, str]:
            return {"Authorization": "Bearer tok"}

        res = await execute_graph_batch(
            http,
            "https://graph.microsoft.com/v1.0",
            _headers,
            subreqs,
            max_retries=2,
        )
        # 25 items -> chunk of 20 (with 1 retry of size 1 for id="3") + chunk of 5.
        self.assertEqual(batch_sizes, [20, 1, 5])
        self.assertEqual(len(res), 25)
        self.assertTrue(all(r.ok for r in res.values()))
        self.assertEqual(res["3"].json()["ok_id"], "3")

    async def test_prefetch_msft_and_google_directories_paginated(self) -> None:
        def handler(
            method: str,
            url: str,
            headers: dict[str, str] | None,
            params: dict[str, str] | None,
        ) -> HttpResponse:
            if url == "https://graph.microsoft.com/v1.0/users":
                return json_response(
                    200,
                    {
                        "value": [
                            {
                                "id": "m1",
                                "userPrincipalName": "alice@contoso.com",
                                "mail": "alice@contoso.com",
                                "proxyAddresses": ["SMTP:alice@contoso.com", "smtp:ali@contoso.com"],
                                "accountEnabled": True,
                            }
                        ],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$skiptoken=p2",
                    },
                )
            if url == "https://graph.microsoft.com/v1.0/users?$skiptoken=p2":
                return json_response(
                    200,
                    {
                        "value": [
                            {
                                "id": "m2",
                                "userPrincipalName": "bob@contoso.com",
                                "mail": "bob@contoso.com",
                                "proxyAddresses": ["SMTP:bob@contoso.com"],
                                "accountEnabled": True,
                            }
                        ]
                    },
                )
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                if (params or {}).get("pageToken") == "g2":
                    return json_response(
                        200,
                        {
                            "users": [
                                {
                                    "primaryEmail": "bob@g.com",
                                    "aliases": ["bobby@g.com"],
                                    "suspended": False,
                                    "archived": False,
                                    "orgUnitPath": "/Eng",
                                }
                            ]
                        },
                    )
                return json_response(
                    200,
                    {
                        "users": [
                            {
                                "primaryEmail": "alice@g.com",
                                "suspended": False,
                                "archived": False,
                                "orgUnitPath": "/Sales",
                            }
                        ],
                        "nextPageToken": "g2",
                    },
                )
            if "/product/101034/users" in url:
                return json_response(
                    200,
                    {"items": [{"userId": "bob@g.com", "skuId": "1010340001"}]},
                )
            if "/product/101002/users" in url:
                return json_response(
                    200,
                    {"items": [{"userId": "alice@g.com", "skuId": "1010020020"}]},
                )
            return json_response(404, {})

        http = FakeHttpClient(handler)

        async def _hdr() -> dict[str, str]:
            return {"Authorization": "Bearer tok"}

        msft_dir = await prefetch_msft_users(http, MsftConfig(), _hdr)
        assert msft_dir is not None
        self.assertEqual(msft_dir.user_count, 2)
        self.assertEqual(msft_dir.lookup("ali@contoso.com")["id"], "m1")  # type: ignore[index]
        self.assertEqual(msft_dir.lookup("bob@contoso.com")["id"], "m2")  # type: ignore[index]

        g_cfg = GoogleConfig(required_workspace_product_ids=("101002",))
        g_dir = await prefetch_google_directory(http, g_cfg, _hdr)
        assert g_dir is not None
        self.assertEqual(g_dir.user_count, 2)
        self.assertIsNotNone(g_dir.lookup_user("bobby@g.com"))
        self.assertEqual(g_dir.lookup_au_sku("bob@g.com"), "1010340001")
        self.assertTrue(g_dir.has_required_product("101002", "alice@g.com"))
        self.assertFalse(g_dir.has_required_product("101002", "bob@g.com"))

    async def test_google_dwd_async_jwt_signing_and_token_caching(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            sa_path = Path(tmp) / "sa.json"
            sa_path.write_text(
                json.dumps(
                    {
                        "type": "service_account",
                        "client_email": "validator@demo-proj.iam.gserviceaccount.com",
                        "private_key_id": "kid-123",
                        "private_key": pem,
                        "token_uri": "https://oauth2.googleapis.com/token",
                    }
                ),
                encoding="utf-8",
            )

            def handler(
                method: str,
                url: str,
                headers: dict[str, str] | None,
                params: dict[str, str] | None,
            ) -> HttpResponse:
                self.assertEqual(method, "POST")
                self.assertEqual(url, "https://oauth2.googleapis.com/token")
                return json_response(200, {"access_token": "async-tok-1", "expires_in": 3600})

            http = FakeHttpClient(handler)
            provider = GoogleDwdTokenProvider(
                GoogleConfig(
                    service_account_json=str(sa_path),
                    super_admin_email="admin@g.com",
                )
            )
            scopes = (
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/calendar.readonly",
            )
            t1 = await provider.get_access_token_async("alice@g.com", scopes, http=http)
            t2 = await provider.get_access_token_async("ALICE@G.COM", tuple(reversed(scopes)), http=http)

            self.assertEqual(t1, "async-tok-1")
            self.assertEqual(t2, "async-tok-1")
            # Second call MUST hit the in-memory cache (only 1 token HTTP POST total).
            self.assertEqual(len(http.calls), 1)
            payload = http.payloads[0]
            self.assertEqual(payload["grant_type"], "urn:ietf:params:oauth:grant-type:jwt-bearer")
            parts = payload["assertion"].split(".")
            self.assertEqual(len(parts), 3)
            hdr_json = _b64url_decode_json(parts[0])
            claims_json = _b64url_decode_json(parts[1])
            self.assertEqual(hdr_json["alg"], "RS256")
            self.assertEqual(hdr_json["kid"], "kid-123")
            self.assertEqual(claims_json["iss"], "validator@demo-proj.iam.gserviceaccount.com")
            self.assertEqual(claims_json["sub"], "alice@g.com")

    async def test_mcct_bulk_prefetch_batch_and_smart_ou_mode(self) -> None:
        # 60 users across 2 OUs:
        # - /Sales (30 users): user 0 is Archived (AU) -> must NOT poison /Sales OU cache!
        # - /Contractors (30 users): Calendar disabled in OU -> all 30 get SERVICE_DISABLED_IN_OU.
        msft_users = []
        google_users = []
        csv_lines = ["Source Exchange Email,Target GUser"]
        for i in range(60):
            src = f"user{i}@contoso.com"
            dst = f"user{i}@g.com"
            ou = "/Sales" if i < 30 else "/Contractors"
            csv_lines.append(f"{src},{dst}")
            msft_users.append(
                {
                    "id": f"uid-{i}",
                    "userPrincipalName": src,
                    "mail": src,
                    "proxyAddresses": [f"SMTP:{src}"],
                    "accountEnabled": True,
                    "assignedLicenses": [{"skuId": "e3"}],
                    "assignedPlans": [
                        {"service": "exchange", "capabilityStatus": "Enabled"},
                    ],
                }
            )
            google_users.append(
                {
                    "primaryEmail": dst,
                    "suspended": False,
                    "archived": False,
                    "orgUnitPath": ou,
                }
            )

        au_users = [{"userId": "user0@g.com", "skuId": "1010340001"}]
        dwd_probe_subjects: set[str] = set()
        batch_post_count = 0
        direct_user_gets = 0

        def handler(
            method: str,
            url: str,
            headers: dict[str, str] | None,
            params: dict[str, str] | None,
            json_body: dict[str, Any] | None = None,
        ) -> HttpResponse:
            nonlocal batch_post_count, direct_user_gets
            if url == "https://graph.microsoft.com/v1.0/users":
                return json_response(200, {"value": msft_users})
            if url.endswith("/$batch"):
                batch_post_count += 1
                reqs = (json_body or {}).get("requests") or []
                return json_response(
                    200,
                    {
                        "responses": [
                            {"id": r["id"], "status": 200, "headers": {}, "body": {"value": []}}
                            for r in reqs
                        ]
                    },
                )
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                return json_response(200, {"users": google_users})
            if "/admin/directory/v1/users/" in url:
                direct_user_gets += 1
                return json_response(404, {})
            if "/product/101034/users" in url:
                return json_response(200, {"items": au_users})
            if "googleapis.com" in url and headers:
                auth = headers.get("Authorization", "")
                subject = auth.split("fake-google-token:")[-1]
                dwd_probe_subjects.add(subject)
                idx = int(subject.split("@")[0].replace("user", ""))
                if "calendar/v3" in url and idx >= 30:
                    return json_response(
                        403,
                        {
                            "error": {
                                "code": 403,
                                "message": "The user must be signed up for Google Calendar.",
                                "errors": [{"reason": "notACalendarUser"}],
                            }
                        },
                    )
                return json_response(200, {"items": []})
            return json_response(404, {})

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct60.csv"
            csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

            cfg = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    concurrency=16,
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                    bulk_prefetch_threshold=25,
                ),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    concurrency=16,
                    deep_probe_mode="per_ou",
                    bulk_prefetch_threshold=25,
                ),
                mcct=McctConfig(enabled_services=("mail", "calendar", "contacts", "tasks")),
            )
            http = FakeHttpClient(handler)  # type: ignore[arg-type]
            report = await run_mcct_validation(
                csv_path,
                cfg,
                http,
                FakeMsftAuth(),
                FakeGoogleAuth(),
                deep_probe_mode="per_ou",
            )

        self.assertEqual(len(report.rows), 60)
        # Bulk directory prefetch avoided all 60 per-user Admin SDK GETs.
        self.assertEqual(direct_user_gets, 0)
        # 60 users * 4 services = 240 probes packed 20 per POST -> 12 $batch calls!
        self.assertEqual(batch_post_count, 12)
        # Smart OU mode probed 1 user in healthy /Sales + 2 users in failing /Contractors (2-user confirm) = 3 total!
        self.assertEqual(len(dwd_probe_subjects), 3)
        # User 0 (Archived User in /Sales) must NOT have been picked to sample /Sales.
        self.assertNotIn("user0@g.com", dwd_probe_subjects)

        # Row 2 (user0) fails with TARGET_USER_ARCHIVED, rows 3..31 (users 1..29) PASS!
        self.assertIn(IssueCode.TARGET_USER_ARCHIVED, [f.code for f in report.rows[0].findings])
        for rr in report.rows[1:30]:
            self.assertEqual(rr.status, "PASS", f"Expected PASS for {rr.source}, got {rr.findings}")
        # Rows 32..61 (users 30..59 in /Contractors) fail ONLY on calendar with SERVICE_DISABLED_IN_OU.
        for rr in report.rows[30:]:
            self.assertEqual(rr.status, "FAIL")
            self.assertEqual([f.code for f in rr.findings], [IssueCode.SERVICE_DISABLED_IN_OU])
            self.assertEqual(rr.findings[0].service, "calendar")

    async def test_sp_od_batch_site_drive_resolution_and_google_dedup_cache(self) -> None:
        # 50 SharePoint sites mapping to 2 Google admins and 2 Shared Drives (0A...).
        csv_lines = [
            "Source SharePoint URL,Target GUser,Target Drive FolderID,Source Folder Path,Target Custom Folder Path"
        ]
        for i in range(50):
            admin = "mig1@g.com" if i % 2 == 0 else "mig2@g.com"
            sd = "0A_SHARED_DRIVE_A" if i < 25 else "0A_SHARED_DRIVE_B"
            csv_lines.append(f"https://contoso.sharepoint.com/sites/proj{i},{admin},{sd},,")

        batch_posts = 0
        admin_user_gets = 0
        sd_gets = 0
        sd_perm_gets = 0

        def handler(
            method: str,
            url: str,
            headers: dict[str, str] | None,
            params: dict[str, str] | None,
            json_body: dict[str, Any] | None = None,
        ) -> HttpResponse:
            nonlocal batch_posts, admin_user_gets, sd_gets, sd_perm_gets
            if url.endswith("/$batch"):
                batch_posts += 1
                reqs = (json_body or {}).get("requests") or []
                return json_response(
                    200,
                    {
                        "responses": [
                            {
                                "id": r["id"],
                                "status": 200,
                                "headers": {},
                                "body": {"id": f"site-id-{r['id']}", "webUrl": "https://contoso.sharepoint.com/sites/x"},
                            }
                            for r in reqs
                        ]
                    },
                )
            if "/admin/directory/v1/users/" in url:
                admin_user_gets += 1
                email = url.rsplit("/", 1)[-1]
                return json_response(
                    200,
                    {
                        "primaryEmail": email,
                        "suspended": False,
                        "archived": False,
                        "orgUnitPath": "/MigrationAdmins",
                    },
                )
            if "licensing.googleapis.com" in url:
                return json_response(404, {})
            if url == "https://www.googleapis.com/drive/v3/files":
                return json_response(200, {"files": []})
            if "/drive/v3/drives/" in url:
                sd_gets += 1
                return json_response(
                    200, {"id": "0A_SD", "name": "Shared", "capabilities": {"canAddChildren": True}}
                )
            if "/permissions" in url:
                sd_perm_gets += 1
                auth = (headers or {}).get("Authorization", "")
                subject = auth.split("fake-google-token:")[-1]
                return json_response(
                    200,
                    {"permissions": [{"emailAddress": subject, "role": "organizer"}]},
                )
            return json_response(404, {})

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp50.csv"
            csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")

            cfg = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    concurrency=16,
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                ),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    concurrency=16,
                    deep_probe_mode="per_ou",
                ),
                sp_od=SpOdConfig(check_target_permissions=True),
            )
            http = FakeHttpClient(handler)  # type: ignore[arg-type]
            report = await run_sp_od_validation(
                csv_path,
                cfg,
                http,
                FakeMsftAuth(),
                FakeGoogleAuth(),
                deep_probe_mode="per_ou",
            )

        self.assertEqual(len(report.rows), 50)
        self.assertTrue(all(r.status == "PASS" for r in report.rows))
        # 50 SharePoint sites packed 20 per POST -> 3 $batch POSTs instead of 50 GETs!
        self.assertEqual(batch_posts, 3)
        # 2 unique Google admins -> only 2 Admin SDK users.get calls (cached for remaining 48 rows!).
        self.assertEqual(admin_user_gets, 2)
        # 2 admins × 2 Shared Drives = 4 unique (admin, drive) pairs -> at most 4 Drive checks instead of 50!
        self.assertEqual(sd_gets, 4)
        self.assertEqual(sd_perm_gets, 4)

    async def test_prefetch_returns_none_on_truncation_or_cancel_and_preserves_primary_over_alias(
        self,
    ) -> None:
        async def _hdr() -> dict[str, str]:
            return {"Authorization": "Bearer tok"}

        # 1) Truncation at max_pages=1 while nextLink / nextPageToken remains -> MUST return None.
        def truncated_handler(method, url, headers, params):
            if url.startswith("https://graph.microsoft.com/v1.0/users"):
                return json_response(
                    200,
                    {
                        "value": [{"id": "m1", "userPrincipalName": "a@contoso.com"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$skiptoken=p2",
                    },
                )
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                return json_response(
                    200,
                    {
                        "users": [{"primaryEmail": "a@g.com"}],
                        "nextPageToken": "tok2",
                    },
                )
            return json_response(404, {})

        http_trunc = FakeHttpClient(truncated_handler)
        self.assertIsNone(await prefetch_msft_users(http_trunc, MsftConfig(), _hdr, max_pages=1))
        self.assertIsNone(
            await prefetch_google_directory(http_trunc, GoogleConfig(), _hdr, max_pages=1)
        )

        # 2) Cancelled mid-prefetch -> MUST return None.
        cancelled = asyncio.Event()
        cancelled.set()
        self.assertIsNone(
            await prefetch_msft_users(http_trunc, MsftConfig(), _hdr, cancel_event=cancelled)
        )
        self.assertIsNone(
            await prefetch_google_directory(
                http_trunc, GoogleConfig(), _hdr, cancel_event=cancelled
            )
        )

        # 3) Secondary smtp: alias on User B must NEVER overwrite User A's primary UPN/mail.
        def alias_collision_handler(method, url, headers, params):
            return json_response(
                200,
                {
                    "value": [
                        {
                            "id": "primary-owner",
                            "userPrincipalName": "shared@contoso.com",
                            "mail": "shared@contoso.com",
                            "proxyAddresses": ["SMTP:shared@contoso.com"],
                        },
                        {
                            "id": "alias-holder",
                            "userPrincipalName": "other@contoso.com",
                            "mail": "other@contoso.com",
                            "proxyAddresses": [
                                "SMTP:other@contoso.com",
                                "smtp:shared@contoso.com",
                                "smtp:alias-only@contoso.com",
                            ],
                        },
                    ]
                },
            )

        msft_dir = await prefetch_msft_users(
            FakeHttpClient(alias_collision_handler), MsftConfig(), _hdr
        )
        assert msft_dir is not None
        self.assertEqual(msft_dir.lookup("shared@contoso.com")["id"], "primary-owner")  # type: ignore[index]
        self.assertEqual(msft_dir.lookup("alias-only@contoso.com")["id"], "alias-holder")  # type: ignore[index]

    async def test_smart_ou_does_not_cache_transient_429_or_single_user_unlicensed_quirk(
        self,
    ) -> None:
        probed_subjects: list[str] = []

        def handler(method, url, headers, params):
            subject = (headers or {}).get("Authorization", "").split("fake-google-token:")[-1]
            probed_subjects.append(subject)
            if subject == "u1@g.com":
                # Transient 429 throttle: must NOT be cached into /Sales OU.
                return json_response(429, {"error": {"message": "Rate limit exceeded"}})
            if subject == "u2@g.com":
                # Individually unlicensed user (e.g. Cloud Identity Free): must await 2nd user before OU lock.
                return json_response(
                    403, {"error": {"message": "Mail service not enabled for user"}}
                )
            # u3@g.com passes cleanly -> proves /Sales OU is healthy; u4@g.com hits cache!
            return json_response(200, {"messages": []})

        users = {
            f"u{i}@g.com": {
                "primaryEmail": f"u{i}@g.com",
                "suspended": False,
                "archived": False,
                "orgUnitPath": "/Sales",
            }
            for i in range(1, 5)
        }
        directory = GoogleUserDirectory(by_email=users, au_prefetched=True, user_count=4)
        validator = GoogleMcctValidator(
            FakeHttpClient(handler),
            GoogleConfig(),
            McctConfig(enabled_services=("mail",)),
            FakeGoogleAuth(),
            admin_token="adm",
            deep_probe_mode="per_ou",
            directory=directory,
        )

        f1 = await validator.validate_user("u1@g.com")
        f2 = await validator.validate_user("u2@g.com")
        f3 = await validator.validate_user("u3@g.com")
        f4 = await validator.validate_user("u4@g.com")

        self.assertEqual([f.code for f in f1], [IssueCode.TARGET_THROTTLED])
        self.assertEqual([f.code for f in f2], [IssueCode.SERVICE_DISABLED_IN_OU])
        self.assertEqual(f3, [])
        self.assertEqual(f4, [])
        # u1, u2, u3 probed; u4 served from healthy OU cache without another HTTP probe!
        self.assertEqual(probed_subjects, ["u1@g.com", "u2@g.com", "u3@g.com"])

    async def test_google_dwd_async_cache_true_lru_keeps_hot_keys(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            sa_path = Path(tmp) / "sa.json"
            sa_path.write_text(
                json.dumps(
                    {
                        "type": "service_account",
                        "client_email": "validator@demo-proj.iam.gserviceaccount.com",
                        "private_key": pem,
                        "token_uri": "https://oauth2.googleapis.com/token",
                    }
                ),
                encoding="utf-8",
            )
            call_count = 0

            def handler(method, url, headers, params):
                nonlocal call_count
                call_count += 1
                return json_response(200, {"access_token": f"tok-{call_count}", "expires_in": 3600})

            http = FakeHttpClient(handler)
            provider = GoogleDwdTokenProvider(
                GoogleConfig(service_account_json=str(sa_path), super_admin_email="admin@g.com")
            )
            scopes = ("https://www.googleapis.com/auth/drive.readonly",)

            with mock.patch("validator.auth.google_dwd.MAX_TOKEN_CACHE_ENTRIES", 2):
                t_admin = await provider.get_access_token_async("admin@g.com", scopes, http=http)
                await provider.get_access_token_async("u1@g.com", scopes, http=http)
                # Hit admin@g.com -> moves admin@g.com to MRU; u1@g.com becomes LRU.
                self.assertEqual(
                    await provider.get_access_token_async("admin@g.com", scopes, http=http),
                    t_admin,
                )
                # Insert u2@g.com -> should evict u1@g.com, NOT hot admin@g.com!
                await provider.get_access_token_async("u2@g.com", scopes, http=http)
                calls_before = call_count
                self.assertEqual(
                    await provider.get_access_token_async("admin@g.com", scopes, http=http),
                    t_admin,
                )
                self.assertEqual(call_count, calls_before)

    async def test_mcct_dynamic_batch_sizing_for_single_enabled_service(self) -> None:
        # 40 users with ONLY 1 service enabled (mail) -> 20 users per $batch POST -> exactly 2 POSTs (not 8!).
        msft_users = [
            {
                "id": f"uid-{i}",
                "userPrincipalName": f"u{i}@contoso.com",
                "mail": f"u{i}@contoso.com",
                "proxyAddresses": [f"SMTP:u{i}@contoso.com"],
                "accountEnabled": True,
                "assignedLicenses": [{"skuId": "e3"}],
                "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
            }
            for i in range(40)
        ]
        google_users = [
            {
                "primaryEmail": f"u{i}@g.com",
                "suspended": False,
                "archived": False,
                "orgUnitPath": "/Sales",
            }
            for i in range(40)
        ]
        batch_sizes: list[int] = []

        def handler(method, url, headers, params, json_body=None):
            if url == "https://graph.microsoft.com/v1.0/users":
                return json_response(200, {"value": msft_users})
            if url.endswith("/$batch"):
                reqs = (json_body or {}).get("requests") or []
                batch_sizes.append(len(reqs))
                return json_response(
                    200,
                    {
                        "responses": [
                            {"id": r["id"], "status": 200, "headers": {}, "body": {"value": []}}
                            for r in reqs
                        ]
                    },
                )
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                return json_response(200, {"users": google_users})
            if "/product/101034/users" in url:
                return json_response(200, {"items": []})
            return json_response(200, {"items": []})

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct40.csv"
            lines = ["Source Exchange Email,Target GUser"] + [
                f"u{i}@contoso.com,u{i}@g.com" for i in range(40)
            ]
            csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cfg = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                    bulk_prefetch_threshold=25,
                ),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    bulk_prefetch_threshold=25,
                ),
                mcct=McctConfig(enabled_services=("mail",)),
            )
            http = FakeHttpClient(handler)  # type: ignore[arg-type]
            report = await run_mcct_validation(
                csv_path, cfg, http, FakeMsftAuth(), FakeGoogleAuth(), deep_probe_mode="per_ou"
            )

        self.assertEqual(len(report.rows), 40)
        self.assertTrue(all(r.status == "PASS" for r in report.rows))
        self.assertEqual(batch_sizes, [20, 20])

    async def test_sp_od_wave_deduplicates_repeated_site_urls_and_default_drives(self) -> None:
        # 10 rows targeting 10 distinct sibling folders on the SAME SharePoint site:
        # wave batching must resolve the site ONCE and fetch the default drive ONCE!
        site_batch_urls: list[str] = []
        drive_batch_urls: list[str] = []

        def handler(method, url, headers, params, json_body=None):
            if url.endswith("/$batch"):
                reqs = (json_body or {}).get("requests") or []
                resps = []
                for r in reqs:
                    rel = str(r["url"])
                    if "/drive?" in rel or rel.endswith("/drive"):
                        drive_batch_urls.append(rel)
                        resps.append(
                            {
                                "id": r["id"],
                                "status": 200,
                                "body": {"id": "drv-eng", "quota": {"state": "normal"}},
                            }
                        )
                    else:
                        site_batch_urls.append(rel)
                        resps.append(
                            {
                                "id": r["id"],
                                "status": 200,
                                "body": {
                                    "id": "site-eng",
                                    "webUrl": "https://contoso.sharepoint.com/sites/eng",
                                },
                            }
                        )
                return json_response(200, {"responses": resps})
            if "/drives/drv-eng/root:/Folder" in url:
                return json_response(200, {"id": "fld-ok", "folder": {}})
            if "/admin/directory/v1/users/" in url:
                return json_response(
                    200,
                    {
                        "primaryEmail": "mig@g.com",
                        "suspended": False,
                        "archived": False,
                        "orgUnitPath": "/Admins",
                    },
                )
            if "licensing.googleapis.com" in url:
                return json_response(404, {})
            if "/drive/v3/drives/" in url:
                return json_response(
                    200, {"id": "0A_SD", "capabilities": {"canAddChildren": True}}
                )
            if "/permissions" in url:
                return json_response(
                    200, {"permissions": [{"emailAddress": "mig@g.com", "role": "organizer"}]}
                )
            return json_response(200, {"files": []})

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp10.csv"
            lines = [
                "Source SharePoint URL,Target GUser,Target Drive FolderID,Source Folder Path,Target Custom Folder Path"
            ] + [
                f"https://contoso.sharepoint.com/sites/eng,mig@g.com,0A_SD,Folder{i},"
                for i in range(1, 11)
            ]
            csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            cfg = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                ),
                google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@g.com"),
                sp_od=SpOdConfig(check_target_permissions=True),
            )
            http = FakeHttpClient(handler)  # type: ignore[arg-type]
            report = await run_sp_od_validation(
                csv_path, cfg, http, FakeMsftAuth(), FakeGoogleAuth(), deep_probe_mode="per_ou"
            )

        self.assertEqual(len(report.rows), 10)
        self.assertTrue(all(r.status == "PASS" for r in report.rows))
        self.assertEqual(len(site_batch_urls), 1)
        self.assertEqual(len(drive_batch_urls), 1)

    async def test_compute_backoff_http_date_120s_cap_and_adaptive_throttle(self) -> None:
        now = datetime(2026, 12, 11, 19, 20, 0, tzinfo=timezone.utc)
        # RFC 7231 HTTP-date 60s in the future
        http_date = "Fri, 11 Dec 2026 19:21:00 GMT"
        self.assertAlmostEqual(parse_retry_after_seconds(http_date, now=now) or 0.0, 60.0, places=2)
        b_date = compute_backoff_seconds(0, http_date, now=now)
        self.assertGreaterEqual(b_date, 60.0)
        self.assertLessEqual(b_date, 61.0)

        # Explicit 90s server Retry-After honored (not capped at 30s), while 300s clamps to 120s.
        b_90 = compute_backoff_seconds(0, "90")
        self.assertGreaterEqual(b_90, 90.0)
        self.assertLessEqual(b_90, 91.0)
        self.assertEqual(compute_backoff_seconds(0, "300"), 120.0)
        self.assertEqual(compute_backoff_seconds(0, "0"), 0.0)

        # AdaptiveThrottle ramps up on 429 and decays cleanly back to 0 on 2xx successes.
        throttle = AdaptiveThrottle(step_s=0.2, max_delay_s=1.0, decay=0.5)
        self.assertEqual(throttle.current_delay("graph.microsoft.com"), 0.0)
        throttle.record_429("graph.microsoft.com")
        throttle.record_429("graph.microsoft.com")
        self.assertAlmostEqual(throttle.current_delay("graph.microsoft.com"), 0.4, places=3)
        for _ in range(10):
            throttle.record_success("graph.microsoft.com")
        self.assertEqual(throttle.current_delay("graph.microsoft.com"), 0.0)

    async def test_graph_batch_eliminates_double_retry_multiplication(self) -> None:
        attempts = 0

        def handler(method, url, headers, params, json_body=None):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return HttpResponse(status=429, body="{}", headers={"retry-after": "0"})
            reqs = (json_body or {}).get("requests") or []
            return json_response(
                200,
                {
                    "responses": [
                        {"id": r["id"], "status": 200, "headers": {}, "body": {"ok": True}}
                        for r in reqs
                    ]
                },
            )

        http = FakeHttpClient(handler)  # type: ignore[arg-type]

        async def _hdr() -> dict[str, str]:
            return {"Authorization": "Bearer tok"}

        res = await execute_graph_batch(
            http,
            "https://graph.microsoft.com/v1.0",
            _hdr,
            [BatchSubrequest(id="0", url="/users/u0/mailFolders/inbox")],
            max_retries=2,
        )
        self.assertEqual(attempts, 2)
        self.assertTrue(res["0"].ok)
        # Outer HTTP client MUST receive max_retries=0 so retries never multiply!
        self.assertEqual(http.max_retries_args, [0, 0])

    async def test_runners_isolate_unexpected_per_row_exceptions(self) -> None:
        def mcct_handler(method, url, headers, params):
            if "boom%40contoso.com" in url:
                raise RuntimeError("simulated unexpected socket boom")
            if "/users/" in url and url.endswith("contoso.com"):
                email = url.rsplit("/", 1)[-1].replace("%40", "@")
                return json_response(
                    200,
                    {
                        "id": email,
                        "userPrincipalName": email,
                        "mail": email,
                        "proxyAddresses": [f"SMTP:{email}"],
                        "accountEnabled": True,
                        "assignedLicenses": [{"skuId": "e3"}],
                        "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                    },
                )
            if "/admin/directory/v1/users/" in url:
                return json_response(
                    200,
                    {
                        "primaryEmail": "ok@g.com",
                        "suspended": False,
                        "archived": False,
                        "orgUnitPath": "/",
                    },
                )
            if "licensing.googleapis.com" in url:
                return json_response(404, {})
            return json_response(200, {"value": []})

        with tempfile.TemporaryDirectory() as tmp:
            mcct_csv = Path(tmp) / "mcct_err.csv"
            mcct_csv.write_text(
                "Source Exchange Email,Target GUser\n"
                "boom@contoso.com,u1@g.com\n"
                "good@contoso.com,u2@g.com\n",
                encoding="utf-8",
            )
            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@g.com"),
                mcct=McctConfig(enabled_services=("mail",)),
            )
            rep = await run_mcct_validation(
                mcct_csv, cfg, FakeHttpClient(mcct_handler), FakeMsftAuth(), FakeGoogleAuth()
            )
            self.assertEqual(len(rep.rows), 2)
            self.assertEqual(rep.rows[0].status, "FAIL")
            self.assertEqual(rep.rows[0].findings[0].code, IssueCode.CONNECTION_ERROR)
            self.assertEqual(rep.rows[1].status, "PASS")

            # Also verify SP/OD per-row isolation
            def sp_handler(method, url, headers, params):
                if "boom-site" in url:
                    raise RuntimeError("simulated sp boom")
                if "/sites/" in url:
                    return json_response(
                        200, {"id": "sid-ok", "webUrl": "https://contoso.sharepoint.com/sites/good"}
                    )
                if "/admin/directory/v1/users/" in url:
                    return json_response(
                        200,
                        {"primaryEmail": "u@g.com", "suspended": False, "archived": False, "orgUnitPath": "/"},
                    )
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"files": []})

            sp_csv = Path(tmp) / "sp_err.csv"
            sp_csv.write_text(
                "Source SharePoint URL,Target GUser,Target Drive FolderID,Source Folder Path,Target Custom Folder Path\n"
                "https://contoso.sharepoint.com/sites/boom-site,u1@g.com,,,\n"
                "https://contoso.sharepoint.com/sites/good,u2@g.com,,,\n",
                encoding="utf-8",
            )
            rep_sp = await run_sp_od_validation(
                sp_csv, cfg, FakeHttpClient(sp_handler), FakeMsftAuth(), FakeGoogleAuth()
            )
            self.assertEqual(len(rep_sp.rows), 2)
            self.assertEqual(rep_sp.rows[0].status, "FAIL")
            self.assertEqual(rep_sp.rows[0].findings[0].code, IssueCode.CONNECTION_ERROR)
            self.assertEqual(rep_sp.rows[1].status, "PASS")

    async def test_checkpoint_incremental_save_and_resume_skips_completed_rows(self) -> None:
        def make_handler():
            def handler(method, url, headers, params):
                if "/users/" in url and url.endswith("contoso.com"):
                    email = url.rsplit("/", 1)[-1].replace("%40", "@")
                    return json_response(
                        200,
                        {
                            "id": email,
                            "userPrincipalName": email,
                            "mail": email,
                            "proxyAddresses": [f"SMTP:{email}"],
                            "accountEnabled": True,
                            "assignedLicenses": [{"skuId": "e3"}],
                            "assignedPlans": [{"service": "exchange", "capabilityStatus": "Enabled"}],
                        },
                    )
                if "/admin/directory/v1/users/" in url:
                    return json_response(
                        200,
                        {"primaryEmail": "u@g.com", "suspended": False, "archived": False, "orgUnitPath": "/"},
                    )
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            return handler

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "mcct4.csv"
            csv_path.write_text(
                "Source Exchange Email,Target GUser\n"
                "u1@contoso.com,u1@g.com\n"
                "u2@contoso.com,u2@g.com\n"
                "u3@contoso.com,u3@g.com\n"
                "u4@contoso.com,u4@g.com\n",
                encoding="utf-8",
            )
            ckpt = Path(tmp) / "run.ckpt.jsonl"
            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", concurrency=1),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@g.com", concurrency=1
                ),
                mcct=McctConfig(enabled_services=("mail",)),
            )

            # Run 1: cancel after 2 rows complete -> checkpoint saves rows 2 and 3.
            cancel = asyncio.Event()

            def on_prog(p):
                if p.completed >= 2:
                    cancel.set()

            rep1 = await run_mcct_validation(
                csv_path,
                cfg,
                FakeHttpClient(make_handler()),
                FakeMsftAuth(),
                FakeGoogleAuth(),
                on_progress=on_prog,
                cancel_event=cancel,
                checkpoint_path=ckpt,
            )
            self.assertTrue(rep1.cancelled)

            # Simulate an incomplete/corrupt trailing JSON line from a crash mid-write.
            with ckpt.open("a", encoding="utf-8") as fh:
                fh.write('{"type":"row","row_number":999,"truncated":')

            loaded = load_checkpoint(ckpt, expected_workload="mcct")
            self.assertEqual(set(loaded.keys()), {2, 3})

            # Wrong workload guard raises ValueError cleanly.
            with self.assertRaises(ValueError):
                load_checkpoint(ckpt, expected_workload="sp-od")

            # Different CSV guard raises ValueError cleanly so a checkpoint cannot mix row numbers.
            other_csv = Path(tmp) / "other.csv"
            other_csv.write_text(
                "Source Exchange Email,Target GUser\nx1@contoso.com,x1@g.com\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                await run_mcct_validation(
                    other_csv,
                    cfg,
                    FakeHttpClient(make_handler()),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    checkpoint_path=ckpt,
                )

            # Run 2 (Resume): skips rows 2 & 3 completely and ONLY queries u3 & u4!
            http2 = FakeHttpClient(make_handler())
            rep2 = await run_mcct_validation(
                csv_path,
                cfg,
                http2,
                FakeMsftAuth(),
                FakeGoogleAuth(),
                checkpoint_path=ckpt,
            )
            self.assertFalse(rep2.cancelled)
            self.assertEqual(len(rep2.rows), 4)
            self.assertTrue(all(r.status == "PASS" for r in rep2.rows))
            queried_urls = " ".join(u for _, u, _ in http2.calls)
            self.assertNotIn("u1%40contoso.com", queried_urls)
            self.assertNotIn("u2%40contoso.com", queried_urls)
            self.assertIn("u3%40contoso.com", queried_urls)
            self.assertIn("u4%40contoso.com", queried_urls)

    async def test_prefetch_page_budget_and_on_page_callback(self) -> None:
        self.assertEqual(compute_prefetch_page_budget(60), 20)
        self.assertEqual(compute_prefetch_page_budget(2234), 37)
        self.assertEqual(compute_prefetch_page_budget(20000), 333)
        self.assertEqual(compute_prefetch_page_budget(500000), 2000)

        msft_events: list[tuple[int, int]] = []
        google_events: list[tuple[int, int]] = []

        def handler(method, url, headers, params):
            if url == "https://graph.microsoft.com/v1.0/users":
                return json_response(
                    200,
                    {
                        "value": [{"id": "m1", "userPrincipalName": "a@c.com"}],
                        "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?p=2",
                    },
                )
            if url == "https://graph.microsoft.com/v1.0/users?p=2":
                return json_response(
                    200, {"value": [{"id": "m2", "userPrincipalName": "b@c.com"}]}
                )
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                return json_response(200, {"users": [{"primaryEmail": "a@g.com"}]})
            return json_response(200, {"items": []})

        async def _hdr() -> dict[str, str]:
            return {"Authorization": "Bearer tok"}

        http = FakeHttpClient(handler)
        await prefetch_msft_users(
            http, MsftConfig(), _hdr, on_page=lambda p, c: msft_events.append((p, c))
        )
        await prefetch_google_directory(
            http, GoogleConfig(), _hdr, on_page=lambda p, c: google_events.append((p, c))
        )
        self.assertEqual(msft_events, [(1, 1), (2, 2)])
        self.assertEqual(google_events, [(1, 1)])

    async def test_preflight_pinpoints_exact_missing_dwd_scope_and_disabled_licensing_api(
        self,
    ) -> None:
        all_roles = {
            "User.Read.All",
            "Directory.Read.All",
            "Mail.Read",
            "Calendars.Read",
            "Contacts.Read",
            "Sites.Read.All",
        }
        cfg = AppConfig(
            msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
            google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@g.com"),
        )

        # Case 1: apps.licensing missing while admin.directory.user.readonly is authorized.
        class _PartialGoogleAuth:
            def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str:
                if "https://www.googleapis.com/auth/apps.licensing" in scopes:
                    raise RuntimeError("access_denied: Requested client not authorized.")
                return "tok"

        def ok_handler(method, url, headers, params):
            return json_response(200, {"id": "1"})

        rep1 = await run_preflight(
            cfg, FakeHttpClient(ok_handler), FakeMsftAuth(roles=all_roles), _PartialGoogleAuth()
        )
        admin_errs = [f for f in rep1.global_findings if f.service == "google_admin_sdk"]
        self.assertEqual(len(admin_errs), 1)
        self.assertIn("apps.licensing", admin_errs[0].message)
        self.assertIn("NO '.readonly'", admin_errs[0].message)
        self.assertNotIn("admin.directory.user.readonly", admin_errs[0].message)

        # Case 2: All scopes authorized, but licensing.googleapis.com API is disabled in GCP.
        def disabled_lic_handler(method, url, headers, params):
            if "licensing.googleapis.com" in url:
                return json_response(
                    403,
                    {
                        "error": {
                            "code": 403,
                            "message": "Enterprise License Manager API has not been used in project 123.",
                            "errors": [{"reason": "accessNotConfigured"}],
                        }
                    },
                )
            return json_response(200, {"id": "1"})

        rep2 = await run_preflight(
            cfg, FakeHttpClient(disabled_lic_handler), FakeMsftAuth(roles=all_roles), FakeGoogleAuth()
        )
        lic_errs = [f for f in rep2.global_findings if f.service == "google_licensing"]
        self.assertEqual(len(lic_errs), 1)
        self.assertEqual(lic_errs[0].code, IssueCode.API_NOT_ENABLED)

    async def test_sp_od_large_tenant_falls_back_to_license_only_prefetch_without_per_user_licensing(
        self,
    ) -> None:
        # Simulates a huge Google tenant (>20 pages of users.list) with a 30-row OneDrive wave:
        # users.list hits page budget -> falls back to per-user Admin SDK users.get,
        # while Archived User (101034) licenses STILL bulk-prefetch via listForProduct
        # so zero per-user licenseAssignments.get calls are made!
        per_user_lic_calls = 0
        bulk_lic_calls = 0
        csv_lines = ["Source SharePoint URL,Target GUser"]
        for i in range(30):
            csv_lines.append(
                f"https://contoso-my.sharepoint.com/personal/u{i}_contoso_com,u{i}@g.com"
            )

        def handler(method, url, headers, params, json_body=None):
            nonlocal per_user_lic_calls, bulk_lic_calls
            if method == "POST" and url.endswith("/$batch"):
                responses = []
                for req in (json_body or {}).get("requests") or []:
                    rid = str(req["id"])
                    rurl = str(req["url"])
                    if "/drive" in rurl:
                        responses.append(
                            {"id": rid, "status": 200, "headers": {}, "body": {"id": f"d-{rid}", "quota": {"state": "normal"}}}
                        )
                    else:
                        responses.append(
                            {"id": rid, "status": 200, "headers": {}, "body": {"id": f"s-{rid}"}}
                        )
                return json_response(200, {"responses": responses})
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                # Always return nextPageToken so users.list exceeds the 20-page wave budget.
                page_tok = (params or {}).get("pageToken", "0")
                next_idx = int(page_tok) + 1
                return json_response(
                    200,
                    {
                        "users": [{"primaryEmail": f"other{next_idx}@g.com"}],
                        "nextPageToken": str(next_idx),
                    },
                )
            if url.startswith("https://admin.googleapis.com/admin/directory/v1/users/"):
                email = url.rsplit("/", 1)[-1].replace("%40", "@")
                return json_response(
                    200,
                    {
                        "primaryEmail": email,
                        "suspended": False,
                        "archived": False,
                        "orgUnitPath": "/",
                    },
                )
            if url.endswith("/product/101034/users"):
                bulk_lic_calls += 1
                return json_response(
                    200,
                    {"items": [{"userId": "u5@g.com", "skuId": "1010340001"}]},
                )
            if "licensing.googleapis.com" in url:
                per_user_lic_calls += 1
                return json_response(404, {})
            return json_response(200, {"files": []})

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "od30.csv"
            csv_path.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    bulk_prefetch_threshold=25,
                    deep_probe_mode="per_ou",
                ),
            )
            report = await run_sp_od_validation(
                csv_path,
                cfg,
                FakeHttpClient(handler),  # type: ignore[arg-type]
                FakeMsftAuth(),
                FakeGoogleAuth(),
                deep_probe_mode="per_ou",
            )

        self.assertEqual(len(report.rows), 30)
        self.assertEqual(bulk_lic_calls, 1)
        self.assertEqual(per_user_lic_calls, 0)
        # Row for u5@g.com was caught as Archived User from the bulk license prefetch!
        u5_row = next(r for r in report.rows if r.target == "u5@g.com")
        self.assertEqual(u5_row.status, "FAIL")
        self.assertEqual([f.code for f in u5_row.findings], [IssueCode.TARGET_USER_ARCHIVED])
        self.assertEqual(sum(1 for r in report.rows if r.status == "PASS"), 29)

    async def test_aiohttp_client_retries_google_403_quota_exceeded_but_not_api_disabled(
        self,
    ) -> None:
        from validator.clients.http import AiohttpClient

        attempts = 0
        quota_body = '{"error": {"code": 403, "message": "Quota exceeded for quota metric \'Queries\'", "errors": [{"reason": "rateLimitExceeded"}]}}'
        disabled_body = '{"error": {"code": 403, "message": "API has not been used in project 123", "errors": [{"reason": "accessNotConfigured"}]}}'

        class _FakeResp:
            def __init__(self, status: int, body: str) -> None:
                self.status = status
                self._body = body
                self.headers: dict[str, str] = {}

            async def text(self) -> str:
                return self._body

            async def __aenter__(self) -> _FakeResp:  # noqa: PYI034
                return self

            async def __aexit__(self, *_: object) -> None:
                return None

        class _FakeSession:
            def __init__(self, mode: str) -> None:
                self._mode = mode

            def request(self, *args: Any, **kwargs: Any) -> _FakeResp:
                nonlocal attempts
                attempts += 1
                if self._mode == "quota":
                    if attempts == 1:
                        return _FakeResp(403, quota_body)
                    return _FakeResp(200, '{"skuId": "1010340001"}')
                return _FakeResp(403, disabled_body)

        client = AiohttpClient(max_retries=2)
        client._session = _FakeSession("quota")
        with mock.patch("validator.clients.http.asyncio.sleep", new=mock.AsyncMock()):
            resp = await client.request(
                "GET", "https://licensing.googleapis.com/apps/licensing/v1/product/101034/sku/1010340001/user/a@g.com"
            )
        self.assertEqual(resp.status, 200)
        self.assertEqual(attempts, 2)

        # accessNotConfigured 403 must NOT retry.
        attempts = 0
        client._session = _FakeSession("disabled")
        with mock.patch("validator.clients.http.asyncio.sleep", new=mock.AsyncMock()):
            resp2 = await client.request(
                "GET", "https://licensing.googleapis.com/apps/licensing/v1/product/101034/sku/1010340001/user/a@g.com"
            )
        self.assertEqual(resp2.status, 403)
        self.assertEqual(attempts, 1)

    async def test_checkpoint_writer_batches_flushes_every_50_rows_and_on_exit(self) -> None:
        from validator.core.models import RowResult

        with tempfile.TemporaryDirectory() as tmp:
            ckpt = Path(tmp) / "batched.ckpt.jsonl"
            flush_count = 0

            with CheckpointWriter(
                ckpt, workload="mcct", csv_path="test.csv", csv_sha256="abc123"
            ) as writer:
                # Header write already performed 1 initial flush. Wrap underlying file flush to count row flushes.
                orig_fh = writer._fh
                assert orig_fh is not None

                class _CountingFile:
                    def write(self, data: str) -> int:
                        return orig_fh.write(data)

                    def flush(self) -> None:
                        nonlocal flush_count
                        flush_count += 1
                        orig_fh.flush()

                    def close(self) -> None:
                        orig_fh.close()

                writer._fh = _CountingFile()  # type: ignore[assignment]
                for i in range(1, 121):
                    writer.record_row(
                        RowResult(row_number=i + 1, source=f"u{i}@c.com", target=f"u{i}@g.com")
                    )
                # 120 rows with flush_every=50 -> flushes at row 50 and row 100 ONLY (2 flushes before exit).
                self.assertEqual(flush_count, 2)

            # __exit__ flushes the remaining 20 rows -> exactly 3 flushes total across 120 rows!
            self.assertEqual(flush_count, 3)
            reloaded = load_checkpoint(ckpt, expected_workload="mcct", expected_csv_sha256="abc123")
            self.assertEqual(len(reloaded), 120)

    async def test_prefetch_google_licenses_deduplicates_base_product_and_multi_sku_or_semantics(
        self,
    ) -> None:
        from validator.workloads.google_common import evaluate_prefetched_licenses

        product_calls: list[str] = []

        def handler(method, url, headers, params):
            if url == "https://admin.googleapis.com/admin/directory/v1/users":
                return json_response(
                    200,
                    {
                        "users": [
                            {"primaryEmail": "a@g.com", "suspended": False, "archived": False},
                            {"primaryEmail": "b@g.com", "suspended": False, "archived": False},
                            {"primaryEmail": "c@g.com", "suspended": False, "archived": False},
                            {"primaryEmail": "d@g.com", "suspended": False, "archived": False},
                        ]
                    },
                )
            if "/apps/licensing/v1/product/" in url and url.endswith("/users"):
                pid = url.split("/product/")[1].split("/users")[0]
                product_calls.append(pid)
                if pid == "101034":
                    return json_response(200, {"items": []})
                if pid == "101002":
                    return json_response(
                        200,
                        {
                            "items": [
                                {"userId": "a@g.com", "skuId": "1010020020"},
                                {"userId": "b@g.com", "skuId": "1010020026"},
                                {"userId": "d@g.com", "skuId": "1010020020"},
                            ]
                        },
                    )
                if pid == "101031":
                    return json_response(
                        200,
                        {
                            "items": [
                                {"userId": "a@g.com", "skuId": "1010310002"},
                                {"userId": "b@g.com", "skuId": "1010310002"},
                                {"userId": "c@g.com", "skuId": "1010310002"},
                            ]
                        },
                    )
            return json_response(404, {})

        async def _hdr() -> dict[str, str]:
            return {"Authorization": "Bearer adm"}

        g_cfg = GoogleConfig(
            required_workspace_product_ids=(
                "101002:1010020020",
                "101002:1010020026",
                "101031:1010310002",
            )
        )
        g_dir = await prefetch_google_directory(FakeHttpClient(handler), g_cfg, _hdr)
        assert g_dir is not None

        # listForProduct for 101002 MUST be fetched only ONCE even though 2 SKUs share productId 101002!
        self.assertEqual(product_calls.count("101002"), 1)
        self.assertEqual(product_calls.count("101031"), 1)
        self.assertEqual(product_calls.count("101034"), 1)

        # a@g.com (SKU 20 + 101031) & b@g.com (SKU 26 + 101031) BOTH PASS (OR semantics within 101002).
        self.assertEqual(evaluate_prefetched_licenses(g_dir, g_cfg, "a@g.com"), [])
        self.assertEqual(evaluate_prefetched_licenses(g_dir, g_cfg, "b@g.com"), [])
        # c@g.com lacks both SKUs of 101002 -> 1 UNLICENSED_TARGET finding.
        f_c = evaluate_prefetched_licenses(g_dir, g_cfg, "c@g.com")
        self.assertEqual([f.code for f in f_c], [IssueCode.UNLICENSED_TARGET])
        self.assertIn("101002", f_c[0].message)
        self.assertIn("1010020020", f_c[0].message)
        self.assertIn("1010020026", f_c[0].message)
        # d@g.com has 1010020020 but lacks 101031:1010310002 -> 1 UNLICENSED_TARGET finding (AND across products).
        f_d = evaluate_prefetched_licenses(g_dir, g_cfg, "d@g.com")
        self.assertEqual([f.code for f in f_d], [IssueCode.UNLICENSED_TARGET])
        self.assertIn("101031", f_d[0].message)
        self.assertIn("1010310002", f_d[0].message)

    async def test_mcct_and_sp_od_pipeline_next_wave_batch_while_current_wave_runs(self) -> None:
        # Prove wave 2's MSFT Graph $batch executes in the background BEFORE wave 1 finishes!
        with tempfile.TemporaryDirectory() as tmp:
            # --- 1) MCCT wave pipelining (10 rows, wave size = 5 -> 2 waves) ---
            mcct_csv = Path(tmp) / "mcct10.csv"
            mcct_csv.write_text(
                "Source Exchange Email,Target GUser\n"
                + "\n".join(f"u{i}@contoso.com,u{i}@g.com" for i in range(10))
                + "\n",
                encoding="utf-8",
            )
            mcct_wave2_batch_seen = asyncio.Event()
            mcct_wave1_blocked = False
            mcct_batches = 0

            class _PipelinedMcctHttp(FakeHttpClient):
                async def request(self, method, url, *, headers=None, params=None, json_body=None, data=None, max_retries=None):
                    nonlocal mcct_batches, mcct_wave1_blocked
                    if method == "POST" and url.endswith("/$batch"):
                        mcct_batches += 1
                        if mcct_batches == 2:
                            mcct_wave2_batch_seen.set()
                        reqs = (json_body or {}).get("requests") or []
                        return json_response(
                            200,
                            {
                                "responses": [
                                    {"id": r["id"], "status": 200, "headers": {}, "body": {"value": []}}
                                    for r in reqs
                                ]
                            },
                        )
                    if "/admin/directory/v1/users/u0%40g.com" in url:
                        # Block row 0 of wave 1 until wave 2's $batch has already been sent!
                        mcct_wave1_blocked = True
                        await asyncio.wait_for(mcct_wave2_batch_seen.wait(), timeout=2.0)
                    return await super().request(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        json_body=json_body,
                        data=data,
                        max_retries=max_retries,
                    )

            def mcct_handler(method, url, headers, params):
                if url == "https://graph.microsoft.com/v1.0/users":
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": f"uid-{i}",
                                    "userPrincipalName": f"u{i}@contoso.com",
                                    "mail": f"u{i}@contoso.com",
                                    "proxyAddresses": [f"SMTP:u{i}@contoso.com"],
                                    "accountEnabled": True,
                                    "assignedLicenses": [{"skuId": "e3"}],
                                    "assignedPlans": [
                                        {"service": "exchange", "capabilityStatus": "Enabled"}
                                    ],
                                }
                                for i in range(10)
                            ]
                        },
                    )
                if "/admin/directory/v1/users/" in url:
                    email = url.rsplit("/", 1)[-1].replace("%40", "@")
                    return json_response(
                        200,
                        {"primaryEmail": email, "suspended": False, "archived": False, "orgUnitPath": "/"},
                    )
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"value": []})

            cfg_mcct = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                    bulk_prefetch_threshold=5,
                ),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    bulk_prefetch_threshold=100,
                ),
                mcct=McctConfig(enabled_services=("mail",)),
            )
            with mock.patch("validator.workloads.mcct.runner.BATCH_WAVE_SIZE", 5):
                rep_mcct = await run_mcct_validation(
                    mcct_csv,
                    cfg_mcct,
                    _PipelinedMcctHttp(mcct_handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe_mode="off",
                )
            self.assertTrue(mcct_wave1_blocked)
            self.assertTrue(mcct_wave2_batch_seen.is_set())
            self.assertEqual(len(rep_mcct.rows), 10)
            self.assertTrue(all(r.status == "PASS" for r in rep_mcct.rows))

            # --- 2) SP/OD wave pipelining (10 rows, wave size = 5 -> 2 waves) ---
            sp_csv = Path(tmp) / "sp10_pipe.csv"
            sp_csv.write_text(
                "Source SharePoint URL,Target GUser\n"
                + "\n".join(f"https://contoso.sharepoint.com/sites/s{i},u{i}@g.com" for i in range(10))
                + "\n",
                encoding="utf-8",
            )
            sp_wave2_batch_seen = asyncio.Event()
            sp_wave1_blocked = False
            sp_batches = 0

            class _PipelinedSpHttp(FakeHttpClient):
                async def request(self, method, url, *, headers=None, params=None, json_body=None, data=None, max_retries=None):
                    nonlocal sp_batches, sp_wave1_blocked
                    if method == "POST" and url.endswith("/$batch"):
                        sp_batches += 1
                        if sp_batches == 2:
                            sp_wave2_batch_seen.set()
                        reqs = (json_body or {}).get("requests") or []
                        return json_response(
                            200,
                            {
                                "responses": [
                                    {"id": r["id"], "status": 200, "headers": {}, "body": {"id": f"sid-{r['id']}"}}
                                    for r in reqs
                                ]
                            },
                        )
                    if "/admin/directory/v1/users/u0%40g.com" in url:
                        sp_wave1_blocked = True
                        await asyncio.wait_for(sp_wave2_batch_seen.wait(), timeout=2.0)
                    return await super().request(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        json_body=json_body,
                        data=data,
                        max_retries=max_retries,
                    )

            def sp_handler(method, url, headers, params):
                if "/admin/directory/v1/users/" in url:
                    email = url.rsplit("/", 1)[-1].replace("%40", "@")
                    return json_response(
                        200,
                        {"primaryEmail": email, "suspended": False, "archived": False, "orgUnitPath": "/"},
                    )
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"files": []})

            cfg_sp = AppConfig(
                msft=MsftConfig(
                    tenant_id="t",
                    client_id="c",
                    client_secret="s",
                    use_graph_batch=True,
                    graph_batch_threshold=5,
                ),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@g.com",
                    bulk_prefetch_threshold=100,
                ),
            )
            with mock.patch("validator.workloads.sharepoint_onedrive.runner.BATCH_WAVE_SIZE", 5):
                rep_sp = await run_sp_od_validation(
                    sp_csv,
                    cfg_sp,
                    _PipelinedSpHttp(sp_handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe_mode="off",
                )
            self.assertTrue(sp_wave1_blocked)
            self.assertTrue(sp_wave2_batch_seen.is_set())
            self.assertEqual(len(rep_sp.rows), 10)
            self.assertTrue(all(r.status == "PASS" for r in rep_sp.rows))


if __name__ == "__main__":
    unittest.main()

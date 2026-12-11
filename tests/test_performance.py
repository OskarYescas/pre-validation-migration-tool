"""Unit & scale tests for high-performance features ($batch, prefetch, Smart OU, caching, async DWD)."""

from __future__ import annotations

import asyncio
import base64
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fakes import FakeGoogleAuth, FakeHttpClient, FakeMsftAuth, json_response
from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.clients.http import HttpResponse
from validator.core.config import AppConfig, GoogleConfig, McctConfig, MsftConfig, SpOdConfig
from validator.core.models import IssueCode
from validator.core.rate_limiter import run_bounded
from validator.workloads.mcct.runner import run_mcct_validation
from validator.workloads.msft_common import BatchSubrequest, execute_graph_batch
from validator.workloads.prefetch import prefetch_google_directory, prefetch_msft_users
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
        # Smart OU mode probed ONLY 2 active users total (1 in /Sales, 1 in /Contractors)!
        self.assertEqual(len(dwd_probe_subjects), 2)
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


if __name__ == "__main__":
    unittest.main()

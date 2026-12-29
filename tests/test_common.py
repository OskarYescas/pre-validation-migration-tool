"""Unit tests for shared MSFT Graph, SharePoint path, and Google licensing helpers."""

from __future__ import annotations

import asyncio
import base64
import json
import time
import unittest

from fakes import FakeHttpClient, json_response
from validator.auth.msft_graph import decode_jwt_exp, make_cached_msft_headers_getter
from validator.clients.http import HttpResponse, is_quota_exceeded_403
from validator.core.config import GoogleConfig
from validator.core.models import IssueCode, Severity
from validator.workloads.google_common import (
    check_google_user_licenses,
    format_google_error,
)
from validator.workloads.msft_common import escape_odata_string, fetch_graph_pages
from validator.workloads.sharepoint_onedrive.msft_sp_od import (
    extract_drive_relative_folder_path,
)


class SharedHelpersTests(unittest.TestCase):
    def test_escape_odata_string(self) -> None:
        self.assertEqual(escape_odata_string("o'brien@contoso.com"), "o''brien@contoso.com")
        self.assertEqual(escape_odata_string("plain@contoso.com"), "plain@contoso.com")

    def test_fetch_graph_pages_follows_next_link(self) -> None:
        def handler(method, url, headers, params):
            if "skiptoken=p2" in url:
                self.assertIsNone(params)
                return json_response(200, {"value": [{"id": "2"}, {"id": "3"}]})
            return json_response(
                200,
                {
                    "value": [{"id": "1"}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/sites/s1/drives?$skiptoken=p2",
                },
            )

        client = FakeHttpClient(handler)
        items, resp = asyncio.run(
            fetch_graph_pages(
                client,
                "https://graph.microsoft.com/v1.0/sites/s1/drives",
                headers={"Authorization": "Bearer secret"},
                params={"$select": "id"},
            )
        )
        self.assertTrue(resp.ok)
        assert items is not None
        self.assertEqual([i["id"] for i in items], ["1", "2", "3"])
        self.assertEqual(len(client.calls), 2)

    def test_fetch_graph_pages_refuses_cross_origin_next_link(self) -> None:
        def handler(method, url, headers, params):
            if "evil.example" in url:
                raise AssertionError("Must never follow cross-origin @odata.nextLink")
            return json_response(
                200,
                {
                    "value": [{"id": "1"}],
                    "@odata.nextLink": "https://evil.example/steal-token",
                },
            )

        client = FakeHttpClient(handler)
        items, resp = asyncio.run(
            fetch_graph_pages(
                client,
                "https://graph.microsoft.com/v1.0/sites/s1/drives",
                headers={"Authorization": "Bearer secret"},
            )
        )
        self.assertTrue(resp.ok)
        assert items is not None
        self.assertEqual([i["id"] for i in items], ["1"])
        self.assertEqual(len(client.calls), 1)

    def test_extract_drive_relative_folder_path(self) -> None:
        # 1. Strips drive webUrl prefix (including URL-encoded spaces).
        self.assertEqual(
            extract_drive_relative_folder_path(
                "/sites/Eng/Shared Documents/Sub/Leaf",
                site_path="/sites/Eng",
                library_name="Documents",
                drive_web_url="https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
            ),
            "Sub/Leaf",
        )
        # 2. Returns empty string when RootFolder points to the library root itself.
        self.assertEqual(
            extract_drive_relative_folder_path(
                "/sites/Eng/Shared Documents",
                site_path="/sites/Eng",
                library_name="Documents",
                drive_web_url="https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
            ),
            "",
        )
        # 3. Falls back to site_path + Shared Documents alias when drive_web_url is absent.
        self.assertEqual(
            extract_drive_relative_folder_path(
                "/sites/Eng/Shared Documents/Quarter1/Reports",
                site_path="/sites/Eng",
                library_name="Documents",
            ),
            "Quarter1/Reports",
        )
        # 4. Handles OneDrive personal paths.
        self.assertEqual(
            extract_drive_relative_folder_path(
                "/personal/alice_contoso_com/Documents/Folder A",
                site_path="/personal/alice_contoso_com",
                library_name="Documents",
            ),
            "Folder A",
        )
        # 5. Leaves already-relative paths intact.
        self.assertEqual(
            extract_drive_relative_folder_path(
                "Sub/Leaf",
                site_path="/sites/Eng",
                library_name="Documents",
            ),
            "Sub/Leaf",
        )

    def test_check_google_user_licenses_au_and_required_product(self) -> None:
        seen_urls: list[str] = []

        def handler(method, url, headers, params):
            seen_urls.append(url)
            if "/product/101034/sku/1010340002/user/" in url:
                return json_response(200, {"skuId": "1010340002"})
            if "/product/101034/sku/1010340001/user/" in url:
                return json_response(404, {})
            if "/product/Google-Apps/sku/1010020020/user/" in url:
                return json_response(404, {})
            return json_response(200, {})

        cfg = GoogleConfig(
            service_account_json="sa.json",
            super_admin_email="admin@example.com",
            required_workspace_product_ids=("Google-Apps:1010020020",),
        )
        findings = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(handler),
                cfg,
                {"Authorization": "Bearer admin-token"},
                "user@example.com",
            )
        )
        codes = {f.code for f in findings}
        self.assertIn(IssueCode.TARGET_USER_ARCHIVED, codes)
        self.assertIn(IssueCode.UNLICENSED_TARGET, codes)
        self.assertTrue(
            any("/product/101034/sku/1010340002/user/user%40example.com" in u for u in seen_urls)
        )
        self.assertFalse(any("/product/101034/users/" in u for u in seen_urls))

        # Bare productId without :skuId warns instead of hitting a nonexistent endpoint.
        bare_cfg = GoogleConfig(
            service_account_json="sa.json",
            super_admin_email="admin@example.com",
            archived_user_sku_ids=(),
            required_workspace_product_ids=("Google-Apps",),
        )
        bare_findings = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(handler),
                bare_cfg,
                {"Authorization": "Bearer admin-token"},
                "user@example.com",
            )
        )
        self.assertEqual(len(bare_findings), 1)
        self.assertEqual(bare_findings[0].severity, Severity.WARNING)
        self.assertIn("productId:skuId", bare_findings[0].message)

    def test_check_google_user_licenses_warns_on_api_error(self) -> None:
        def handler(method, url, headers, params):
            return json_response(403, {"error": {"message": "API disabled"}})

        cfg = GoogleConfig(
            service_account_json="sa.json",
            super_admin_email="admin@example.com",
        )
        findings = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(handler),
                cfg,
                {"Authorization": "Bearer admin-token"},
                "user@example.com",
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, IssueCode.TARGET_API_ERROR)
        self.assertEqual(findings[0].severity, Severity.WARNING)

    def test_google_403_quota_detection_and_clean_single_line_formatting(self) -> None:
        pretty_quota_json = (
            '{\n'
            '  "error": {\n'
            '    "code": 403,\n'
            '    "message": "Quota exceeded for quota metric \'Queries\' and limit '
            '\'Queries per minute per user\' of service \'licensing.googleapis.com\' '
            'for consumer \'project_number:778123456789\'.",\n'
            '    "errors": [{"reason": "rateLimitExceeded"}]\n'
            '  }\n'
            '}'
        )
        quota_resp = HttpResponse(status=403, body=pretty_quota_json)
        self.assertTrue(is_quota_exceeded_403(403, pretty_quota_json))
        self.assertFalse(
            is_quota_exceeded_403(
                403,
                '{"error": {"message": "API has not been used in project 123", "errors": [{"reason": "accessNotConfigured"}]}}',
            )
        )
        formatted = format_google_error(quota_resp)
        self.assertNotIn("\n", formatted)
        self.assertIn("rateLimitExceeded", formatted)
        self.assertIn("project_number:778123456789", formatted)

        def quota_handler(method, url, headers, params):
            return quota_resp

        cfg = GoogleConfig(
            service_account_json="sa.json",
            super_admin_email="admin@example.com",
        )
        findings = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(quota_handler),
                cfg,
                {"Authorization": "Bearer admin-token"},
                "user@example.com",
            )
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, IssueCode.TARGET_THROTTLED)
        self.assertEqual(findings[0].severity, Severity.WARNING)
        self.assertNotIn("\n", findings[0].message)
        self.assertIn("project_number:778123456789", findings[0].message)

        # skip_au_check=True skips redundant Licensing AU GETs when Admin SDK already flagged archived.
        client = FakeHttpClient(quota_handler)
        skipped = asyncio.run(
            check_google_user_licenses(
                client,
                cfg,
                {"Authorization": "Bearer admin-token"},
                "archived@example.com",
                skip_au_check=True,
            )
        )
        self.assertEqual(skipped, [])
        self.assertEqual(len(client.calls), 0)

    def test_check_google_user_licenses_multi_sku_or_semantics_and_distinct_product_and(
        self,
    ) -> None:
        cfg = GoogleConfig(
            service_account_json="sa.json",
            super_admin_email="admin@example.com",
            archived_user_sku_ids=(),
            required_workspace_product_ids=(
                "101002:1010020020",
                "101002:1010020026",
                "101031:1010310002",
            ),
        )

        # User holds the 2nd SKU of 101002 (1010020026) + 1010310002 -> PASS (OR within 101002, AND across products).
        def has_second_sku(method, url, headers, params):
            if "/sku/1010020026/" in url or "/sku/1010310002/" in url:
                return json_response(200, {"skuId": "ok"})
            return json_response(404, {})

        res_ok = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(has_second_sku),
                cfg,
                {"Authorization": "Bearer adm"},
                "user@example.com",
            )
        )
        self.assertEqual(res_ok, [])

        # User lacks BOTH SKUs of 101002, holds 1010310002 -> 1 UNLICENSED_TARGET finding for 101002.
        def missing_101002(method, url, headers, params):
            if "/sku/1010310002/" in url:
                return json_response(200, {"skuId": "1010310002"})
            return json_response(404, {})

        res_miss = asyncio.run(
            check_google_user_licenses(
                FakeHttpClient(missing_101002),
                cfg,
                {"Authorization": "Bearer adm"},
                "user@example.com",
            )
        )
        self.assertEqual(len(res_miss), 1)
        self.assertEqual(res_miss[0].code, IssueCode.UNLICENSED_TARGET)
        self.assertIn("101002", res_miss[0].message)
        self.assertIn("1010020020", res_miss[0].message)
        self.assertIn("1010020026", res_miss[0].message)

    def test_msft_jwt_exp_caching_avoids_redundant_calls_and_refreshes_near_expiry(self) -> None:
        def _make_jwt(exp: int) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode("ascii")
            pay = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).rstrip(b"=").decode("ascii")
            return f"{hdr}.{pay}.sig"

        now = int(time.time())
        long_jwt = _make_jwt(now + 3600)
        expiring_jwt = _make_jwt(now + 30)  # Inside default 60s refresh buffer

        self.assertEqual(decode_jwt_exp(long_jwt), float(now + 3600))
        self.assertIsNone(decode_jwt_exp("non-jwt-token"))

        class _CountingAuth:
            def __init__(self, tokens: list[str]) -> None:
                self._tokens = list(tokens)
                self.calls = 0

            def get_access_token(self) -> str:
                self.calls += 1
                idx = min(self.calls - 1, len(self._tokens) - 1)
                return self._tokens[idx]

        async def _run() -> None:
            # 1) Long-lived JWT: concurrent + sequential calls invoke get_access_token only ONCE.
            auth1 = _CountingAuth([long_jwt])
            get_hdrs1 = make_cached_msft_headers_getter(auth1, refresh_buffer_s=60.0)
            batch = await asyncio.gather(*[get_hdrs1() for _ in range(10)])
            again = await get_hdrs1()
            self.assertEqual(auth1.calls, 1)
            self.assertTrue(all(h == {"Authorization": f"Bearer {long_jwt}"} for h in [*batch, again]))

            # 2) Token expiring within 60s buffer triggers refresh on next call; new long token is cached.
            auth2 = _CountingAuth([expiring_jwt, long_jwt])
            get_hdrs2 = make_cached_msft_headers_getter(auth2, refresh_buffer_s=60.0)
            h1 = await get_hdrs2()
            h2 = await get_hdrs2()
            h3 = await get_hdrs2()
            self.assertEqual(h1["Authorization"], f"Bearer {expiring_jwt}")
            self.assertEqual(h2["Authorization"], f"Bearer {long_jwt}")
            self.assertEqual(h3["Authorization"], f"Bearer {long_jwt}")
            self.assertEqual(auth2.calls, 2)

            # 3) Non-JWT token falls back cleanly without breaking test fakes.
            auth3 = _CountingAuth(["plain-tok"])
            get_hdrs3 = make_cached_msft_headers_getter(auth3, refresh_buffer_s=60.0)
            await get_hdrs3()
            await get_hdrs3()
            self.assertEqual(auth3.calls, 2)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()

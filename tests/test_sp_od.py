"""Unit tests for SharePoint / OneDrive <-> Google Drive / Shared Drive validator."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from fakes import FakeGoogleAuth, FakeHttpClient, FakeMsftAuth, json_response
from validator.core.config import AppConfig, GoogleConfig, MsftConfig
from validator.core.models import IssueCode
from validator.workloads.sharepoint_onedrive.runner import run_sp_od_validation


class SpOdValidatorTests(unittest.TestCase):
    def test_validates_onedrive_sharepoint_and_shared_drive_roles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "spod.csv"
            csv_path.write_text(
                "Source SharePoint URL,Source OneDrive Account,Source SPList,Target GUser,Target GSharedDrive,Target GDrive Folder ID\n"
                "https://contoso.sharepoint.com/sites/Ops,,Documents,mig@example.com,0ABcDeFgHiJkLmNoP,\n"
                ",unprovisioned@contoso.com,,alice@example.com,,folder123\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if "/sites/contoso.sharepoint.com:/sites/Ops" in url:
                    return json_response(200, {"id": "site-1"})
                if "/sites/site-1/lists" in url:
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": "l1",
                                    "name": "Documents",
                                    "displayName": "Documents",
                                    "list": {"template": "documentLibrary"},
                                }
                            ]
                        },
                    )
                if "/users/unprovisioned%40contoso.com" in url and url.endswith("unprovisioned%40contoso.com"):
                    return json_response(
                        200,
                        {"id": "od1", "accountEnabled": True, "assignedLicenses": [{"skuId": "sku-1"}]},
                    )
                if "/users/od1/drive" in url:
                    return json_response(404, {"error": {"code": "itemNotFound", "message": "No drive"}})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200,
                        {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": False}},
                    )
                if "drive/v3/files/folder123" in url:
                    return json_response(
                        200,
                        {"id": "folder123", "ownedByMe": False, "trashed": False},
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@example.com"),
            )
            report = asyncio.run(
                run_sp_od_validation(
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
            self.assertIn(IssueCode.LIBRARY_TYPE_MISMATCH, row1_codes)
            self.assertIn(IssueCode.SHARED_DRIVE_ACCESS_DENIED, row1_codes)
            self.assertIn(IssueCode.ONEDRIVE_NOT_PROVISIONED, row2_codes)
            self.assertIn(IssueCode.TARGET_FOLDER_NOT_OWNED, row2_codes)

    def test_sp_root_folder_prefix_stripping_and_graph_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_paged.csv"
            csv_path.write_text(
                "Source SharePoint URL,Source SPLibrary,Source SPList,Target GUser,Target GSharedDrive,Target GDrive Folder ID\n"
                "https://contoso.sharepoint.com/sites/Eng?RootFolder=/sites/Eng/Shared%20Documents/Sub/Leaf,Documents,Milestones,mig@example.com,0ABcDeFgHiJkLmNoP,sdFolder1\n",
                encoding="utf-8",
            )

            folder_urls_requested: list[str] = []

            def handler(method, url, headers, params):
                if "/sites/contoso.sharepoint.com:/sites/Eng" in url:
                    return json_response(200, {"id": "site-eng"})
                # Paginated drives: target Documents library is on page 2.
                if url.endswith("/sites/site-eng/drives"):
                    return json_response(
                        200,
                        {
                            "value": [{"id": "d-other", "name": "Other"}],
                            "@odata.nextLink": f"{url}?$skiptoken=d2",
                        },
                    )
                if "/sites/site-eng/drives?$skiptoken=d2" in url:
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": "d-docs",
                                    "name": "Documents",
                                    "webUrl": "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
                                }
                            ]
                        },
                    )
                if "/drives/d-docs/root:/" in url:
                    folder_urls_requested.append(url)
                    if url.endswith("/drives/d-docs/root:/Sub/Leaf"):
                        return json_response(200, {"id": "f1", "name": "Leaf", "folder": {}})
                    return json_response(404, {})
                # Paginated lists: Milestones is on page 2.
                if url.endswith("/sites/site-eng/lists"):
                    return json_response(
                        200,
                        {
                            "value": [{"id": "l0", "name": "Other", "list": {"template": "genericList"}}],
                            "@odata.nextLink": f"{url}?$skiptoken=l2",
                        },
                    )
                if "/sites/site-eng/lists?$skiptoken=l2" in url:
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": "l2",
                                    "name": "Milestones",
                                    "displayName": "Milestones",
                                    "list": {"template": "genericList"},
                                }
                            ]
                        },
                    )
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200,
                        {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}},
                    )
                if "drive/v3/files/0ABcDeFgHiJkLmNoP/permissions" in url:
                    return json_response(
                        200,
                        {"permissions": [{"emailAddress": "mig@example.com", "role": "organizer"}]},
                    )
                if "drive/v3/files/sdFolder1" in url:
                    self.assertEqual((params or {}).get("supportsAllDrives"), "true")
                    return json_response(
                        200, {"id": "sdFolder1", "ownedByMe": False, "trashed": False}
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            self.assertEqual(len(folder_urls_requested), 1)
            self.assertTrue(folder_urls_requested[0].endswith("/drives/d-docs/root:/Sub/Leaf"))
            self.assertEqual(report.rows[0].status, "PASS")

    def test_sp_rejects_folder_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_traversal.csv"
            csv_path.write_text(
                "Source SharePoint URL,Source SPLibrary,Target GUser,Target GSharedDrive\n"
                "https://contoso.sharepoint.com/sites/Eng?RootFolder=/sites/Eng/Shared%20Documents/../Secret,Documents,mig@example.com,0ABcDeFgHiJkLmNoP\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if "/sites/contoso.sharepoint.com:/sites/Eng" in url:
                    return json_response(200, {"id": "site-eng"})
                if "/sites/site-eng/drives" in url:
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": "d-docs",
                                    "name": "Documents",
                                    "webUrl": "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
                                }
                            ]
                        },
                    )
                if "/drives/d-docs/root:/" in url:
                    raise AssertionError("Traversal folder path must not be requested from Graph")
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "drive/v3/drives/" in url:
                    return json_response(200, {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}})
                return json_response(200, {"permissions": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            codes = {f.code for f in report.rows[0].findings}
            self.assertIn(IssueCode.INVALID_URL_FORMAT, codes)

    def test_google_drive_checks_au_sku_and_paginates_shared_drive_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_au_perms.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser,Target GSharedDrive\n"
                "https://contoso.sharepoint.com/sites/Ops,au.reader@example.com,0ABcDeFgHiJkLmNoP\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                if "/sites/contoso.sharepoint.com:/sites/Ops" in url:
                    return json_response(200, {"id": "site-ops"})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    if "/product/101034/sku/1010340001/user/" in url:
                        return json_response(200, {"skuId": "1010340001"})
                    if "/product/101034/sku/1010340002/user/" in url:
                        return json_response(404, {})
                    if "/product/Google-Apps/sku/1010020020/user/" in url:
                        return json_response(404, {})
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200,
                        {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}},
                    )
                if "drive/v3/files/0ABcDeFgHiJkLmNoP/permissions" in url:
                    if (params or {}).get("pageToken") == "page-2":
                        return json_response(
                            200,
                            {
                                "permissions": [
                                    {"emailAddress": "au.reader@example.com", "role": "reader"}
                                ]
                            },
                        )
                    return json_response(
                        200,
                        {
                            "nextPageToken": "page-2",
                            "permissions": [
                                {"emailAddress": "someone.else@example.com", "role": "organizer"}
                            ],
                        },
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json",
                    super_admin_email="admin@example.com",
                    required_workspace_product_ids=("Google-Apps:1010020020",),
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            codes = {f.code for f in report.rows[0].findings}
            self.assertIn(IssueCode.TARGET_USER_ARCHIVED, codes)
            self.assertIn(IssueCode.UNLICENSED_TARGET, codes)
            self.assertIn(IssueCode.SHARED_DRIVE_ACCESS_DENIED, codes)

    def test_five_column_schema_source_folder_path_and_target_drive_folder_id_routing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_five_col.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser,Target Drive FolderID,Source Folder Path,Target Custom Folder Path\n"
                "https://example-my.sharepoint.com/personal/terry_acme_com,terry@contoso.com,,,Projects/2026\n"
                "https://example-my.sharepoint.com/personal/john_acme_com,john@contoso.com,AABc25J3DzFb,Folder1,\n"
                "https://example-my.sharepoint.com/personal/missing_acme_com,mary@contoso.com,SDSubFolder9,DoesNotExist,\n"
                "https://example.sharepoint.com/sites/Eng,mig@contoso.com,0ABcDeFgHiJkLmNoP,,\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                # Source sites / OneDrives
                if "/sites/example-my.sharepoint.com:/personal/terry_acme_com" in url:
                    return json_response(200, {"id": "od-terry"})
                if "/sites/example-my.sharepoint.com:/personal/john_acme_com" in url:
                    return json_response(200, {"id": "od-john"})
                if "/sites/example-my.sharepoint.com:/personal/missing_acme_com" in url:
                    return json_response(200, {"id": "od-missing"})
                if "/sites/example.sharepoint.com:/sites/Eng" in url:
                    return json_response(200, {"id": "sp-eng"})

                # Default drive lookups
                if "/sites/od-terry/drive" in url:
                    return json_response(200, {"id": "d-terry", "name": "Documents", "quota": {"state": "normal"}})
                if "/sites/od-john/drive" in url:
                    return json_response(200, {"id": "d-john", "name": "Documents", "quota": {"state": "normal"}})
                if "/sites/od-missing/drive" in url:
                    return json_response(200, {"id": "d-missing", "name": "Documents", "quota": {"state": "normal"}})

                # Source Folder Path checks on default drives
                if url.endswith("/drives/d-john/root:/Folder1"):
                    return json_response(200, {"id": "f1", "name": "Folder1", "folder": {}})
                if url.endswith("/drives/d-missing/root:/DoesNotExist"):
                    return json_response(404, {"error": {"code": "itemNotFound"}})

                # Google Admin + Licensing
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})

                # Target Drive FolderID checks
                if "drive/v3/files/AABc25J3DzFb" in url:
                    return json_response(200, {"id": "AABc25J3DzFb", "ownedByMe": True, "trashed": False})
                if "drive/v3/files/SDSubFolder9" in url:
                    # Subfolder inside Shared Drive 0ASubParentDrive -> triggers Shared Drive role check!
                    return json_response(
                        200,
                        {
                            "id": "SDSubFolder9",
                            "ownedByMe": False,
                            "trashed": False,
                            "driveId": "0ASubParentDrive12",
                        },
                    )
                if "drive/v3/drives/0ASubParentDrive12" in url:
                    return json_response(
                        200,
                        {"id": "0ASubParentDrive12", "capabilities": {"canAddChildren": False}},
                    )
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200,
                        {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}},
                    )
                if "drive/v3/files/0ABcDeFgHiJkLmNoP/permissions" in url:
                    return json_response(
                        200,
                        {"permissions": [{"emailAddress": "mig@contoso.com", "role": "organizer"}]},
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@contoso.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth(), deep_probe=True
                )
            )
            # Row 1 (My Drive root + custom target path): PASS
            self.assertEqual(report.rows[0].status, "PASS")
            # Row 2 (My Drive owned folder + existing Source Folder Path Folder1): PASS
            self.assertEqual(report.rows[1].status, "PASS")
            # Row 3 (missing Source Folder Path + Shared Drive subfolder lacking write access): FAIL with both codes
            row3_codes = {f.code for f in report.rows[2].findings}
            self.assertIn(IssueCode.SOURCE_FOLDER_NOT_FOUND, row3_codes)
            self.assertIn(IssueCode.SHARED_DRIVE_ACCESS_DENIED, row3_codes)
            # Row 4 (0A... Shared Drive ID placed directly in Target Drive FolderID): PASS
            self.assertEqual(report.rows[3].status, "PASS")

    def test_live_sp_od_validates_google_drive_and_shared_drive_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_drive_urls_live.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser,Target Drive URL\n"
                "https://example.sharepoint.com/sites/Eng,mig@contoso.com,https://drive.google.com/drive/u/0/folders/0ABcDeFgHiJkLmNoP?usp=sharing\n"
                "https://example.sharepoint.com/sites/Ops,alice@contoso.com,https://drive.google.com/open?id=1MyFolderId123456\n",
                encoding="utf-8",
            )
            seen_drive_urls: list[str] = []

            def handler(method, url, headers, params):
                if "/sites/example.sharepoint.com:/sites/" in url:
                    return json_response(200, {"id": "site-ok"})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "drive/v3/" in url:
                    seen_drive_urls.append(url)
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200,
                        {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}},
                    )
                if "drive/v3/files/0ABcDeFgHiJkLmNoP/permissions" in url:
                    return json_response(
                        200,
                        {"permissions": [{"emailAddress": "mig@contoso.com", "role": "organizer"}]},
                    )
                if "drive/v3/files/1MyFolderId123456" in url:
                    return json_response(
                        200,
                        {"id": "1MyFolderId123456", "ownedByMe": True, "trashed": False},
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s"),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@contoso.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            self.assertEqual([r.status for r in report.rows], ["PASS", "PASS"])
            self.assertTrue(any("drive/v3/drives/0ABcDeFgHiJkLmNoP" in u for u in seen_drive_urls))
            self.assertTrue(any("drive/v3/files/1MyFolderId123456" in u for u in seen_drive_urls))

    def test_storage_quota_exceeded_low_unlimited_and_shared_drive_skip(self) -> None:
        gib = 1024**3
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_quota.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser,Target Drive FolderID,Source Folder Path\n"
                "https://contoso-my.sharepoint.com/personal/over_contoso_com,over@example.com,,\n"
                "https://contoso-my.sharepoint.com/personal/full_contoso_com,full@example.com,,\n"
                "https://contoso-my.sharepoint.com/personal/low_contoso_com,low@example.com,,\n"
                "https://contoso-my.sharepoint.com/personal/unlim_contoso_com,unlim@example.com,,\n"
                "https://contoso.sharepoint.com/sites/BigSite,admin@example.com,0ABcDeFgHiJkLmNoP,\n"
                "https://contoso-my.sharepoint.com/personal/sub_contoso_com,sub@example.com,,SmallFolder\n",
                encoding="utf-8",
            )

            source_used = {
                "s-over": 20 * gib,   # 20 GB source > 13 GB free -> ERROR
                "s-full": 1 * gib,    # target already 15/15 GB -> ERROR
                "s-low": 10 * gib,    # 10 GB + 4 GB = 14/15 GB (93%) -> WARN
                "s-unlim": 50 * gib,  # target unlimited -> PASS
                "s-big": 500 * gib,   # Shared Drive target -> skip personal limit -> PASS
                "s-sub": 50 * gib,    # Source Folder Path set -> don't compare full drive -> PASS
            }
            target_quotas = {
                "over@example.com": {"limit": str(15 * gib), "usage": str(2 * gib), "usageInDriveTrash": str(2 * gib)},
                "full@example.com": {"limit": str(15 * gib), "usage": str(15 * gib)},
                "low@example.com": {"limit": str(15 * gib), "usage": str(4 * gib)},
                "unlim@example.com": {"usage": str(10 * gib)},
                "admin@example.com": {"limit": str(15 * gib), "usage": str(14 * gib)},
                "sub@example.com": {"limit": str(15 * gib), "usage": str(2 * gib)},
            }

            about_calls: list[str] = []
            files_probe_calls: list[str] = []

            def handler(method, url, headers, params):
                if "/sites/contoso-my.sharepoint.com:/personal/over_contoso_com" in url:
                    return json_response(200, {"id": "s-over"})
                if "/sites/contoso-my.sharepoint.com:/personal/full_contoso_com" in url:
                    return json_response(200, {"id": "s-full"})
                if "/sites/contoso-my.sharepoint.com:/personal/low_contoso_com" in url:
                    return json_response(200, {"id": "s-low"})
                if "/sites/contoso-my.sharepoint.com:/personal/unlim_contoso_com" in url:
                    return json_response(200, {"id": "s-unlim"})
                if "/sites/contoso.sharepoint.com:/sites/BigSite" in url:
                    return json_response(200, {"id": "s-big"})
                if "/sites/contoso-my.sharepoint.com:/personal/sub_contoso_com" in url:
                    return json_response(200, {"id": "s-sub"})
                for sid, used in source_used.items():
                    if f"/sites/{sid}/drive" in url:
                        return json_response(
                            200,
                            {"id": f"d-{sid}", "name": "Documents", "quota": {"state": "normal", "used": used}},
                        )
                if "/drives/d-s-sub/root:/SmallFolder" in url:
                    return json_response(200, {"id": "f-small", "name": "SmallFolder", "folder": {}})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False, "orgUnitPath": "/"})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "drive/v3/about" in url:
                    tok = (headers or {}).get("Authorization", "")
                    user = tok.split("fake-google-token:")[-1]
                    about_calls.append(user)
                    return json_response(200, {"storageQuota": target_quotas.get(user, {})})
                if url == "https://www.googleapis.com/drive/v3/files":
                    tok = (headers or {}).get("Authorization", "")
                    files_probe_calls.append(tok.split("fake-google-token:")[-1])
                    return json_response(200, {"files": []})
                if "drive/v3/drives/0ABcDeFgHiJkLmNoP" in url:
                    return json_response(
                        200, {"id": "0ABcDeFgHiJkLmNoP", "capabilities": {"canAddChildren": True}}
                    )
                if "drive/v3/files/0ABcDeFgHiJkLmNoP/permissions" in url:
                    return json_response(
                        200, {"permissions": [{"emailAddress": "admin@example.com", "role": "organizer"}]}
                    )
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", use_graph_batch=False),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path,
                    cfg,
                    FakeHttpClient(handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe_mode="per_user",
                )
            )
            self.assertEqual(report.rows[0].status, "FAIL")
            self.assertEqual(
                [f.code for f in report.rows[0].findings], [IssueCode.TARGET_STORAGE_QUOTA_EXCEEDED]
            )
            self.assertIn("20.00 GB", report.rows[0].findings[0].message)
            self.assertIn("Drive Trash", report.rows[0].findings[0].message)

            self.assertEqual(report.rows[1].status, "FAIL")
            self.assertEqual(
                [f.code for f in report.rows[1].findings], [IssueCode.TARGET_STORAGE_QUOTA_EXCEEDED]
            )

            self.assertEqual(report.rows[2].status, "WARN")
            self.assertEqual(
                [f.code for f in report.rows[2].findings], [IssueCode.TARGET_STORAGE_QUOTA_LOW]
            )
            self.assertIn("93%", report.rows[2].findings[0].message)

            self.assertEqual(report.rows[3].status, "PASS")
            self.assertEqual(report.rows[4].status, "PASS")
            self.assertEqual(report.rows[5].status, "PASS")

            # My Drive rows use drive/v3/about as BOTH reachability probe & quota check (skipping /files).
            self.assertEqual(
                set(about_calls),
                {
                    "over@example.com",
                    "full@example.com",
                    "low@example.com",
                    "unlim@example.com",
                    "sub@example.com",
                },
            )
            self.assertNotIn("admin@example.com", about_calls)
            # Only the Shared Drive target (admin@example.com) uses /drive/v3/files?pageSize=1!
            self.assertEqual(files_probe_calls, ["admin@example.com"])

    def test_storage_quota_skipped_in_off_and_per_ou_modes_and_about_classifies_ou_disabled(
        self,
    ) -> None:
        gib = 1024**3
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_modes.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser\n"
                "https://contoso-my.sharepoint.com/personal/u1_contoso_com,u1@example.com\n"
                "https://contoso-my.sharepoint.com/personal/u2_contoso_com,u2@example.com\n"
                "https://contoso.sharepoint.com/sites/Marketing,u3@example.com\n",
                encoding="utf-8",
            )

            class _TrackingGoogleAuth(FakeGoogleAuth):
                def __init__(self) -> None:
                    super().__init__()
                    self.minted: list[tuple[str, tuple[str, ...]]] = []

                def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str:
                    self.minted.append((subject_email, scopes))
                    return super().get_access_token(subject_email, scopes)

            def _make_mode_handler(
                about_log: list[str], sp_drive_log: list[str]
            ):
                def _handler(method, url, headers, params):
                    if "/sites/contoso-my.sharepoint.com:/personal/u1_contoso_com" in url:
                        return json_response(200, {"id": "s-u1"})
                    if "/sites/contoso-my.sharepoint.com:/personal/u2_contoso_com" in url:
                        return json_response(200, {"id": "s-u2"})
                    if "/sites/contoso.sharepoint.com:/sites/Marketing" in url:
                        return json_response(200, {"id": "s-mkt"})
                    if "/sites/s-mkt/drive" in url:
                        sp_drive_log.append(url)
                        return json_response(
                            200, {"id": "d-mkt", "quota": {"state": "normal", "used": 100 * gib}}
                        )
                    if "/sites/s-u" in url and "/drive" in url:
                        return json_response(
                            200, {"id": "d-od", "quota": {"state": "normal", "used": 50 * gib}}
                        )
                    if "admin.googleapis.com" in url:
                        return json_response(
                            200, {"suspended": False, "archived": False, "orgUnitPath": "/Sales"}
                        )
                    if "licensing.googleapis.com" in url:
                        return json_response(404, {})
                    if "drive/v3/about" in url:
                        about_log.append(url)
                        return json_response(
                            200, {"storageQuota": {"limit": str(15 * gib), "usage": str(15 * gib)}}
                        )
                    return json_response(200, {"files": []})

                return _handler

            for mode in ("off", "per_ou"):
                about_calls: list[str] = []
                sp_default_drive_calls: list[str] = []
                handler = _make_mode_handler(about_calls, sp_default_drive_calls)

                g_auth = _TrackingGoogleAuth()
                cfg = AppConfig(
                    msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", use_graph_batch=False),
                    google=GoogleConfig(
                        service_account_json="sa.json",
                        super_admin_email="admin@example.com",
                        deep_probe_mode=mode,
                    ),
                )
                report = asyncio.run(
                    run_sp_od_validation(
                        csv_path,
                        cfg,
                        FakeHttpClient(handler),
                        FakeMsftAuth(),
                        g_auth,
                        deep_probe_mode=mode,
                    )
                )
                # Storage quota is NEVER called in off or per_ou modes (even with check_target_storage_quota=True).
                self.assertEqual(about_calls, [], f"about.get should not be called in mode={mode}")
                self.assertEqual(sp_default_drive_calls, [], f"SP default drive not needed for quota in mode={mode}")
                self.assertTrue(all(r.status == "PASS" for r in report.rows))
                drive_tokens = [
                    subj for subj, scopes in g_auth.minted if any("drive" in s for s in scopes)
                ]
                if mode == "off":
                    self.assertEqual(drive_tokens, [])
                else:
                    # Smart OU probes only 1 representative user for /Sales, never all 3 users!
                    self.assertEqual(len(drive_tokens), 1)

            # In per_user mode, if drive/v3/about returns Drive service disabled, classify as SERVICE_DISABLED_IN_OU
            # without falling back to /drive/v3/files.
            files_calls_on_disabled: list[str] = []

            def disabled_drive_handler(method, url, headers, params):
                if "/sites/contoso" in url:
                    return json_response(200, {"id": "s-ok"})
                if "/sites/s-ok/drive" in url:
                    return json_response(200, {"id": "d-ok", "quota": {"state": "normal", "used": 1 * gib}})
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False, "orgUnitPath": "/NoDrive"})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                if "drive/v3/about" in url:
                    return json_response(
                        403, {"error": {"message": "Google Drive service has been disabled for this user."}}
                    )
                if url == "https://www.googleapis.com/drive/v3/files":
                    files_calls_on_disabled.append(url)
                return json_response(200, {"files": []})

            cfg_pu = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", use_graph_batch=False),
                google=GoogleConfig(service_account_json="sa.json", super_admin_email="admin@example.com"),
            )
            rep_disabled = asyncio.run(
                run_sp_od_validation(
                    csv_path,
                    cfg_pu,
                    FakeHttpClient(disabled_drive_handler),
                    FakeMsftAuth(),
                    FakeGoogleAuth(),
                    deep_probe_mode="per_user",
                )
            )
            self.assertEqual(files_calls_on_disabled, [])
            for rr in rep_disabled.rows:
                self.assertEqual([f.code for f in rr.findings], [IssueCode.SERVICE_DISABLED_IN_OU])

    def test_live_library_url_in_site_column_warns_instead_of_site_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "sp_lib_urls_live.csv"
            csv_path.write_text(
                "Source SharePoint URL,Target GUser\n"
                "https://contoso.sharepoint.com/sites/Eng/FinanceDocs,alice@example.com\n"
                "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents/Forms/AllItems.aspx,bob@example.com\n"
                "https://contoso.sharepoint.com/sites/Eng/TotallyMissing,carol@example.com\n",
                encoding="utf-8",
            )

            def handler(method, url, headers, params):
                # Direct lookup of library/missing paths returns 404 from Graph /sites.
                if "/sites/contoso.sharepoint.com:/sites/Eng/" in url:
                    return json_response(404, {"error": {"code": "itemNotFound"}})
                # Parent site /sites/Eng exists!
                if url.endswith("/sites/contoso.sharepoint.com:/sites/Eng"):
                    return json_response(200, {"id": "site-eng", "webUrl": "https://contoso.sharepoint.com/sites/Eng"})
                if "/sites/site-eng/drives" in url:
                    return json_response(
                        200,
                        {
                            "value": [
                                {
                                    "id": "d-fin",
                                    "name": "FinanceDocs",
                                    "webUrl": "https://contoso.sharepoint.com/sites/Eng/FinanceDocs",
                                },
                                {
                                    "id": "d-docs",
                                    "name": "Documents",
                                    "webUrl": "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
                                },
                            ]
                        },
                    )
                if "admin.googleapis.com" in url:
                    return json_response(200, {"suspended": False, "archived": False, "orgUnitPath": "/"})
                if "licensing.googleapis.com" in url:
                    return json_response(404, {})
                return json_response(200, {"files": []})

            cfg = AppConfig(
                msft=MsftConfig(tenant_id="t", client_id="c", client_secret="s", use_graph_batch=False),
                google=GoogleConfig(
                    service_account_json="sa.json", super_admin_email="admin@example.com"
                ),
            )
            report = asyncio.run(
                run_sp_od_validation(
                    csv_path, cfg, FakeHttpClient(handler), FakeMsftAuth(), FakeGoogleAuth()
                )
            )
            # Row 1: custom library URL confirmed on parent site -> single WARN, not SITE_NOT_FOUND!
            self.assertEqual(report.rows[0].status, "WARN")
            self.assertEqual(
                [f.code for f in report.rows[0].findings], [IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN]
            )
            self.assertIn("FinanceDocs", report.rows[0].findings[0].message)

            # Row 2: Shared Documents view URL -> single deduplicated live-verified WARN!
            self.assertEqual(report.rows[1].status, "WARN")
            self.assertEqual(
                [f.code for f in report.rows[1].findings], [IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN]
            )
            self.assertIn("Documents", report.rows[1].findings[0].message)

            # Row 3: truly nonexistent child path -> normal SITE_NOT_FOUND ERROR!
            self.assertEqual(report.rows[2].status, "FAIL")
            self.assertEqual(
                [f.code for f in report.rows[2].findings], [IssueCode.SITE_NOT_FOUND]
            )


if __name__ == "__main__":
    unittest.main()

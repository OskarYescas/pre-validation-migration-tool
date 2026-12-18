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


if __name__ == "__main__":
    unittest.main()

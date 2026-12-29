"""Unit tests for offline CSV, email, SharePoint URL, and conflict validation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from validator.core.csv_engine import (
    detect_sp_library_or_view_url,
    extract_google_drive_id,
    is_valid_email,
    is_valid_shared_drive_id,
    normalize_sp_url,
    parse_and_validate_csv,
    validate_identity_rows,
)
from validator.core.models import IssueCode, Workload
from validator.workloads.mcct.runner import validate_mcct_csv_offline
from validator.workloads.sharepoint_onedrive.runner import validate_sp_od_csv_offline


class CsvEngineTests(unittest.TestCase):
    def _write_temp(self, name: str, content: bytes | str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def test_rejects_binary_xlsx_renamed_to_csv(self) -> None:
        p = self._write_temp("fake.csv", b"PK\x03\x04binary-zip-content")
        parsed = parse_and_validate_csv(p, Workload.MCCT)
        self.assertTrue(parsed.has_blocking_error)
        self.assertEqual(parsed.findings[0].code, IssueCode.CSV_BINARY_OR_ENCODING)

    def test_rejects_trailing_header_comma(self) -> None:
        p = self._write_temp("map.csv", "Source Exchange Email,Target GUser,\na@b.com,c@d.com,\n")
        parsed = parse_and_validate_csv(p, Workload.MCCT)
        self.assertTrue(parsed.has_blocking_error)
        codes = {f.code for f in parsed.findings}
        self.assertIn(IssueCode.CSV_TRAILING_HEADER_COMMA, codes)

    def test_detects_workload_mismatch(self) -> None:
        p = self._write_temp(
            "wrong.csv",
            "Source OneDrive Account,Target GUser\na@b.com,c@d.com\n",
        )
        parsed = parse_and_validate_csv(p, Workload.MCCT)
        self.assertTrue(parsed.has_blocking_error)
        self.assertIn(IssueCode.CSV_WORKLOAD_MISMATCH, {f.code for f in parsed.findings})

    def test_identity_duplicates_and_bad_email(self) -> None:
        p = self._write_temp(
            "id.csv",
            "Source Email,Destination Email\n"
            "alice@contoso.com,alice@example.com\n"
            "alice@contoso.com,bad-email\n",
        )
        parsed = parse_and_validate_csv(p, Workload.IDENTITY)
        rows = validate_identity_rows(parsed)
        codes = {f.code for f in rows[1].findings}
        self.assertIn(IssueCode.DUPLICATE_SOURCE_KEY, codes)
        self.assertIn(IssueCode.INVALID_EMAIL_FORMAT, codes)

    def test_mcct_offline_validation(self) -> None:
        p = self._write_temp(
            "mcct.csv",
            "Source Exchange Email,Target GUser\n"
            "alice@contoso.com,alice@example.com\n"
            "bob@contoso.com,\n",
        )
        report = validate_mcct_csv_offline(p)
        self.assertEqual(len(report.rows), 2)
        self.assertEqual(report.rows[0].status, "PASS")
        self.assertEqual(report.rows[1].status, "FAIL")
        self.assertEqual(report.rows[1].findings[0].code, IssueCode.CSV_EMPTY_REQUIRED_CELL)

    def test_sp_od_conflicts_and_shared_drive_id(self) -> None:
        p = self._write_temp(
            "sp.csv",
            "Source SharePoint URL,Target GUser,Target GSharedDrive,Target GDrive Folder ID\n"
            "https://contoso.sharepoint.com/sites/Eng,admin@example.com,NotAnId,\n"
            "https://contoso.sharepoint.com/sites/Eng/Sub,admin@example.com,0ABcDeFgHiJkLmNoP,\n"
            "https://contoso-my.sharepoint.com/personal/a_contoso_com,a@example.com,,root\n",
        )
        report, _ = validate_sp_od_csv_offline(p)
        all_codes = {f.code for f in report.all_findings}
        self.assertIn(IssueCode.INVALID_DESTINATION_ID, all_codes)
        self.assertIn(IssueCode.SP_SITE_SUBSITE_CONFLICT, all_codes)

    def test_sp_od_allows_shared_drive_and_mydrive_in_same_validation_csv(self) -> None:
        p = self._write_temp(
            "sp_combined.csv",
            "Source SharePoint URL,Target GUser,Target GSharedDrive,Target GDrive Folder ID\n"
            "https://contoso.sharepoint.com/sites/Eng,admin@example.com,0ABcDeFgHiJkLmNoP,\n"
            "https://contoso-my.sharepoint.com/personal/a_contoso_com,a@example.com,,\n",
        )
        report, _ = validate_sp_od_csv_offline(p)
        self.assertEqual(report.global_findings, [])
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.warning_count, 0)

    def test_sp_od_five_column_schema_optional_headers_and_folder_conflicts(self) -> None:
        p = self._write_temp(
            "sp_dit5.csv",
            "Source SharePoint URL,Target GUser,Target Drive FolderID (Optional),Source Folder Path (Optional),Target Custom Folder Path (Optional)\n"
            "https://example-my.sharepoint.com/personal/terry_acme_com,terry@contoso.com,,,Projects/2026\n"
            "https://example-my.sharepoint.com/personal/john_acme_com,john@contoso.com,AABc25J3DzFb,Folder1,\n"
            "https://example-my.sharepoint.com/personal/john_acme_com,john@contoso.com,AABc25J3DzFb,Folder2,\n"
            "https://example-my.sharepoint.com/personal/john_acme_com,john@contoso.com,AABc25J3DzFb,Folder1/Sub,\n"
            "https://example-my.sharepoint.com/personal/bad_acme_com,bad@contoso.com,,,../escape\n",
        )
        report, _ = validate_sp_od_csv_offline(p)
        self.assertEqual(report.rows[0].status, "PASS")
        self.assertEqual(report.rows[1].status, "PASS")
        # Sibling folder on same OneDrive URL is allowed (not a duplicate!).
        self.assertEqual(report.rows[2].status, "PASS")
        # Nested subfolder Folder1/Sub conflicts with Folder1.
        self.assertIn(
            IssueCode.SP_NESTED_FOLDER_CONFLICT, {f.code for f in report.rows[3].findings}
        )
        # Traversal in Target Custom Folder Path rejected offline.
        self.assertIn(IssueCode.INVALID_URL_FORMAT, {f.code for f in report.rows[4].findings})

    def test_helpers(self) -> None:
        self.assertTrue(is_valid_email("user.name+tag@sub.example.com"))
        self.assertFalse(is_valid_email("not-an-email"))
        self.assertTrue(is_valid_shared_drive_id("0ABcDeFgHiJkLmNoP"))
        self.assertFalse(is_valid_shared_drive_id("Engineering Shared Drive"))
        norm = normalize_sp_url(
            "https://Contoso-My.SharePoint.com/personal/alice_contoso_com/?RootFolder=/personal/alice_contoso_com/Documents/A"
        )
        assert norm is not None
        self.assertTrue(norm.is_onedrive)
        self.assertEqual(norm.host, "contoso-my.sharepoint.com")
        self.assertEqual(norm.folder_path, "/personal/alice_contoso_com/Documents/A")

    def test_extract_google_drive_id_supports_all_folder_and_shared_drive_urls(self) -> None:
        # Raw IDs and 'root' pass through untouched.
        self.assertEqual(extract_google_drive_id("0ABcDeFgHiJkLmNoP"), ("0ABcDeFgHiJkLmNoP", ""))
        self.assertEqual(extract_google_drive_id("AABc25J3DzFb"), ("AABc25J3DzFb", ""))
        self.assertEqual(extract_google_drive_id("root"), ("root", ""))
        self.assertEqual(extract_google_drive_id(""), ("", ""))

        # Standard /drive/folders, /drive/u/N/folders, /a/<domain>/drive/folders, /mobile/folders, /open?id=, /folderview?id=.
        valid_urls = [
            ("https://drive.google.com/drive/folders/0ABcDeFgHiJkLmNoP", "0ABcDeFgHiJkLmNoP"),
            (
                "https://drive.google.com/drive/u/0/folders/1AbC_dEf-GhIjKlMnOp?usp=sharing",
                "1AbC_dEf-GhIjKlMnOp",
            ),
            (
                "https://drive.google.com/a/example.com/drive/u/2/folders/0ABcDeFgHiJkLmNoP/",
                "0ABcDeFgHiJkLmNoP",
            ),
            (
                "https://drive.google.com/drive/mobile/folders/1AbC_dEf-GhIjKlMnOp",
                "1AbC_dEf-GhIjKlMnOp",
            ),
            ("https://drive.google.com/open?id=1AbC_dEf-GhIjKlMnOp", "1AbC_dEf-GhIjKlMnOp"),
            ("https://drive.google.com/folderview?id=0ABcDeFgHiJkLmNoP", "0ABcDeFgHiJkLmNoP"),
            ("drive.google.com/drive/folders/0ABcDeFgHiJkLmNoP", "0ABcDeFgHiJkLmNoP"),
        ]
        for url, expected_id in valid_urls:
            extracted, err = extract_google_drive_id(url)
            self.assertEqual(extracted, expected_id, f"Failed for {url}: {err}")
            self.assertEqual(err, "")

        # Reject file URLs, generic Drive landing pages, and non-Drive URLs.
        invalid_urls = [
            "https://drive.google.com/file/d/1AbC_dEf-GhIjKlMnOp/view",
            "https://drive.google.com/drive/my-drive",
            "https://drive.google.com/drive/shared-drives",
            "https://docs.google.com/document/d/1AbC_dEf-GhIjKlMnOp/edit",
            "https://example.com/drive/folders/0ABcDeFgHiJkLmNoP",
        ]
        for url in invalid_urls:
            extracted, err = extract_google_drive_id(url)
            self.assertIsNone(extracted, f"Should reject {url}")
            self.assertTrue(err)

    def test_sp_od_offline_accepts_google_drive_urls_and_rejects_file_or_bad_urls(self) -> None:
        p = self._write_temp(
            "sp_drive_urls.csv",
            "Source SharePoint URL,Target GUser,Target Drive FolderID\n"
            "https://contoso.sharepoint.com/sites/Eng,mig@example.com,https://drive.google.com/drive/folders/0ABcDeFgHiJkLmNoP\n"
            "https://contoso.sharepoint.com/sites/Sales,alice@example.com,https://drive.google.com/drive/u/0/folders/1AbC_dEf-GhIjKlMnOp?usp=sharing\n"
            "https://contoso.sharepoint.com/sites/Bad1,bob@example.com,https://drive.google.com/file/d/1AbC_dEf-GhIjKlMnOp/view\n"
            "https://contoso.sharepoint.com/sites/Bad2,carol@example.com,https://drive.google.com/drive/my-drive\n",
        )
        report, _ = validate_sp_od_csv_offline(p)
        self.assertEqual(report.rows[0].status, "PASS")
        self.assertEqual(report.rows[0].target, "0ABcDeFgHiJkLmNoP")
        self.assertEqual(report.rows[1].status, "PASS")
        self.assertEqual(report.rows[1].target, "1AbC_dEf-GhIjKlMnOp")
        self.assertIn(IssueCode.INVALID_DESTINATION_ID, {f.code for f in report.rows[2].findings})
        self.assertIn(IssueCode.INVALID_DESTINATION_ID, {f.code for f in report.rows[3].findings})

    def test_offline_warns_on_sp_library_or_view_urls_without_false_positives_on_subsites(
        self,
    ) -> None:
        # Obvious library/list/view URLs should be detected cleanly.
        for raw_url, expected_site in (
            (
                "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents",
                "https://contoso.sharepoint.com/sites/Eng",
            ),
            (
                "https://contoso.sharepoint.com/sites/Eng/CustomLib/Forms/AllItems.aspx",
                "https://contoso.sharepoint.com/sites/Eng",
            ),
            (
                "https://contoso.sharepoint.com/sites/Eng/Lists/Projects/AllItems.aspx",
                "https://contoso.sharepoint.com/sites/Eng",
            ),
            (
                "https://contoso-my.sharepoint.com/personal/alice_contoso_com/Documents/Forms/AllItems.aspx",
                "https://contoso-my.sharepoint.com/personal/alice_contoso_com",
            ),
        ):
            norm = normalize_sp_url(raw_url)
            assert norm is not None
            hit = detect_sp_library_or_view_url(norm)
            self.assertIsNotNone(hit, f"Expected library/view warning for {raw_url}")
            assert hit is not None
            self.assertEqual(hit[0], expected_site)

        # Site roots, OneDrive roots, and normal subsites must NOT trigger false offline warnings.
        for clean_url in (
            "https://contoso.sharepoint.com/sites/Eng",
            "https://contoso.sharepoint.com/sites/Eng/SubsiteA",
            "https://contoso-my.sharepoint.com/personal/alice_contoso_com",
        ):
            norm = normalize_sp_url(clean_url)
            assert norm is not None
            self.assertIsNone(detect_sp_library_or_view_url(norm))

        p = self._write_temp(
            "sp_lib_warn.csv",
            "Source SharePoint URL,Target GUser\n"
            "https://contoso.sharepoint.com/sites/Eng/Shared%20Documents/Forms/AllItems.aspx,alice@example.com\n"
            "https://contoso.sharepoint.com/sites/Sales/SubsiteA,bob@example.com\n",
        )
        report, _ = validate_sp_od_csv_offline(p)
        self.assertEqual(report.rows[0].status, "WARN")
        self.assertEqual(
            [f.code for f in report.rows[0].findings], [IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN]
        )
        self.assertEqual(report.rows[1].status, "PASS")


if __name__ == "__main__":
    unittest.main()

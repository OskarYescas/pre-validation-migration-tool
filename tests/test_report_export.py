"""Unit tests for UI report filtering, sliced exports, JSON reload, and CSV templates."""

from __future__ import annotations

import csv
import subprocess
import tempfile
import unittest
from pathlib import Path

from validator.core.csv_engine import parse_and_validate_csv
from validator.core.models import (
    Finding,
    IssueCode,
    RowResult,
    Severity,
    Side,
    ValidationReport,
    Workload,
)
from validator.core.report import write_reports
from validator_ui.report_export import (
    compute_report_overview,
    export_clean_pass_csv,
    export_failures_csv,
    filter_report_rows,
    load_report_from_json,
    merge_revalidation_report,
)
from validator_ui.setup_guides import (
    CSV_TEMPLATES,
    DWD_SCOPES_COMMA_SEPARATED,
    ENTRA_PERMISSIONS_CLIPBOARD,
    REQUIRED_GCP_SERVICE_IDS,
    build_gcp_cloudshell_script,
    export_csv_template,
)


class ReportExportAndGuidesTests(unittest.TestCase):
    def _sample_report(self) -> ValidationReport:
        report = ValidationReport(workload=Workload.MCCT, csv_path="users.csv")
        report.global_findings.append(
            Finding(
                code=IssueCode.PERMISSION_MISSING,
                severity=Severity.WARNING,
                side=Side.CONNECTION,
                message="Optional Tasks.Read.All role not granted.",
                remediation="Grant Tasks.Read.All in Entra ID if validating Tasks.",
            )
        )
        r1 = RowResult(
            row_number=2,
            source="alice@contoso.com",
            target="alice@example.com",
            raw_row={
                "Source Exchange Email": "alice@contoso.com",
                "Target GUser": "alice@example.com",
            },
        )
        r2 = RowResult(
            row_number=3,
            source="alias@contoso.com",
            target="bob@example.com",
            raw_row={
                "Source Exchange Email": "alias@contoso.com",
                "Target GUser": "bob@example.com",
            },
        )
        r2.add(
            Finding(
                code=IssueCode.ALIAS_NOT_PRIMARY_SMTP,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="exchange",
                message="Alias used instead of primary SMTP.",
                remediation="Replace with bob@contoso.com.",
            )
        )
        r3 = RowResult(
            row_number=4,
            source="disabled@contoso.com",
            target="carol@example.com",
            raw_row={
                "Source Exchange Email": "disabled@contoso.com",
                "Target GUser": "carol@example.com",
            },
        )
        r3.add(
            Finding(
                code=IssueCode.SOURCE_USER_DISABLED,
                severity=Severity.WARNING,
                side=Side.SOURCE_MSFT,
                service="directory",
                message="Account disabled.",
            )
        )
        report.rows.extend([r1, r2, r3])
        report.finish()
        return report

    def test_json_roundtrip_and_sliced_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            report = self._sample_report()
            _, json_path = write_reports(report, out)

            reloaded = load_report_from_json(json_path)
            self.assertEqual(reloaded.workload, Workload.MCCT)
            self.assertEqual(len(reloaded.rows), 3)
            self.assertEqual(len(reloaded.global_findings), 1)
            self.assertEqual(
                reloaded.rows[0].raw_row.get("Source Exchange Email"),
                "alice@contoso.com",
            )

            fail_csv = out / "failures.csv"
            fail_count = export_failures_csv(reloaded, fail_csv)
            # 1 global warning + 1 FAIL row finding + 1 WARN row finding = 3
            self.assertEqual(fail_count, 3)
            # Failures CSV includes UTF-8 BOM for Windows Excel; Clean PASS stays plain UTF-8 for DIT.
            self.assertTrue(fail_csv.read_bytes().startswith(b"\xef\xbb\xbf"))
            with fail_csv.open(encoding="utf-8-sig") as fh:
                fail_rows = list(csv.DictReader(fh))
            self.assertEqual(len(fail_rows), 3)
            self.assertIn("row_number", fail_rows[0])
            self.assertNotIn("alice@contoso.com", {r["source"] for r in fail_rows})

            pass_csv = out / "clean_pass.csv"
            pass_count = export_clean_pass_csv(reloaded, pass_csv)
            self.assertEqual(pass_count, 1)
            self.assertFalse(pass_csv.read_bytes().startswith(b"\xef\xbb\xbf"))
            with pass_csv.open(encoding="utf-8") as fh:
                pass_rows = list(csv.DictReader(fh))
            self.assertEqual(
                pass_rows,
                [
                    {
                        "Source Exchange Email": "alice@contoso.com",
                        "Target GUser": "alice@example.com",
                    }
                ],
            )

    def test_filter_report_rows(self) -> None:
        report = self._sample_report()
        self.assertEqual(len(filter_report_rows(report, status="FAIL")), 1)
        self.assertEqual(len(filter_report_rows(report, status="PASS")), 1)
        self.assertEqual(len(filter_report_rows(report, side="SOURCE_MSFT")), 2)
        self.assertEqual(
            len(filter_report_rows(report, issue_code="ALIAS_NOT_PRIMARY_SMTP")), 1
        )
        self.assertEqual(len(filter_report_rows(report, query="bob@example.com")), 1)
        self.assertEqual(len(filter_report_rows(report, service="accounts")), 2)

    def test_compute_report_overview_isolates_failing_data_type(self) -> None:
        report = ValidationReport(
            workload=Workload.MCCT,
            csv_path="users.csv",
            checked_services=["mail", "calendar", "contacts", "tasks"],
        )
        for idx, email in enumerate(("a@contoso.com", "b@contoso.com"), start=2):
            rr = RowResult(row_number=idx, source=email, target=f"t{idx}@example.com")
            rr.add(
                Finding(
                    code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="tasks",
                    message="Tasks probe failed",
                )
            )
            report.rows.append(rr)
        report.finish()

        overview = compute_report_overview(report)
        by_key = {c.key: c for c in overview.cards}
        self.assertEqual(by_key["accounts"].passed, 2)
        self.assertEqual(by_key["mail"].passed, 2)
        self.assertEqual(by_key["calendar"].passed, 2)
        self.assertEqual(by_key["contacts"].passed, 2)
        self.assertEqual(by_key["tasks"].passed, 0)
        self.assertEqual(by_key["tasks"].failed, 2)
        joined = "\n".join(overview.takeaways)
        self.assertIn("Ready (100% PASS): Accounts & CSV, Mail, Calendar, Contacts", joined)
        self.assertIn("Issues isolated to: Tasks (2 failed)", joined)
        self.assertEqual(len(filter_report_rows(report, service="tasks")), 2)
        self.assertEqual(len(filter_report_rows(report, service="mail")), 0)

    def test_compute_report_overview_marks_blocked_services_when_user_missing(self) -> None:
        report = ValidationReport(
            workload=Workload.MCCT,
            csv_path="users.csv",
            checked_services=["mail", "calendar"],
        )
        r1 = RowResult(row_number=2, source="ok@contoso.com", target="ok@example.com")
        r2 = RowResult(row_number=3, source="missing@contoso.com", target="m@example.com")
        r2.add(
            Finding(
                code=IssueCode.SOURCE_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="directory",
                message="User missing",
            )
        )
        report.rows.extend([r1, r2])
        report.finish()

        overview = compute_report_overview(report)
        by_key = {c.key: c for c in overview.cards}
        self.assertEqual(by_key["accounts"].failed, 1)
        self.assertEqual(by_key["mail"].passed, 1)
        self.assertEqual(by_key["mail"].blocked, 1)
        self.assertEqual(by_key["calendar"].blocked, 1)

    def test_merge_revalidation_report_preserves_pass_rows(self) -> None:
        prev = self._sample_report()
        rerun = ValidationReport(workload=Workload.MCCT, csv_path="wave1.csv")
        # Row 3 (previously FAIL) now passes after fixing alias; Row 4 still warns.
        rerun.rows.append(
            RowResult(
                row_number=3,
                source="bob@contoso.com",
                target="bob@example.com",
                raw_row={"Source Exchange Email": "bob@contoso.com", "Target GUser": "bob@example.com"},
            )
        )
        rerun.rows.append(prev.rows[2])
        rerun.finish()

        merged = merge_revalidation_report(prev, rerun)
        self.assertEqual([r.row_number for r in merged.rows], [2, 3, 4])
        self.assertEqual([r.status for r in merged.rows], ["PASS", "PASS", "WARN"])

    def test_all_csv_templates_export_and_parse_validly(self) -> None:
        workload_by_key = {
            "mcct": Workload.MCCT,
            "sp_od": Workload.SP_OD,
        }
        self.assertEqual(set(CSV_TEMPLATES.keys()), set(workload_by_key.keys()))
        with tempfile.TemporaryDirectory() as tmp:
            for key, spec in CSV_TEMPLATES.items():
                dest = Path(tmp) / spec.default_filename
                export_csv_template(key, dest)
                parsed = parse_and_validate_csv(dest, workload_by_key[key])
                self.assertFalse(parsed.has_blocking_error, f"Template {key} failed: {parsed.findings}")
                self.assertGreaterEqual(len(parsed.rows), 1)

    def test_setup_guides_include_required_scopes_and_roles(self) -> None:
        self.assertIn("admin.directory.user.readonly", DWD_SCOPES_COMMA_SEPARATED)
        self.assertIn("apps.licensing", DWD_SCOPES_COMMA_SEPARATED)
        self.assertIn("drive.readonly", DWD_SCOPES_COMMA_SEPARATED)
        self.assertIn("User.Read.All", ENTRA_PERMISSIONS_CLIPBOARD)
        self.assertIn("Sites.Read.All", ENTRA_PERMISSIONS_CLIPBOARD)

    def test_build_gcp_cloudshell_script_modes_and_sanitization(self) -> None:
        new_proj = build_gcp_cloudshell_script("", create_project=True)
        self.assertIn("cat <<'EOF' > setup_gws_validator.sh", new_proj)
        self.assertIn("gcloud projects describe", new_proj)
        self.assertIn("gcloud projects create", new_proj)
        self.assertIn("iam.googleapis.com", new_proj)
        self.assertIn("cloudshell download", new_proj)
        self.assertIn(DWD_SCOPES_COMMA_SEPARATED, new_proj)
        for api in REQUIRED_GCP_SERVICE_IDS:
            self.assertIn(api, new_proj)

        existing = build_gcp_cloudshell_script("acme-prod-01", create_project=False)
        self.assertNotIn("gcloud projects create", existing)
        self.assertIn('PROJECT_ID="acme-prod-01"', existing)

        existing_auto = build_gcp_cloudshell_script("", create_project=False)
        self.assertIn("DEVSHELL_PROJECT_ID", existing_auto)

        # Ensure shell metacharacters are stripped from user-provided project IDs.
        sanitized = build_gcp_cloudshell_script("bad;rm -rf /$(whoami)", create_project=False)
        self.assertIn('PROJECT_ID="bad-rm-rf-whoami"', sanitized)
        self.assertNotIn("$(whoami)", sanitized)

        # Verify generated outer & inner bash scripts pass bash -n syntax validation cleanly.
        for script in (new_proj, existing, existing_auto, sanitized):
            outer = subprocess.run(
                ["bash", "-n"],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(outer.returncode, 0, f"outer bash -n failed: {outer.stderr}")
            inner_body = script.split("cat <<'EOF' > setup_gws_validator.sh\n", 1)[1].rsplit(
                "\nEOF\n", 1
            )[0]
            inner = subprocess.run(
                ["bash", "-n"],
                input=inner_body,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(inner.returncode, 0, f"inner bash -n failed: {inner.stderr}")

    def test_skipped_rows_excluded_from_exports_and_preserve_prior_fail_on_merge(self) -> None:
        r_pass = RowResult(
            row_number=2,
            source="ok@contoso.com",
            target="ok@example.com",
            raw_row={"Source Exchange Email": "ok@contoso.com", "Target GUser": "ok@example.com"},
        )
        r_fail = RowResult(
            row_number=3,
            source="bad@contoso.com",
            target="bad@example.com",
            raw_row={"Source Exchange Email": "bad@contoso.com", "Target GUser": "bad@example.com"},
        )
        r_fail.add(
            Finding(
                code=IssueCode.TARGET_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="directory",
                message="Missing",
            )
        )
        r_skip = RowResult(
            row_number=4,
            source="later@contoso.com",
            target="later@example.com",
            raw_row={"Source Exchange Email": "later@contoso.com", "Target GUser": "later@example.com"},
            checked=False,
        )
        report = ValidationReport(
            workload=Workload.MCCT,
            csv_path="wave6.csv",
            profile_name="Majorel Wave 6",
            checked_services=["mail"],
            cancelled=True,
            rows=[r_pass, r_fail, r_skip],
        )
        report.finish()

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            _, json_path = write_reports(report, out)
            reloaded = load_report_from_json(json_path)
            self.assertEqual(reloaded.profile_name, "Majorel Wave 6")
            self.assertEqual([r.status for r in reloaded.rows], ["PASS", "FAIL", "SKIPPED"])

            pass_csv = out / "pass.csv"
            self.assertEqual(export_clean_pass_csv(reloaded, pass_csv), 1)
            fail_csv = out / "fail.csv"
            self.assertEqual(export_failures_csv(reloaded, fail_csv), 1)

        # Cancelled re-validation must NOT overwrite a prior FAIL row with SKIPPED.
        cancelled_rerun = ValidationReport(
            workload=Workload.MCCT,
            csv_path="wave6.csv",
            cancelled=True,
            rows=[
                RowResult(
                    row_number=3,
                    source="bad@contoso.com",
                    target="bad@example.com",
                    checked=False,
                )
            ],
        )
        cancelled_rerun.finish()
        merged = merge_revalidation_report(report, cancelled_rerun)
        self.assertEqual(merged.rows[1].status, "FAIL")
        self.assertEqual(merged.profile_name, "Majorel Wave 6")

    def test_offline_overview_shows_only_csv_card_not_fake_green_services(self) -> None:
        report = ValidationReport(
            workload=Workload.MCCT,
            csv_path="wave6.csv",
            checked_services=[],
            rows=[
                RowResult(row_number=2, source="a@contoso.com", target="a@example.com"),
                RowResult(row_number=3, source="b@contoso.com", target="b@example.com"),
            ],
        )
        report.finish()
        overview = compute_report_overview(report)
        self.assertEqual([c.label for c in overview.cards], ["CSV Pre-Check"])
        self.assertIn("NOT checked yet", "\n".join(overview.takeaways))

    def test_filter_by_service_card_includes_blocked_rows_and_csv_collapses_newlines(self) -> None:
        r_ok = RowResult(
            row_number=2,
            source="https://contoso-my.sharepoint.com/personal/ok_contoso_com",
            target="ok@example.com",
        )
        r_od_fail = RowResult(
            row_number=3,
            source="https://contoso-my.sharepoint.com/personal/no_od_contoso_com",
            target="nood@example.com",
        )
        r_od_fail.add(
            Finding(
                code=IssueCode.ONEDRIVE_NOT_PROVISIONED,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="onedrive",
                message="OneDrive missing",
            )
        )
        r_blocked = RowResult(
            row_number=4,
            source="https://contoso-my.sharepoint.com/personal/blocked_contoso_com",
            target="missing@example.com",
        )
        r_blocked.add(
            Finding(
                code=IssueCode.TARGET_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="directory",
                message="Line 1:\n  \"detail\": \"full API error detail preserved\"",
                remediation="Fix line 1\nFix line 2",
            )
        )
        r_sp_blocked = RowResult(
            row_number=5,
            source="https://contoso.sharepoint.com/sites/Finance",
            target="missing2@example.com",
        )
        r_sp_blocked.add(
            Finding(
                code=IssueCode.TARGET_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="directory",
                message="Missing target user",
            )
        )
        report = ValidationReport(
            workload=Workload.SP_OD,
            csv_path="sp_od.csv",
            checked_services=["sharepoint", "onedrive", "drive"],
            rows=[r_ok, r_od_fail, r_blocked, r_sp_blocked],
        )
        report.finish()

        overview = compute_report_overview(report)
        by_key = {c.key: c for c in overview.cards}
        self.assertEqual(by_key["drive"].failed, 0)
        self.assertEqual(by_key["drive"].blocked, 2)
        self.assertEqual(by_key["onedrive"].failed, 1)
        self.assertEqual(by_key["onedrive"].blocked, 1)

        # Clicking Google Drive (0 fail, 2 blocked) must show both blocked rows, not 0 rows!
        drive_filtered = filter_report_rows(report, service="drive")
        self.assertEqual([r.row_number for r in drive_filtered], [4, 5])
        # Clicking OneDrive (1 fail, 1 blocked) must show both OneDrive rows and exclude SharePoint row 5.
        od_filtered = filter_report_rows(report, service="onedrive")
        self.assertEqual([r.row_number for r in od_filtered], [3, 4])

        # Full export & failures export must collapse embedded newlines so Excel shows the full message.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            full_csv, _ = write_reports(report, out)
            fail_csv = out / "failures.csv"
            export_failures_csv(report, fail_csv)
            for path in (full_csv, fail_csv):
                with path.open(encoding="utf-8-sig") as fh:
                    rows_out = list(csv.DictReader(fh))
                row4 = next(r for r in rows_out if r["row_number"] == "4")
                self.assertNotIn("\n", row4["details"])
                self.assertNotIn("\n", row4["recommended_action"])
                self.assertIn("full API error detail preserved", row4["details"])
                self.assertEqual(row4["owner"], "TARGET_GWS")
                self.assertEqual(row4["primary_issue"], "TARGET_USER_NOT_FOUND")
                self.assertEqual(row4["gws_issues"], "TARGET_USER_NOT_FOUND")

    def test_standardized_sorted_one_row_per_user_csv_exports(self) -> None:
        # 6 rows covering all key scenarios: PASS, WARN-only, multi-finding FAIL, alias FAIL,
        # BOTH (MSFT + GWS) FAIL, and TARGET_GWS-only FAIL.
        r_pass = RowResult(row_number=2, source="ok@contoso.com", target="ok@example.com")
        r_both = RowResult(row_number=3, source="sam@contoso.com", target="sam@example.com")
        r_both.add(
            Finding(
                code=IssueCode.SOURCE_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="directory",
                message="Source missing",
                remediation="Verify M365 user.",
            )
        )
        r_both.add(
            Finding(
                code=IssueCode.TARGET_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="directory",
                message="Target missing",
                remediation="Provision GWS user.",
            )
        )
        r_alias = RowResult(row_number=38, source="morris.14@contoso.com", target="jamie@example.com")
        r_alias.add(
            Finding(
                code=IssueCode.ALIAS_NOT_PRIMARY_SMTP,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="exchange",
                message="Alias used.",
                remediation="Replace with Jamie.Morris@contoso.com.",
                details={"primary_smtp": "Jamie.Morris@contoso.com"},
            )
        )
        r_warn = RowResult(row_number=42, source="bell.691@contoso.com", target="nicole@example.com")
        r_warn.add(
            Finding(
                code=IssueCode.SOURCE_USER_DISABLED,
                severity=Severity.WARNING,
                side=Side.SOURCE_MSFT,
                service="directory",
                message="Account disabled.",
                remediation="Confirm disabled account scope.",
            )
        )
        r_multi = RowResult(row_number=51, source="taylor.620@contoso.com", target="taylor@example.com")
        # Intentionally add WARNING before ERRORs to prove ERRORs still take precedence.
        r_multi.add(
            Finding(
                code=IssueCode.SOURCE_USER_DISABLED,
                severity=Severity.WARNING,
                side=Side.SOURCE_MSFT,
                service="directory",
                message="Account disabled.",
                remediation="Confirm disabled account scope.",
            )
        )
        r_multi.add(
            Finding(
                code=IssueCode.UNLICENSED_SOURCE,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="exchange",
                message="No M365 license.",
                remediation="Assign Exchange license.",
            )
        )
        r_multi.add(
            Finding(
                code=IssueCode.MAILBOX_NOT_ENABLED,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service="mail",
                message="Mailbox not enabled.",
                remediation="Verify Exchange Online mailbox.",
            )
        )
        r_gws = RowResult(row_number=388, source="alex@contoso.com", target="alex@example.com")
        r_gws.add(
            Finding(
                code=IssueCode.TARGET_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="directory",
                message="Target missing",
                remediation="Provision GWS user.",
            )
        )
        report = ValidationReport(
            workload=Workload.MCCT,
            csv_path="wave6.csv",
            checked_services=["mail"],
            rows=[r_pass, r_both, r_alias, r_warn, r_multi, r_gws],
        )
        report.finish()

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            full_csv, json_path = write_reports(report, out)
            reloaded = load_report_from_json(json_path)
            fail_csv = out / "failures.csv"
            fail_count = export_failures_csv(reloaded, fail_csv)

            # Exactly 5 actionable rows (1 row per user, NOT 9 finding lines!).
            self.assertEqual(fail_count, 5)
            with fail_csv.open(encoding="utf-8-sig") as fh:
                fail_rows = list(csv.DictReader(fh))
            with full_csv.open(encoding="utf-8-sig") as fh:
                full_rows = list(csv.DictReader(fh))

            # Deterministic sort: FAIL (TARGET_GWS -> BOTH -> SOURCE_MSFT by primary_issue) -> WARN -> PASS.
            self.assertEqual([r["row_number"] for r in fail_rows], ["388", "3", "38", "51", "42"])
            self.assertEqual([r["row_number"] for r in full_rows], ["388", "3", "38", "51", "42", "2"])

            # Verify multi-finding Row 51 collapsed cleanly into 1 row with ERRORs before WARNING.
            row51 = next(r for r in fail_rows if r["row_number"] == "51")
            self.assertEqual(row51["status"], "FAIL")
            self.assertEqual(row51["owner"], "SOURCE_MSFT")
            self.assertEqual(row51["primary_issue"], "UNLICENSED_SOURCE")
            self.assertEqual(row51["error_count"], "2")
            self.assertEqual(row51["warning_count"], "1")
            self.assertEqual(
                row51["msft_issues"],
                "UNLICENSED_SOURCE; MAILBOX_NOT_ENABLED; SOURCE_USER_DISABLED (WARN)",
            )
            self.assertEqual(row51["gws_issues"], "")
            self.assertIn("[ERROR][MSFT/exchange]", row51["details"])
            self.assertIn("[WARN][MSFT/directory]", row51["details"])

            # Verify BOTH (MSFT + GWS) Row 3 and alias suggested_source on Row 38 (survives JSON reload!).
            row3 = next(r for r in fail_rows if r["row_number"] == "3")
            self.assertEqual(row3["owner"], "BOTH (MSFT + GWS)")
            self.assertEqual(row3["msft_issues"], "SOURCE_USER_NOT_FOUND")
            self.assertEqual(row3["gws_issues"], "TARGET_USER_NOT_FOUND")

            row38 = next(r for r in fail_rows if r["row_number"] == "38")
            self.assertEqual(row38["suggested_source"], "Jamie.Morris@contoso.com")

            # Verify PASS Row 2 in full CSV has clean empty issue columns.
            row2 = full_rows[-1]
            self.assertEqual(row2["status"], "PASS")
            self.assertEqual(row2["owner"], "")
            self.assertEqual(row2["error_count"], "0")
            self.assertEqual(row2["warning_count"], "0")
            self.assertEqual(row2["details"], "All checks passed")

    def test_treeview_rowheight_scales_with_high_dpi_font_metrics(self) -> None:
        import importlib
        import sys
        from unittest import mock

        # Prove layout_metrics imports cleanly on headless environments without tkinter installed.
        with mock.patch.dict(sys.modules, {"tkinter": None, "customtkinter": None}):
            sys.modules.pop("validator_ui.layout_metrics", None)
            metrics_mod = importlib.import_module("validator_ui.layout_metrics")
            compute_treeview_rowheight = metrics_mod.compute_treeview_rowheight

        # 100% DPI (~15-16px linespace) -> comfortable >=30px row
        self.assertGreaterEqual(compute_treeview_rowheight(15), 30)
        # 150% Windows DPI (~24px linespace) -> scales up to ~46px so rows never compress
        self.assertGreaterEqual(compute_treeview_rowheight(24), 44)
        # 200% DPI (~32px linespace) -> scales up cleanly
        self.assertGreaterEqual(compute_treeview_rowheight(32), 56)
        # Invalid / zero metric falls back safely to min_height
        self.assertEqual(compute_treeview_rowheight(0), 30)


if __name__ == "__main__":
    unittest.main()

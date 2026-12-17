"""Unit tests for secret-redacting logging, report autosave, and support bundle export."""

from __future__ import annotations

import json
import logging
import os
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from validator.core.diagnostics import (
    _HANDLER_MARKER,
    autosave_report_json,
    collect_system_info,
    configure_logging,
    export_support_bundle,
    flush_file_logs,
    redact_secrets,
)
from validator.core.models import (
    Finding,
    IssueCode,
    RowResult,
    Severity,
    Side,
    ValidationReport,
    Workload,
)


def _remove_file_handler(log_file: Path) -> None:
    resolved = str(log_file.resolve())
    root = logging.getLogger()
    for handler in list(root.handlers):
        if getattr(handler, _HANDLER_MARKER, None) == resolved:
            root.removeHandler(handler)
            handler.close()


class DiagnosticsTests(unittest.TestCase):
    def test_redact_secrets_scrubs_tokens_keys_jwts_and_pem(self) -> None:
        fake_pem = "-----BEGIN " + "PRIVATE KEY-----\nSUPERSECRETKEYDATA\n-----END " + "PRIVATE KEY-----"
        fake_jwt = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIn0.sig1234567890"
        fake_entra = "abC~1234567890abcdefghijklmnopqrstuvwxyz"
        fake_gkey = "AIza" + "SyDummyKeyValue12345678901234567890"

        sample = (
            f'Authorization: Bearer my-super-secret-token-value-12345 '
            f'"client_secret": "top-secret-pass" '
            f'access_token=abc123xyz999&password=hunter2 '
            f'jwt={fake_jwt} entra={fake_entra} gkey={fake_gkey} pem={fake_pem}'
        )
        scrubbed = redact_secrets(sample)
        for forbidden in (
            "my-super-secret-token-value-12345",
            "top-secret-pass",
            "abc123xyz999",
            "hunter2",
            "SUPERSECRETKEYDATA",
            fake_jwt,
            fake_entra,
            fake_gkey,
        ):
            self.assertNotIn(forbidden, scrubbed)
        self.assertIn("Bearer [REDACTED]", scrubbed)
        self.assertIn("[REDACTED_PRIVATE_KEY]", scrubbed)
        self.assertIn("[REDACTED_JWT]", scrubbed)
        self.assertIn("[REDACTED_SECRET]", scrubbed)
        self.assertIn("[REDACTED_KEY]", scrubbed)

    def test_configure_logging_is_idempotent_redacts_args_and_restricts_perms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp) / "logs"
            log_file = configure_logging(log_dir)
            try:
                # Calling twice must not duplicate handlers.
                before_count = len(logging.getLogger().handlers)
                configure_logging(log_dir)
                self.assertEqual(len(logging.getLogger().handlers), before_count)

                logger = logging.getLogger("validator.test_diag")
                logger.info("Connecting with Bearer %s", "secret-bearer-token-987654321")
                logger.error("Body: client_secret=superSecretValue42")
                flush_file_logs()

                content = log_file.read_text(encoding="utf-8")
                self.assertNotIn("secret-bearer-token-987654321", content)
                self.assertNotIn("superSecretValue42", content)
                self.assertIn("Bearer [REDACTED]", content)
                self.assertIn("[REDACTED]", content)

                if os.name == "posix":
                    mode = stat.S_IMODE(log_file.stat().st_mode)
                    self.assertEqual(mode, 0o600)
            finally:
                _remove_file_handler(log_file)

    def test_autosave_report_and_support_bundle_with_and_without_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / "logs"
            log_dir.mkdir()
            (log_dir / "validator.log").write_text(
                "2026-12-17T00:00:00Z [INFO] app: started with Bearer leak-token-1234567890\n",
                encoding="utf-8",
            )

            report = ValidationReport(
                workload=Workload.MCCT,
                csv_path="wave6.csv",
                checked_services=["mail"],
                rows=[
                    RowResult(
                        row_number=2,
                        source="alice@contoso.com",
                        target="alice@example.com",
                        findings=[
                            Finding(
                                code=IssueCode.TARGET_USER_NOT_FOUND,
                                severity=Severity.ERROR,
                                side=Side.TARGET_GWS,
                                service="directory",
                                message="User not found",
                            )
                        ],
                    )
                ],
            )
            report.finish()

            saved = autosave_report_json(report, output_dir=root / "reports")
            self.assertIsNotNone(saved)
            assert saved is not None
            self.assertTrue(saved.is_file())
            self.assertTrue(saved.name.startswith("autosave_mcct_"))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(saved.stat().st_mode), 0o600)

            profiles_summary = [
                {
                    "name": "Wave 6",
                    "verification_status": "verified",
                    "has_client_secret": True,
                }
            ]

            # Bundle WITHOUT report (logs-only for privacy-strict customers)
            zip_no_rep = export_support_bundle(
                root / "bundle_logs_only.zip",
                log_dir=log_dir,
                profiles_summary=profiles_summary,
                latest_report=report,
                include_report=False,
            )
            with zipfile.ZipFile(zip_no_rep, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("system_info.json", names)
                self.assertIn("profiles_summary.json", names)
                self.assertIn("logs/validator.log", names)
                self.assertNotIn("latest_report.json", names)
                log_txt = zf.read("logs/validator.log").decode("utf-8")
                self.assertNotIn("leak-token-1234567890", log_txt)
                self.assertIn("Bearer [REDACTED]", log_txt)
                sys_info = json.loads(zf.read("system_info.json").decode("utf-8"))
                self.assertIn("python_version", sys_info)
                self.assertIn("os", sys_info)
                # Ensure redactor does NOT clobber boolean `has_client_secret: true` in JSON!
                prof_info = json.loads(zf.read("profiles_summary.json").decode("utf-8"))
                self.assertTrue(prof_info[0]["has_client_secret"])

            # Bundle WITH report
            zip_with_rep = export_support_bundle(
                root / "bundle_full.zip",
                log_dir=log_dir,
                profiles_summary=profiles_summary,
                latest_report=report,
                include_report=True,
            )
            with zipfile.ZipFile(zip_with_rep, "r") as zf:
                self.assertIn("latest_report.json", zf.namelist())
                rep_json = json.loads(zf.read("latest_report.json").decode("utf-8"))
                self.assertEqual(rep_json["summary"]["failed_rows"], 1)

    def test_collect_system_info_returns_expected_fields(self) -> None:
        info = collect_system_info()
        self.assertIn("app_version", info)
        self.assertIn("git_commit", info)
        self.assertIn("python_version", info)
        self.assertIn("packages", info)


if __name__ == "__main__":
    unittest.main()

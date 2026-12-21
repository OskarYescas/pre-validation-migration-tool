"""CSV, JSON, and console summary reporting."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from validator.core.models import ValidationReport

CSV_COLUMNS = [
    "row_number",
    "status",
    "severity",
    "side",
    "service",
    "issue_code",
    "source",
    "target",
    "message",
    "remediation",
]


def _clean_csv_text(text: str) -> str:
    """Normalizes embedded newlines/tabs to single spaces so Excel displays the full message."""
    return " ".join(text.split()) if text else ""


def write_reports(report: ValidationReport, output_dir: str | Path) -> tuple[Path, Path]:
    """Writes annotated CSV and structured JSON reports into output_dir."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    stem = f"{report.workload.value}_validation_{ts}"
    csv_path = out_dir / f"{stem}.csv"
    json_path = out_dir / f"{stem}.json"

    # Use UTF-8 with BOM so accented names open cleanly when double-clicked in Windows Excel.
    with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for finding in report.global_findings:
            writer.writerow(
                {
                    "row_number": finding.row_number or "",
                    "status": "FAIL" if finding.severity.value == "ERROR" else "WARN",
                    "severity": finding.severity.value,
                    "side": finding.side.value,
                    "service": finding.service,
                    "issue_code": finding.code.value,
                    "source": finding.source,
                    "target": finding.target,
                    "message": _clean_csv_text(finding.message),
                    "remediation": _clean_csv_text(finding.remediation),
                }
            )
        for row in report.rows:
            if not row.findings:
                is_skipped = not row.checked
                writer.writerow(
                    {
                        "row_number": row.row_number,
                        "status": "SKIPPED" if is_skipped else "PASS",
                        "severity": "INFO",
                        "side": "",
                        "service": "",
                        "issue_code": "",
                        "source": row.source,
                        "target": row.target,
                        "message": (
                            "Not checked (run cancelled before reaching this row)"
                            if is_skipped
                            else "All checks passed"
                        ),
                        "remediation": "",
                    }
                )
            else:
                for finding in row.findings:
                    writer.writerow(
                        {
                            "row_number": row.row_number,
                            "status": row.status,
                            "severity": finding.severity.value,
                            "side": finding.side.value,
                            "service": finding.service,
                            "issue_code": finding.code.value,
                            "source": row.source,
                            "target": row.target,
                            "message": _clean_csv_text(finding.message),
                            "remediation": _clean_csv_text(finding.remediation),
                        }
                    )

    json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return csv_path, json_path


def format_console_summary(report: ValidationReport) -> str:
    """Formats a concise human-readable terminal summary."""
    summary = report.summary()
    lines = [
        f"=== Validation Summary ({summary['workload']}) ===",
        f"CSV:      {summary['csv_path'] or '(n/a)'}",
        (
            f"Rows:     {summary['total_rows']} total | "
            f"{summary['passed_rows']} PASS | {summary['warned_rows']} WARN | "
            f"{summary['failed_rows']} FAIL"
            + (f" | {summary['skipped_rows']} SKIPPED" if summary.get("skipped_rows") else "")
        ),
        f"Findings: {summary['error_count']} error(s), {summary['warning_count']} warning(s)",
    ]
    if summary["issues_by_code"]:
        lines.append("Issues by code:")
        for code, count in summary["issues_by_code"].items():
            lines.append(f"  - {code}: {count}")
    return "\n".join(lines)

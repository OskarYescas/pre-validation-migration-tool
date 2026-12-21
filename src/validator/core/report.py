"""CSV (sorted 1-row-per-user), JSON, and console summary reporting."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from validator.core.models import Finding, IssueCode, RowResult, Severity, Side, ValidationReport

CSV_COLUMNS = [
    "row_number",
    "status",
    "owner",
    "primary_issue",
    "error_count",
    "warning_count",
    "source",
    "target",
    "suggested_source",
    "msft_issues",
    "gws_issues",
    "details",
    "recommended_action",
]

_STATUS_RANK: dict[str, int] = {"FAIL": 0, "WARN": 1, "SKIPPED": 2, "PASS": 3}
_OWNER_RANK: dict[str, int] = {
    "TARGET_GWS": 0,
    "BOTH (MSFT + GWS)": 1,
    "SOURCE_MSFT": 2,
    "CSV": 3,
    "CONNECTION": 4,
    "": 5,
}
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.ERROR: 0,
    Severity.WARNING: 1,
    Severity.INFO: 2,
}
_SIDE_SHORT: dict[Side, str] = {
    Side.SOURCE_MSFT: "MSFT",
    Side.TARGET_GWS: "GWS",
    Side.CSV: "CSV",
    Side.CONNECTION: "CONN",
}
_SEV_SHORT: dict[Severity, str] = {
    Severity.ERROR: "ERROR",
    Severity.WARNING: "WARN",
    Severity.INFO: "INFO",
}


def _clean_csv_text(text: str) -> str:
    """Normalizes embedded newlines/tabs to single spaces so Excel displays the full message."""
    return " ".join(text.split()) if text else ""


def _resolve_owner(findings: list[Finding]) -> str:
    if not findings:
        return ""
    sides = {f.side for f in findings}
    has_msft = Side.SOURCE_MSFT in sides
    has_gws = Side.TARGET_GWS in sides
    if has_msft and has_gws:
        return "BOTH (MSFT + GWS)"
    if has_gws:
        return "TARGET_GWS"
    if has_msft:
        return "SOURCE_MSFT"
    if Side.CSV in sides:
        return "CSV"
    if Side.CONNECTION in sides:
        return "CONNECTION"
    return ""


def _ordered_findings(findings: list[Finding]) -> list[Finding]:
    """Orders findings deterministically with ERRORs before WARNINGs (preserving relative order)."""
    return sorted(findings, key=lambda f: _SEVERITY_RANK.get(f.severity, 9))


def _resolve_primary_issue(ordered_findings: list[Finding]) -> str:
    if not ordered_findings:
        return ""
    return ordered_findings[0].code.value


def _format_side_issues(ordered_findings: list[Finding], side: Side) -> str:
    labels: list[str] = []
    for f in ordered_findings:
        if f.side != side:
            continue
        label = (
            f"{f.code.value} (WARN)"
            if f.severity == Severity.WARNING
            else f.code.value
        )
        if label not in labels:
            labels.append(label)
    return "; ".join(labels)


def _format_finding_detail(finding: Finding) -> str:
    sev = _SEV_SHORT.get(finding.severity, finding.severity.value)
    side_tag = _SIDE_SHORT.get(finding.side, finding.side.value)
    scope = f"{side_tag}/{finding.service}" if finding.service else side_tag
    return f"[{sev}][{scope}] {_clean_csv_text(finding.message)}"


def format_global_finding_csv_row(finding: Finding) -> dict[str, Any]:
    """Formats a file-level or connection-level global finding into the standard CSV schema."""
    ordered = [finding]
    return {
        "row_number": finding.row_number or "",
        "status": "FAIL" if finding.severity == Severity.ERROR else "WARN",
        "owner": _resolve_owner(ordered),
        "primary_issue": finding.code.value,
        "error_count": 1 if finding.severity == Severity.ERROR else 0,
        "warning_count": 1 if finding.severity == Severity.WARNING else 0,
        "source": finding.source,
        "target": finding.target,
        "suggested_source": "",
        "msft_issues": _format_side_issues(ordered, Side.SOURCE_MSFT),
        "gws_issues": _format_side_issues(ordered, Side.TARGET_GWS),
        "details": _format_finding_detail(finding),
        "recommended_action": _clean_csv_text(finding.remediation),
    }


def format_row_result_csv_row(row: RowResult) -> dict[str, Any]:
    """Formats a single RowResult into one deterministic summary CSV row (1 row per user/site)."""
    if not row.findings:
        is_skipped = not row.checked
        return {
            "row_number": row.row_number,
            "status": "SKIPPED" if is_skipped else "PASS",
            "owner": "",
            "primary_issue": "",
            "error_count": 0,
            "warning_count": 0,
            "source": row.source,
            "target": row.target,
            "suggested_source": "",
            "msft_issues": "",
            "gws_issues": "",
            "details": (
                "Not checked (run cancelled before reaching this row)"
                if is_skipped
                else "All checks passed"
            ),
            "recommended_action": (
                "Re-run validation to check skipped rows." if is_skipped else ""
            ),
        }

    ordered = _ordered_findings(row.findings)
    error_count = sum(1 for f in ordered if f.severity == Severity.ERROR)
    warning_count = sum(1 for f in ordered if f.severity == Severity.WARNING)
    suggested_source = next(
        (
            str(f.details.get("primary_smtp", "")).strip()
            for f in ordered
            if f.code == IssueCode.ALIAS_NOT_PRIMARY_SMTP and f.details.get("primary_smtp")
        ),
        "",
    )
    details = " | ".join(_format_finding_detail(f) for f in ordered)
    actions: list[str] = []
    for f in ordered:
        clean_rem = _clean_csv_text(f.remediation)
        if clean_rem and clean_rem not in actions:
            actions.append(clean_rem)

    return {
        "row_number": row.row_number,
        "status": row.status,
        "owner": _resolve_owner(ordered),
        "primary_issue": _resolve_primary_issue(ordered),
        "error_count": error_count,
        "warning_count": warning_count,
        "source": row.source,
        "target": row.target,
        "suggested_source": suggested_source,
        "msft_issues": _format_side_issues(ordered, Side.SOURCE_MSFT),
        "gws_issues": _format_side_issues(ordered, Side.TARGET_GWS),
        "details": details,
        "recommended_action": " | ".join(actions),
    }


def sort_rows_for_export(rows: list[RowResult]) -> list[RowResult]:
    """Sorts rows deterministically by status -> owner -> primary_issue -> row_number."""

    def _key(row: RowResult) -> tuple[int, int, str, int]:
        ordered = _ordered_findings(row.findings)
        owner = _resolve_owner(ordered)
        primary = _resolve_primary_issue(ordered)
        return (
            _STATUS_RANK.get(row.status, 9),
            _OWNER_RANK.get(owner, 9),
            primary,
            row.row_number,
        )

    return sorted(rows, key=_key)


def write_reports(report: ValidationReport, output_dir: str | Path) -> tuple[Path, Path]:
    """Writes sorted 1-row-per-user CSV and structured per-finding JSON reports into output_dir."""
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
        for finding in _ordered_findings(report.global_findings):
            writer.writerow(format_global_finding_csv_row(finding))
        for row in sort_rows_for_export(report.rows):
            writer.writerow(format_row_result_csv_row(row))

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

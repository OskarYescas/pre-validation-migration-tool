"""Report inspection filters, sliced CSV exports (PASS-only & Failures-only), and JSON reload."""

from __future__ import annotations

import csv
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from validator.core.models import (
    Finding,
    IssueCode,
    RowResult,
    Severity,
    Side,
    ValidationReport,
    Workload,
)
from validator.core.report import CSV_COLUMNS


def _finding_from_dict(data: dict[str, Any]) -> Finding:
    raw_code = str(data.get("code", ""))
    try:
        code = IssueCode(raw_code)
    except ValueError:
        code = IssueCode.CONNECTION_ERROR
    try:
        severity = Severity(str(data.get("severity", "ERROR")))
    except ValueError:
        severity = Severity.ERROR
    try:
        side = Side(str(data.get("side", "CSV")))
    except ValueError:
        side = Side.CSV
    return Finding(
        code=code,
        severity=severity,
        side=side,
        message=str(data.get("message", "")),
        remediation=str(data.get("remediation", "")),
        row_number=data.get("row_number"),
        source=str(data.get("source", "")),
        target=str(data.get("target", "")),
        service=str(data.get("service", "")),
        details=dict(data.get("details") or {}),
    )


def load_report_from_json(path: str | Path) -> ValidationReport:
    """Reconstructs a ValidationReport from a previously exported validation JSON file."""
    src = Path(path)
    payload = json.loads(src.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or "summary" not in payload:
        raise ValueError("Selected JSON file is not a valid msft-gws-validator report.")

    summary = payload.get("summary") or {}
    try:
        workload = Workload(str(summary.get("workload", Workload.MCCT.value)))
    except ValueError:
        workload = Workload.MCCT

    report = ValidationReport(
        workload=workload,
        csv_path=str(summary.get("csv_path", "")),
        profile_name=str(summary.get("profile_name", "")),
        started_at=str(summary.get("started_at", "")),
        finished_at=str(summary.get("finished_at", "")),
        cancelled=bool(summary.get("cancelled", False)),
        checked_services=[str(s) for s in (summary.get("checked_services") or [])],
    )
    for gf in payload.get("global_findings") or []:
        if isinstance(gf, dict):
            report.global_findings.append(_finding_from_dict(gf))

    for row_data in payload.get("rows") or []:
        if not isinstance(row_data, dict):
            continue
        rr = RowResult(
            row_number=int(row_data.get("row_number", 0)),
            source=str(row_data.get("source", "")),
            target=str(row_data.get("target", "")),
            raw_row={
                str(k): str(v) for k, v in (row_data.get("raw_row") or {}).items()
            },
            checked=bool(row_data.get("checked", True)),
        )
        for fd in row_data.get("findings") or []:
            if isinstance(fd, dict):
                rr.findings.append(_finding_from_dict(fd))
        report.rows.append(rr)
    return report


ACCOUNT_SERVICES = {"", "directory", "exchange", "licensing"}
BLOCKING_ACCOUNT_CODES = {
    IssueCode.SOURCE_USER_NOT_FOUND,
    IssueCode.SOURCE_ACCESS_DENIED,
    IssueCode.TARGET_USER_NOT_FOUND,
    IssueCode.TARGET_USER_SUSPENDED,
    IssueCode.TARGET_USER_ARCHIVED,
}

SERVICE_LABELS: dict[str, str] = {
    "accounts": "Accounts & CSV",
    "mail": "Mail",
    "calendar": "Calendar",
    "contacts": "Contacts",
    "tasks": "Tasks",
    "sharepoint": "SharePoint",
    "onedrive": "OneDrive",
    "drive": "Google Drive",
}


@dataclass(slots=True)
class ServiceBreakdown:
    key: str
    label: str
    total: int
    passed: int
    warned: int
    failed: int
    blocked: int = 0

    @property
    def status(self) -> str:
        if self.failed > 0 or self.blocked > 0:
            return "FAIL"
        if self.warned > 0:
            return "WARN"
        return "PASS"


@dataclass(slots=True)
class ReportOverview:
    cards: list[ServiceBreakdown] = field(default_factory=list)
    takeaways: list[str] = field(default_factory=list)


def _is_account_finding(f: Finding) -> bool:
    return f.side == Side.CSV or f.service.lower() in ACCOUNT_SERVICES


def _row_blocked_before_probes(row: RowResult) -> bool:
    return any(
        f.severity == Severity.ERROR
        and (f.side == Side.CSV or f.code in BLOCKING_ACCOUNT_CODES)
        for f in row.findings
    )


def _row_in_sp_od_scope(row: RowResult, svc: str) -> bool:
    src_lower = row.source.lower()
    is_onedrive = (
        "-my.sharepoint." in src_lower
        or "/personal/" in src_lower
        or "://" not in row.source
    )
    return is_onedrive if svc == "onedrive" else not is_onedrive


def _clean_csv_text(text: str) -> str:
    return " ".join(text.split()) if text else ""


def compute_report_overview(report: ValidationReport) -> ReportOverview:
    """Computes per-data-type readiness cards and human-readable key takeaways."""
    rows = report.rows
    total_rows = len(rows)

    if total_rows == 0:
        takeaways: list[str] = []
        if report.global_findings:
            top = ", ".join(
                f"{f.code.value}" for f in report.global_findings[:3]
            )
            takeaways.append(
                f"Validation stopped on {len(report.global_findings)} file/connection finding(s): {top}."
            )
        else:
            takeaways.append("No rows in this validation report.")
        return ReportOverview(cards=[], takeaways=takeaways)

    # Determine which workload services to display as cards.
    # For offline CSV pre-checks (checked_services empty and no live findings), do NOT display
    # fake green 100% Ready cards for Mail/Calendar/Contacts/Tasks/Drive.
    has_live_findings = any(
        f.side in {Side.SOURCE_MSFT, Side.TARGET_GWS} for r in rows for f in r.findings
    )
    is_offline_only = (
        not report.checked_services
        and not has_live_findings
        and report.workload in {Workload.MCCT, Workload.SP_OD}
    )
    if is_offline_only:
        services: list[str] = []
    elif report.checked_services:
        services = [s.lower() for s in report.checked_services]
    elif report.workload == Workload.MCCT:
        services = ["mail", "calendar", "contacts", "tasks"]
    elif report.workload == Workload.SP_OD:
        found = {f.service.lower() for r in rows for f in r.findings if f.service}
        services = [s for s in ("sharepoint", "onedrive", "drive") if s in found] or [
            "sharepoint",
            "onedrive",
            "drive",
        ]
    else:
        services = []

    skipped_count = sum(1 for r in rows if r.status == "SKIPPED")
    cards: list[ServiceBreakdown] = []

    # 1. Accounts & CSV readiness card (identity, licensing, CSV syntax).
    acc_pass = acc_warn = acc_fail = 0
    for row in rows:
        if row.status == "SKIPPED":
            continue
        acc_findings = [f for f in row.findings if _is_account_finding(f)]
        if any(f.severity == Severity.ERROR for f in acc_findings):
            acc_fail += 1
        elif any(f.severity == Severity.WARNING for f in acc_findings):
            acc_warn += 1
        else:
            acc_pass += 1
    cards.append(
        ServiceBreakdown(
            key="accounts",
            label="CSV Pre-Check" if is_offline_only else SERVICE_LABELS["accounts"],
            total=total_rows,
            passed=acc_pass,
            warned=acc_warn,
            failed=acc_fail,
            blocked=0,
        )
    )

    # 2. Per-data-type cards (Mail, Calendar, Contacts, Tasks / SharePoint, OneDrive, Google Drive).
    for svc in services:
        svc_rows = rows
        # For SharePoint vs OneDrive, scope each card's denominator to rows of that source type.
        if report.workload == Workload.SP_OD and svc in {"sharepoint", "onedrive"}:
            svc_rows = [r for r in rows if _row_in_sp_od_scope(r, svc)]
            if not svc_rows:
                continue

        s_pass = s_warn = s_fail = s_blocked = 0
        for row in svc_rows:
            if row.status == "SKIPPED":
                continue
            svc_findings = [f for f in row.findings if f.service.lower() == svc]
            if any(f.severity == Severity.ERROR for f in svc_findings):
                s_fail += 1
            elif any(f.severity == Severity.WARNING for f in svc_findings):
                s_warn += 1
            elif _row_blocked_before_probes(row):
                s_blocked += 1
            else:
                s_pass += 1

        cards.append(
            ServiceBreakdown(
                key=svc,
                label=SERVICE_LABELS.get(svc, svc.title()),
                total=len(svc_rows),
                passed=s_pass,
                warned=s_warn,
                failed=s_fail,
                blocked=s_blocked,
            )
        )

    # 3. Generate concise Key Takeaways.
    takeaways = []
    ready_areas = [c.label for c in cards if c.failed == 0 and c.blocked == 0 and c.warned == 0]
    warn_areas = [f"{c.label} ({c.warned} warn)" for c in cards if c.failed == 0 and c.blocked == 0 and c.warned > 0]
    failing_areas = [
        f"{c.label} ({c.failed} failed" + (f", {c.blocked} blocked" if c.blocked else "") + ")"
        for c in cards
        if c.failed > 0 or c.blocked > 0
    ]

    if not failing_areas and not warn_areas and skipped_count == 0:
        takeaways.append(
            f"All {total_rows} row(s) are 100% ready across {', '.join(ready_areas)}."
        )
    elif not failing_areas and not warn_areas and skipped_count > 0:
        takeaways.append(
            f"{total_rows - skipped_count:,} of {total_rows:,} checked row(s) passed before cancellation."
        )
    else:
        if ready_areas:
            takeaways.append(
                f"Ready (100% PASS): {', '.join(ready_areas)}."
            )
        if failing_areas:
            prefix = "Issues isolated to" if len(failing_areas) == 1 and ready_areas else "Needs attention"
            takeaways.append(f"{prefix}: {', '.join(failing_areas)}.")
        if warn_areas:
            takeaways.append(f"Warnings to review: {', '.join(warn_areas)}.")

        error_counts = Counter(
            f"{f.code.value} ({f.side.value})"
            for f in report.all_findings
            if f.severity == Severity.ERROR
        )
        if error_counts:
            top_issues = ", ".join(
                f"{label} ×{cnt}" for label, cnt in error_counts.most_common(3)
            )
            takeaways.append(f"Top blockers: {top_issues}.")

    if is_offline_only:
        takeaways.insert(
            0,
            "Offline CSV pre-check only — live Microsoft 365 and Google Workspace services were NOT checked yet.",
        )

    if report.cancelled or skipped_count > 0:
        if skipped_count > 0:
            takeaways.append(
                f"Note: {skipped_count:,} row(s) were SKIPPED because the run was cancelled early — "
                "they are excluded from PASS counts and Clean PASS CSV exports."
            )
        else:
            takeaways.append(
                "Note: Run was cancelled early — results reflect rows completed before cancellation."
            )

    return ReportOverview(cards=cards, takeaways=takeaways)


def filter_report_rows(
    report: ValidationReport,
    *,
    query: str = "",
    status: str = "ALL",
    side: str = "ALL",
    issue_code: str = "ALL",
    service: str = "ALL",
) -> list[RowResult]:
    """Filters report rows by status, side, issue code, service/data type, and free-text search."""
    q = query.strip().lower()
    st = status.strip().upper()
    sd = side.strip().upper()
    ic = issue_code.strip().upper()
    svc = service.strip().lower()

    out: list[RowResult] = []
    for row in report.rows:
        if st and st != "ALL" and row.status != st:
            continue
        if sd and sd != "ALL" and not any(f.side.value == sd for f in row.findings):
            continue
        if ic and ic != "ALL" and not any(f.code.value == ic for f in row.findings):
            continue
        if svc and svc != "all":
            if svc == "accounts":
                if not any(_is_account_finding(f) for f in row.findings):
                    continue
            else:
                if (
                    report.workload == Workload.SP_OD
                    and svc in {"sharepoint", "onedrive"}
                    and not _row_in_sp_od_scope(row, svc)
                ):
                    continue
                has_direct = any(f.service.lower() == svc for f in row.findings)
                is_blocked = row.status != "SKIPPED" and _row_blocked_before_probes(row)
                if not (has_direct or is_blocked):
                    continue
        if q:
            haystack = " ".join(
                [
                    str(row.row_number),
                    row.source,
                    row.target,
                    row.status,
                    " ".join(
                        f"{f.code.value} {f.side.value} {f.service} {f.message} {f.remediation}"
                        for f in row.findings
                    ),
                ]
            ).lower()
            if q not in haystack:
                continue
        out.append(row)
    return out


def export_failures_csv(report: ValidationReport, dest_path: str | Path) -> int:
    """Exports only FAIL and WARN findings (plus global issues) for IT remediation."""
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    # Use UTF-8 with BOM so accented names open cleanly when double-clicked in Windows Excel.
    with target.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        for finding in report.global_findings:
            if finding.severity in {Severity.ERROR, Severity.WARNING}:
                writer.writerow(
                    {
                        "row_number": finding.row_number or "",
                        "status": "FAIL" if finding.severity == Severity.ERROR else "WARN",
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
                count += 1
        for row in report.rows:
            if row.status in {"PASS", "SKIPPED"}:
                continue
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
                count += 1
    return count


def export_clean_pass_csv(report: ValidationReport, dest_path: str | Path) -> int:
    """Exports original CSV rows that achieved PASS status, ready for GWM/DIT upload."""
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    pass_rows = [r for r in report.rows if r.status == "PASS"]

    # Determine original headers from raw_row if present; fallback to Source/Target columns.
    headers: list[str] = []
    for r in pass_rows or report.rows:
        if r.raw_row:
            headers = list(r.raw_row.keys())
            break
    if not headers:
        headers = ["Source", "Target"]

    # Keep Clean PASS CSV as plain UTF-8 (no BOM) for direct GWM/DIT upload compatibility.
    with target.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=headers)
        writer.writeheader()
        for row in pass_rows:
            if row.raw_row:
                writer.writerow({h: row.raw_row.get(h, "") for h in headers})
            else:
                writer.writerow({"Source": row.source, "Target": row.target})
    return len(pass_rows)


def merge_revalidation_report(
    previous: ValidationReport,
    rerun: ValidationReport,
) -> ValidationReport:
    """Merges re-validated FAIL/WARN rows into a previous report, preserving PASS rows."""
    updated_by_row = {r.row_number: r for r in rerun.rows}
    merged_rows: list[RowResult] = []
    seen_rows: set[int] = set()

    for old_row in previous.rows:
        updated = updated_by_row.get(old_row.row_number)
        if updated is not None and updated.status != "SKIPPED":
            merged_rows.append(updated)
        else:
            merged_rows.append(old_row)
        seen_rows.add(old_row.row_number)

    for new_row in rerun.rows:
        if new_row.row_number not in seen_rows:
            merged_rows.append(new_row)

    merged = ValidationReport(
        workload=previous.workload,
        csv_path=previous.csv_path or rerun.csv_path,
        profile_name=rerun.profile_name or previous.profile_name,
        started_at=rerun.started_at,
        finished_at=rerun.finished_at,
        rows=merged_rows,
        global_findings=list(rerun.global_findings),
        cancelled=rerun.cancelled,
        checked_services=list(previous.checked_services or rerun.checked_services),
    )
    if not merged.finished_at:
        merged.finish()
    return merged

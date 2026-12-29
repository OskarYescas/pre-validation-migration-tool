"""Data models and canonical issue codes for pre-migration validations."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class Side(str, Enum):
    CSV = "CSV"
    CONNECTION = "CONNECTION"
    SOURCE_MSFT = "SOURCE_MSFT"
    TARGET_GWS = "TARGET_GWS"


class Workload(str, Enum):
    IDENTITY = "identity"
    MCCT = "mcct"
    SP_OD = "sp-od"
    PREFLIGHT = "preflight"


class IssueCode(str, Enum):
    # Connection / Auth
    AUTH_FAILED = "AUTH_FAILED"
    PERMISSION_MISSING = "PERMISSION_MISSING"
    DWD_NOT_PROPAGATED = "DWD_NOT_PROPAGATED"
    API_NOT_ENABLED = "API_NOT_ENABLED"
    CONNECTION_ERROR = "CONNECTION_ERROR"

    # Offline CSV / Schema
    CSV_INVALID_EXTENSION = "CSV_INVALID_EXTENSION"
    CSV_BINARY_OR_ENCODING = "CSV_BINARY_OR_ENCODING"
    CSV_EMPTY = "CSV_EMPTY"
    CSV_INVALID_SYNTAX = "CSV_INVALID_SYNTAX"
    CSV_TRAILING_HEADER_COMMA = "CSV_TRAILING_HEADER_COMMA"
    CSV_INVALID_HEADER = "CSV_INVALID_HEADER"
    CSV_DUPLICATE_HEADER = "CSV_DUPLICATE_HEADER"
    CSV_COLUMN_COUNT_MISMATCH = "CSV_COLUMN_COUNT_MISMATCH"
    CSV_EMPTY_REQUIRED_CELL = "CSV_EMPTY_REQUIRED_CELL"
    CSV_WORKLOAD_MISMATCH = "CSV_WORKLOAD_MISMATCH"
    INVALID_EMAIL_FORMAT = "INVALID_EMAIL_FORMAT"
    INVALID_URL_FORMAT = "INVALID_URL_FORMAT"
    INVALID_DESTINATION_ID = "INVALID_DESTINATION_ID"
    DUPLICATE_SOURCE_KEY = "DUPLICATE_SOURCE_KEY"
    SP_SITE_SUBSITE_CONFLICT = "SP_SITE_SUBSITE_CONFLICT"
    SP_SITE_LIBRARY_CONFLICT = "SP_SITE_LIBRARY_CONFLICT"
    SP_NESTED_FOLDER_CONFLICT = "SP_NESTED_FOLDER_CONFLICT"
    SP_OVERLAPPING_URL_DUPLICATE = "SP_OVERLAPPING_URL_DUPLICATE"
    SP_LIBRARY_REQUIRED_FOR_FOLDER = "SP_LIBRARY_REQUIRED_FOR_FOLDER"

    # Source MSFT (MCCT / Exchange Online)
    SOURCE_USER_NOT_FOUND = "SOURCE_USER_NOT_FOUND"
    SOURCE_USER_DISABLED = "SOURCE_USER_DISABLED"
    ALIAS_NOT_PRIMARY_SMTP = "ALIAS_NOT_PRIMARY_SMTP"
    UNLICENSED_SOURCE = "UNLICENSED_SOURCE"
    MAILBOX_NOT_ENABLED = "MAILBOX_NOT_ENABLED"
    MAILBOX_MOVE_IN_PROGRESS = "MAILBOX_MOVE_IN_PROGRESS"
    SOURCE_SERVICE_UNREACHABLE = "SOURCE_SERVICE_UNREACHABLE"
    SOURCE_FOLDER_NOT_FOUND = "SOURCE_FOLDER_NOT_FOUND"
    SOURCE_DUPLICATE_FOLDER_NAME = "SOURCE_DUPLICATE_FOLDER_NAME"
    SOURCE_ACCESS_DENIED = "SOURCE_ACCESS_DENIED"
    SOURCE_THROTTLED = "SOURCE_THROTTLED"

    # Source MSFT (SharePoint / OneDrive)
    ONEDRIVE_NOT_PROVISIONED = "ONEDRIVE_NOT_PROVISIONED"
    SITE_NOT_FOUND = "SITE_NOT_FOUND"
    SITE_LOCKED_OR_READONLY = "SITE_LOCKED_OR_READONLY"
    SUBSITE_IN_COLLECTION_COLUMN = "SUBSITE_IN_COLLECTION_COLUMN"
    LIBRARY_OR_LIST_NOT_FOUND = "LIBRARY_OR_LIST_NOT_FOUND"
    LIBRARY_TYPE_MISMATCH = "LIBRARY_TYPE_MISMATCH"
    SITE_ACCESS_DENIED = "SITE_ACCESS_DENIED"
    SP_LIBRARY_URL_IN_SITE_COLUMN = "SP_LIBRARY_URL_IN_SITE_COLUMN"

    # Target Google Workspace
    TARGET_USER_NOT_FOUND = "TARGET_USER_NOT_FOUND"
    TARGET_USER_SUSPENDED = "TARGET_USER_SUSPENDED"
    TARGET_USER_ARCHIVED = "TARGET_USER_ARCHIVED"
    UNLICENSED_TARGET = "UNLICENSED_TARGET"
    SERVICE_DISABLED_IN_OU = "SERVICE_DISABLED_IN_OU"
    TARGET_SERVICE_UNREACHABLE = "TARGET_SERVICE_UNREACHABLE"
    SHARED_DRIVE_NOT_FOUND = "SHARED_DRIVE_NOT_FOUND"
    SHARED_DRIVE_ACCESS_DENIED = "SHARED_DRIVE_ACCESS_DENIED"
    TARGET_FOLDER_NOT_FOUND = "TARGET_FOLDER_NOT_FOUND"
    TARGET_FOLDER_NOT_OWNED = "TARGET_FOLDER_NOT_OWNED"
    TARGET_STORAGE_QUOTA_EXCEEDED = "TARGET_STORAGE_QUOTA_EXCEEDED"
    TARGET_STORAGE_QUOTA_LOW = "TARGET_STORAGE_QUOTA_LOW"
    TARGET_THROTTLED = "TARGET_THROTTLED"
    TARGET_API_ERROR = "TARGET_API_ERROR"


@dataclass(slots=True)
class Finding:
    code: IssueCode
    severity: Severity
    side: Side
    message: str
    remediation: str = ""
    row_number: int | None = None
    source: str = ""
    target: str = ""
    service: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["code"] = self.code.value
        data["severity"] = self.severity.value
        data["side"] = self.side.value
        return data


@dataclass(slots=True)
class RowResult:
    row_number: int
    source: str
    target: str
    raw_row: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    checked: bool = True

    @property
    def status(self) -> str:
        if any(f.severity == Severity.ERROR for f in self.findings):
            return "FAIL"
        if any(f.severity == Severity.WARNING for f in self.findings):
            return "WARN"
        if not self.checked:
            return "SKIPPED"
        return "PASS"

    def add(self, finding: Finding) -> None:
        if finding.row_number is None:
            finding.row_number = self.row_number
        if not finding.source:
            finding.source = self.source
        if not finding.target:
            finding.target = self.target
        self.findings.append(finding)


@dataclass(slots=True)
class ValidationProgress:
    total: int
    completed: int
    passed: int
    warned: int
    failed: int
    current_source: str = ""
    current_target: str = ""
    cancelled: bool = False
    status_message: str = ""


@dataclass(slots=True)
class ValidationReport:
    workload: Workload
    csv_path: str = ""
    profile_name: str = ""
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    finished_at: str = ""
    rows: list[RowResult] = field(default_factory=list)
    global_findings: list[Finding] = field(default_factory=list)
    cancelled: bool = False
    checked_services: list[str] = field(default_factory=list)

    def finish(self) -> None:
        self.finished_at = datetime.now(timezone.utc).isoformat()

    @property
    def all_findings(self) -> list[Finding]:
        out = list(self.global_findings)
        for row in self.rows:
            out.extend(row.findings)
        return out

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == Severity.WARNING)

    @property
    def has_errors(self) -> bool:
        return self.error_count > 0

    def summary(self) -> dict[str, Any]:
        row_statuses = Counter(r.status for r in self.rows)
        issue_counts = Counter(f.code.value for f in self.all_findings)
        return {
            "workload": self.workload.value,
            "csv_path": self.csv_path,
            "profile_name": self.profile_name,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_rows": len(self.rows),
            "passed_rows": row_statuses.get("PASS", 0),
            "warned_rows": row_statuses.get("WARN", 0),
            "failed_rows": row_statuses.get("FAIL", 0),
            "skipped_rows": row_statuses.get("SKIPPED", 0),
            "global_findings": len(self.global_findings),
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "cancelled": self.cancelled,
            "checked_services": list(self.checked_services),
            "issues_by_code": dict(sorted(issue_counts.items())),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "global_findings": [f.to_dict() for f in self.global_findings],
            "rows": [
                {
                    "row_number": r.row_number,
                    "source": r.source,
                    "target": r.target,
                    "status": r.status,
                    "checked": r.checked,
                    "raw_row": dict(r.raw_row),
                    "findings": [f.to_dict() for f in r.findings],
                }
                for r in self.rows
            ],
        }

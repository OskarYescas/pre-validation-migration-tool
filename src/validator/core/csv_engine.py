"""Offline CSV syntax, schema, email, SharePoint URL, and conflict validation.

Combines GWMv2 offline upload checks with DIT synchronous/async CSV checks.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse, urlunparse

from validator.core.models import Finding, IssueCode, RowResult, Severity, Side, Workload

# Practical RFC-5322-aligned email syntax check matching DIT pre-flight expectations.
EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)

# Google Shared Drive IDs commonly start with "0A" (base64url chars, typically 15-33 chars).
SHARED_DRIVE_ID_RE = re.compile(r"^0A[A-Za-z0-9_-]{10,40}$")

# Recognized headers across GWM SmartMap and DIT Entity Scope CSVs.
IDENTITY_HEADER_PAIRS = {
    ("Source Email", "Destination Email"),
    ("Source Identity", "Target Identity"),
}
MCCT_SOURCE_HEADERS = {
    "Source Exchange Email",
    "Source User",
}
SP_OD_SOURCE_HEADERS = {
    "Source SharePoint URL",
    "Source OneDrive Account",
    "Source SPSite",
    "Source SPSubsite",
    "Source SPLibrary",
    "Source SPList",
}
TARGET_USER_HEADERS = {"Target GUser", "Destination Email", "Target Identity"}
TARGET_SHARED_DRIVE_HEADERS = {"Target GSharedDrive"}
TARGET_FOLDER_HEADERS = {
    "Target Drive FolderID",
    "Target GDrive Folder ID",
    "Target GFolder",
}

BINARY_MAGIC_PREFIXES = (
    b"PK\x03\x04",   # xlsx / zip / docx
    b"%PDF",         # pdf
    b"\xd0\xcf\x11\xe0",  # legacy xls
    b"\x89PNG",      # png
)


@dataclass(slots=True)
class ParsedCsv:
    headers: list[str]
    rows: list[tuple[int, dict[str, str]]]
    findings: list[Finding]
    has_blocking_error: bool = False


@dataclass(frozen=True, slots=True)
class NormalizedSpUrl:
    raw: str
    normalized: str
    host: str
    path: str
    is_onedrive: bool
    is_subsite_candidate: bool
    folder_path: str
    collection_path: str


def is_valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value.strip()))


def is_valid_shared_drive_id(value: str) -> bool:
    return bool(SHARED_DRIVE_ID_RE.match(value.strip()))


def normalize_sp_url(raw_url: str, *, folder_override: str = "") -> NormalizedSpUrl | None:
    """Normalizes SharePoint / OneDrive URLs and extracts path & folder metadata."""
    cleaned = raw_url.strip()
    if not cleaned:
        return None
    if "://" not in cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return None

    host = parsed.netloc.lower()
    raw_path = unquote(parsed.path or "/")
    collapsed_path = re.sub(r"/{2,}", "/", raw_path).rstrip("/") or "/"
    is_onedrive = "-my.sharepoint." in host or "/personal/" in collapsed_path.lower()

    # Extract ?id= or ?RootFolder= folder hints (or explicit Source Folder Path column).
    qs = parse_qs(parsed.query)
    folder_path = folder_override.strip().strip("/")
    if not folder_path:
        for key in ("RootFolder", "id", "rootfolder"):
            if qs.get(key):
                folder_path = unquote(qs[key][0]).strip().rstrip("/")
                break

    lower_segments = [s for s in collapsed_path.split("/") if s]
    collection_path = collapsed_path
    is_subsite_candidate = False
    if len(lower_segments) >= 2 and lower_segments[0].lower() in {
        "sites",
        "teams",
        "personal",
    }:
        collection_path = f"/{lower_segments[0]}/{lower_segments[1]}"
        # Anything beyond /sites/<name> or /personal/<user> is either a subsite, library, or item.
        if len(lower_segments) > 2:
            is_subsite_candidate = True
    elif len(lower_segments) >= 1 and not is_onedrive:
        collection_path = "/"
        is_subsite_candidate = True

    normalized = urlunparse(("https", host, collapsed_path, "", "", ""))
    return NormalizedSpUrl(
        raw=cleaned,
        normalized=normalized,
        host=host,
        path=collapsed_path,
        is_onedrive=is_onedrive,
        is_subsite_candidate=is_subsite_candidate,
        folder_path=folder_path,
        collection_path=collection_path,
    )


def _check_file_readable_plain_text(path: Path) -> tuple[str | None, list[Finding]]:
    findings: list[Finding] = []
    if path.suffix.lower() != ".csv":
        findings.append(
            Finding(
                code=IssueCode.CSV_INVALID_EXTENSION,
                severity=Severity.ERROR,
                side=Side.CSV,
                message=f"Expected a .csv file, got '{path.suffix or '(no extension)'}'.",
                remediation="Export the mapping file as UTF-8 plain-text CSV (.csv).",
            )
        )
        return None, findings

    if not path.exists():
        findings.append(
            Finding(
                code=IssueCode.CSV_EMPTY,
                severity=Severity.ERROR,
                side=Side.CSV,
                message=f"CSV file does not exist: {path}",
            )
        )
        return None, findings

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        findings.append(
            Finding(
                code=IssueCode.CSV_EMPTY,
                severity=Severity.ERROR,
                side=Side.CSV,
                message="CSV file is empty.",
            )
        )
        return None, findings

    for prefix in BINARY_MAGIC_PREFIXES:
        if raw_bytes.startswith(prefix):
            findings.append(
                Finding(
                    code=IssueCode.CSV_BINARY_OR_ENCODING,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=(
                        "File appears to be a binary archive/document (e.g. .xlsx, .pdf, .zip) "
                        "renamed to .csv."
                    ),
                    remediation="Re-export as plain-text UTF-8 CSV rather than renaming the file.",
                )
            )
            return None, findings

    if b"\x00" in raw_bytes[:4096]:
        findings.append(
            Finding(
                code=IssueCode.CSV_BINARY_OR_ENCODING,
                severity=Severity.ERROR,
                side=Side.CSV,
                message="File contains null bytes and is not valid plain-text UTF-8 CSV.",
                remediation="Save the CSV using UTF-8 encoding (without UTF-16/binary content).",
            )
        )
        return None, findings

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        findings.append(
            Finding(
                code=IssueCode.CSV_BINARY_OR_ENCODING,
                severity=Severity.ERROR,
                side=Side.CSV,
                message=f"File is not valid UTF-8 text: {exc}",
                remediation="Re-save the CSV with UTF-8 encoding.",
            )
        )
        return None, findings

    return text, findings


def parse_and_validate_csv(
    path: str | Path,
    workload: Workload,
) -> ParsedCsv:
    """Runs offline CSV syntax, encoding, header, and schema checks."""
    csv_path = Path(path)
    text, findings = _check_file_readable_plain_text(csv_path)
    if text is None:
        return ParsedCsv(headers=[], rows=[], findings=findings, has_blocking_error=True)

    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        all_rows = list(reader)
    except csv.Error as exc:
        findings.append(
            Finding(
                code=IssueCode.CSV_INVALID_SYNTAX,
                severity=Severity.ERROR,
                side=Side.CSV,
                message=f"RFC-4180 CSV syntax error: {exc}",
                remediation="Check for unclosed quotes or malformed delimiters.",
            )
        )
        return ParsedCsv(headers=[], rows=[], findings=findings, has_blocking_error=True)

    if not all_rows:
        findings.append(
            Finding(
                code=IssueCode.CSV_EMPTY,
                severity=Severity.ERROR,
                side=Side.CSV,
                message="CSV contains no header or data rows.",
            )
        )
        return ParsedCsv(headers=[], rows=[], findings=findings, has_blocking_error=True)

    raw_headers = [h.strip() for h in all_rows[0]]
    blocking = False

    # Trailing / empty header comma check (GWM SmartMap check).
    if any(h == "" for h in raw_headers):
        findings.append(
            Finding(
                code=IssueCode.CSV_TRAILING_HEADER_COMMA,
                severity=Severity.ERROR,
                side=Side.CSV,
                row_number=1,
                message="Header row contains an empty column name (trailing or extra comma).",
                remediation="Remove trailing/extra commas from Row 1.",
            )
        )
        blocking = True

    # Duplicate header check (DIT check).
    seen_headers: set[str] = set()
    for header in raw_headers:
        if not header:
            continue
        key = header.lower()
        if key in seen_headers:
            findings.append(
                Finding(
                    code=IssueCode.CSV_DUPLICATE_HEADER,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    row_number=1,
                    message=f"Duplicate header column '{header}'.",
                    remediation="Ensure every column header name is unique.",
                )
            )
            blocking = True
        seen_headers.add(key)

    # Header format & workload match checks.
    header_tuple = tuple(raw_headers)
    if workload == Workload.IDENTITY:
        if len(raw_headers) != 2 or header_tuple not in IDENTITY_HEADER_PAIRS:
            findings.append(
                Finding(
                    code=IssueCode.CSV_INVALID_HEADER,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    row_number=1,
                    message=(
                        f"Identity map expects 2 columns with headers from "
                        f"{sorted(IDENTITY_HEADER_PAIRS)}, got {raw_headers}."
                    ),
                    remediation="Use 'Source Email,Destination Email' or 'Source Identity,Target Identity'.",
                )
            )
            blocking = True
    else:
        for header in raw_headers:
            if header and not header.startswith(("Source ", "Target ")):
                findings.append(
                    Finding(
                        code=IssueCode.CSV_INVALID_HEADER,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        row_number=1,
                        message=(
                            f"Header '{header}' must start with 'Source ' or 'Target '."
                        ),
                        remediation="Rename headers to follow the Source/Target naming convention.",
                    )
                )
                blocking = True

        header_set = set(raw_headers)
        if workload == Workload.MCCT and not (header_set & MCCT_SOURCE_HEADERS):
            findings.append(
                Finding(
                    code=IssueCode.CSV_WORKLOAD_MISMATCH,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    row_number=1,
                    message=(
                        f"MCCT CSV requires one of {sorted(MCCT_SOURCE_HEADERS)}, "
                        f"got {raw_headers}."
                    ),
                    remediation="Pass an Exchange/MCCT CSV for --workload mcct.",
                )
            )
            blocking = True
        if workload == Workload.SP_OD and not (header_set & SP_OD_SOURCE_HEADERS):
            findings.append(
                Finding(
                    code=IssueCode.CSV_WORKLOAD_MISMATCH,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    row_number=1,
                    message=(
                        f"SharePoint/OneDrive CSV requires one of "
                        f"{sorted(SP_OD_SOURCE_HEADERS)}, got {raw_headers}."
                    ),
                    remediation="Pass a SharePoint/OneDrive CSV for --workload sp-od.",
                )
            )
            blocking = True

    data_rows = all_rows[1:]
    if not data_rows:
        findings.append(
            Finding(
                code=IssueCode.CSV_EMPTY,
                severity=Severity.ERROR,
                side=Side.CSV,
                message="CSV contains a header row but no data rows.",
            )
        )
        blocking = True

    parsed_rows: list[tuple[int, dict[str, str]]] = []
    for idx, values in enumerate(data_rows, start=2):
        # Skip completely blank trailing lines silently.
        if not any(v.strip() for v in values):
            continue
        if len(values) != len(raw_headers):
            findings.append(
                Finding(
                    code=IssueCode.CSV_COLUMN_COUNT_MISMATCH,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    row_number=idx,
                    message=(
                        f"Row has {len(values)} columns; expected {len(raw_headers)} "
                        f"to match header."
                    ),
                    remediation="Ensure every row has the same number of columns as Row 1.",
                )
            )
            continue
        row_dict = {
            raw_headers[col]: values[col].strip() for col in range(len(raw_headers))
        }
        parsed_rows.append((idx, row_dict))

    return ParsedCsv(
        headers=raw_headers,
        rows=parsed_rows,
        findings=findings,
        has_blocking_error=blocking,
    )


def validate_identity_rows(parsed: ParsedCsv) -> list[RowResult]:
    """Validates Identity Mapping rows for non-empty cells, email syntax, and duplicate keys."""
    results: list[RowResult] = []
    seen_sources: dict[str, int] = {}
    src_col, dst_col = (parsed.headers[0], parsed.headers[1]) if len(parsed.headers) == 2 else ("", "")

    for row_num, row in parsed.rows:
        src = row.get(src_col, "")
        dst = row.get(dst_col, "")
        rr = RowResult(row_number=row_num, source=src, target=dst, raw_row=row)
        if not src or not dst:
            rr.add(
                Finding(
                    code=IssueCode.CSV_EMPTY_REQUIRED_CELL,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message="Both source and destination identity values are required.",
                )
            )
        else:
            if not is_valid_email(src):
                rr.add(
                    Finding(
                        code=IssueCode.INVALID_EMAIL_FORMAT,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=f"Invalid source email syntax: '{src}'.",
                        remediation="Use a valid email address (user@domain.tld).",
                    )
                )
            if not is_valid_email(dst):
                rr.add(
                    Finding(
                        code=IssueCode.INVALID_EMAIL_FORMAT,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=f"Invalid destination email syntax: '{dst}'.",
                        remediation="Use a valid email address (user@domain.tld).",
                    )
                )
            key = src.lower()
            if key in seen_sources:
                rr.add(
                    Finding(
                        code=IssueCode.DUPLICATE_SOURCE_KEY,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=(
                            f"Duplicate source identity '{src}' (already seen on row "
                            f"{seen_sources[key]})."
                        ),
                        remediation="Ensure each source identity appears only once.",
                    )
                )
            else:
                seen_sources[key] = row_num
        results.append(rr)
    return results


def check_sp_url_conflicts(
    rows: list[RowResult],
    normalized_by_row: dict[int, NormalizedSpUrl],
) -> None:
    """Detects duplicate, overlapping, site/subsite, site/library, and nested folder conflicts."""
    seen_norm: dict[tuple[str, str], int] = {}
    items = list(normalized_by_row.items())
    row_lookup = {r.row_number: r for r in rows}

    for row_num, info in items:
        rr = row_lookup[row_num]
        dedup_key = (info.normalized.lower(), info.folder_path.strip("/").lower())
        if dedup_key in seen_norm:
            rr.add(
                Finding(
                    code=IssueCode.DUPLICATE_SOURCE_KEY,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=(
                        f"Duplicate SharePoint/OneDrive source (already seen on row "
                        f"{seen_norm[dedup_key]})."
                    ),
                    remediation="Remove duplicate source URL/folder rows from the CSV.",
                )
            )
        else:
            seen_norm[dedup_key] = row_num

        # If folder query param is present, library context is required.
        if info.folder_path and not info.raw.lower().startswith("https://"):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_URL_FORMAT,
                    severity=Severity.WARNING,
                    side=Side.CSV,
                    message="Non-HTTPS SharePoint/OneDrive URL; normalized to https://.",
                )
            )
        if info.folder_path and "Source SPLibrary" in rr.raw_row and not rr.raw_row["Source SPLibrary"]:
            rr.add(
                Finding(
                    code=IssueCode.SP_LIBRARY_REQUIRED_FOR_FOLDER,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message="Folder path specified without a Source SPLibrary value.",
                    remediation="Populate Source SPLibrary when scoping to a specific folder.",
                )
            )

    # O(N * depth) hierarchy conflict checks (scales linearly to 50K-100K+ SharePoint/OneDrive rows).
    # 1) Same-site nested folder overlaps (e.g., root vs Folder1, or Folder1 vs Folder1/Sub).
    by_normalized: dict[str, list[tuple[int, NormalizedSpUrl]]] = {}
    by_host_path: dict[tuple[str, str], tuple[int, NormalizedSpUrl]] = {}
    for row_num, info in items:
        by_normalized.setdefault(info.normalized, []).append((row_num, info))
        by_host_path.setdefault((info.host, info.path.rstrip("/")), (row_num, info))

    for norm_url, group in by_normalized.items():
        if len(group) < 2:
            continue
        folder_map: dict[str, tuple[int, NormalizedSpUrl]] = {}
        for rnum, info in group:
            fkey = info.folder_path.strip("/").lower()
            folder_map.setdefault(fkey, (rnum, info))
        if len(folder_map) < 2:
            continue
        for rnum, child in group:
            f_child = child.folder_path.strip("/").lower()
            if not f_child:
                continue
            f_segs = [s for s in f_child.split("/") if s]
            ancestors = [""] + ["/".join(f_segs[:k]) for k in range(1, len(f_segs))]
            for anc in ancestors:
                parent_entry = folder_map.get(anc)
                if parent_entry is None:
                    continue
                _, parent_info = parent_entry
                row_lookup[rnum].add(
                    Finding(
                        code=IssueCode.SP_NESTED_FOLDER_CONFLICT,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=(
                            f"Nested folder overlap on '{norm_url}': "
                            f"'{parent_info.folder_path or '(root)'}' and "
                            f"'{child.folder_path or '(root)'}'."
                        ),
                        remediation="Avoid mapping both a root/parent folder and its nested subfolder.",
                    )
                )
                break

    # 2) Cross-URL parent/child path overlaps on the same host (e.g., site vs subsite/library).
    for row_num, child in items:
        child_path = child.path.rstrip("/")
        if not child_path:
            continue
        child_segs = [s for s in child_path.split("/") if s]
        # Walk strict ancestor paths: "", "/seg0", "/seg0/seg1", ...
        ancestor_paths = [""] + ["/" + "/".join(child_segs[:k]) for k in range(1, len(child_segs))]
        for anc_path in ancestor_paths:
            parent_entry = by_host_path.get((child.host, anc_path))
            if parent_entry is None:
                continue
            _, parent = parent_entry
            rr = row_lookup[row_num]
            parent_segs = [s for s in parent.path.split("/") if s]
            if parent.is_onedrive or child.is_onedrive:
                rr.add(
                    Finding(
                        code=IssueCode.SP_OVERLAPPING_URL_DUPLICATE,
                        severity=Severity.WARNING,
                        side=Side.CSV,
                        message=(
                            f"Overlapping OneDrive paths detected: '{parent.normalized}' "
                            f"and '{child.normalized}'."
                        ),
                        remediation="Avoid migrating both a parent folder/site and its child path.",
                    )
                )
            elif len(child_segs) == len(parent_segs) + 1:
                rr.add(
                    Finding(
                        code=IssueCode.SP_SITE_SUBSITE_CONFLICT,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=(
                            f"Site/subsite or library overlap detected between "
                            f"'{parent.normalized}' and '{child.normalized}' (BOTH_SITE_AND_SUBSITE)."
                        ),
                        remediation="Avoid mapping both a root site and its child subsite/library simultaneously.",
                    )
                )
            else:
                code = (
                    IssueCode.SP_NESTED_FOLDER_CONFLICT
                    if child.folder_path or parent.folder_path
                    else IssueCode.SP_SITE_LIBRARY_CONFLICT
                )
                rr.add(
                    Finding(
                        code=code,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=(
                            f"Overlapping SharePoint path detected between "
                            f"'{parent.normalized}' and '{child.normalized}'."
                        ),
                        remediation="Do not include both a site/library and its nested child path.",
                    )
                )
            break

"""Orchestrates offline CSV/URL conflict checks + high-throughput async SP/OD validation."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from contextlib import ExitStack, suppress
from pathlib import Path
from typing import Any

from validator.auth.google_dwd import (
    ADMIN_SCOPES,
    GoogleTokenProvider,
    acquire_google_token,
)
from validator.auth.msft_graph import MsftTokenProvider, make_cached_msft_headers_getter
from validator.clients.http import HttpClient, HttpResponse
from validator.core.checkpoint import CheckpointWriter, compute_file_sha256, load_checkpoint
from validator.core.config import AppConfig
from validator.core.csv_engine import (
    NormalizedSpUrl,
    check_sp_url_conflicts,
    detect_sp_library_or_view_url,
    extract_google_drive_id,
    is_valid_email,
    is_valid_shared_drive_id,
    normalize_sp_url,
    parse_and_validate_csv,
)
from validator.core.models import (
    Finding,
    IssueCode,
    RowResult,
    Severity,
    Side,
    ValidationProgress,
    ValidationReport,
    Workload,
)
from validator.core.rate_limiter import run_bounded
from validator.workloads.prefetch import (
    GoogleUserDirectory,
    MsftUserDirectory,
    compute_prefetch_page_budget,
    prefetch_google_directory,
    prefetch_google_licenses,
    prefetch_msft_users,
)
from validator.workloads.sharepoint_onedrive.google_drive import (
    GoogleDriveValidator,
    evaluate_storage_quota,
)
from validator.workloads.sharepoint_onedrive.msft_sp_od import MsftSpOdValidator

BATCH_WAVE_SIZE = 200
_LOG = logging.getLogger(__name__)


def _normalize_header_name(header: str) -> str:
    """Strips trailing '(Optional)' annotations and collapses whitespace for flexible header matching."""
    cleaned = header.strip()
    if cleaned.lower().endswith("(optional)"):
        cleaned = cleaned[:-10].strip()
    return cleaned.lower()


def _pick(row: dict[str, str], *keys: str) -> str:
    for key in keys:
        if row.get(key):
            return row[key]
    wanted = {k.lower() for k in keys}
    for col, val in row.items():
        if val and _normalize_header_name(col) in wanted:
            return val
    return ""


def _resolve_drive_targets(row: dict[str, str]) -> tuple[str, str, list[str]]:
    """Resolves (shared_drive_id, folder_id, parse_errors), accepting raw IDs or Drive URLs."""
    errors: list[str] = []
    raw_sd = _pick(row, "Target GSharedDrive")
    raw_folder = _pick(
        row,
        "Target Drive FolderID",
        "Target GDrive Folder ID",
        "Target GFolder",
        "Target Drive URL",
        "Target GDrive URL",
    )

    shared_drive_id = ""
    if raw_sd:
        extracted_sd, err = extract_google_drive_id(raw_sd)
        if extracted_sd is None:
            errors.append(err)
        else:
            shared_drive_id = extracted_sd

    folder_id = ""
    if raw_folder:
        extracted_folder, err = extract_google_drive_id(raw_folder)
        if extracted_folder is None:
            errors.append(err)
        else:
            folder_id = extracted_folder

    if not shared_drive_id and folder_id and is_valid_shared_drive_id(folder_id):
        return folder_id, "", errors
    return shared_drive_id, folder_id, errors


def _has_path_traversal(path_text: str) -> bool:
    segs = [s.strip() for s in path_text.replace("\\", "/").split("/") if s.strip()]
    return any(s == ".." for s in segs)


def validate_sp_od_csv_offline(
    csv_path: str | Path,
) -> tuple[ValidationReport, dict[int, NormalizedSpUrl]]:
    """Runs offline CSV, email, Shared Drive ID, and SP/OD URL conflict checks."""
    parsed = parse_and_validate_csv(csv_path, Workload.SP_OD)
    report = ValidationReport(workload=Workload.SP_OD, csv_path=str(csv_path))
    report.global_findings.extend(parsed.findings)

    normalized_by_row: dict[int, NormalizedSpUrl] = {}
    seen_onedrive_accounts: dict[str, int] = {}

    for row_num, row in parsed.rows:
        src = _pick(
            row,
            "Source SharePoint URL",
            "Source OneDrive Account",
            "Source SPSite",
            "Source SPSubsite",
        )
        target_user = _pick(row, "Target GUser", "Destination Email", "Target Identity")
        shared_drive_id, folder_id, drive_parse_errors = _resolve_drive_targets(row)
        source_folder_path = _pick(row, "Source Folder Path")
        target_custom_path = _pick(row, "Target Custom Folder Path")
        target_summary = shared_drive_id or folder_id or target_user
        rr = RowResult(row_number=row_num, source=src, target=target_summary, raw_row=row)

        if not src or not target_user:
            rr.add(
                Finding(
                    code=IssueCode.CSV_EMPTY_REQUIRED_CELL,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message="Source SharePoint/OneDrive value and Target GUser are required.",
                )
            )
            report.rows.append(rr)
            continue

        if not is_valid_email(target_user):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_EMAIL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Invalid Target GUser email syntax: '{target_user}'.",
                )
            )

        for err_msg in drive_parse_errors:
            rr.add(
                Finding(
                    code=IssueCode.INVALID_DESTINATION_ID,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=err_msg,
                    remediation=(
                        "Provide a valid Google Drive folder ID, 0A... Shared Drive ID, or "
                        "folder URL (https://drive.google.com/drive/folders/<ID>)."
                    ),
                )
            )

        if shared_drive_id and not is_valid_shared_drive_id(shared_drive_id):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_DESTINATION_ID,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=(
                        f"Invalid Target GSharedDrive '{shared_drive_id}'. "
                        "Expected a Shared Drive ID starting with '0A', not a display name."
                    ),
                    remediation="Use the Shared Drive ID from the Drive URL (starts with 0A).",
                )
            )
        if source_folder_path and _has_path_traversal(source_folder_path):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_URL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Invalid Source Folder Path '{source_folder_path}': cannot contain '..'.",
                    remediation="Use a clean folder path relative to the source drive (e.g., Folder1/Sub).",
                )
            )
        if target_custom_path and _has_path_traversal(target_custom_path):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_URL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=(
                        f"Invalid Target Custom Folder Path '{target_custom_path}': "
                        "cannot contain '..'."
                    ),
                    remediation="Use a clean destination path (e.g., Projects/2026).",
                )
            )

        # Source may be a OneDrive email account OR a SharePoint/OneDrive URL.
        if "://" in src:
            norm = normalize_sp_url(src, folder_override=source_folder_path)
            if norm is None:
                rr.add(
                    Finding(
                        code=IssueCode.INVALID_URL_FORMAT,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=f"Invalid SharePoint/OneDrive URL: '{src}'.",
                    )
                )
            else:
                normalized_by_row[row_num] = norm
                lib_hint = detect_sp_library_or_view_url(norm)
                if lib_hint is not None:
                    suggested_site_url, detected_tail = lib_hint
                    rr.add(
                        Finding(
                            code=IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN,
                            severity=Severity.WARNING,
                            side=Side.CSV,
                            service="onedrive" if norm.is_onedrive else "sharepoint",
                            message=(
                                f"URL '{norm.normalized}' appears to include a SharePoint/OneDrive "
                                f"library, list, or view path ('{detected_tail}') instead of the "
                                f"site root ('{suggested_site_url}')."
                            ),
                            remediation=(
                                f"Verify the URL: use '{suggested_site_url}' in Source SharePoint URL "
                                "and place any specific library/folder in Source SPLibrary / Source Folder Path."
                            ),
                        )
                    )
        elif is_valid_email(src):
            key = src.lower()
            if key in seen_onedrive_accounts:
                rr.add(
                    Finding(
                        code=IssueCode.DUPLICATE_SOURCE_KEY,
                        severity=Severity.ERROR,
                        side=Side.CSV,
                        message=(
                            f"Duplicate OneDrive source account '{src}' "
                            f"(already seen on row {seen_onedrive_accounts[key]})."
                        ),
                    )
                )
            else:
                seen_onedrive_accounts[key] = row_num
        else:
            rr.add(
                Finding(
                    code=IssueCode.INVALID_URL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Source '{src}' must be a valid https:// SharePoint URL or OneDrive email.",
                )
            )

        report.rows.append(rr)

    if normalized_by_row:
        check_sp_url_conflicts(report.rows, normalized_by_row)

    report.finish()
    return report, normalized_by_row


def _resolve_deep_mode(
    config: AppConfig, deep_probe: bool | None, deep_probe_mode: str | None
) -> str:
    if deep_probe_mode in {"off", "per_ou", "per_user"}:
        return deep_probe_mode
    if deep_probe is not None:
        return "per_user" if deep_probe else "off"
    if config.google.deep_probe_mode in {"off", "per_ou", "per_user"}:
        return config.google.deep_probe_mode
    return "per_user" if config.google.deep_probe else "off"


async def run_sp_od_validation(
    csv_path: str | Path,
    config: AppConfig,
    http: HttpClient,
    msft_auth: MsftTokenProvider,
    google_auth: GoogleTokenProvider,
    *,
    deep_probe: bool | None = None,
    deep_probe_mode: str | None = None,
    on_progress: Callable[[ValidationProgress], None] | None = None,
    cancel_event: asyncio.Event | None = None,
    only_row_numbers: set[int] | None = None,
    checkpoint_path: str | Path | None = None,
) -> ValidationReport:
    """Runs offline SP/OD checks followed by high-throughput MSFT Graph & Google Drive checks."""
    report, normalized_by_row = validate_sp_od_csv_offline(csv_path)
    has_sp = any(not n.is_onedrive for n in normalized_by_row.values())
    has_od = any(n.is_onedrive for n in normalized_by_row.values()) or any(
        r.row_number not in normalized_by_row for r in report.rows
    )
    checked: list[str] = []
    if has_sp:
        checked.append("sharepoint")
    if has_od:
        checked.append("onedrive")
    checked.append("drive")
    report.checked_services = checked
    if any(f.severity == Severity.ERROR for f in report.global_findings):
        report.finish()
        return report

    if only_row_numbers is not None:
        report.rows = [r for r in report.rows if r.row_number in only_row_numbers]

    csv_sha256 = ""
    resumed_rows: dict[int, RowResult] = {}
    if checkpoint_path is not None:
        csv_sha256 = compute_file_sha256(csv_path)
        resumed_rows = load_checkpoint(
            checkpoint_path,
            expected_workload=Workload.SP_OD.value,
            expected_csv_sha256=csv_sha256,
        )

    valid_rows: list[RowResult] = []
    total_rows = len(report.rows)
    completed = 0
    passed = 0
    warned = 0
    failed = 0

    for rr in report.rows:
        if rr.status == "FAIL":
            completed += 1
            failed += 1
            continue
        saved = resumed_rows.get(rr.row_number)
        if (
            saved is not None
            and saved.source.lower() == rr.source.lower()
            and saved.target.lower() == rr.target.lower()
        ):
            for f in saved.findings:
                rr.add(f)
            completed += 1
            if rr.status == "FAIL":
                failed += 1
            elif rr.status == "WARN":
                warned += 1
            else:
                passed += 1
            continue
        rr.checked = False
        valid_rows.append(rr)

    if on_progress is not None:
        on_progress(
            ValidationProgress(
                total=total_rows,
                completed=completed,
                passed=passed,
                warned=warned,
                failed=failed,
            )
        )

    if not valid_rows:
        report.finish()
        return report

    _get_msft_headers = make_cached_msft_headers_getter(msft_auth)

    async def _get_google_admin_headers() -> dict[str, str]:
        tok = await acquire_google_token(
            google_auth, config.google.super_admin_email, ADMIN_SCOPES, http=http
        )
        return {"Authorization": f"Bearer {tok}"}

    msft_headers, admin_headers = await asyncio.gather(
        _get_msft_headers(), _get_google_admin_headers()
    )
    msft_token = msft_headers["Authorization"].split(" ", 1)[1]
    admin_token = admin_headers["Authorization"].split(" ", 1)[1]

    # Smart selective prefetch: only prefetch MSFT users if many email-based OneDrive rows exist,
    # and only prefetch Google directory if many UNIQUE target users exist.
    od_email_rows = [r for r in valid_rows if r.row_number not in normalized_by_row]
    unique_google_targets = {
        _pick(r.raw_row, "Target GUser", "Destination Email", "Target Identity").lower()
        for r in valid_rows
    }
    should_prefetch_msft = (
        config.msft.bulk_prefetch_threshold > 0
        and len(od_email_rows) >= config.msft.bulk_prefetch_threshold
    )
    should_prefetch_google = (
        config.google.bulk_prefetch_threshold > 0
        and len(unique_google_targets) >= config.google.bulk_prefetch_threshold
    )

    msft_dir: MsftUserDirectory | None = None
    google_dir: GoogleUserDirectory | None = None
    resolved_deep_mode = _resolve_deep_mode(config, deep_probe, deep_probe_mode)
    enable_storage_quota = (
        resolved_deep_mode == "per_user" and config.sp_od.check_target_storage_quota
    )
    run_t0 = time.monotonic()
    _LOG.info(
        "SP/OD live run started: total=%d pending=%d resumed=%d unique_g_targets=%d deep_mode=%s",
        total_rows,
        len(valid_rows),
        len(resumed_rows),
        len(unique_google_targets),
        resolved_deep_mode,
    )
    if should_prefetch_msft or should_prefetch_google:
        pf_t0 = time.monotonic()
        msft_budget = compute_prefetch_page_budget(len(od_email_rows))
        google_budget = compute_prefetch_page_budget(len(unique_google_targets))
        msft_loaded = 0
        google_loaded = 0

        def _emit_prefetch_status() -> None:
            if on_progress is None:
                return
            parts: list[str] = []
            if should_prefetch_msft:
                parts.append(f"MSFT {msft_loaded:,} users")
            if should_prefetch_google:
                parts.append(f"Google {google_loaded:,} users")
            on_progress(
                ValidationProgress(
                    total=total_rows,
                    completed=completed,
                    passed=passed,
                    warned=warned,
                    failed=failed,
                    status_message=f"Loading tenant directory ({', '.join(parts)})...",
                )
            )

        def _on_msft_page(_page: int, count: int) -> None:
            nonlocal msft_loaded
            msft_loaded = count
            _emit_prefetch_status()

        def _on_google_page(_page: int, count: int) -> None:
            nonlocal google_loaded
            google_loaded = count
            _emit_prefetch_status()

        _emit_prefetch_status()
        msft_dir, google_dir = await asyncio.gather(
            prefetch_msft_users(
                http,
                config.msft,
                _get_msft_headers,
                cancel_event=cancel_event,
                max_pages=msft_budget,
                on_page=_on_msft_page,
            )
            if should_prefetch_msft
            else asyncio.sleep(0, result=None),
            prefetch_google_directory(
                http,
                config.google,
                _get_google_admin_headers,
                cancel_event=cancel_event,
                max_pages=google_budget,
                on_page=_on_google_page,
            )
            if should_prefetch_google
            else asyncio.sleep(0, result=None),
        )
        # On massive Google tenants where users.list exceeds the wave page budget, still bulk-fetch
        # Archived User (101034) licenses so the run avoids exhausting Licensing API's low QPM quota.
        if (
            should_prefetch_google
            and google_dir is None
            and not (cancel_event is not None and cancel_event.is_set())
        ):
            if on_progress is not None:
                on_progress(
                    ValidationProgress(
                        total=total_rows,
                        completed=completed,
                        passed=passed,
                        warned=warned,
                        failed=failed,
                        status_message="Loading Google Archived User licenses...",
                    )
                )
            google_dir = await prefetch_google_licenses(
                http,
                config.google,
                _get_google_admin_headers,
                cancel_event=cancel_event,
                max_pages=max(50, google_budget),
            )
        _LOG.info(
            "SP/OD prefetch finished in %.2fs (msft_budget=%d google_budget=%d): msft=%s google=%s",
            time.monotonic() - pf_t0,
            msft_budget,
            google_budget,
            f"{msft_dir.user_count} users" if msft_dir is not None else "fallback/skipped",
            (
                f"{google_dir.user_count} users (au_prefetched={google_dir.au_prefetched})"
                if google_dir is not None and google_dir.users_prefetched
                else (
                    f"licenses-only (au_prefetched={google_dir.au_prefetched})"
                    if google_dir is not None
                    else "fallback/skipped"
                )
            ),
        )
    msft_validator = MsftSpOdValidator(
        http,
        config.msft,
        config.sp_od,
        msft_token,
        directory=msft_dir,
        get_headers=_get_msft_headers,
    )
    google_validator = GoogleDriveValidator(
        http,
        config.google,
        config.sp_od,
        google_auth,
        admin_token,
        deep_probe_mode=resolved_deep_mode,
        directory=google_dir,
        get_admin_headers=_get_google_admin_headers,
    )

    url_rows_count = sum(1 for r in valid_rows if r.row_number in normalized_by_row)
    use_batch = (
        config.msft.use_graph_batch
        and url_rows_count >= config.msft.graph_batch_threshold
    )
    concurrency = min(config.msft.concurrency, config.google.concurrency)
    msft_sem = asyncio.Semaphore(max(1, config.msft.concurrency))

    with ExitStack() as stack:
        ckpt_writer: CheckpointWriter | None = (
            stack.enter_context(
                CheckpointWriter(
                    checkpoint_path,
                    workload=Workload.SP_OD.value,
                    csv_path=str(csv_path),
                    csv_sha256=csv_sha256,
                )
            )
            if checkpoint_path is not None
            else None
        )

        async def _process_wave(
            wave_rows: list[RowResult],
            site_resps: dict[str, HttpResponse] | None,
            drive_resps: dict[str, HttpResponse] | None,
        ) -> None:
            async def _check_row(rr: RowResult) -> None:
                nonlocal completed, passed, warned, failed
                if cancel_event is not None and cancel_event.is_set():
                    return

                src_meta: dict[str, int] = {}
                dst_meta: dict[str, Any] = {}
                target_user = _pick(
                    rr.raw_row, "Target GUser", "Destination Email", "Target Identity"
                )
                shared_drive_id, folder_id, _ = _resolve_drive_targets(rr.raw_row)

                async def _src_task() -> list[Finding]:
                    async with msft_sem:
                        if rr.row_number in normalized_by_row:
                            norm = normalized_by_row[rr.row_number]
                            expect_root = bool(_pick(rr.raw_row, "Source SPSite")) and not _pick(
                                rr.raw_row, "Source SPSubsite"
                            )
                            prefetched_site = (
                                site_resps.get(norm.normalized) if site_resps is not None else None
                            )
                            prefetched_drive: HttpResponse | None = None
                            if (
                                prefetched_site is not None
                                and prefetched_site.ok
                                and drive_resps is not None
                            ):
                                try:
                                    sid = str(prefetched_site.json().get("id", ""))
                                    prefetched_drive = drive_resps.get(sid)
                                except ValueError:
                                    prefetched_drive = None
                            src_folder = _pick(rr.raw_row, "Source Folder Path")
                            want_drive_quota = bool(
                                enable_storage_quota
                                and not shared_drive_id
                                and not src_folder
                                and not norm.folder_path
                            )
                            return await msft_validator.validate_site(
                                norm,
                                expect_root_collection=expect_root,
                                expected_library=_pick(rr.raw_row, "Source SPLibrary"),
                                expected_list=_pick(rr.raw_row, "Source SPList"),
                                source_folder_path=src_folder,
                                prefetched_site_resp=prefetched_site,
                                prefetched_drive_resp=prefetched_drive,
                                check_default_drive_quota=want_drive_quota,
                                metrics=src_meta,
                            )
                        return await msft_validator.validate_onedrive_account(
                            rr.source, metrics=src_meta
                        )

                async def _dst_task() -> list[Finding]:
                    return await google_validator.validate_target(
                        target_user,
                        shared_drive_id=shared_drive_id,
                        folder_id=folder_id,
                        target_meta=dst_meta,
                    )

                try:
                    src_findings, dst_findings = await asyncio.gather(_src_task(), _dst_task())
                    # If live M365 validation confirmed a library URL on the parent site, replace
                    # the generic offline hint so the user gets one clear live-verified warning.
                    if any(
                        f.code == IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN for f in src_findings
                    ):
                        rr.findings = [
                            f
                            for f in rr.findings
                            if not (
                                f.code == IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN
                                and f.side == Side.CSV
                            )
                        ]
                    for f in src_findings:
                        rr.add(f)
                    for f in dst_findings:
                        rr.add(f)
                    if enable_storage_quota and dst_meta.get("quota") is not None:
                        for f in evaluate_storage_quota(
                            target_user,
                            dst_meta["quota"],
                            src_meta.get("source_used_bytes"),
                        ):
                            rr.add(f)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning(
                        "SP/OD row %d unexpected error: %s: %s",
                        rr.row_number,
                        type(exc).__name__,
                        exc,
                        exc_info=True,
                    )
                    rr.add(
                        Finding(
                            code=IssueCode.CONNECTION_ERROR,
                            severity=Severity.ERROR,
                            side=Side.CONNECTION,
                            message=(
                                f"Unexpected error validating row {rr.row_number}: "
                                f"{type(exc).__name__}: {exc}"
                            ),
                            remediation="Retry this row or inspect network/API responses.",
                        )
                    )

                rr.checked = True
                if ckpt_writer is not None:
                    ckpt_writer.record_row(rr)

                completed += 1
                status = rr.status
                if status == "FAIL":
                    failed += 1
                elif status == "WARN":
                    warned += 1
                else:
                    passed += 1
                if on_progress is not None:
                    on_progress(
                        ValidationProgress(
                            total=total_rows,
                            completed=completed,
                            passed=passed,
                            warned=warned,
                            failed=failed,
                            current_source=rr.source,
                            current_target=rr.target,
                        )
                    )

            await run_bounded(
                wave_rows, _check_row, concurrency=concurrency, cancel_event=cancel_event
            )

        if use_batch:
            waves = [
                valid_rows[start : start + BATCH_WAVE_SIZE]
                for start in range(0, len(valid_rows), BATCH_WAVE_SIZE)
            ]

            async def _prefetch_wave_batch(
                wave: list[RowResult],
            ) -> tuple[dict[str, HttpResponse], dict[str, HttpResponse]]:
                if cancel_event is not None and cancel_event.is_set():
                    return {}, {}
                # Deduplicate repeated site URLs within the wave (e.g. multiple folders on same site).
                unique_urls_by_norm: dict[str, NormalizedSpUrl] = {}
                for rr in wave:
                    if rr.row_number in normalized_by_row:
                        norm = normalized_by_row[rr.row_number]
                        unique_urls_by_norm.setdefault(norm.normalized, norm)
                wave_urls = list(unique_urls_by_norm.values())
                site_resps: dict[str, HttpResponse] = {}
                url_chunks = [wave_urls[i : i + 20] for i in range(0, len(wave_urls), 20)]

                async def _resolve_chunk(
                    chunk: list[NormalizedSpUrl],
                    _target: dict[str, HttpResponse] = site_resps,
                ) -> None:
                    try:
                        async with msft_sem:
                            res = await msft_validator.batch_resolve_sites(
                                chunk, cancel_event=cancel_event
                            )
                        _target.update(res)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _LOG.debug(
                            "SP/OD site $batch chunk failed; falling back per row: %s", exc
                        )

                await run_bounded(
                    url_chunks,
                    _resolve_chunk,
                    concurrency=min(concurrency, 16),
                    cancel_event=cancel_event,
                )
                if cancel_event is not None and cancel_event.is_set():
                    return site_resps, {}

                # Phase 2: Batch-fetch unique default drives for OneDrive or Source Folder Path sites.
                drive_site_ids_raw: list[str] = []
                for rr in wave:
                    if rr.row_number not in normalized_by_row:
                        continue
                    if _pick(rr.raw_row, "Source SPLibrary"):
                        continue
                    norm = normalized_by_row[rr.row_number]
                    row_sd_id, _, _ = _resolve_drive_targets(rr.raw_row)
                    needs_default_drive = bool(
                        _pick(rr.raw_row, "Source Folder Path")
                        or norm.folder_path
                        or (norm.is_onedrive and config.sp_od.validate_onedrive_provisioning)
                        or (enable_storage_quota and not row_sd_id)
                    )
                    if not needs_default_drive:
                        continue
                    s_resp = site_resps.get(norm.normalized)
                    if s_resp is not None and s_resp.ok:
                        try:
                            sid = str(s_resp.json().get("id", ""))
                            if sid:
                                drive_site_ids_raw.append(sid)
                        except ValueError:
                            pass
                drive_site_ids = list(dict.fromkeys(drive_site_ids_raw))

                drive_resps: dict[str, HttpResponse] = {}
                if drive_site_ids:
                    sid_chunks = [
                        drive_site_ids[i : i + 20] for i in range(0, len(drive_site_ids), 20)
                    ]

                    async def _drive_chunk(
                        chunk: list[str],
                        _target: dict[str, HttpResponse] = drive_resps,
                    ) -> None:
                        try:
                            async with msft_sem:
                                res = await msft_validator.batch_fetch_default_drives(
                                    chunk, cancel_event=cancel_event
                                )
                            _target.update(res)
                        except asyncio.CancelledError:
                            raise
                        except Exception as exc:  # noqa: BLE001
                            _LOG.debug(
                                "SP/OD drive $batch chunk failed; falling back per row: %s", exc
                            )

                    await run_bounded(
                        sid_chunks,
                        _drive_chunk,
                        concurrency=min(concurrency, 16),
                        cancel_event=cancel_event,
                    )
                return site_resps, drive_resps

            # Pipeline wave N+1's Graph $batch in the background while wave N executes row checks.
            next_batch_task: (
                asyncio.Task[tuple[dict[str, HttpResponse], dict[str, HttpResponse]]] | None
            ) = asyncio.create_task(_prefetch_wave_batch(waves[0])) if waves else None
            try:
                for idx, wave in enumerate(waves):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    assert next_batch_task is not None
                    site_resps, drive_resps = await next_batch_task
                    next_batch_task = None
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if idx + 1 < len(waves):
                        next_batch_task = asyncio.create_task(
                            _prefetch_wave_batch(waves[idx + 1])
                        )
                    await _process_wave(wave, site_resps, drive_resps)
            finally:
                if next_batch_task is not None:
                    if not next_batch_task.done():
                        next_batch_task.cancel()
                    with suppress(asyncio.CancelledError, Exception):
                        await next_batch_task
        else:
            await _process_wave(valid_rows, None, None)

    if cancel_event is not None and cancel_event.is_set():
        report.cancelled = True
        if on_progress is not None:
            on_progress(
                ValidationProgress(
                    total=total_rows,
                    completed=completed,
                    passed=passed,
                    warned=warned,
                    failed=failed,
                    cancelled=True,
                )
            )
    report.finish()
    _LOG.info(
        "SP/OD live run finished in %.2fs: total=%d pass=%d warn=%d fail=%d cancelled=%s",
        time.monotonic() - run_t0,
        total_rows,
        passed,
        warned,
        failed,
        report.cancelled,
    )
    return report

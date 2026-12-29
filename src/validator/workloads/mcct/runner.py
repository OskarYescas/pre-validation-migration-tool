"""Orchestrates offline CSV checks + high-throughput async MCCT source/target checks."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from contextlib import ExitStack, suppress
from pathlib import Path

from validator.auth.google_dwd import (
    ADMIN_SCOPES,
    GoogleTokenProvider,
    acquire_google_token,
)
from validator.auth.msft_graph import MsftTokenProvider, make_cached_msft_headers_getter
from validator.clients.http import HttpClient, HttpResponse
from validator.core.checkpoint import CheckpointWriter, compute_file_sha256, load_checkpoint
from validator.core.config import AppConfig
from validator.core.csv_engine import is_valid_email, parse_and_validate_csv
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
from validator.workloads.mcct.google_mcct import GoogleMcctValidator
from validator.workloads.mcct.msft_exchange import SERVICE_PROBES, MsftExchangeValidator
from validator.workloads.msft_common import GRAPH_BATCH_LIMIT
from validator.workloads.prefetch import (
    GoogleUserDirectory,
    MsftUserDirectory,
    compute_prefetch_page_budget,
    prefetch_google_directory,
    prefetch_google_licenses,
    prefetch_msft_users,
)

BATCH_WAVE_SIZE = 200
_LOG = logging.getLogger(__name__)


def _pick(row: dict[str, str], *keys: str) -> str:
    for key in keys:
        if row.get(key):
            return row[key]
    return ""


def validate_mcct_csv_offline(csv_path: str | Path) -> ValidationReport:
    """Runs offline CSV checks for MCCT without network or credentials."""
    parsed = parse_and_validate_csv(csv_path, Workload.MCCT)
    report = ValidationReport(workload=Workload.MCCT, csv_path=str(csv_path))
    report.global_findings.extend(parsed.findings)

    seen_sources: dict[str, int] = {}
    for row_num, row in parsed.rows:
        src = _pick(row, "Source Exchange Email", "Source User")
        dst = _pick(row, "Target GUser", "Destination Email", "Target Identity")
        rr = RowResult(row_number=row_num, source=src, target=dst, raw_row=row)

        if not src or not dst:
            rr.add(
                Finding(
                    code=IssueCode.CSV_EMPTY_REQUIRED_CELL,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message="Both source Exchange email and target Google user are required.",
                )
            )
            report.rows.append(rr)
            continue

        if not is_valid_email(src):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_EMAIL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Invalid source Exchange email syntax: '{src}'.",
                )
            )
        if not is_valid_email(dst):
            rr.add(
                Finding(
                    code=IssueCode.INVALID_EMAIL_FORMAT,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Invalid target Google user email syntax: '{dst}'.",
                )
            )

        key = src.lower()
        if key in seen_sources:
            rr.add(
                Finding(
                    code=IssueCode.DUPLICATE_SOURCE_KEY,
                    severity=Severity.ERROR,
                    side=Side.CSV,
                    message=f"Duplicate source Exchange email (already seen on row {seen_sources[key]}).",
                )
            )
        else:
            seen_sources[key] = row_num

        report.rows.append(rr)

    report.finish()
    return report


def _resolve_deep_mode(config: AppConfig, deep_probe: bool | None, deep_probe_mode: str | None) -> str:
    if deep_probe_mode in {"off", "per_ou", "per_user"}:
        return deep_probe_mode
    if deep_probe is not None:
        return "per_user" if deep_probe else "off"
    if config.google.deep_probe_mode in {"off", "per_ou", "per_user"}:
        return config.google.deep_probe_mode
    return "per_user" if config.google.deep_probe else "off"


async def run_mcct_validation(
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
    """Runs offline CSV validation followed by high-throughput MSFT Exchange & Google MCCT probes."""
    report = validate_mcct_csv_offline(csv_path)
    report.checked_services = list(config.mcct.enabled_services)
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
            expected_workload=Workload.MCCT.value,
            expected_csv_sha256=csv_sha256,
        )

    valid_rows: list[RowResult] = []
    offline_failed = 0
    total_rows = len(report.rows)
    completed = 0
    passed = 0
    warned = 0
    failed = 0

    for rr in report.rows:
        if rr.status == "FAIL":
            offline_failed += 1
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

    # Dynamic auto-refreshing header getters so long 50K-100K+ runs never expire mid-flight
    # while caching MSFT JWT expiry in memory (avoids thread-pool hops on every Graph request).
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

    # Bulk directory + license prefetch for large runs (replaces tens of thousands of user GETs).
    msft_dir: MsftUserDirectory | None = None
    google_dir: GoogleUserDirectory | None = None
    should_prefetch_msft = (
        config.msft.bulk_prefetch_threshold > 0
        and len(valid_rows) >= config.msft.bulk_prefetch_threshold
    )
    should_prefetch_google = (
        config.google.bulk_prefetch_threshold > 0
        and len(valid_rows) >= config.google.bulk_prefetch_threshold
    )
    resolved_deep_mode = _resolve_deep_mode(config, deep_probe, deep_probe_mode)
    run_t0 = time.monotonic()
    _LOG.info(
        "MCCT live run started: total=%d pending=%d resumed=%d services=%s deep_mode=%s",
        total_rows,
        len(valid_rows),
        len(resumed_rows),
        ",".join(config.mcct.enabled_services),
        resolved_deep_mode,
    )
    if should_prefetch_msft or should_prefetch_google:
        pf_t0 = time.monotonic()
        msft_budget = compute_prefetch_page_budget(len(valid_rows))
        google_budget = compute_prefetch_page_budget(len(valid_rows))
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
        prefetch_tasks = [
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
        ]
        msft_dir, google_dir = await asyncio.gather(*prefetch_tasks)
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
            "MCCT prefetch finished in %.2fs (budget=%d pages): msft=%s google=%s",
            time.monotonic() - pf_t0,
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
    msft_validator = MsftExchangeValidator(
        http,
        config.msft,
        config.mcct,
        msft_token,
        directory=msft_dir,
        get_headers=_get_msft_headers,
    )
    google_validator = GoogleMcctValidator(
        http,
        config.google,
        config.mcct,
        google_auth,
        admin_token,
        deep_probe_mode=resolved_deep_mode,
        directory=google_dir,
        get_admin_headers=_get_google_admin_headers,
    )

    use_batch = (
        config.msft.use_graph_batch
        and msft_dir is not None
        and len(valid_rows) >= config.msft.graph_batch_threshold
    )
    concurrency = min(config.msft.concurrency, config.google.concurrency)
    msft_sem = asyncio.Semaphore(max(1, config.msft.concurrency))

    with ExitStack() as stack:
        ckpt_writer: CheckpointWriter | None = (
            stack.enter_context(
                CheckpointWriter(
                    checkpoint_path,
                    workload=Workload.MCCT.value,
                    csv_path=str(csv_path),
                    csv_sha256=csv_sha256,
                )
            )
            if checkpoint_path is not None
            else None
        )

        async def _process_wave(
            wave_rows: list[RowResult],
            prefetched_probes: dict[tuple[str, str], HttpResponse] | None,
        ) -> None:
            async def _check_row(rr: RowResult) -> None:
                nonlocal completed, passed, warned, failed
                if cancel_event is not None and cancel_event.is_set():
                    return
                folder_path = _pick(rr.raw_row, "Source MailFolder")
                async def _src_task() -> list[Finding]:
                    async with msft_sem:
                        return await msft_validator.validate_user(
                            rr.source,
                            folder_path=folder_path,
                            prefetched_probes=prefetched_probes,
                        )

                try:
                    src_findings, dst_findings = await asyncio.gather(
                        _src_task(),
                        google_validator.validate_user(rr.target),
                    )
                    for f in src_findings:
                        rr.add(f)
                    for f in dst_findings:
                        rr.add(f)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    _LOG.warning(
                        "MCCT row %d unexpected error: %s: %s",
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

        if use_batch and msft_dir is not None:
            # Dynamically pack users per $batch POST to fill Graph's 20-request limit
            # (e.g., 1 enabled service -> 20 users/POST; 2 -> 10; 3 -> 6; 4 -> 5).
            probes_per_user = max(
                1, sum(1 for s in config.mcct.enabled_services if s in SERVICE_PROBES)
            )
            users_per_batch = max(1, GRAPH_BATCH_LIMIT // probes_per_user)
            waves = [
                valid_rows[start : start + BATCH_WAVE_SIZE]
                for start in range(0, len(valid_rows), BATCH_WAVE_SIZE)
            ]

            async def _prefetch_wave_batch(
                wave: list[RowResult],
            ) -> dict[tuple[str, str], HttpResponse]:
                if cancel_event is not None and cancel_event.is_set():
                    return {}
                wave_user_ids_raw: list[str] = []
                for rr in wave:
                    u = msft_dir.lookup(rr.source)
                    if u is not None:
                        wave_user_ids_raw.append(str(u.get("id") or rr.source.strip()))
                wave_user_ids = list(dict.fromkeys(wave_user_ids_raw))
                sub_chunks = [
                    wave_user_ids[i : i + users_per_batch]
                    for i in range(0, len(wave_user_ids), users_per_batch)
                ]
                wave_probes: dict[tuple[str, str], HttpResponse] = {}

                async def _run_batch_chunk(
                    uids: list[str],
                    _target: dict[tuple[str, str], HttpResponse] = wave_probes,
                ) -> None:
                    try:
                        async with msft_sem:
                            res = await msft_validator.batch_probe_services(
                                uids, cancel_event=cancel_event
                            )
                        _target.update(res)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _LOG.debug(
                            "MCCT $batch chunk failed; rows will fall back directly: %s", exc
                        )

                await run_bounded(
                    sub_chunks,
                    _run_batch_chunk,
                    concurrency=min(concurrency, 16),
                    cancel_event=cancel_event,
                )
                return wave_probes

            # Pipeline wave N+1's Graph $batch in the background while wave N executes row checks.
            next_batch_task: asyncio.Task[dict[tuple[str, str], HttpResponse]] | None = (
                asyncio.create_task(_prefetch_wave_batch(waves[0])) if waves else None
            )
            try:
                for idx, wave in enumerate(waves):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    assert next_batch_task is not None
                    wave_probes = await next_batch_task
                    next_batch_task = None
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if idx + 1 < len(waves):
                        next_batch_task = asyncio.create_task(
                            _prefetch_wave_batch(waves[idx + 1])
                        )
                    await _process_wave(wave, wave_probes)
            finally:
                if next_batch_task is not None:
                    if not next_batch_task.done():
                        next_batch_task.cancel()
                    with suppress(asyncio.CancelledError, Exception):
                        await next_batch_task
        else:
            await _process_wave(valid_rows, None)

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
        "MCCT live run finished in %.2fs: total=%d pass=%d warn=%d fail=%d cancelled=%s",
        time.monotonic() - run_t0,
        total_rows,
        passed,
        warned,
        failed,
        report.cancelled,
    )
    return report

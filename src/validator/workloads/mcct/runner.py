"""Orchestrates offline CSV checks + high-throughput async MCCT source/target checks."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

from validator.auth.google_dwd import (
    ADMIN_SCOPES,
    GoogleTokenProvider,
    acquire_google_token,
)
from validator.auth.msft_graph import MsftTokenProvider
from validator.clients.http import HttpClient, HttpResponse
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
from validator.workloads.mcct.msft_exchange import MsftExchangeValidator
from validator.workloads.prefetch import (
    GoogleUserDirectory,
    MsftUserDirectory,
    prefetch_google_directory,
    prefetch_msft_users,
)

BATCH_WAVE_SIZE = 200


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
) -> ValidationReport:
    """Runs offline CSV validation followed by high-throughput MSFT Exchange & Google MCCT probes."""
    report = validate_mcct_csv_offline(csv_path)
    report.checked_services = list(config.mcct.enabled_services)
    if any(f.severity == Severity.ERROR for f in report.global_findings):
        report.finish()
        return report

    if only_row_numbers is not None:
        report.rows = [r for r in report.rows if r.row_number in only_row_numbers]

    # Dynamic auto-refreshing header getters so long 50K-100K+ runs never expire mid-flight.
    async def _get_msft_headers() -> dict[str, str]:
        tok = await asyncio.to_thread(msft_auth.get_access_token)
        return {"Authorization": f"Bearer {tok}"}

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

    valid_rows = [r for r in report.rows if r.status != "FAIL"]
    offline_failed = len(report.rows) - len(valid_rows)
    total_rows = len(report.rows)
    completed = offline_failed
    passed = 0
    warned = 0
    failed = offline_failed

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
    if should_prefetch_msft or should_prefetch_google:
        prefetch_tasks = [
            prefetch_msft_users(http, config.msft, _get_msft_headers, cancel_event=cancel_event)
            if should_prefetch_msft
            else asyncio.sleep(0, result=None),
            prefetch_google_directory(
                http, config.google, _get_google_admin_headers, cancel_event=cancel_event
            )
            if should_prefetch_google
            else asyncio.sleep(0, result=None),
        ]
        msft_dir, google_dir = await asyncio.gather(*prefetch_tasks)

    resolved_deep_mode = _resolve_deep_mode(config, deep_probe, deep_probe_mode)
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

    async def _process_wave(
        wave_rows: list[RowResult],
        prefetched_probes: dict[tuple[str, str], HttpResponse] | None,
    ) -> None:
        async def _check_row(rr: RowResult) -> None:
            nonlocal completed, passed, warned, failed
            if cancel_event is not None and cancel_event.is_set():
                return
            folder_path = _pick(rr.raw_row, "Source MailFolder")
            src_findings, dst_findings = await asyncio.gather(
                msft_validator.validate_user(
                    rr.source, folder_path=folder_path, prefetched_probes=prefetched_probes
                ),
                google_validator.validate_user(rr.target),
            )
            for f in src_findings:
                rr.add(f)
            for f in dst_findings:
                rr.add(f)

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
        # Process in waves: batch up to 20 Graph probes per HTTP POST, then evaluate + run Google probes.
        for start in range(0, len(valid_rows), BATCH_WAVE_SIZE):
            if cancel_event is not None and cancel_event.is_set():
                break
            wave = valid_rows[start : start + BATCH_WAVE_SIZE]
            wave_user_ids: list[str] = []
            for rr in wave:
                u = msft_dir.lookup(rr.source)
                if u is not None:
                    wave_user_ids.append(str(u.get("id") or rr.source.strip()))
            # Chunk wave_user_ids across concurrent $batch workers (5 users × 4 services = 20 per POST).
            sub_chunks = [wave_user_ids[i : i + 5] for i in range(0, len(wave_user_ids), 5)]
            wave_probes: dict[tuple[str, str], HttpResponse] = {}

            async def _run_batch_chunk(
                uids: list[str],
                _target: dict[tuple[str, str], HttpResponse] = wave_probes,
            ) -> None:
                res = await msft_validator.batch_probe_services(uids, cancel_event=cancel_event)
                _target.update(res)

            await run_bounded(
                sub_chunks,
                _run_batch_chunk,
                concurrency=min(concurrency, 16),
                cancel_event=cancel_event,
            )
            if cancel_event is not None and cancel_event.is_set():
                break
            await _process_wave(wave, wave_probes)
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
    return report

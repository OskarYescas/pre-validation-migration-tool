"""CLI entrypoint for msft-gws-validator."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.auth.msft_graph import EntraIdTokenProvider
from validator.clients.http import AiohttpClient
from validator.core.config import load_config
from validator.core.csv_engine import parse_and_validate_csv, validate_identity_rows
from validator.core.diagnostics import configure_logging
from validator.core.models import ValidationReport, Workload
from validator.core.report import format_console_summary, write_reports
from validator.workloads.mcct.runner import run_mcct_validation, validate_mcct_csv_offline
from validator.workloads.preflight import run_preflight
from validator.workloads.sharepoint_onedrive.runner import (
    run_sp_od_validation,
    validate_sp_od_csv_offline,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msft-gws-validate",
        description=(
            "Pre-migration validator for Microsoft 365 (Exchange MCCT, SharePoint/OneDrive) "
            "to Google Workspace migrations."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    csv_cmd = sub.add_parser("csv", help="Run offline CSV syntax/schema/conflict validation.")
    csv_cmd.add_argument(
        "--workload",
        choices=[w.value for w in (Workload.IDENTITY, Workload.MCCT, Workload.SP_OD)],
        required=True,
    )
    csv_cmd.add_argument("--csv", required=True, help="Path to CSV file.")
    csv_cmd.add_argument("--out", default="reports", help="Output directory for CSV/JSON reports.")

    pre_cmd = sub.add_parser("preflight", help="Run live MSFT & Google connection/auth probes.")
    pre_cmd.add_argument("--config", required=True, help="Path to YAML config file.")
    pre_cmd.add_argument("--out", default="reports", help="Output directory for CSV/JSON reports.")

    mcct_cmd = sub.add_parser("mcct", help="Validate Exchange MCCT <-> Google MCCT mapping.")
    mcct_cmd.add_argument("--config", required=True, help="Path to YAML config file.")
    mcct_cmd.add_argument("--csv", required=True, help="Path to MCCT CSV file.")
    mcct_cmd.add_argument(
        "--deep",
        action="store_true",
        help="Run per-user DWD Gmail/Calendar/Contacts/Tasks probes.",
    )
    mcct_cmd.add_argument(
        "--deep-mode",
        choices=("off", "per_ou", "per_user"),
        default=None,
        help="Google DWD probe mode: off (Admin SDK only), per_ou (1 active user per OU — fastest at 10K+ scale), or per_user.",
    )
    mcct_cmd.add_argument(
        "--checkpoint",
        default=None,
        help="Optional JSONL checkpoint file for incremental save & resume on large runs.",
    )
    mcct_cmd.add_argument("--out", default="reports", help="Output directory for CSV/JSON reports.")

    sp_cmd = sub.add_parser(
        "sp-od", help="Validate SharePoint / OneDrive <-> Google Drive / Shared Drive mapping."
    )
    sp_cmd.add_argument("--config", required=True, help="Path to YAML config file.")
    sp_cmd.add_argument("--csv", required=True, help="Path to SharePoint/OneDrive CSV file.")
    sp_cmd.add_argument(
        "--deep",
        action="store_true",
        help="Run per-user DWD Drive probe to catch Drive disabled in OU.",
    )
    sp_cmd.add_argument(
        "--deep-mode",
        choices=("off", "per_ou", "per_user"),
        default=None,
        help="Google Drive DWD probe mode: off, per_ou (1 active user per OU), or per_user.",
    )
    sp_cmd.add_argument(
        "--checkpoint",
        default=None,
        help="Optional JSONL checkpoint file for incremental save & resume on large runs.",
    )
    sp_cmd.add_argument("--out", default="reports", help="Output directory for CSV/JSON reports.")

    return parser


def _emit(report: ValidationReport, out_dir: str) -> int:
    csv_path, json_path = write_reports(report, out_dir)
    print(format_console_summary(report))
    print(f"Reports written:\n  CSV:  {csv_path}\n  JSON: {json_path}")
    return 1 if report.has_errors else 0


async def _run_live(args: argparse.Namespace) -> ValidationReport:
    config = load_config(args.config)
    errors = config.msft.validate() + config.google.validate()
    if errors:
        raise ValueError("Invalid configuration:\n  - " + "\n  - ".join(errors))

    msft_auth = EntraIdTokenProvider(config.msft)
    google_auth = GoogleDwdTokenProvider(config.google)
    async with AiohttpClient(
        max_retries=max(config.msft.max_retries, config.google.max_retries)
    ) as http:
        if args.command == "preflight":
            return await run_preflight(config, http, msft_auth, google_auth)
        if args.command == "mcct":
            return await run_mcct_validation(
                args.csv,
                config,
                http,
                msft_auth,
                google_auth,
                deep_probe=True if args.deep else None,
                deep_probe_mode=args.deep_mode,
                checkpoint_path=args.checkpoint,
            )
        if args.command == "sp-od":
            return await run_sp_od_validation(
                args.csv,
                config,
                http,
                msft_auth,
                google_auth,
                deep_probe=True if args.deep else None,
                deep_probe_mode=args.deep_mode,
                checkpoint_path=args.checkpoint,
            )
        raise ValueError(f"Unsupported live command: {args.command}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "csv":
        workload = Workload(args.workload)
        if workload == Workload.IDENTITY:
            parsed = parse_and_validate_csv(args.csv, Workload.IDENTITY)
            report = ValidationReport(workload=Workload.IDENTITY, csv_path=str(Path(args.csv)))
            report.global_findings.extend(parsed.findings)
            report.rows.extend(validate_identity_rows(parsed))
            report.finish()
        elif workload == Workload.MCCT:
            report = validate_mcct_csv_offline(args.csv)
        else:
            report, _ = validate_sp_od_csv_offline(args.csv)
        return _emit(report, args.out)

    try:
        configure_logging()
        report = asyncio.run(_run_live(args))
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return _emit(report, args.out)


if __name__ == "__main__":
    raise SystemExit(main())

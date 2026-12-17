"""Shared base CustomTkinter view for live/offline workload validation runs."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from validator.core.diagnostics import autosave_report_json
from validator.core.models import Severity, ValidationProgress, ValidationReport

_LOG = logging.getLogger(__name__)
from validator_ui import theme
from validator_ui.profiles import TenantProfile
from validator_ui.report_export import merge_revalidation_report
from validator_ui.setup_guides import CSV_TEMPLATES, export_csv_template
from validator_ui.worker import AsyncTaskHandle, WorkerEvent


class BaseWorkloadView(ctk.CTkFrame):
    """Reusable layout for CSV upload (with auto offline pre-check), template export, progress, Cancel, and Re-validate."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        *,
        title: str,
        subtitle: str,
        template_key: str,
        get_active_profile: Callable[[], TenantProfile | None],
        on_open_connections: Callable[[], None],
        on_open_report: Callable[[ValidationReport], None],
        on_report_ready: Callable[[ValidationReport], None] | None = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._title_text = title
        self._subtitle_text = subtitle
        self._template_key = template_key
        self._get_active_profile = get_active_profile
        self._on_open_connections = on_open_connections
        self._on_open_report = on_open_report
        self._on_report_ready = on_report_ready

        self._task = AsyncTaskHandle()
        self._last_report: ValidationReport | None = None
        self._merge_previous_report: ValidationReport | None = None
        self._csv_has_blocking_error: bool = False
        self._run_started_mono: float = 0.0
        self._last_milestone_logged: int = 0
        self._active_run_profile_name: str = ""
        self._last_status_logged: str = ""

        self._build_ui()
        self.refresh_active_profile_banner()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(5, weight=1)

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ctk.CTkLabel(
            header, text=self._title_text, font=theme.font_title(), text_color=theme.TEXT_PRIMARY
        ).pack(anchor="w")
        ctk.CTkLabel(
            header, text=self._subtitle_text, font=theme.font_body(), text_color=theme.TEXT_MUTED
        ).pack(anchor="w", pady=(2, 0))

        # Active profile banner
        self._profile_banner = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        self._profile_banner.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        self._profile_banner_lbl = ctk.CTkLabel(
            self._profile_banner, text="", font=theme.font_body(), anchor="w"
        )
        self._profile_banner_lbl.pack(side="left", fill="x", expand=True, padx=14, pady=10)
        ctk.CTkButton(
            self._profile_banner,
            text="Manage Connections",
            width=148,
            height=28,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._on_open_connections,
        ).pack(side="right", padx=12, pady=8)

        # Mapping CSV upload + single template export + auto offline check status
        csv_card = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        csv_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        csv_card.grid_columnconfigure(0, weight=1)

        csv_top = ctk.CTkFrame(csv_card, fg_color="transparent")
        csv_top.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            csv_top, text="Mapping CSV File", font=theme.font_subheading(), text_color=theme.TEXT_PRIMARY
        ).pack(side="left")

        ctk.CTkButton(
            csv_top,
            text="Export CSV Template",
            width=155,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._export_template,
        ).pack(side="right")

        spec = CSV_TEMPLATES[self._template_key]
        ctk.CTkLabel(
            csv_card,
            text=f"Columns: {', '.join(spec.headers)}",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 6))

        file_row = ctk.CTkFrame(csv_card, fg_color="transparent")
        file_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 6))
        file_row.grid_columnconfigure(0, weight=1)
        self._csv_entry = ctk.CTkEntry(
            file_row, placeholder_text="Select a source → destination mapping .csv file (checked automatically)..."
        )
        self._csv_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        self._csv_entry.bind("<Return>", lambda _e: self._check_current_csv_entry())
        self._browse_btn = ctk.CTkButton(
            file_row, text="Browse CSV", width=110, command=self._browse_csv
        )
        self._browse_btn.grid(row=0, column=1)

        self._csv_status_lbl = ctk.CTkLabel(
            csv_card,
            text="Offline CSV checks (encoding, headers, emails, duplicates, URLs) run automatically when a file is selected.",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        )
        self._csv_status_lbl.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 10))

        # Workload-specific options card (populated by subclasses)
        options_card = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        options_card.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        self.build_options_panel(options_card)

        # Run action buttons
        run_bar = ctk.CTkFrame(self, fg_color="transparent")
        run_bar.grid(row=4, column=0, sticky="ew", pady=(0, 10))

        self._run_live_btn = ctk.CTkButton(
            run_bar,
            text="Run Live Validation",
            width=165,
            height=36,
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
            font=theme.font_subheading(),
            command=lambda: self._start_live_run(revalidate_only=False),
        )
        self._run_live_btn.pack(side="left", padx=(0, 8))

        self._cancel_btn = ctk.CTkButton(
            run_bar,
            text="Cancel",
            width=96,
            height=36,
            fg_color=theme.DANGER_BG,
            text_color=theme.DANGER,
            hover_color=theme.DANGER_BG,
            state="disabled",
            command=self._cancel_run,
        )
        self._cancel_btn.pack(side="left", padx=(0, 8))

        self._revalidate_btn = ctk.CTkButton(
            run_bar,
            text="Re-validate Failed/Warned",
            width=185,
            height=36,
            fg_color=theme.WARNING_BG,
            text_color=theme.WARNING,
            hover_color=theme.WARNING_BG,
            state="disabled",
            command=lambda: self._start_live_run(revalidate_only=True),
        )
        self._revalidate_btn.pack(side="left")

        self._open_report_btn = ctk.CTkButton(
            run_bar,
            text="View Full Report →",
            width=155,
            height=36,
            fg_color=theme.SUCCESS_BG,
            text_color=theme.SUCCESS,
            hover_color=theme.SUCCESS_BG,
            state="disabled",
            command=self._open_last_report,
        )
        self._open_report_btn.pack(side="right")

        # Progress + KPI + Live Log card
        prog_card = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        prog_card.grid(row=5, column=0, sticky="nsew")
        prog_card.grid_columnconfigure(0, weight=1)
        prog_card.grid_rowconfigure(3, weight=1)

        kpi_row = ctk.CTkFrame(prog_card, fg_color="transparent")
        kpi_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        for i in range(4):
            kpi_row.grid_columnconfigure(i, weight=1)

        self._kpi_total = self._make_kpi(kpi_row, 0, "Total Rows", "0", theme.TEXT_PRIMARY, theme.SURFACE_BG)
        self._kpi_pass = self._make_kpi(kpi_row, 1, "PASS", "0", theme.SUCCESS, theme.SUCCESS_BG)
        self._kpi_warn = self._make_kpi(kpi_row, 2, "WARN", "0", theme.WARNING, theme.WARNING_BG)
        self._kpi_fail = self._make_kpi(kpi_row, 3, "FAIL", "0", theme.DANGER, theme.DANGER_BG)

        self._progress_lbl = ctk.CTkLabel(
            prog_card, text="Ready.", font=theme.font_small(), text_color=theme.TEXT_MUTED, anchor="w"
        )
        self._progress_lbl.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 4))

        self._progress_bar = ctk.CTkProgressBar(prog_card, progress_color=theme.PRIMARY)
        self._progress_bar.set(0.0)
        self._progress_bar.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 10))

        self._log_box = ctk.CTkTextbox(prog_card, height=120, font=theme.font_mono(), wrap="word")
        self._log_box.configure(state="disabled")
        self._log_box.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 14))

    def _make_kpi(
        self,
        parent: ctk.CTkFrame,
        col: int,
        label: str,
        initial: str,
        fg: tuple[str, str],
        bg: tuple[str, str],
    ) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color=bg, corner_radius=8)
        box.grid(row=0, column=col, sticky="ew", padx=4)
        ctk.CTkLabel(box, text=label, font=theme.font_small(), text_color=theme.TEXT_MUTED).pack(
            pady=(6, 0)
        )
        val = ctk.CTkLabel(box, text=initial, font=theme.font_title(), text_color=fg)
        val.pack(pady=(0, 6))
        return val

    def build_options_panel(self, parent: ctk.CTkFrame) -> None:
        raise NotImplementedError

    def run_offline_check(self, csv_path: Path) -> ValidationReport:
        raise NotImplementedError

    async def run_live_check(
        self,
        csv_path: Path,
        profile: TenantProfile,
        *,
        on_progress: Callable[[ValidationProgress], None],
        cancel_event: asyncio.Event,
        only_row_numbers: set[int] | None,
    ) -> ValidationReport:
        raise NotImplementedError

    def refresh_active_profile_banner(self) -> None:
        prof = self._get_active_profile()
        if prof is None:
            self._profile_banner_lbl.configure(
                text="No active tenant profile selected — configure and verify one under Connections before live runs.",
                text_color=theme.WARNING,
            )
            return
        st_fg, _ = theme.status_colors(prof.verification_status)
        self._profile_banner_lbl.configure(
            text=(
                f"Active Tenant: {prof.name}  (Group: {prof.group})  •  "
                f"Status: {prof.verification_status.upper()}  •  "
                f"GWS Admin: {prof.google.super_admin_email}"
            ),
            text_color=st_fg if prof.verification_status == "failed" else theme.TEXT_PRIMARY,
        )

    def _browse_csv(self) -> None:
        if self._task.is_running:
            return
        path = filedialog.askopenfilename(
            title="Select Mapping CSV File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if path and not self._task.is_running:
            self._csv_entry.delete(0, "end")
            self._csv_entry.insert(0, path)
            self._run_auto_offline_check(Path(path))

    def _check_current_csv_entry(self) -> None:
        if self._task.is_running:
            return
        csv_text = self._csv_entry.get().strip()
        if csv_text:
            self._run_auto_offline_check(Path(csv_text))

    def _export_template(self) -> None:
        spec = CSV_TEMPLATES[self._template_key]
        dest = filedialog.asksaveasfilename(
            title="Export CSV Template",
            defaultextension=".csv",
            initialfile=spec.default_filename,
            filetypes=[("CSV files", "*.csv")],
        )
        if not dest:
            return
        export_csv_template(spec.key, dest)
        self._append_log(f"Exported template '{spec.label}' to {dest}")
        messagebox.showinfo("Template Exported", f"CSV template saved to:\n{dest}")

    def _append_log(self, text: str) -> None:
        self._log_box.configure(state="normal")
        self._log_box.insert("end", text + "\n")
        self._log_box.see("end")
        self._log_box.configure(state="disabled")

    def _clear_log(self) -> None:
        self._log_box.configure(state="normal")
        self._log_box.delete("1.0", "end")
        self._log_box.configure(state="disabled")

    def _update_kpis(self, total: int, passed: int, warned: int, failed: int) -> None:
        self._kpi_total.configure(text=f"{total:,}")
        self._kpi_pass.configure(text=f"{passed:,}")
        self._kpi_warn.configure(text=f"{warned:,}")
        self._kpi_fail.configure(text=f"{failed:,}")

    def _set_running_state(self, running: bool) -> None:
        if running:
            self._run_live_btn.configure(state="disabled", text="Running...")
            self._revalidate_btn.configure(state="disabled")
            self._open_report_btn.configure(state="disabled", text="View Full Report →")
            self._browse_btn.configure(state="disabled")
            self._csv_entry.configure(state="disabled")
        else:
            self._run_live_btn.configure(
                state="disabled" if self._csv_has_blocking_error else "normal",
                text="Run Live Validation",
            )
            self._open_report_btn.configure(
                state="normal" if self._last_report is not None else "disabled"
            )
            self._browse_btn.configure(state="normal")
            self._csv_entry.configure(state="normal")
        self._cancel_btn.configure(state="normal" if running else "disabled")

    def _run_auto_offline_check(self, csv_path: Path) -> ValidationReport:
        """Runs offline CSV checks automatically when a file is selected."""
        self._clear_log()
        self._append_log(f"Running automatic offline CSV pre-check on {csv_path}...")
        report = self.run_offline_check(csv_path)
        self._last_report = report

        summary = report.summary()
        has_blocking = any(f.severity == Severity.ERROR for f in report.global_findings)
        self._csv_has_blocking_error = has_blocking

        self._update_kpis(
            summary["total_rows"],
            summary["passed_rows"],
            summary["warned_rows"],
            summary["failed_rows"],
        )
        self._progress_bar.set(0.0)
        has_offline_issues = (
            has_blocking or summary["failed_rows"] > 0 or summary["warning_count"] > 0
        )
        if has_offline_issues:
            self._open_report_btn.configure(state="normal", text="View CSV Issues →")
        else:
            # Keep disabled after a clean offline syntax check so users don't export an
            # all-PASS offline report thinking it came from live tenant validation.
            self._open_report_btn.configure(state="disabled", text="View Full Report →")
        self._revalidate_btn.configure(state="disabled")

        if has_blocking:
            self._run_live_btn.configure(state="disabled")
            first_err = next(
                f.message for f in report.global_findings if f.severity == Severity.ERROR
            )
            self._csv_status_lbl.configure(
                text=f"✕ Blocking CSV error: {first_err}",
                text_color=theme.DANGER,
            )
            self._progress_lbl.configure(
                text="Fix the blocking CSV file/header error above before running live validation."
            )
        elif summary["failed_rows"] > 0:
            self._run_live_btn.configure(state="normal")
            self._csv_status_lbl.configure(
                text=(
                    f"⚠ Offline CSV pre-check: {summary['passed_rows']} valid row(s), "
                    f"{summary['failed_rows']} row error(s) — review in Reports or run live validation on valid rows."
                ),
                text_color=theme.WARNING,
            )
            self._progress_lbl.configure(
                text="Offline pre-check complete. Ready to run live validation on valid rows."
            )
        elif summary["warning_count"] > 0:
            self._run_live_btn.configure(state="normal")
            self._csv_status_lbl.configure(
                text=(
                    f"⚠ CSV loaded: {summary['total_rows']} row(s), 0 errors, "
                    f"{summary['warning_count']} warning(s)."
                ),
                text_color=theme.WARNING,
            )
            self._progress_lbl.configure(
                text="Offline pre-check complete. Click Run Live Validation to check tenants."
            )
        else:
            self._run_live_btn.configure(state="normal")
            self._csv_status_lbl.configure(
                text=(
                    f"✓ CSV passed offline checks ({summary['total_rows']} row(s), "
                    "0 errors, 0 warnings) — ready for live validation."
                ),
                text_color=theme.SUCCESS,
            )
            self._progress_lbl.configure(
                text="Offline pre-check passed. Click Run Live Validation to check tenants."
            )

        for gf in report.global_findings:
            self._append_log(f"[CSV {gf.severity.value}] {gf.code.value}: {gf.message}")
            if gf.remediation:
                self._append_log(f"  Fix: {gf.remediation}")

        bad_rows = [r for r in report.rows if r.status in {"FAIL", "WARN"}]
        for rr in bad_rows[:25]:
            codes = ", ".join(f.code.value for f in rr.findings)
            self._append_log(f"Row {rr.row_number} [{rr.status}] {rr.source} → {rr.target} ({codes})")
        if len(bad_rows) > 25:
            self._append_log(f"...and {len(bad_rows) - 25} more row issue(s) (open Reports to inspect all).")
        if not report.global_findings and not bad_rows:
            self._append_log(f"Offline pre-check passed for all {summary['total_rows']} row(s).")
        return report

    def _start_live_run(self, *, revalidate_only: bool) -> None:
        if self._task.is_running:
            return
        csv_text = self._csv_entry.get().strip()
        if not csv_text:
            messagebox.showwarning("No CSV Selected", "Please select a mapping CSV file first.")
            return
        profile = self._get_active_profile()
        if profile is None:
            messagebox.showwarning(
                "No Active Profile",
                "Please create and select an active tenant profile in Connections first.",
            )
            return
        local_errs = profile.validate_local()
        if local_errs:
            messagebox.showerror(
                "Incomplete Profile",
                "Active profile has missing credentials/fields:\n\n• " + "\n• ".join(local_errs),
            )
            return

        only_rows: set[int] | None = None
        if revalidate_only and self._last_report is not None:
            only_rows = {
                r.row_number for r in self._last_report.rows if r.status in {"FAIL", "WARN"}
            }
            if not only_rows:
                messagebox.showinfo("Nothing to Re-validate", "There are no FAIL or WARN rows left.")
                return
            self._merge_previous_report = self._last_report
        else:
            self._merge_previous_report = None
            # Clear stale offline/prior report so View Full Report can never open it mid-run.
            self._last_report = None

        self._clear_log()
        self._run_started_mono = time.monotonic()
        self._last_milestone_logged = 0
        self._last_status_logged = ""
        self._active_run_profile_name = profile.name
        ts = datetime.now().strftime("%H:%M:%S")
        mode_note = (
            f"Re-validating {len(only_rows)} failed/warned row(s)"
            if only_rows is not None
            else "Starting live validation"
        )
        self._append_log(f"[{ts}] {mode_note} using profile '{profile.name}' on {csv_text}...")
        self._progress_bar.set(0.0)
        self._progress_lbl.configure(text=f"[{ts}] {mode_note}...")
        self._update_kpis(0, 0, 0, 0)
        self._set_running_state(True)
        self.update_idletasks()

        csv_path = Path(csv_text)

        async def _coro(cancel_event: asyncio.Event, emit: Callable[[WorkerEvent], None]) -> ValidationReport:
            def _on_progress(p: ValidationProgress) -> None:
                emit(WorkerEvent(kind="progress", payload=p))

            return await self.run_live_check(
                csv_path,
                profile,
                on_progress=_on_progress,
                cancel_event=cancel_event,
                only_row_numbers=only_rows,
            )

        self._task.start(_coro)
        _LOG.info(
            "UI started live validation (template=%s, profile=%s, revalidate_only=%s)",
            self._template_key,
            profile.name,
            revalidate_only,
        )
        self.after(80, self._poll_worker)

    def _cancel_run(self) -> None:
        if self._task.is_running:
            self._cancel_btn.configure(state="disabled", text="Cancelling...")
            self._append_log("Cancellation requested — finishing in-flight probes...")
            self._task.cancel()

    def _poll_worker(self) -> None:
        events = self._task.drain_events()
        latest_progress: ValidationProgress | None = None
        small_run_logs: list[str] = []

        for ev in events:
            if ev.kind == "progress":
                p: ValidationProgress = ev.payload
                latest_progress = p
                # For small runs (<= 50 rows), keep per-row log lines; for large runs, log milestones only.
                if p.total <= 50 and p.current_source:
                    small_run_logs.append(
                        f"[{p.completed}/{p.total}] {p.current_source} → {p.current_target}"
                    )
            elif ev.kind == "done":
                if small_run_logs:
                    self._append_log("\n".join(small_run_logs))
                report: ValidationReport = ev.payload
                if self._merge_previous_report is not None:
                    report = merge_revalidation_report(self._merge_previous_report, report)
                    self._merge_previous_report = None
                self._set_running_state(False)
                self._cancel_btn.configure(text="Cancel")
                self._apply_finished_report(report)
                return
            elif ev.kind == "error":
                self._merge_previous_report = None
                self._set_running_state(False)
                self._cancel_btn.configure(text="Cancel")
                self._progress_lbl.configure(text=f"Error: {ev.payload}")
                self._append_log(f"ERROR: {ev.payload}")
                messagebox.showerror("Validation Error", str(ev.payload))
                return

        if latest_progress is not None:
            p = latest_progress
            self._update_kpis(p.total, p.passed, p.warned, p.failed)
            ratio = (p.completed / p.total) if p.total > 0 else 0.0
            self._progress_bar.set(min(1.0, ratio))
            pct = int(ratio * 100)
            elapsed = max(0.001, time.monotonic() - self._run_started_mono)
            rate = p.completed / elapsed if p.completed > 0 else 0.0
            rate_str = f" • {rate:,.0f} rows/s" if p.completed >= 10 else ""

            if p.cancelled:
                self._progress_lbl.configure(
                    text=f"Cancelled at {p.completed:,}/{p.total:,} rows ({pct}%)."
                )
            elif p.status_message:
                self._progress_lbl.configure(text=p.status_message)
                if not self._last_status_logged:
                    self._last_status_logged = p.status_message
                    ts = datetime.now().strftime("%H:%M:%S")
                    self._append_log(f"[{ts}] {p.status_message}")
            else:
                cur = f" — {p.current_source}" if (p.current_source and p.total <= 50) else ""
                self._progress_lbl.configure(
                    text=f"Checked {p.completed:,}/{p.total:,} rows ({pct}%){rate_str}{cur}"
                )

            if small_run_logs:
                self._append_log("\n".join(small_run_logs))
            elif p.total > 50:
                milestone_step = max(250, p.total // 40)
                if p.completed - self._last_milestone_logged >= milestone_step or p.completed == p.total:
                    self._last_milestone_logged = p.completed
                    ts = datetime.now().strftime("%H:%M:%S")
                    self._append_log(
                        f"[{ts}] Progress: {p.completed:,}/{p.total:,} ({pct}%) — "
                        f"{p.passed:,} PASS | {p.warned:,} WARN | {p.failed:,} FAIL"
                        f"{rate_str}"
                    )

        if self._task.has_pending_work():
            self.after(80, self._poll_worker)

    def _apply_finished_report(self, report: ValidationReport) -> None:
        if self._active_run_profile_name and not report.profile_name:
            report.profile_name = self._active_run_profile_name
        self._last_report = report
        autosaved_path: Path | None = None
        if report.checked_services:
            autosaved_path = autosave_report_json(report)
            if autosaved_path is not None:
                _LOG.info("Auto-saved live report backup to %s", autosaved_path.name)
        if self._on_report_ready is not None:
            self._on_report_ready(report)
        summary = report.summary()
        self._update_kpis(
            summary["total_rows"],
            summary["passed_rows"],
            summary["warned_rows"],
            summary["failed_rows"],
        )
        self._progress_bar.set(1.0 if not report.cancelled else self._progress_bar.get())
        ts = datetime.now().strftime("%H:%M:%S")
        elapsed_s = (
            max(0.0, time.monotonic() - self._run_started_mono)
            if self._run_started_mono > 0
            else 0.0
        )
        dur_str = f" in {elapsed_s:.1f}s" if elapsed_s > 0 else ""
        status_prefix = (
            f"Cancelled at {ts} (partial)" if report.cancelled else f"Completed at {ts}{dur_str}"
        )
        skipped_str = f", {summary['skipped_rows']:,} SKIPPED" if summary.get("skipped_rows") else ""
        self._progress_lbl.configure(
            text=(
                f"{status_prefix}: {summary['passed_rows']:,} PASS, "
                f"{summary['warned_rows']:,} WARN, {summary['failed_rows']:,} FAIL{skipped_str} "
                f"({summary['error_count']:,} error(s), {summary['warning_count']:,} warning(s)) "
                "— click 'View Full Report →' to inspect & export."
            )
        )
        if report.global_findings:
            for gf in report.global_findings:
                self._append_log(f"[GLOBAL {gf.severity.value}] {gf.code.value}: {gf.message}")

        bad_rows = [r for r in report.rows if r.status in {"FAIL", "WARN"}]
        if bad_rows:
            self._append_log("")
            self._append_log(f"Findings ({len(bad_rows)} row(s) with issues):")
            for rr in bad_rows[:25]:
                for f in rr.findings:
                    svc = f"/{f.service}" if f.service else ""
                    self._append_log(
                        f"  Row {rr.row_number} [{f.severity.value}] {f.code.value} "
                        f"({f.side.value}{svc}): {f.message}"
                    )
            if len(bad_rows) > 25:
                self._append_log(
                    f"  ...and {len(bad_rows) - 25} more row(s) — click 'View Full Report' to inspect all."
                )

        self._append_log(
            f"\nDone{dur_str}. Summary: {summary['passed_rows']:,} PASS | "
            f"{summary['warned_rows']:,} WARN | {summary['failed_rows']:,} FAIL."
        )
        if autosaved_path is not None:
            self._append_log(f"Backup auto-saved to: {autosaved_path}")

        self._open_report_btn.configure(state="normal", text="View Full Report →")
        has_retryable = any(r.status in {"FAIL", "WARN"} for r in report.rows)
        self._revalidate_btn.configure(state="normal" if has_retryable else "disabled")

    def _open_last_report(self) -> None:
        if self._task.is_running:
            return
        if self._last_report is not None:
            self._on_open_report(self._last_report)

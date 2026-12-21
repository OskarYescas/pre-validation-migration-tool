"""Reports & Results Explorer view: filterable Treeview, remediation details, sliced exports, JSON reload."""

from __future__ import annotations

import tkinter as tk
from contextlib import suppress
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

from validator.core.models import RowResult, ValidationReport
from validator.core.report import write_reports
from validator_ui import theme
from validator_ui.report_export import (
    SERVICE_LABELS,
    ServiceBreakdown,
    compute_report_overview,
    export_clean_pass_csv,
    export_failures_csv,
    filter_report_rows,
    load_report_from_json,
)


class ReportsView(ctk.CTkFrame):
    """Overview dashboard + paginated filterable results table with remediation details and exports."""

    PAGE_SIZE = 500

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self._report: ValidationReport | None = None
        self._filtered_rows: list[RowResult] = []
        self._page: int = 1
        self._search_after_id: str | None = None
        self._row_lookup: dict[str, RowResult] = {}
        self._sort_col: str = "row"
        self._sort_reverse: bool = False
        self._selected_remediation_text: str = ""
        self._service_filter_key: str = "ALL"
        self._overview_cards: list[ServiceBreakdown] = []
        self._overview_collapsed: bool = False

        self._build_ui()

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        # Header + Export / Load toolbar (stacked cleanly so long CSV paths never clip buttons)
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top, text="Validation Reports & Inspector", font=theme.font_title(), text_color=theme.TEXT_PRIMARY, anchor="w"
        ).grid(row=0, column=0, sticky="ew")

        self._meta_lbl = ctk.CTkLabel(
            top,
            text="Run a validation or load a saved JSON report to inspect rows and export slices.",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        )
        self._meta_lbl.grid(row=1, column=0, sticky="ew", pady=(2, 6))

        actions = ctk.CTkFrame(top, fg_color="transparent")
        actions.grid(row=2, column=0, sticky="ew")

        ctk.CTkButton(
            actions,
            text="Load Report (.json)",
            width=145,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._load_json_report,
        ).pack(side="left", padx=(0, 8))

        self._export_full_btn = ctk.CTkButton(
            actions,
            text="Export Full",
            width=110,
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
            state="disabled",
            command=self._export_full,
        )
        self._export_full_btn.pack(side="left", padx=(0, 8))

        self._export_fail_btn = ctk.CTkButton(
            actions,
            text="Export Failures CSV",
            width=150,
            fg_color=theme.DANGER_BG,
            text_color=theme.DANGER,
            hover_color=theme.DANGER_BG,
            state="disabled",
            command=self._export_failures,
        )
        self._export_fail_btn.pack(side="left", padx=(0, 8))

        self._export_pass_btn = ctk.CTkButton(
            actions,
            text="Export Clean PASS CSV",
            width=165,
            fg_color=theme.SUCCESS_BG,
            text_color=theme.SUCCESS,
            hover_color=theme.SUCCESS_BG,
            state="disabled",
            command=self._export_clean_pass,
        )
        self._export_pass_btn.pack(side="left")

        self._totals_lbl = ctk.CTkLabel(
            actions,
            text="",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
        )
        self._totals_lbl.pack(side="right")

        # Overview Dashboard card: Per-data-type readiness cards + Key Takeaways
        self._overview_card = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        self._overview_card.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self._overview_card.grid_columnconfigure(0, weight=1)

        ov_head = ctk.CTkFrame(self._overview_card, fg_color="transparent")
        ov_head.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 4))
        ctk.CTkLabel(
            ov_head,
            text="Readiness Overview by Data Type",
            font=theme.font_subheading(),
            text_color=theme.TEXT_PRIMARY,
        ).pack(side="left")
        self._overview_toggle_btn = ctk.CTkButton(
            ov_head,
            text="▾ Hide Overview",
            width=116,
            height=24,
            font=theme.font_small(),
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._toggle_overview,
        )
        self._overview_toggle_btn.pack(side="right", padx=(10, 0))
        self._overview_hint_lbl = ctk.CTkLabel(
            ov_head,
            text="Click any card to filter rows by that data type",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
        )
        self._overview_hint_lbl.pack(side="right")

        self._cards_frame = ctk.CTkFrame(self._overview_card, fg_color="transparent")
        self._cards_frame.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 6))

        self._takeaway_box = ctk.CTkFrame(
            self._overview_card, fg_color=theme.SURFACE_BG, corner_radius=8
        )
        self._takeaway_box.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 8))
        ctk.CTkLabel(
            self._takeaway_box,
            text="Key Takeaways",
            font=theme.font_small(),
            text_color=theme.PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=10, pady=(5, 2))
        self._takeaways_lbl = ctk.CTkLabel(
            self._takeaway_box,
            text="Run a validation or load a saved JSON report to see per-data-type readiness and key takeaways.",
            font=theme.font_body(),
            text_color=theme.TEXT_PRIMARY,
            justify="left",
            anchor="w",
            wraplength=920,
        )
        self._takeaways_lbl.pack(fill="x", padx=10, pady=(0, 6))
        self._takeaway_box.bind(
            "<Configure>",
            lambda e: self._takeaways_lbl.configure(wraplength=max(320, e.width - 24)),
        )

        # Global findings banner (hidden when empty)
        self._global_banner = ctk.CTkFrame(
            self, fg_color=theme.WARNING_BG, corner_radius=8, border_width=1, border_color=theme.WARNING
        )
        self._global_lbl = ctk.CTkLabel(
            self._global_banner,
            text="",
            font=theme.font_small(),
            text_color=theme.TEXT_PRIMARY,
            justify="left",
            anchor="w",
        )
        self._global_lbl.pack(fill="x", padx=12, pady=8)

        # Filter bar
        filter_card = ctk.CTkFrame(
            self, fg_color=theme.CARD_BG, corner_radius=10, border_width=1, border_color=theme.BORDER
        )
        filter_card.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        filter_card.grid_columnconfigure(0, weight=1)

        self._search_var = ctk.StringVar()
        self._search_var.trace_add("write", lambda *_: self._on_search_changed())
        ctk.CTkEntry(
            filter_card,
            textvariable=self._search_var,
            placeholder_text="Search source email, URL, target, issue code, or message...",
        ).grid(row=0, column=0, sticky="ew", padx=(12, 8), pady=10)

        self._status_filter = ctk.CTkOptionMenu(
            filter_card,
            values=["ALL", "FAIL", "WARN", "SKIPPED", "PASS"],
            width=96,
            command=lambda _: self._refresh_table(),
        )
        self._status_filter.set("ALL")
        self._status_filter.grid(row=0, column=1, padx=4, pady=10)

        self._service_filter = ctk.CTkOptionMenu(
            filter_card,
            values=["All Data Types"],
            width=142,
            command=self._on_service_dropdown_changed,
        )
        self._service_filter.set("All Data Types")
        self._service_filter.grid(row=0, column=2, padx=4, pady=10)

        self._side_filter = ctk.CTkOptionMenu(
            filter_card,
            values=["ALL", "CSV", "SOURCE_MSFT", "TARGET_GWS", "CONNECTION"],
            width=128,
            command=lambda _: self._refresh_table(),
        )
        self._side_filter.set("ALL")
        self._side_filter.grid(row=0, column=3, padx=4, pady=10)

        self._issue_filter = ctk.CTkOptionMenu(
            filter_card,
            values=["ALL"],
            width=180,
            command=lambda _: self._refresh_table(),
        )
        self._issue_filter.set("ALL")
        self._issue_filter.grid(row=0, column=4, padx=4, pady=10)

        ctk.CTkButton(
            filter_card,
            text="Clear",
            width=60,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._clear_filters,
        ).grid(row=0, column=5, padx=(4, 10), pady=10)

        self._match_lbl = ctk.CTkLabel(
            filter_card, text="0 rows", font=theme.font_small(), text_color=theme.TEXT_MUTED
        )
        self._match_lbl.grid(row=0, column=6, padx=(0, 12), pady=10)

        # Draggable vertical split between the Results Table and Row Remediation Details
        # so smaller / high-DPI laptop screens can expand the table freely.
        self._split_pane = tk.PanedWindow(
            self,
            orient=tk.VERTICAL,
            bd=0,
            sashwidth=7,
            sashpad=2,
            sashrelief=tk.FLAT,
            opaqueresize=True,
            bg=theme.resolved_color(theme.SURFACE_BG),
        )
        self._split_pane.grid(row=4, column=0, sticky="nsew")

        # Styled ttk.Treeview table card (top pane)
        table_card = ctk.CTkFrame(
            self._split_pane,
            fg_color=theme.CARD_BG,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER,
        )
        table_card.grid_rowconfigure(0, weight=1)
        table_card.grid_columnconfigure(0, weight=1)

        columns = ("row", "status", "data_type", "side", "issues", "source", "target", "summary")
        self._tree = ttk.Treeview(
            table_card,
            columns=columns,
            show="headings",
            style="Validator.Treeview",
            selectmode="browse",
            height=8,
        )
        # Keep non-summary columns non-stretching so narrow / scaled screens don't crush widths;
        # users can scroll horizontally or drag any header divider cleanly.
        headings = [
            ("row", "Row", 58, 48, "center", False),
            ("status", "Status", 74, 60, "center", False),
            ("data_type", "Data Type", 115, 80, "w", False),
            ("side", "Side", 118, 85, "w", False),
            ("issues", "Issue Code(s)", 215, 130, "w", False),
            ("source", "Source", 240, 140, "w", False),
            ("target", "Target", 205, 130, "w", False),
            ("summary", "Summary", 340, 180, "w", True),
        ]
        for col_id, text, width, min_w, anchor, stretch in headings:
            self._tree.heading(
                col_id, text=text, command=lambda c=col_id: self._sort_by(c)
            )
            self._tree.column(
                col_id, width=width, minwidth=min_w, anchor=anchor, stretch=stretch
            )

        y_scroll = ttk.Scrollbar(table_card, orient="vertical", command=self._tree.yview)
        x_scroll = ttk.Scrollbar(table_card, orient="horizontal", command=self._tree.xview)
        self._tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self._tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 0))
        y_scroll.grid(row=0, column=1, sticky="ns", padx=(0, 8), pady=(8, 0))
        x_scroll.grid(row=1, column=0, sticky="ew", padx=(8, 0), pady=(0, 4))

        # Pagination bar (keeps 20K–100K+ row reports instantaneous)
        pager = ctk.CTkFrame(table_card, fg_color="transparent")
        pager.grid(row=2, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 8))

        self._page_range_lbl = ctk.CTkLabel(
            pager, text="Showing 0 rows", font=theme.font_small(), text_color=theme.TEXT_MUTED
        )
        self._page_range_lbl.pack(side="left")

        self._last_page_btn = ctk.CTkButton(
            pager,
            text="Last »",
            width=62,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            state="disabled",
            command=self._go_last_page,
        )
        self._last_page_btn.pack(side="right", padx=(4, 0))

        self._next_page_btn = ctk.CTkButton(
            pager,
            text="Next ›",
            width=64,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            state="disabled",
            command=self._go_next_page,
        )
        self._next_page_btn.pack(side="right", padx=(4, 0))

        self._page_num_lbl = ctk.CTkLabel(
            pager, text="Page 1 / 1", font=theme.font_small(), text_color=theme.TEXT_PRIMARY
        )
        self._page_num_lbl.pack(side="right", padx=10)

        self._prev_page_btn = ctk.CTkButton(
            pager,
            text="‹ Prev",
            width=64,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            state="disabled",
            command=self._go_prev_page,
        )
        self._prev_page_btn.pack(side="right", padx=(4, 0))

        self._first_page_btn = ctk.CTkButton(
            pager,
            text="« First",
            width=62,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            state="disabled",
            command=self._go_first_page,
        )
        self._first_page_btn.pack(side="right")

        self._tree.bind("<<TreeviewSelect>>", self._on_row_select)

        # Bottom Row Details & Remediation pane (resizable via draggable divider)
        detail_card = ctk.CTkFrame(
            self._split_pane,
            fg_color=theme.CARD_BG,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER,
        )
        detail_card.grid_rowconfigure(1, weight=1)
        detail_card.grid_columnconfigure(0, weight=1)

        det_top = ctk.CTkFrame(detail_card, fg_color="transparent")
        det_top.grid(row=0, column=0, sticky="ew", padx=12, pady=(6, 4))
        ctk.CTkLabel(
            det_top,
            text="Selected Row Findings & Remediation  (drag divider above to resize)",
            font=theme.font_subheading(),
            text_color=theme.TEXT_PRIMARY,
        ).pack(side="left")
        self._copy_rem_btn = ctk.CTkButton(
            det_top,
            text="Copy Remediation",
            width=138,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            state="disabled",
            command=self._copy_remediation,
        )
        self._copy_rem_btn.pack(side="right")

        self._detail_box = ctk.CTkTextbox(detail_card, height=96, font=theme.font_mono(), wrap="word")
        self._detail_box.insert("1.0", "Select any row above to view full findings and remediation steps.")
        self._detail_box.configure(state="disabled")
        self._detail_box.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 8))

        self._split_pane.add(table_card, minsize=150, stretch="always")
        self._split_pane.add(detail_card, minsize=90, height=130, stretch="never")
        self.refresh_theme()

    def _toggle_overview(self) -> None:
        self._overview_collapsed = not self._overview_collapsed
        if self._overview_collapsed:
            self._cards_frame.grid_remove()
            self._takeaway_box.grid_remove()
            self._overview_hint_lbl.pack_forget()
            self._overview_toggle_btn.configure(text="▸ Show Overview")
        else:
            self._cards_frame.grid()
            self._takeaway_box.grid()
            self._overview_hint_lbl.pack(side="right")
            self._overview_toggle_btn.configure(text="▾ Hide Overview")

    def refresh_theme(self) -> None:
        theme.configure_treeview_style("Validator.Treeview")
        theme.apply_treeview_status_tags(self._tree)
        with suppress(Exception):
            self._split_pane.configure(bg=theme.resolved_color(theme.SURFACE_BG))

    def _render_overview_cards(self) -> None:
        for child in self._cards_frame.winfo_children():
            child.destroy()

        if not self._overview_cards:
            return

        for idx, card in enumerate(self._overview_cards):
            self._cards_frame.grid_columnconfigure(idx, weight=1)
            fg, bg = theme.status_colors(card.status)
            selected = self._service_filter_key == card.key
            box = ctk.CTkFrame(
                self._cards_frame,
                fg_color=bg,
                corner_radius=8,
                border_width=2 if selected else 1,
                border_color=theme.PRIMARY if selected else theme.BORDER,
                cursor="hand2",
            )
            box.grid(row=0, column=idx, sticky="ew", padx=4, pady=2)

            pct = round((card.passed / card.total) * 100) if card.total > 0 else 100
            top_lbl = ctk.CTkLabel(
                box,
                text=card.label,
                font=theme.font_small(),
                text_color=theme.TEXT_PRIMARY,
            )
            top_lbl.pack(pady=(6, 0), padx=8)

            val_lbl = ctk.CTkLabel(
                box,
                text=f"{card.passed}/{card.total} Ready ({pct}%)",
                font=theme.font_subheading(),
                text_color=fg,
            )
            val_lbl.pack(pady=(1, 0), padx=8)

            parts: list[str] = []
            if card.failed:
                parts.append(f"{card.failed} fail")
            if card.blocked:
                parts.append(f"{card.blocked} blocked")
            if card.warned:
                parts.append(f"{card.warned} warn")
            sub_text = ", ".join(parts) if parts else "All passed"
            sub_lbl = ctk.CTkLabel(
                box,
                text=sub_text,
                font=theme.font_small(),
                text_color=fg if parts else theme.TEXT_MUTED,
            )
            sub_lbl.pack(pady=(0, 6), padx=8)

            for widget in (box, top_lbl, val_lbl, sub_lbl):
                widget.bind("<Button-1>", lambda _e, k=card.key: self._toggle_card_filter(k))

    def _toggle_card_filter(self, key: str) -> None:
        if self._service_filter_key == key:
            self._service_filter_key = "ALL"
            self._service_filter.set("All Data Types")
        else:
            self._service_filter_key = key
            card_label = next(
                (c.label for c in self._overview_cards if c.key == key),
                SERVICE_LABELS.get(key, key.title()),
            )
            self._service_filter.set(card_label)
        self._render_overview_cards()
        self._refresh_table()

    def _on_service_dropdown_changed(self, selected_label: str) -> None:
        if selected_label == "All Data Types":
            self._service_filter_key = "ALL"
        else:
            matched = next(
                (c.key for c in self._overview_cards if c.label == selected_label),
                "ALL",
            )
            self._service_filter_key = matched
        self._render_overview_cards()
        self._refresh_table()

    def load_report(self, report: ValidationReport) -> None:
        self._report = report
        self._service_filter_key = "ALL"
        self._page = 1
        # On large multi-page reports, surface FAIL & WARN rows on Page 1 automatically.
        if len(report.rows) > self.PAGE_SIZE:
            self._sort_col = "status"
            self._sort_reverse = False
        else:
            self._sort_col = "row"
            self._sort_reverse = False
        summary = report.summary()

        cancel_tag = " [CANCELLED — PARTIAL]" if report.cancelled else ""
        offline_tag = (
            " [OFFLINE CSV PRE-CHECK ONLY — NO LIVE CHECKS]"
            if not report.checked_services and summary["workload"] in {"mcct", "sp-od"}
            else ""
        )
        profile_part = f"Profile: {summary['profile_name']}  •  " if summary.get("profile_name") else ""
        self._meta_lbl.configure(
            text=(
                f"{profile_part}Workload: {summary['workload'].upper()}{offline_tag}{cancel_tag}  •  "
                f"CSV: {summary['csv_path'] or '(n/a)'}  •  "
                f"Finished: {summary['finished_at'] or summary['started_at']}"
            )
        )
        skipped_part = f"  •  {summary['skipped_rows']:,} SKIPPED" if summary.get("skipped_rows") else ""
        self._totals_lbl.configure(
            text=(
                f"Rows: {summary['total_rows']:,}  •  "
                f"{summary['passed_rows']:,} PASS  •  "
                f"{summary['warned_rows']:,} WARN  •  "
                f"{summary['failed_rows']:,} FAIL{skipped_part}  •  "
                f"{summary['error_count']:,} error(s)"
            )
        )

        overview = compute_report_overview(report)
        self._overview_cards = overview.cards
        self._render_overview_cards()
        self._takeaways_lbl.configure(
            text="\n".join(f"• {line}" for line in overview.takeaways)
            if overview.takeaways
            else "No summary takeaways available."
        )

        svc_labels = ["All Data Types", *(c.label for c in self._overview_cards)]
        self._service_filter.configure(values=svc_labels)
        self._service_filter.set("All Data Types")

        if report.global_findings:
            lines = [
                f"Global Findings ({len(report.global_findings)}):"
            ] + [
                f"• [{f.severity.value}] {f.code.value}: {f.message}"
                + (f" — Fix: {f.remediation}" if f.remediation else "")
                for f in report.global_findings[:5]
            ]
            if len(report.global_findings) > 5:
                lines.append(f"  ...and {len(report.global_findings) - 5} more (export full report to view all).")
            self._global_lbl.configure(text="\n".join(lines))
            self._global_banner.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        else:
            self._global_banner.grid_forget()

        issue_codes = sorted({f.code.value for r in report.rows for f in r.findings})
        self._issue_filter.configure(values=["ALL", *issue_codes])
        self._issue_filter.set("ALL")

        for btn in (self._export_full_btn, self._export_fail_btn, self._export_pass_btn):
            btn.configure(state="normal")

        self._refresh_table()

    def _on_search_changed(self) -> None:
        if self._search_after_id is not None:
            with suppress(Exception):
                self.after_cancel(self._search_after_id)
            self._search_after_id = None
        if self._report is not None and len(self._report.rows) > 1000:
            self._search_after_id = self.after(150, self._refresh_table)
        else:
            self._refresh_table()

    def _clear_filters(self) -> None:
        self._search_var.set("")
        self._status_filter.set("ALL")
        self._service_filter_key = "ALL"
        self._service_filter.set("All Data Types")
        self._side_filter.set("ALL")
        self._issue_filter.set("ALL")
        self._page = 1
        self._render_overview_cards()
        self._refresh_table()

    def _sort_by(self, column: str) -> None:
        if self._sort_col == column:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_col = column
            self._sort_reverse = False
        self._page = 1
        self._refresh_table()

    def _total_pages(self) -> int:
        if not self._filtered_rows:
            return 1
        return (len(self._filtered_rows) + self.PAGE_SIZE - 1) // self.PAGE_SIZE

    def _go_first_page(self) -> None:
        if self._page != 1:
            self._page = 1
            self._render_current_page()

    def _go_prev_page(self) -> None:
        if self._page > 1:
            self._page -= 1
            self._render_current_page()

    def _go_next_page(self) -> None:
        if self._page < self._total_pages():
            self._page += 1
            self._render_current_page()

    def _go_last_page(self) -> None:
        total = self._total_pages()
        if self._page != total:
            self._page = total
            self._render_current_page()

    def _refresh_table(self) -> None:
        self._search_after_id = None
        if self._report is None:
            self._filtered_rows = []
            self._page = 1
            self._render_current_page()
            self._match_lbl.configure(text="0 rows")
            return

        rows = filter_report_rows(
            self._report,
            query=self._search_var.get(),
            status=self._status_filter.get(),
            side=self._side_filter.get(),
            issue_code=self._issue_filter.get(),
            service=self._service_filter_key,
        )

        status_rank = {"FAIL": 0, "WARN": 1, "SKIPPED": 2, "PASS": 3}
        if self._sort_col == "row":
            rows.sort(key=lambda r: r.row_number, reverse=self._sort_reverse)
        elif self._sort_col == "status":
            rows.sort(
                key=lambda r: (status_rank.get(r.status, 9), r.row_number),
                reverse=self._sort_reverse,
            )
        elif self._sort_col == "data_type":
            rows.sort(
                key=lambda r: ",".join(sorted({f.service or "accounts" for f in r.findings})),
                reverse=self._sort_reverse,
            )
        elif self._sort_col == "side":
            rows.sort(
                key=lambda r: ",".join(sorted({f.side.value for f in r.findings})),
                reverse=self._sort_reverse,
            )
        elif self._sort_col == "issues":
            rows.sort(
                key=lambda r: ",".join(f.code.value for f in r.findings),
                reverse=self._sort_reverse,
            )
        elif self._sort_col == "source":
            rows.sort(key=lambda r: r.source.lower(), reverse=self._sort_reverse)
        elif self._sort_col == "target":
            rows.sort(key=lambda r: r.target.lower(), reverse=self._sort_reverse)
        elif self._sort_col == "summary":
            rows.sort(
                key=lambda r: (r.findings[0].message.lower() if r.findings else ""),
                reverse=self._sort_reverse,
            )

        self._filtered_rows = rows
        self._page = 1
        self._match_lbl.configure(
            text=f"{len(rows):,} of {len(self._report.rows):,} rows"
        )
        self._render_current_page()

    def _render_current_page(self) -> None:
        self._tree.delete(*self._tree.get_children())
        self._row_lookup.clear()

        total_matched = len(self._filtered_rows)
        total_pages = self._total_pages()
        self._page = max(1, min(self._page, total_pages))

        start = (self._page - 1) * self.PAGE_SIZE
        end = min(start + self.PAGE_SIZE, total_matched)
        page_rows = self._filtered_rows[start:end]

        for idx, rr in enumerate(page_rows, start=start):
            iid = f"r_{idx}_{rr.row_number}"
            self._row_lookup[iid] = rr
            if rr.findings:
                data_types = ", ".join(
                    sorted(
                        {
                            SERVICE_LABELS.get(f.service.lower(), f.service.title())
                            if f.service
                            else "CSV / Account"
                            for f in rr.findings
                        }
                    )
                )
            elif rr.status == "SKIPPED":
                data_types = "Not Checked"
            else:
                data_types = "All Ready"
            sides = ", ".join(sorted({f.side.value for f in rr.findings})) if rr.findings else "—"
            codes = ", ".join(f.code.value for f in rr.findings) if rr.findings else "—"
            if rr.findings:
                summary_msg = " ".join(rr.findings[0].message.split())
            elif rr.status == "SKIPPED":
                summary_msg = "Not checked (run cancelled before reaching this row)"
            else:
                summary_msg = "All checks passed"
            if len(rr.findings) > 1:
                summary_msg += f" (+{len(rr.findings) - 1} more)"
            self._tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    rr.row_number,
                    rr.status,
                    data_types,
                    sides,
                    codes,
                    rr.source,
                    rr.target,
                    summary_msg,
                ),
                tags=(rr.status,),
            )

        if total_matched == 0:
            self._page_range_lbl.configure(text="Showing 0 rows")
        else:
            self._page_range_lbl.configure(
                text=f"Showing {start + 1:,}–{end:,} of {total_matched:,} matching rows"
            )
        self._page_num_lbl.configure(text=f"Page {self._page:,} / {total_pages:,}")

        has_prev = self._page > 1
        has_next = self._page < total_pages
        self._first_page_btn.configure(state="normal" if has_prev else "disabled")
        self._prev_page_btn.configure(state="normal" if has_prev else "disabled")
        self._next_page_btn.configure(state="normal" if has_next else "disabled")
        self._last_page_btn.configure(state="normal" if has_next else "disabled")

    def _on_row_select(self, _event: object) -> None:
        selection = self._tree.selection()
        if not selection:
            return
        rr = self._row_lookup.get(selection[0])
        if rr is None:
            return
        lines = [
            f"Row {rr.row_number}  |  Status: {rr.status}  |  Source: {rr.source}  →  Target: {rr.target}",
            "",
        ]
        remediations: list[str] = []
        if not rr.findings:
            if rr.status == "SKIPPED":
                lines.append("This row was skipped because the run was cancelled before reaching it.")
            else:
                lines.append("All validation checks passed for this row.")
        else:
            for i, f in enumerate(rr.findings, start=1):
                lines.append(
                    f"{i}. [{f.severity.value}] {f.code.value} ({f.side.value}"
                    + (f" / {f.service}" if f.service else "")
                    + ")"
                )
                lines.append(f"   Message:     {f.message}")
                if f.remediation:
                    lines.append(f"   Remediation: {f.remediation}")
                    remediations.append(f"[{f.code.value}] {f.remediation}")
                lines.append("")

        self._selected_remediation_text = "\n".join(remediations)
        self._copy_rem_btn.configure(
            state="normal" if self._selected_remediation_text else "disabled"
        )
        self._detail_box.configure(state="normal")
        self._detail_box.delete("1.0", "end")
        self._detail_box.insert("1.0", "\n".join(lines).strip())
        self._detail_box.configure(state="disabled")

    def _copy_remediation(self) -> None:
        if not self._selected_remediation_text:
            return
        self.clipboard_clear()
        self.clipboard_append(self._selected_remediation_text)
        self.update_idletasks()
        self._copy_rem_btn.configure(text="Copied!")
        self.after(1500, lambda: self._copy_rem_btn.configure(text="Copy Remediation"))

    def _load_json_report(self) -> None:
        path = filedialog.askopenfilename(
            title="Load Saved Validation Report (.json)",
            filetypes=[("JSON Report", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            report = load_report_from_json(path)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Load Report Failed", f"Could not load JSON report:\n{exc}")
            return
        self.load_report(report)

    def _export_full(self) -> None:
        if self._report is None:
            return
        out_dir = filedialog.askdirectory(
            title="Choose Output Folder for Full CSV + JSON Report",
            initialdir=str(Path.cwd() / "reports"),
        )
        if not out_dir:
            return
        csv_path, json_path = write_reports(self._report, out_dir)
        messagebox.showinfo(
            "Full Report Exported",
            f"Saved full validation reports:\n\nCSV:  {csv_path}\nJSON: {json_path}",
        )

    def _export_failures(self) -> None:
        if self._report is None:
            return
        dest = filedialog.asksaveasfilename(
            title="Export Failures & Warnings CSV",
            defaultextension=".csv",
            initialfile=f"{self._report.workload.value}_failures_remediation.csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if not dest:
            return
        count = export_failures_csv(self._report, dest)
        messagebox.showinfo(
            "Failures CSV Exported",
            f"Exported {count} FAIL/WARN row(s) (1 row per user, sorted by owner & issue) to:\n{dest}",
        )

    def _export_clean_pass(self) -> None:
        if self._report is None:
            return
        dest = filedialog.asksaveasfilename(
            title="Export Clean PASS-Only CSV",
            defaultextension=".csv",
            initialfile=f"{self._report.workload.value}_clean_pass.csv",
            filetypes=[("CSV files", "*.csv")],
        )
        if not dest:
            return
        count = export_clean_pass_csv(self._report, dest)
        messagebox.showinfo(
            "Clean PASS CSV Exported",
            f"Exported {count} clean PASS row(s) preserving original headers to:\n{dest}",
        )

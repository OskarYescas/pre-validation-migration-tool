"""Main CustomTkinter desktop application with persistent sidebar navigation."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from validator.core.diagnostics import (
    configure_logging,
    default_logs_dir,
    export_support_bundle,
)
from validator.core.models import ValidationReport

_LOG = logging.getLogger(__name__)
from validator_ui import theme
from validator_ui.profiles import ProfileManager, TenantProfile
from validator_ui.views.connections_view import ConnectionsView
from validator_ui.views.mcct_view import McctView
from validator_ui.views.reports_view import ReportsView
from validator_ui.views.sp_od_view import SpOdView

NAV_ITEMS: tuple[tuple[str, str], ...] = (
    ("connections", "Connections"),
    ("mcct", "Exchange / MCCT"),
    ("sp_od", "SharePoint / OneDrive"),
    ("reports", "Reports"),
)


class ValidatorApp(ctk.CTk):
    """Unified single-window CustomTkinter desktop app for MSFT -> GWS pre-migration validations."""

    def __init__(
        self,
        profiles_dir: str | Path | None = None,
        *,
        logs_dir: str | Path | None = None,
    ) -> None:
        self._logs_dir = Path(logs_dir) if logs_dir is not None else default_logs_dir()
        configure_logging(self._logs_dir)
        _LOG.info("Launching MSFT -> Google Workspace Pre-Migration Validator UI")

        ctk.set_appearance_mode("System")
        ctk.set_default_color_theme("blue")
        super().__init__()

        self.title("MSFT → Google Workspace Pre-Migration Validator")
        # Clamp initial geometry to the active display so 1366x768 and 150%-scaled Windows laptops fit cleanly.
        screen_w = max(960, int(self.winfo_screenwidth()))
        screen_h = max(640, int(self.winfo_screenheight()))
        init_w = min(1320, max(920, screen_w - 60))
        init_h = min(840, max(580, screen_h - 90))
        self.geometry(f"{init_w}x{init_h}")
        self.minsize(min(920, init_w), min(580, init_h))
        self.configure(fg_color=theme.SURFACE_BG)

        self._pm = ProfileManager(profiles_dir=profiles_dir)
        self._active_profile_id: str = ""
        self._nav_buttons: dict[str, ctk.CTkButton] = {}
        self._views: dict[str, ctk.CTkFrame] = {}
        self._active_view_key: str = ""
        self._latest_live_report: ValidationReport | None = None

        # Auto-select first saved profile if one exists.
        saved = self._pm.list_profiles()
        if saved:
            self._active_profile_id = saved[0].id

        self._build_shell()
        self._refresh_sidebar_profile_selector()
        self.navigate_to("connections")

    def _build_shell(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=245)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Persistent left sidebar
        sidebar = ctk.CTkFrame(
            self,
            width=245,
            fg_color=theme.SIDEBAR_BG,
            corner_radius=0,
            border_width=1,
            border_color=theme.BORDER,
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(4, weight=1)
        sidebar.grid_columnconfigure(0, weight=1)

        # Branding header
        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(18, 12))
        ctk.CTkLabel(
            brand,
            text="Migration Validator",
            font=theme.font_title(),
            text_color=theme.PRIMARY,
            anchor="w",
        ).pack(fill="x")
        ctk.CTkLabel(
            brand,
            text="Microsoft 365 → Google Workspace",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        # Active tenant switcher card
        active_card = ctk.CTkFrame(
            sidebar,
            fg_color=theme.CARD_BG,
            corner_radius=10,
            border_width=1,
            border_color=theme.BORDER,
        )
        active_card.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 14))
        ctk.CTkLabel(
            active_card,
            text="ACTIVE TENANT",
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", padx=10, pady=(8, 4))

        self._profile_dropdown = ctk.CTkOptionMenu(
            active_card,
            values=["(No profiles saved)"],
            command=self._on_sidebar_profile_picked,
            width=195,
        )
        self._profile_dropdown.pack(fill="x", padx=10, pady=(0, 6))

        self._sidebar_status_badge = ctk.CTkLabel(
            active_card,
            text="UNCONFIGURED",
            font=theme.font_small(),
            text_color=theme.NEUTRAL_BADGE,
            fg_color=theme.NEUTRAL_BADGE_BG,
            corner_radius=6,
            padx=8,
            pady=3,
        )
        self._sidebar_status_badge.pack(anchor="w", padx=10, pady=(0, 10))

        # Navigation buttons
        nav_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        nav_frame.grid(row=2, column=0, sticky="ew", padx=10)
        for key, label in NAV_ITEMS:
            btn = ctk.CTkButton(
                nav_frame,
                text=label,
                height=38,
                anchor="w",
                corner_radius=8,
                font=theme.font_subheading(),
                fg_color="transparent",
                text_color=theme.TEXT_PRIMARY,
                hover_color=theme.NAV_HOVER_BG,
                command=lambda k=key: self.navigate_to(k),
            )
            btn.pack(fill="x", pady=3)
            self._nav_buttons[key] = btn

        # Support bundle export + appearance mode selector at sidebar bottom
        footer = ctk.CTkFrame(sidebar, fg_color="transparent")
        footer.grid(row=5, column=0, sticky="ew", padx=14, pady=16)

        self._export_bundle_btn = ctk.CTkButton(
            footer,
            text="Export Support Bundle",
            height=30,
            font=theme.font_small(),
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._export_support_bundle,
        )
        self._export_bundle_btn.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            footer,
            text="Appearance",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        ).pack(fill="x", pady=(0, 4))
        self._appearance_menu = ctk.CTkSegmentedButton(
            footer,
            values=["System", "Light", "Dark"],
            command=self._change_appearance,
        )
        self._appearance_menu.set("System")
        self._appearance_menu.pack(fill="x")

        # Main content stage
        self._stage = ctk.CTkFrame(self, fg_color="transparent")
        self._stage.grid(row=0, column=1, sticky="nsew", padx=18, pady=16)
        self._stage.grid_rowconfigure(0, weight=1)
        self._stage.grid_columnconfigure(0, weight=1)

        self._reports_view = ReportsView(self._stage)
        self._connections_view = ConnectionsView(
            self._stage,
            profile_manager=self._pm,
            get_active_profile_id=lambda: self._active_profile_id,
            on_profiles_changed=self._handle_profiles_changed,
        )
        self._mcct_view = McctView(
            self._stage,
            get_active_profile=self.get_active_profile,
            on_open_connections=lambda: self.navigate_to("connections"),
            on_open_report=self.open_report,
            on_report_ready=self._on_live_report_ready,
        )
        self._sp_od_view = SpOdView(
            self._stage,
            get_active_profile=self.get_active_profile,
            on_open_connections=lambda: self.navigate_to("connections"),
            on_open_report=self.open_report,
            on_report_ready=self._on_live_report_ready,
        )

        self._views = {
            "connections": self._connections_view,
            "mcct": self._mcct_view,
            "sp_od": self._sp_od_view,
            "reports": self._reports_view,
        }

    def get_active_profile(self) -> TenantProfile | None:
        if not self._active_profile_id:
            return None
        return self._pm.get_profile(self._active_profile_id)

    def _handle_profiles_changed(self, new_active_id: str | None) -> None:
        if new_active_id:
            self._active_profile_id = new_active_id
        elif self._active_profile_id and self._pm.get_profile(self._active_profile_id) is None:
            remaining = self._pm.list_profiles()
            self._active_profile_id = remaining[0].id if remaining else ""
        self._refresh_sidebar_profile_selector()
        self._mcct_view.refresh_active_profile_banner()
        self._sp_od_view.refresh_active_profile_banner()

    def _refresh_sidebar_profile_selector(self) -> None:
        profiles = self._pm.list_profiles()
        self._dropdown_label_to_id: dict[str, str] = {}
        if not profiles:
            self._profile_dropdown.configure(values=["(No profiles saved)"])
            self._profile_dropdown.set("(No profiles saved)")
            self._sidebar_status_badge.configure(
                text="UNCONFIGURED",
                text_color=theme.NEUTRAL_BADGE,
                fg_color=theme.NEUTRAL_BADGE_BG,
            )
            return

        labels: list[str] = []
        active_label = ""
        active_profile: TenantProfile | None = None
        for p in profiles:
            label = f"{p.name} ({p.group})"
            if label in self._dropdown_label_to_id:
                label = f"{p.name} [{p.id}]"
            self._dropdown_label_to_id[label] = p.id
            labels.append(label)
            if p.id == self._active_profile_id:
                active_label = label
                active_profile = p

        if active_profile is None:
            active_profile = profiles[0]
            self._active_profile_id = active_profile.id
            active_label = labels[0]

        self._profile_dropdown.configure(values=labels)
        self._profile_dropdown.set(active_label)
        fg, bg = theme.status_colors(active_profile.verification_status)
        self._sidebar_status_badge.configure(
            text=active_profile.verification_status.upper(),
            text_color=fg,
            fg_color=bg,
        )

    def _on_sidebar_profile_picked(self, selected_label: str) -> None:
        pid = self._dropdown_label_to_id.get(selected_label, "")
        if pid:
            self._active_profile_id = pid
            self._refresh_sidebar_profile_selector()
            self._mcct_view.refresh_active_profile_banner()
            self._sp_od_view.refresh_active_profile_banner()
            self._connections_view.refresh_profile_list()

    def _change_appearance(self, mode: str) -> None:
        ctk.set_appearance_mode(mode)
        self.after(60, self._reports_view.refresh_theme)

    def navigate_to(self, view_key: str) -> None:
        if view_key not in self._views:
            return
        if self._active_view_key and self._active_view_key in self._views:
            self._views[self._active_view_key].grid_forget()

        self._active_view_key = view_key
        self._views[view_key].grid(row=0, column=0, sticky="nsew")

        for key, btn in self._nav_buttons.items():
            if key == view_key:
                btn.configure(fg_color=theme.NAV_ACTIVE_BG, text_color=theme.NAV_ACTIVE_TEXT)
            else:
                btn.configure(fg_color="transparent", text_color=theme.TEXT_PRIMARY)

        if view_key in {"mcct", "sp_od"}:
            self._mcct_view.refresh_active_profile_banner()
            self._sp_od_view.refresh_active_profile_banner()
        elif view_key == "reports":
            self._reports_view.refresh_theme()

    def _on_live_report_ready(self, report: ValidationReport) -> None:
        self._latest_live_report = report
        self._reports_view.load_report(report)

    def _build_sanitized_profiles_summary(self) -> list[dict[str, Any]]:
        """Returns secret-free boolean status metadata for all saved profiles."""
        rows: list[dict[str, Any]] = []
        for prof in self._pm.list_profiles():
            sa_path = (prof.google.service_account_json or "").strip()
            rows.append(
                {
                    "name": prof.name,
                    "group": prof.group,
                    "is_active": prof.id == self._active_profile_id,
                    "verification_status": prof.verification_status,
                    "last_verified_at": prof.last_verified_at,
                    "save_secrets": prof.save_secrets,
                    "has_tenant_id": bool((prof.msft.tenant_id or "").strip()),
                    "has_client_id": bool((prof.msft.client_id or "").strip()),
                    "has_client_secret": bool((prof.msft.client_secret or "").strip()),
                    "has_cert_path": bool((prof.msft.cert_path or "").strip()),
                    "has_sa_json_path": bool(sa_path),
                    "sa_json_exists": bool(sa_path and Path(sa_path).is_file()),
                    "has_super_admin_email": bool((prof.google.super_admin_email or "").strip()),
                }
            )
        return rows

    def _export_support_bundle(self) -> None:
        include_report = False
        if self._latest_live_report is not None:
            include_report = bool(
                messagebox.askyesno(
                    "Include Latest Report?",
                    "Include the latest validation report JSON in the support bundle?\n\n"
                    "• Yes — includes source/target emails & findings (easiest for troubleshooting).\n"
                    "• No — technical logs & system info only (no user emails).\n\n"
                    "Passwords, client secrets, tokens, and private keys are NEVER included.",
                )
            )
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = filedialog.asksaveasfilename(
            title="Save Support Bundle (.zip)",
            defaultextension=".zip",
            initialfile=f"validator_support_{ts}.zip",
            filetypes=[("ZIP archive", "*.zip")],
        )
        if not dest:
            return
        try:
            saved = export_support_bundle(
                dest,
                log_dir=self._logs_dir,
                profiles_summary=self._build_sanitized_profiles_summary(),
                latest_report=self._latest_live_report,
                include_report=include_report,
            )
        except Exception as exc:  # noqa: BLE001
            _LOG.exception("Failed to export support bundle")
            messagebox.showerror("Export Failed", f"Could not save support bundle:\n{exc}")
            return
        _LOG.info("Exported support bundle to %s (include_report=%s)", saved.name, include_report)
        messagebox.showinfo(
            "Support Bundle Saved",
            f"Saved scrubbed troubleshooting bundle to:\n{saved}\n\n"
            "Share this ZIP file for support (secrets and keys are automatically excluded).",
        )

    def open_report(self, report: ValidationReport) -> None:
        self._reports_view.load_report(report)
        self.navigate_to("reports")


def main() -> int:
    app = ValidatorApp()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

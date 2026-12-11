"""Connections view: Multi-tenant profile manager, Save & Validate preflight, and Setup Guides."""

from __future__ import annotations

import webbrowser
from collections.abc import Callable
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.auth.msft_graph import EntraIdTokenProvider
from validator.clients.http import AiohttpClient
from validator.core.config import GoogleConfig, MsftConfig
from validator.core.models import Severity, ValidationReport
from validator.workloads.preflight import run_preflight
from validator_ui import theme
from validator_ui.profiles import (
    PROFILE_STATUS_FAILED,
    PROFILE_STATUS_UNVERIFIED,
    PROFILE_STATUS_VERIFIED,
    ProfileManager,
    TenantProfile,
    make_blank_profile,
)
from validator_ui.setup_guides import (
    ADMIN_ONLY_DWD_SCOPES_COMMA_SEPARATED,
    AZURE_APP_GUIDE_STEPS,
    CLOUD_SHELL_URL,
    DWD_SCOPES_COMMA_SEPARATED,
    ENTRA_PERMISSIONS_CLIPBOARD,
    GOOGLE_ADMIN_DWD_URL,
    GOOGLE_DWD_GUIDE_STEPS,
    REQUIRED_GCP_APIS,
    build_gcp_cloudshell_script,
)
from validator_ui.widgets import HelpBadge
from validator_ui.worker import AsyncTaskHandle


class SetupGuideDialog(ctk.CTkToplevel):
    """Modal guide explaining Google Workspace DWD scopes & Microsoft Entra ID App setup."""

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master)
        self.title("Setup Guide — Google DWD & Microsoft Entra ID")
        self.geometry("820x660")
        self.minsize(700, 540)
        self.transient(master.winfo_toplevel())

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=20, pady=(16, 8))
        ctk.CTkLabel(
            header,
            text="Tenant Credentials & Permissions Setup Guide",
            font=theme.font_title(),
            text_color=theme.TEXT_PRIMARY,
        ).pack(anchor="w")
        ctk.CTkLabel(
            header,
            text="Follow these steps to configure Google Domain-Wide Delegation and your Microsoft Entra ID app.",
            font=theme.font_body(),
            text_color=theme.TEXT_MUTED,
        ).pack(anchor="w", pady=(2, 0))

        tabs = ctk.CTkTabview(self)
        tabs.pack(fill="both", expand=True, padx=20, pady=(4, 12))
        gws_tab = tabs.add("Google Workspace (DWD)")
        entra_tab = tabs.add("Microsoft Entra ID (Azure App)")

        self._build_google_tab(gws_tab)
        self._build_entra_tab(entra_tab)

        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.pack(fill="x", padx=20, pady=(0, 14))
        ctk.CTkButton(footer, text="Close", width=110, command=self.destroy).pack(side="right")

    def _copy_text(self, text: str, button: ctk.CTkButton, original_label: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update_idletasks()
        button.configure(text="Copied!")
        self.after(1600, lambda: button.configure(text=original_label))

    def _build_google_tab(self, parent: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        scroll.pack(fill="both", expand=True)

        # Automated Google Cloud Shell quick-setup section
        ctk.CTkLabel(
            scroll,
            text="Quick Setup via Google Cloud Shell (Recommended)",
            font=theme.font_heading(),
            anchor="w",
        ).pack(fill="x", pady=(4, 2))
        ctk.CTkLabel(
            scroll,
            text=(
                "Creates/selects the GCP project, enables all 7 Google Workspace APIs, creates the "
                "Service Account, downloads the JSON key, and prints the Client ID + DWD scopes."
            ),
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            wraplength=730,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        cs_opts = ctk.CTkFrame(scroll, fg_color="transparent")
        cs_opts.pack(fill="x", pady=(0, 6))
        ctk.CTkLabel(cs_opts, text="GCP Project ID:", font=theme.font_body()).pack(
            side="left", padx=(0, 8)
        )
        self._cs_project_var = ctk.StringVar(value="")
        ctk.CTkEntry(
            cs_opts,
            textvariable=self._cs_project_var,
            width=260,
            placeholder_text="Leave blank to auto-generate unique ID",
        ).pack(side="left", padx=(0, 14))

        self._cs_create_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            cs_opts,
            text="Create new project",
            variable=self._cs_create_var,
            font=theme.font_small(),
            command=self._refresh_cloudshell_script,
        ).pack(side="left")

        self._cloudshell_box = ctk.CTkTextbox(scroll, height=220, font=theme.font_mono(), wrap="none")
        self._cloudshell_box.pack(fill="x", pady=(0, 6))
        self._cs_project_var.trace_add("write", lambda *_: self._refresh_cloudshell_script())
        self._refresh_cloudshell_script()

        cs_btns = ctk.CTkFrame(scroll, fg_color="transparent")
        cs_btns.pack(fill="x", pady=(0, 14))
        copy_cs_btn = ctk.CTkButton(
            cs_btns,
            text="Copy Cloud Shell Command",
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
        )
        copy_cs_btn.configure(
            command=lambda: self._copy_text(
                self._current_cloudshell_script(), copy_cs_btn, "Copy Cloud Shell Command"
            )
        )
        copy_cs_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            cs_btns,
            text="Open Cloud Shell",
            width=135,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=lambda: webbrowser.open(CLOUD_SHELL_URL),
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            cs_btns,
            text="Open Admin Console DWD",
            width=185,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=lambda: webbrowser.open(GOOGLE_ADMIN_DWD_URL),
        ).pack(side="left")

        ctk.CTkLabel(
            scroll,
            text="Full DWD OAuth Scopes (paste directly into Google Admin Console → DWD):",
            font=theme.font_subheading(),
            anchor="w",
        ).pack(fill="x", pady=(4, 4))
        scopes_box = ctk.CTkTextbox(scroll, height=78, font=theme.font_mono(), wrap="word")
        scopes_box.insert("1.0", DWD_SCOPES_COMMA_SEPARATED)
        scopes_box.configure(state="disabled")
        scopes_box.pack(fill="x", pady=(0, 6))

        btn_row = ctk.CTkFrame(scroll, fg_color="transparent")
        btn_row.pack(fill="x", pady=(0, 12))
        copy_all_btn = ctk.CTkButton(
            btn_row,
            text="Copy All DWD Scopes (Recommended)",
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
        )
        copy_all_btn.configure(
            command=lambda: self._copy_text(
                DWD_SCOPES_COMMA_SEPARATED, copy_all_btn, "Copy All DWD Scopes (Recommended)"
            )
        )
        copy_all_btn.pack(side="left", padx=(0, 8))

        copy_admin_btn = ctk.CTkButton(
            btn_row,
            text="Copy Admin-Only Scopes (Fast Mode)",
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
        )
        copy_admin_btn.configure(
            command=lambda: self._copy_text(
                ADMIN_ONLY_DWD_SCOPES_COMMA_SEPARATED,
                copy_admin_btn,
                "Copy Admin-Only Scopes (Fast Mode)",
            )
        )
        copy_admin_btn.pack(side="left")

        ctk.CTkLabel(
            scroll, text="Manual Step-by-Step Reference", font=theme.font_subheading(), anchor="w"
        ).pack(fill="x", pady=(4, 4))
        steps_box = ctk.CTkTextbox(scroll, height=200, font=theme.font_body(), wrap="word")
        steps_box.insert("1.0", GOOGLE_DWD_GUIDE_STEPS)
        steps_box.configure(state="disabled")
        steps_box.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            scroll, text="Google Cloud APIs to Enable", font=theme.font_subheading(), anchor="w"
        ).pack(fill="x", pady=(4, 4))
        apis_box = ctk.CTkTextbox(scroll, height=130, font=theme.font_body(), wrap="word")
        apis_box.insert("1.0", "\n".join(f"• {api}" for api in REQUIRED_GCP_APIS))
        apis_box.configure(state="disabled")
        apis_box.pack(fill="x")

    def _current_cloudshell_script(self) -> str:
        return build_gcp_cloudshell_script(
            self._cs_project_var.get(),
            create_project=bool(self._cs_create_var.get()),
        )

    def _refresh_cloudshell_script(self) -> None:
        script = self._current_cloudshell_script()
        self._cloudshell_box.configure(state="normal")
        self._cloudshell_box.delete("1.0", "end")
        self._cloudshell_box.insert("1.0", script)
        self._cloudshell_box.configure(state="disabled")

    def _build_entra_tab(self, parent: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent")
        scroll.pack(fill="both", expand=True)

        ctk.CTkLabel(
            scroll, text="Step-by-Step Azure / Entra ID App Registration", font=theme.font_heading(), anchor="w"
        ).pack(fill="x", pady=(4, 4))
        steps_box = ctk.CTkTextbox(scroll, height=270, font=theme.font_body(), wrap="word")
        steps_box.insert("1.0", AZURE_APP_GUIDE_STEPS)
        steps_box.configure(state="disabled")
        steps_box.pack(fill="x", pady=(0, 12))

        ctk.CTkLabel(
            scroll,
            text="Required Microsoft Graph Application Permissions (Admin Consent Required):",
            font=theme.font_subheading(),
            anchor="w",
        ).pack(fill="x", pady=(4, 4))
        perms_box = ctk.CTkTextbox(scroll, height=140, font=theme.font_mono(), wrap="word")
        perms_box.insert("1.0", ENTRA_PERMISSIONS_CLIPBOARD)
        perms_box.configure(state="disabled")
        perms_box.pack(fill="x", pady=(0, 8))

        copy_perms_btn = ctk.CTkButton(
            scroll,
            text="Copy Microsoft Graph Permissions List",
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
        )
        copy_perms_btn.configure(
            command=lambda: self._copy_text(
                ENTRA_PERMISSIONS_CLIPBOARD,
                copy_perms_btn,
                "Copy Microsoft Graph Permissions List",
            )
        )
        copy_perms_btn.pack(anchor="w")


class PreflightSaveDialog(ctk.CTkToplevel):
    """Modal shown when Save & Validate encounters preflight failures."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        *,
        profile_name: str,
        report: ValidationReport | None,
        error_text: str = "",
        on_save_anyway: Callable[[], None],
    ) -> None:
        super().__init__(master)
        self.title(f"Connection Preflight Issues — {profile_name}")
        self.geometry("760x480")
        self.minsize(620, 380)
        self.transient(master.winfo_toplevel())
        self.grab_set()

        self._on_save_anyway = on_save_anyway

        ctk.CTkLabel(
            self,
            text="Live Connection Validation Found Issues",
            font=theme.font_heading(),
            text_color=theme.DANGER,
            anchor="w",
        ).pack(fill="x", padx=20, pady=(16, 4))
        ctk.CTkLabel(
            self,
            text=(
                "You can fix the credentials/permissions and retry, or save this profile anyway "
                "marked as Failed (useful if waiting for DWD propagation or working offline)."
            ),
            font=theme.font_body(),
            text_color=theme.TEXT_MUTED,
            wraplength=700,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=20, pady=(0, 10))

        box = ctk.CTkTextbox(self, font=theme.font_mono(), wrap="word")
        box.pack(fill="both", expand=True, padx=20, pady=(0, 12))

        lines: list[str] = []
        if error_text:
            lines.append(f"[ERROR] {error_text}")
        if report is not None:
            for f in report.global_findings:
                lines.append(
                    f"[{f.severity.value}] {f.code.value} ({f.service or f.side.value})\n"
                    f"  Message: {f.message}"
                )
                if f.remediation:
                    lines.append(f"  Fix:     {f.remediation}")
                lines.append("")
        box.insert("1.0", "\n".join(lines).strip() or "Unknown preflight error.")
        box.configure(state="disabled")

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(0, 16))
        ctk.CTkButton(
            btn_row,
            text="Fix & Retry",
            width=140,
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
            command=self.destroy,
        ).pack(side="right", padx=(8, 0))
        ctk.CTkButton(
            btn_row,
            text="Save Anyway (Mark Failed)",
            width=200,
            fg_color=theme.WARNING,
            hover_color=theme.DANGER,
            command=self._handle_save_anyway,
        ).pack(side="right")

    def _handle_save_anyway(self) -> None:
        self.destroy()
        self._on_save_anyway()


class ConnectionsView(ctk.CTkFrame):
    """Multi-tenant connection profile manager with search, group/status filters, and live validation."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        *,
        profile_manager: ProfileManager,
        get_active_profile_id: Callable[[], str],
        on_profiles_changed: Callable[[str | None], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._pm = profile_manager
        self._get_active_profile_id = get_active_profile_id
        self._on_profiles_changed = on_profiles_changed
        self._editing_profile_id: str = ""
        self._task = AsyncTaskHandle()
        self._pending_profile: TenantProfile | None = None
        self._secret_visible = False

        self._build_layout()
        self.refresh_profile_list(select_first=True)

    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=0, minsize=310)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # Left pane: profile list + search + group/status filters.
        left = ctk.CTkFrame(self, fg_color=theme.CARD_BG, corner_radius=12, border_width=1, border_color=theme.BORDER)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12), pady=0)
        left.grid_rowconfigure(4, weight=1)
        left.grid_columnconfigure(0, weight=1)

        title_row = ctk.CTkFrame(left, fg_color="transparent")
        title_row.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))
        ctk.CTkLabel(
            title_row, text="Tenant Profiles", font=theme.font_heading(), text_color=theme.TEXT_PRIMARY
        ).pack(side="left")
        ctk.CTkButton(
            title_row,
            text="+ New",
            width=68,
            height=28,
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
            command=self._start_new_profile,
        ).pack(side="right")

        self._search_var = ctk.StringVar()
        self._search_var.trace_add("write", lambda *_: self.refresh_profile_list())
        ctk.CTkEntry(
            left,
            textvariable=self._search_var,
            placeholder_text="Filter by name, group, tag, App ID...",
        ).grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 8))

        filter_row = ctk.CTkFrame(left, fg_color="transparent")
        filter_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 8))
        filter_row.grid_columnconfigure(0, weight=1)
        filter_row.grid_columnconfigure(1, weight=1)

        self._group_filter = ctk.CTkOptionMenu(
            filter_row,
            values=["All Groups"],
            command=lambda _: self.refresh_profile_list(),
        )
        self._group_filter.set("All Groups")
        self._group_filter.grid(row=0, column=0, sticky="ew", padx=(0, 4))

        self._status_filter = ctk.CTkOptionMenu(
            filter_row,
            values=["All Statuses", "Verified", "Unverified", "Failed"],
            command=lambda _: self.refresh_profile_list(),
        )
        self._status_filter.set("All Statuses")
        self._status_filter.grid(row=0, column=1, sticky="ew", padx=(4, 0))

        action_row = ctk.CTkFrame(left, fg_color="transparent")
        action_row.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 8))
        ctk.CTkButton(
            action_row,
            text="Duplicate",
            width=82,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._duplicate_selected,
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            action_row,
            text="Import YAML",
            width=92,
            height=26,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._import_yaml,
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            action_row,
            text="Delete",
            width=66,
            height=26,
            fg_color=theme.DANGER_BG,
            text_color=theme.DANGER,
            hover_color=theme.DANGER_BG,
            command=self._delete_selected,
        ).pack(side="right")

        self._profile_list_frame = ctk.CTkScrollableFrame(left, fg_color="transparent")
        self._profile_list_frame.grid(row=4, column=0, sticky="nsew", padx=8, pady=(0, 10))

        # Right pane: form editor + Save & Validate + Setup Guides.
        right = ctk.CTkFrame(self, fg_color=theme.CARD_BG, corner_radius=12, border_width=1, border_color=theme.BORDER)
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_rowconfigure(1, weight=1)
        right.grid_columnconfigure(0, weight=1)

        top_bar = ctk.CTkFrame(right, fg_color="transparent")
        top_bar.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 8))
        self._editor_title = ctk.CTkLabel(
            top_bar, text="New Tenant Profile", font=theme.font_title(), text_color=theme.TEXT_PRIMARY
        )
        self._editor_title.pack(side="left")

        self._save_btn = ctk.CTkButton(
            top_bar,
            text="Save & Validate",
            width=140,
            fg_color=theme.PRIMARY,
            hover_color=theme.PRIMARY_HOVER,
            command=self._save_and_validate,
        )
        self._save_btn.pack(side="right", padx=(8, 0))

        self._set_active_btn = ctk.CTkButton(
            top_bar,
            text="Set Active",
            width=96,
            fg_color=theme.SUCCESS_BG,
            text_color=theme.SUCCESS,
            hover_color=theme.SUCCESS_BG,
            command=self._set_active_current,
        )
        self._set_active_btn.pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            top_bar,
            text="Setup Guide (DWD & Azure)",
            width=185,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=lambda: SetupGuideDialog(self),
        ).pack(side="right")

        self._form = ctk.CTkScrollableFrame(right, fg_color="transparent")
        self._form.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 8))
        self._form.grid_columnconfigure(0, weight=1)

        self._build_profile_meta_section(self._form)
        self._build_msft_section(self._form)
        self._build_google_section(self._form)

        # Bottom live validation status strip.
        status_bar = ctk.CTkFrame(right, fg_color=theme.SURFACE_BG, corner_radius=8)
        status_bar.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 12))
        self._preflight_status = ctk.CTkLabel(
            status_bar,
            text="Fill in tenant credentials and click Save & Validate to verify connectivity.",
            font=theme.font_small(),
            text_color=theme.TEXT_MUTED,
            anchor="w",
        )
        self._preflight_status.pack(side="left", fill="x", expand=True, padx=12, pady=8)

    def _section_card(self, parent: ctk.CTkFrame, title: str, subtitle: str = "") -> ctk.CTkFrame:
        card = ctk.CTkFrame(parent, fg_color=theme.SURFACE_BG, corner_radius=10, border_width=1, border_color=theme.BORDER)
        card.pack(fill="x", padx=4, pady=(0, 12))
        card.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            card, text=title, font=theme.font_heading(), text_color=theme.TEXT_PRIMARY, anchor="w"
        ).grid(row=0, column=0, columnspan=3, sticky="ew", padx=14, pady=(12, 2))
        if subtitle:
            ctk.CTkLabel(
                card, text=subtitle, font=theme.font_small(), text_color=theme.TEXT_MUTED, anchor="w"
            ).grid(row=1, column=0, columnspan=3, sticky="ew", padx=14, pady=(0, 8))
        return card

    def _build_profile_meta_section(self, parent: ctk.CTkFrame) -> None:
        card = self._section_card(
            parent,
            "1. Profile & Organization",
            "Organize multiple customer tenants by name, group, and filter tags.",
        )

        ctk.CTkLabel(card, text="Profile Name *", font=theme.font_body()).grid(
            row=2, column=0, sticky="w", padx=14, pady=6
        )
        self._name_entry = ctk.CTkEntry(card, placeholder_text="e.g., Contoso Production")
        self._name_entry.grid(row=2, column=1, columnspan=2, sticky="ew", padx=(8, 14), pady=6)

        ctk.CTkLabel(card, text="Group", font=theme.font_body()).grid(
            row=3, column=0, sticky="w", padx=14, pady=6
        )
        self._group_combo = ctk.CTkComboBox(card, values=["Default", "Enterprise", "Sandbox", "Wave 1"])
        self._group_combo.set("Default")
        self._group_combo.grid(row=3, column=1, sticky="ew", padx=(8, 8), pady=6)

        save_sec_frame = ctk.CTkFrame(card, fg_color="transparent")
        save_sec_frame.grid(row=3, column=2, sticky="e", padx=(4, 14), pady=6)
        self._save_secrets_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            save_sec_frame,
            text="Save secrets locally (0600)",
            variable=self._save_secrets_var,
            font=theme.font_small(),
        ).pack(side="left", padx=(0, 4))
        HelpBadge(
            save_sec_frame,
            "ON: Persists Client Secret inside gitignored config/profiles/ (owner-only 0600).\n"
            "OFF: Keeps Client Secret in memory only — you will re-enter it after restarting the app.",
        ).pack(side="left")

        ctk.CTkLabel(card, text="Tags / Filters", font=theme.font_body()).grid(
            row=4, column=0, sticky="w", padx=14, pady=(6, 12))
        self._tags_entry = ctk.CTkEntry(
            card, placeholder_text="Comma-separated tags, e.g., LATAM, Exchange, Pilot"
        )
        self._tags_entry.grid(row=4, column=1, columnspan=2, sticky="ew", padx=(8, 14), pady=(6, 12))

    def _build_msft_section(self, parent: ctk.CTkFrame) -> None:
        card = self._section_card(
            parent,
            "2. Microsoft 365 / Entra ID",
            "App Registration credentials with Microsoft Graph Application permissions.",
        )

        ctk.CTkLabel(card, text="Tenant ID *", font=theme.font_body()).grid(
            row=2, column=0, sticky="w", padx=14, pady=6
        )
        self._tenant_id_entry = ctk.CTkEntry(card, placeholder_text="Directory (tenant) ID GUID")
        self._tenant_id_entry.grid(row=2, column=1, columnspan=2, sticky="ew", padx=(8, 14), pady=6)

        ctk.CTkLabel(card, text="Client / App ID *", font=theme.font_body()).grid(
            row=3, column=0, sticky="w", padx=14, pady=6
        )
        self._client_id_entry = ctk.CTkEntry(card, placeholder_text="Application (client) ID GUID")
        self._client_id_entry.grid(row=3, column=1, columnspan=2, sticky="ew", padx=(8, 14), pady=6)

        ctk.CTkLabel(card, text="Client Secret *", font=theme.font_body()).grid(
            row=4, column=0, sticky="w", padx=14, pady=(6, 12)
        )
        self._secret_entry = ctk.CTkEntry(card, show="•", placeholder_text="Entra ID client secret value")
        self._secret_entry.grid(row=4, column=1, sticky="ew", padx=(8, 6), pady=(6, 12))
        self._secret_toggle_btn = ctk.CTkButton(
            card,
            text="Show",
            width=64,
            fg_color=theme.NEUTRAL_BADGE_BG,
            text_color=theme.TEXT_PRIMARY,
            hover_color=theme.NAV_HOVER_BG,
            command=self._toggle_secret_visibility,
        )
        self._secret_toggle_btn.grid(row=4, column=2, sticky="e", padx=(0, 14), pady=(6, 12))

    def _build_google_section(self, parent: ctk.CTkFrame) -> None:
        card = self._section_card(
            parent,
            "3. Google Workspace (Service Account + DWD)",
            "Service Account JSON key with Domain-Wide Delegation and a Super Admin email.",
        )

        ctk.CTkLabel(card, text="Service Account JSON *", font=theme.font_body()).grid(
            row=2, column=0, sticky="w", padx=14, pady=6
        )
        self._sa_json_entry = ctk.CTkEntry(card, placeholder_text="/path/to/service-account.json")
        self._sa_json_entry.grid(row=2, column=1, sticky="ew", padx=(8, 6), pady=6)
        ctk.CTkButton(card, text="Browse", width=72, command=self._browse_sa_json).grid(
            row=2, column=2, sticky="e", padx=(0, 14), pady=6
        )

        ctk.CTkLabel(card, text="Super Admin Email *", font=theme.font_body()).grid(
            row=3, column=0, sticky="w", padx=14, pady=(6, 12)
        )
        self._super_admin_entry = ctk.CTkEntry(card, placeholder_text="admin@yourdomain.com")
        self._super_admin_entry.grid(row=3, column=1, columnspan=2, sticky="ew", padx=(8, 14), pady=(6, 12))

    def _toggle_secret_visibility(self) -> None:
        self._secret_visible = not self._secret_visible
        self._secret_entry.configure(show="" if self._secret_visible else "•")
        self._secret_toggle_btn.configure(text="Hide" if self._secret_visible else "Show")

    def _browse_sa_json(self) -> None:
        path = filedialog.askopenfilename(
            title="Select Google Service Account JSON Key",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if path:
            self._sa_json_entry.delete(0, "end")
            self._sa_json_entry.insert(0, path)

    def _set_entry(self, entry: ctk.CTkEntry, value: str) -> None:
        entry.delete(0, "end")
        if value:
            entry.insert(0, value)

    def _load_profile_into_form(self, profile: TenantProfile) -> None:
        self._editing_profile_id = profile.id
        self._editor_title.configure(text=profile.name or "New Tenant Profile")
        self._set_entry(self._name_entry, profile.name)

        groups = sorted({"Default", "Enterprise", "Sandbox", "Wave 1", *self._pm.list_groups(), profile.group})
        self._group_combo.configure(values=groups)
        self._group_combo.set(profile.group or "Default")
        self._save_secrets_var.set(profile.save_secrets)
        self._set_entry(self._tags_entry, ", ".join(profile.tags))

        self._set_entry(self._tenant_id_entry, profile.msft.tenant_id)
        self._set_entry(self._client_id_entry, profile.msft.client_id)
        self._set_entry(self._secret_entry, profile.msft.client_secret)

        self._set_entry(self._sa_json_entry, profile.google.service_account_json)
        self._set_entry(self._super_admin_entry, profile.google.super_admin_email)

        if profile.last_verified_at:
            self._preflight_status.configure(
                text=(
                    f"Status: {profile.verification_status.upper()} "
                    f"(last checked {profile.last_verified_at}) — {profile.last_verification_summary}"
                ),
                text_color=theme.status_colors(profile.verification_status)[0],
            )
        else:
            self._preflight_status.configure(
                text="Not yet verified. Click Save & Validate to test Microsoft Graph and Google DWD.",
                text_color=theme.TEXT_MUTED,
            )

    def _read_profile_from_form(self) -> TenantProfile:
        tags = tuple(x.strip() for x in self._tags_entry.get().split(",") if x.strip())
        existing = (
            self._pm.get_profile(self._editing_profile_id)
            if self._editing_profile_id
            else None
        )

        msft = MsftConfig(
            tenant_id=self._tenant_id_entry.get().strip(),
            client_id=self._client_id_entry.get().strip(),
            client_secret=self._secret_entry.get().strip(),
        )
        google = GoogleConfig(
            service_account_json=self._sa_json_entry.get().strip(),
            super_admin_email=self._super_admin_entry.get().strip(),
        )

        profile = TenantProfile(
            id=self._editing_profile_id,
            name=self._name_entry.get().strip(),
            group=self._group_combo.get().strip() or "Default",
            tags=tags,
            verification_status=(
                existing.verification_status if existing else PROFILE_STATUS_UNVERIFIED
            ),
            last_verified_at=existing.last_verified_at if existing else "",
            last_verification_summary=existing.last_verification_summary if existing else "",
            save_secrets=bool(self._save_secrets_var.get()),
            msft=msft,
            google=google,
        )
        if existing is not None:
            profile.mcct = existing.mcct
            profile.sp_od = existing.sp_od
        return profile

    def refresh_profile_list(self, *, select_first: bool = False) -> None:
        groups = ["All Groups", *self._pm.list_groups()]
        current_group = self._group_filter.get()
        self._group_filter.configure(values=groups)
        if current_group not in groups:
            self._group_filter.set("All Groups")
            current_group = "All Groups"

        status_map = {
            "All Statuses": "all",
            "Verified": PROFILE_STATUS_VERIFIED,
            "Unverified": PROFILE_STATUS_UNVERIFIED,
            "Failed": PROFILE_STATUS_FAILED,
        }
        filtered = self._pm.filter_profiles(
            query=self._search_var.get(),
            group="all" if current_group == "All Groups" else current_group,
            status=status_map.get(self._status_filter.get(), "all"),
        )

        for child in self._profile_list_frame.winfo_children():
            child.destroy()

        active_id = self._get_active_profile_id()
        if not filtered:
            ctk.CTkLabel(
                self._profile_list_frame,
                text="No matching tenant profiles.\nClick '+ New' or 'Import YAML' to add one.",
                font=theme.font_body(),
                text_color=theme.TEXT_MUTED,
                justify="center",
            ).pack(pady=28, padx=10)
            if select_first and not self._editing_profile_id:
                self._load_profile_into_form(make_blank_profile())
            return

        for prof in filtered:
            is_selected = prof.id == self._editing_profile_id
            is_active = prof.id == active_id
            border_color = theme.PRIMARY if is_selected else theme.BORDER
            card = ctk.CTkFrame(
                self._profile_list_frame,
                fg_color=theme.NAV_ACTIVE_BG if is_selected else theme.SURFACE_BG,
                corner_radius=8,
                border_width=2 if is_selected else 1,
                border_color=border_color,
            )
            card.pack(fill="x", padx=4, pady=4)

            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=10, pady=(8, 2))
            name_text = f"★ {prof.name}" if is_active else prof.name
            name_lbl = ctk.CTkLabel(
                top,
                text=name_text,
                font=theme.font_subheading(),
                text_color=theme.TEXT_PRIMARY,
                anchor="w",
            )
            name_lbl.pack(side="left", fill="x", expand=True)

            st_fg, st_bg = theme.status_colors(prof.verification_status)
            badge = ctk.CTkLabel(
                top,
                text=prof.verification_status.upper(),
                font=theme.font_small(),
                text_color=st_fg,
                fg_color=st_bg,
                corner_radius=6,
                padx=6,
                pady=2,
            )
            badge.pack(side="right")

            meta_text = f"Group: {prof.group}"
            if prof.tags:
                meta_text += f"  •  {', '.join(prof.tags[:3])}"
            meta_lbl = ctk.CTkLabel(
                card,
                text=meta_text,
                font=theme.font_small(),
                text_color=theme.TEXT_MUTED,
                anchor="w",
            )
            meta_lbl.pack(fill="x", padx=10, pady=(0, 2))

            app_preview = f"App: {prof.msft.client_id[:18]}..." if len(prof.msft.client_id) > 18 else f"App: {prof.msft.client_id or '(unset)'}"
            sub_lbl = ctk.CTkLabel(
                card,
                text=f"{app_preview}  |  {prof.google.super_admin_email or '(no GWS admin)'}",
                font=theme.font_small(),
                text_color=theme.TEXT_MUTED,
                anchor="w",
            )
            sub_lbl.pack(fill="x", padx=10, pady=(0, 8))

            for widget in (card, top, name_lbl, badge, meta_lbl, sub_lbl):
                widget.bind("<Button-1>", lambda _e, pid=prof.id: self._select_profile(pid))

        if select_first:
            target = next((p for p in filtered if p.id == active_id), filtered[0])
            self._select_profile(target.id)

    def _select_profile(self, profile_id: str) -> None:
        prof = self._pm.get_profile(profile_id)
        if prof is not None:
            self._load_profile_into_form(prof)
            self.refresh_profile_list()

    def _start_new_profile(self) -> None:
        self._load_profile_into_form(make_blank_profile())
        self.refresh_profile_list()

    def _set_active_current(self) -> None:
        if not self._editing_profile_id:
            messagebox.showinfo(
                "Save Profile First",
                "Please click 'Save & Validate' before setting this new profile as active.",
            )
            return
        self._on_profiles_changed(self._editing_profile_id)
        self.refresh_profile_list()

    def _duplicate_selected(self) -> None:
        if not self._editing_profile_id:
            return
        dup = self._pm.duplicate_profile(self._editing_profile_id)
        if dup is not None:
            self._editing_profile_id = dup.id
            self._load_profile_into_form(dup)
            self._on_profiles_changed(None)
            self.refresh_profile_list()

    def _delete_selected(self) -> None:
        if not self._editing_profile_id:
            return
        prof = self._pm.get_profile(self._editing_profile_id)
        if prof is None:
            return
        if not messagebox.askyesno("Delete Profile", f"Delete tenant profile '{prof.name}'?"):
            return
        self._pm.delete_profile(prof.id)
        self._editing_profile_id = ""
        self._on_profiles_changed(None)
        self.refresh_profile_list(select_first=True)

    def _import_yaml(self) -> None:
        path = filedialog.askopenfilename(
            title="Import Existing settings.yaml",
            filetypes=[("YAML files", "*.yaml *.yml"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            imported = self._pm.import_yaml_config(path)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("Import Failed", f"Could not import YAML config:\n{exc}")
            return
        self._editing_profile_id = imported.id
        self._load_profile_into_form(imported)
        self._on_profiles_changed(imported.id)
        self.refresh_profile_list()
        messagebox.showinfo(
            "Profile Imported",
            f"Imported '{imported.name}'. Click 'Save & Validate' to test connectivity.",
        )

    def _save_and_validate(self) -> None:
        if self._task.is_running:
            return
        profile = self._read_profile_from_form()
        local_errors = profile.validate_local()
        if local_errors:
            messagebox.showerror(
                "Missing or Invalid Fields",
                "Please fix the following before validating:\n\n• "
                + "\n• ".join(local_errors),
            )
            return

        self._pending_profile = profile
        self._save_btn.configure(state="disabled", text="Validating...")
        self._preflight_status.configure(
            text="Running live MSFT Graph & Google Workspace DWD preflight checks...",
            text_color=theme.PRIMARY,
        )

        async def _coro(_cancel_event: Any, _emit: Any) -> ValidationReport:
            app_cfg = profile.to_app_config()
            msft_auth = EntraIdTokenProvider(app_cfg.msft)
            google_auth = GoogleDwdTokenProvider(app_cfg.google)
            async with AiohttpClient(
                max_retries=max(app_cfg.msft.max_retries, app_cfg.google.max_retries)
            ) as http:
                return await run_preflight(app_cfg, http, msft_auth, google_auth)

        self._task.start(_coro)
        self.after(100, self._poll_preflight)

    def _poll_preflight(self) -> None:
        for ev in self._task.drain_events():
            if ev.kind == "done":
                self._finish_preflight(report=ev.payload)
                return
            if ev.kind == "error":
                self._finish_preflight(report=None, error_text=str(ev.payload))
                return
        if self._task.is_running or not self._task.events.empty():
            self.after(100, self._poll_preflight)

    def _finish_preflight(
        self,
        *,
        report: ValidationReport | None,
        error_text: str = "",
    ) -> None:
        self._save_btn.configure(state="normal", text="Save & Validate")
        profile = self._pending_profile
        self._pending_profile = None
        if profile is None:
            return

        if report is not None and not report.has_errors and not error_text:
            warn_note = (
                f"{report.warning_count} optional warning(s)"
                if report.warning_count
                else "All MSFT & Google checks passed"
            )
            profile.mark_verification(verified=True, summary=warn_note)
            saved = self._pm.save_profile(profile)
            self._editing_profile_id = saved.id
            self._load_profile_into_form(saved)
            self._on_profiles_changed(saved.id)
            self.refresh_profile_list()

            msg = f"Profile '{saved.name}' passed live preflight and was saved as Active."
            if report.warning_count:
                warns = "\n• ".join(
                    f"{f.code.value}: {f.message}"
                    for f in report.global_findings
                    if f.severity == Severity.WARNING
                )
                msg += f"\n\nOptional warnings:\n• {warns}"
            messagebox.showinfo("Connection Verified", msg)
            return

        summary = error_text or f"{report.error_count if report else 1} preflight error(s)"

        def _save_failed() -> None:
            profile.mark_verification(verified=False, summary=summary[:140])
            saved = self._pm.save_profile(profile)
            self._editing_profile_id = saved.id
            self._load_profile_into_form(saved)
            self._on_profiles_changed(saved.id)
            self.refresh_profile_list()

        self._preflight_status.configure(
            text=f"Preflight failed: {summary[:140]}",
            text_color=theme.DANGER,
        )
        PreflightSaveDialog(
            self,
            profile_name=profile.name,
            report=report,
            error_text=error_text,
            on_save_anyway=_save_failed,
        )

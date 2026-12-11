"""Exchange Online <-> Google Workspace (MCCT: Mail, Calendar, Contacts, Tasks) view."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

import customtkinter as ctk

from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.auth.msft_graph import EntraIdTokenProvider
from validator.clients.http import AiohttpClient
from validator.core.config import AppConfig, McctConfig
from validator.core.models import ValidationProgress, ValidationReport
from validator.workloads.mcct.runner import (
    run_mcct_validation,
    validate_mcct_csv_offline,
)
from validator_ui import theme
from validator_ui.profiles import TenantProfile
from validator_ui.views.workload_base import BaseWorkloadView
from validator_ui.widgets import HelpBadge


class McctView(BaseWorkloadView):
    """Validation view for MSFT Exchange Online <-> Google Workspace user mappings."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        *,
        get_active_profile: Callable[[], TenantProfile | None],
        on_open_connections: Callable[[], None],
        on_open_report: Callable[[ValidationReport], None],
        on_report_ready: Callable[[ValidationReport], None] | None = None,
    ) -> None:
        super().__init__(
            master,
            title="Exchange / MCCT Validation (Users & Mailboxes)",
            subtitle=(
                "Validate Microsoft 365 Exchange Online users against Google Workspace targets "
                "(Mail, Calendar, Contacts, Tasks, Primary SMTP, licenses & OU services)."
            ),
            template_key="mcct",
            get_active_profile=get_active_profile,
            on_open_connections=on_open_connections,
            on_open_report=on_open_report,
            on_report_ready=on_report_ready,
        )

    def build_options_panel(self, parent: ctk.CTkFrame) -> None:
        ctk.CTkLabel(
            parent,
            text="MCCT Validation Options",
            font=theme.font_subheading(),
            text_color=theme.TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(10, 6))

        svc_row = ctk.CTkFrame(parent, fg_color="transparent")
        svc_row.pack(fill="x", padx=14, pady=(0, 8))
        ctk.CTkLabel(svc_row, text="Services:", font=theme.font_body()).pack(
            side="left", padx=(0, 6)
        )
        HelpBadge(
            svc_row,
            "ON: Live-probes each checked workload on Exchange & Google.\n"
            "OFF: Skips unchecked workloads so out-of-scope services aren't flagged.",
        ).pack(side="left", padx=(0, 12))
        self._svc_vars: dict[str, ctk.BooleanVar] = {}
        for key, label in (
            ("mail", "Mail"),
            ("calendar", "Calendar"),
            ("contacts", "Contacts"),
            ("tasks", "Tasks"),
        ):
            var = ctk.BooleanVar(value=True)
            self._svc_vars[key] = var
            ctk.CTkCheckBox(svc_row, text=label, variable=var, font=theme.font_body()).pack(
                side="left", padx=(0, 14)
            )

        self._deep_mode_map = {
            "Fast (Admin)": "off",
            "Smart OU": "per_ou",
            "Full Per-User": "per_user",
        }

        toggles = ctk.CTkFrame(parent, fg_color="transparent")
        toggles.pack(fill="x", padx=14, pady=(0, 8))

        self._reject_aliases_var = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(
            toggles,
            text="Reject Aliases (Primary SMTP)",
            variable=self._reject_aliases_var,
            font=theme.font_small(),
        ).pack(side="left", padx=(0, 4))
        HelpBadge(
            toggles,
            "ON: Fails rows using a secondary alias and shows the Primary SMTP to use.\n"
            "OFF: Allows secondary aliases as long as the user resolves in Entra ID.",
        ).pack(side="left", padx=(0, 18))

        ctk.CTkLabel(
            toggles, text="Google OU Probe:", font=theme.font_small(), text_color=theme.TEXT_PRIMARY
        ).pack(side="left", padx=(0, 6))
        self._deep_mode_seg = ctk.CTkSegmentedButton(
            toggles,
            values=list(self._deep_mode_map.keys()),
            height=28,
            font=theme.font_small(),
        )
        self._deep_mode_seg.set("Smart OU")
        self._deep_mode_seg.pack(side="left", padx=(0, 4))
        HelpBadge(
            toggles,
            "Fast (Admin): Directory + Archived User (AU) checks only (no per-app DWD probes).\n"
            "Smart OU (Recommended): Probes active users per OU (2-user confirm on errors) — fast for\n"
            "  20K–100K+ users, but won't catch individual non-archived unlicensed users (e.g. Cloud Identity Free).\n"
            "Full Per-User: Probes every user individually (catches per-user missing licenses & OU issues).",
        ).pack(side="left")

    def run_offline_check(self, csv_path: Path) -> ValidationReport:
        return validate_mcct_csv_offline(csv_path)

    async def run_live_check(
        self,
        csv_path: Path,
        profile: TenantProfile,
        *,
        on_progress: Callable[[ValidationProgress], None],
        cancel_event: asyncio.Event,
        only_row_numbers: set[int] | None,
    ) -> ValidationReport:
        enabled = tuple(k for k, v in self._svc_vars.items() if v.get())
        if not enabled:
            raise ValueError("Select at least one MCCT service (Mail, Calendar, Contacts, or Tasks).")

        base_cfg = profile.to_app_config()
        cfg = AppConfig(
            msft=base_cfg.msft,
            google=base_cfg.google,
            mcct=McctConfig(
                enabled_services=enabled,
                reject_aliases=bool(self._reject_aliases_var.get()),
                check_folder_paths=False,
            ),
            sp_od=base_cfg.sp_od,
        )
        msft_auth = EntraIdTokenProvider(cfg.msft)
        google_auth = GoogleDwdTokenProvider(cfg.google)
        deep_mode = self._deep_mode_map.get(self._deep_mode_seg.get(), "per_ou")
        async with AiohttpClient(
            max_retries=max(cfg.msft.max_retries, cfg.google.max_retries)
        ) as http:
            return await run_mcct_validation(
                csv_path,
                cfg,
                http,
                msft_auth,
                google_auth,
                deep_probe_mode=deep_mode,
                on_progress=on_progress,
                cancel_event=cancel_event,
                only_row_numbers=only_row_numbers,
            )

"""SharePoint Online & OneDrive <-> Google Drive / Shared Drives view."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

import customtkinter as ctk

from validator.auth.google_dwd import GoogleDwdTokenProvider
from validator.auth.msft_graph import EntraIdTokenProvider
from validator.clients.http import AiohttpClient
from validator.core.config import AppConfig, SpOdConfig
from validator.core.models import ValidationProgress, ValidationReport
from validator.workloads.sharepoint_onedrive.runner import (
    run_sp_od_validation,
    validate_sp_od_csv_offline,
)
from validator_ui import theme
from validator_ui.profiles import TenantProfile
from validator_ui.views.workload_base import BaseWorkloadView
from validator_ui.widgets import HelpBadge


class SpOdView(BaseWorkloadView):
    """Validation view for MSFT SharePoint / OneDrive <-> Google Drive / Shared Drive mappings."""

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
            title="SharePoint & OneDrive Validation (Sites & Destinations)",
            subtitle=(
                "Validate SharePoint sites/libraries/folders and OneDrive provisioning against "
                "Google Shared Drives (0A...), My Drive folder IDs, or drive.google.com folder URLs."
            ),
            template_key="sp_od",
            get_active_profile=get_active_profile,
            on_open_connections=on_open_connections,
            on_open_report=on_open_report,
            on_report_ready=on_report_ready,
        )

    def build_options_panel(self, parent: ctk.CTkFrame) -> None:
        ctk.CTkLabel(
            parent,
            text="SharePoint / OneDrive Validation Options",
            font=theme.font_subheading(),
            text_color=theme.TEXT_PRIMARY,
            anchor="w",
        ).pack(fill="x", padx=14, pady=(10, 6))

        self._deep_mode_map = {
            "Fast (Admin)": "off",
            "Smart OU": "per_ou",
            "Full Per-User": "per_user",
        }

        row1 = ctk.CTkFrame(parent, fg_color="transparent")
        row1.pack(fill="x", padx=14, pady=(0, 8))

        self._od_prov_var = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(
            row1,
            text="Validate OneDrive Provisioning & Quota",
            variable=self._od_prov_var,
            font=theme.font_small(),
        ).pack(side="left", padx=(0, 4))
        HelpBadge(
            row1,
            "ON: Probes /users/{id}/drive (via Graph $batch) to confirm OneDrive is provisioned & not locked.\n"
            "OFF: Checks only that the Entra ID user exists and has a license.",
        ).pack(side="left", padx=(0, 18))

        self._target_perms_var = ctk.BooleanVar(value=True)
        ctk.CTkSwitch(
            row1,
            text="Check Shared Drive Roles & Folder Ownership",
            variable=self._target_perms_var,
            font=theme.font_small(),
        ).pack(side="left", padx=(0, 4))
        HelpBadge(
            row1,
            "ON: Verifies Manager/Content manager access on Shared Drives & ownership of My Drive folders (cached per target).\n"
            "OFF: Checks only that the target Shared Drive or folder exists.",
        ).pack(side="left", padx=(0, 18))

        self._preferred_storage_quota = True
        self._storage_quota_var = ctk.BooleanVar(value=False)
        self._storage_quota_switch = ctk.CTkSwitch(
            row1,
            text="Check Target Drive Storage Quota (Full Per-User only)",
            variable=self._storage_quota_var,
            font=theme.font_small(),
            state="disabled",
            command=self._on_storage_quota_toggled,
        )
        self._storage_quota_switch.pack(side="left", padx=(0, 4))
        HelpBadge(
            row1,
            "Available only in Full Per-User mode (skipped automatically in Fast & Smart OU modes).\n"
            "ON: Compares source OneDrive/SharePoint used space against target Google My Drive storageQuota\n"
            "  via drive/v3/about (also serves as the Drive probe; skipped for Shared Drives).\n"
            "OFF: Skips per-user Google Drive storage quota checks.",
        ).pack(side="left")

        row2 = ctk.CTkFrame(parent, fg_color="transparent")
        row2.pack(fill="x", padx=14, pady=(0, 12))

        ctk.CTkLabel(
            row2,
            text="Google Drive OU Probe:",
            font=theme.font_small(),
            text_color=theme.TEXT_PRIMARY,
        ).pack(side="left", padx=(0, 6))
        self._deep_mode_seg = ctk.CTkSegmentedButton(
            row2,
            values=list(self._deep_mode_map.keys()),
            height=28,
            font=theme.font_small(),
            command=self._on_deep_mode_changed,
        )
        self._deep_mode_seg.set("Smart OU")
        self._deep_mode_seg.pack(side="left", padx=(0, 4))
        HelpBadge(
            row2,
            "Fast (Admin): Directory + AU checks only (Shared Drive/folder checks still run via DWD cache).\n"
            "Smart OU (Recommended): Probes Drive per OU (2-user confirm on errors) — fast for 5K–50K+ sites,\n"
            "  but won't catch individual non-archived unlicensed users (e.g. Cloud Identity Free).\n"
            "Full Per-User: Probes Drive for every unique target user individually (enables My Drive storage quota checks).",
        ).pack(side="left")
        self._sync_storage_quota_state()

    def _on_storage_quota_toggled(self) -> None:
        if self._deep_mode_map.get(self._deep_mode_seg.get(), "per_ou") == "per_user":
            self._preferred_storage_quota = bool(self._storage_quota_var.get())

    def _on_deep_mode_changed(self, _label: str) -> None:
        self._sync_storage_quota_state()

    def _sync_storage_quota_state(self) -> None:
        is_per_user = self._deep_mode_map.get(self._deep_mode_seg.get(), "per_ou") == "per_user"
        if is_per_user:
            self._storage_quota_switch.configure(state="normal")
            self._storage_quota_var.set(self._preferred_storage_quota)
        else:
            self._storage_quota_var.set(False)
            self._storage_quota_switch.configure(state="disabled")

    def run_offline_check(self, csv_path: Path) -> ValidationReport:
        report, _ = validate_sp_od_csv_offline(csv_path)
        return report

    async def run_live_check(
        self,
        csv_path: Path,
        profile: TenantProfile,
        *,
        on_progress: Callable[[ValidationProgress], None],
        cancel_event: asyncio.Event,
        only_row_numbers: set[int] | None,
    ) -> ValidationReport:
        base_cfg = profile.to_app_config()
        deep_mode = self._deep_mode_map.get(self._deep_mode_seg.get(), "per_ou")
        cfg = AppConfig(
            msft=base_cfg.msft,
            google=base_cfg.google,
            mcct=base_cfg.mcct,
            sp_od=SpOdConfig(
                check_target_permissions=bool(self._target_perms_var.get()),
                validate_onedrive_provisioning=bool(self._od_prov_var.get()),
                check_target_storage_quota=bool(
                    deep_mode == "per_user" and self._storage_quota_var.get()
                ),
            ),
        )
        msft_auth = EntraIdTokenProvider(cfg.msft)
        google_auth = GoogleDwdTokenProvider(cfg.google)
        async with AiohttpClient(
            max_retries=max(cfg.msft.max_retries, cfg.google.max_retries)
        ) as http:
            return await run_sp_od_validation(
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

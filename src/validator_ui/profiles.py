"""Multi-tenant connection profile manager with filtering, grouping, and 0600 local storage."""

from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from validator.core.config import (
    DEFAULT_ARCHIVED_USER_SKUS,
    DEFAULT_MCCT_SERVICES,
    AppConfig,
    GoogleConfig,
    McctConfig,
    MsftConfig,
    SpOdConfig,
)
from validator.core.csv_engine import is_valid_email

PROFILE_STATUS_UNVERIFIED = "unverified"
PROFILE_STATUS_VERIFIED = "verified"
PROFILE_STATUS_FAILED = "failed"
VALID_STATUSES = {
    PROFILE_STATUS_UNVERIFIED,
    PROFILE_STATUS_VERIFIED,
    PROFILE_STATUS_FAILED,
}

_SAFE_ID_RE = re.compile(r"[^a-z0-9_-]+")


def _sanitize_profile_id(raw: str) -> str:
    cleaned = _SAFE_ID_RE.sub("-", raw.strip().lower()).strip("-_")
    if not cleaned:
        cleaned = f"profile-{uuid.uuid4().hex[:8]}"
    return cleaned[:64]


def _default_profiles_dir() -> Path:
    repo_root = Path(__file__).resolve().parents[2]
    if (repo_root / "config").is_dir():
        return repo_root / "config" / "profiles"
    return Path.home() / ".msft-gws-validator" / "profiles"


@dataclass(slots=True)
class TenantProfile:
    """Named multi-tenant connection profile wrapping MSFT + Google credentials & metadata."""

    id: str = ""
    name: str = ""
    group: str = "Default"
    tags: tuple[str, ...] = ()
    verification_status: str = PROFILE_STATUS_UNVERIFIED
    last_verified_at: str = ""
    last_verification_summary: str = ""
    save_secrets: bool = True
    msft: MsftConfig = field(default_factory=MsftConfig)
    google: GoogleConfig = field(default_factory=GoogleConfig)
    mcct: McctConfig = field(default_factory=McctConfig)
    sp_od: SpOdConfig = field(default_factory=SpOdConfig)

    def to_app_config(self) -> AppConfig:
        return AppConfig(
            msft=self.msft,
            google=self.google,
            mcct=self.mcct,
            sp_od=self.sp_od,
        )

    def validate_local(self) -> list[str]:
        """Validates form fields locally before attempting live preflight or saving."""
        errors: list[str] = []
        if not self.name.strip():
            errors.append("Profile Name is required.")

        errors.extend(self.msft.validate())
        if self.msft.cert_path:
            cert_file = Path(self.msft.cert_path)
            if not cert_file.exists():
                errors.append(f"MSFT certificate file does not exist: {cert_file}")
            elif cert_file.suffix.lower() not in {".pfx", ".p12"} and not self.msft.cert_thumbprint:
                errors.append(
                    "Certificate Thumbprint is required when using a .pem private key."
                )

        errors.extend(self.google.validate())
        if self.google.super_admin_email and not is_valid_email(self.google.super_admin_email):
            errors.append(
                f"Invalid Google Super Admin email syntax: '{self.google.super_admin_email}'."
            )
        if self.google.service_account_json:
            sa_file = Path(self.google.service_account_json)
            if not sa_file.exists():
                errors.append(f"Google Service Account JSON not found: {sa_file}")
            else:
                try:
                    sa_data = json.loads(sa_file.read_text(encoding="utf-8"))
                    if not isinstance(sa_data, dict) or not sa_data.get("client_email") or not sa_data.get("private_key"):
                        errors.append(
                            "Google Service Account JSON is missing required 'client_email' or 'private_key'."
                        )
                except (OSError, ValueError) as exc:
                    errors.append(f"Google Service Account JSON could not be read: {exc}")

        return errors

    def to_storage_dict(self) -> dict[str, Any]:
        """Serializes the profile for local disk storage (respecting save_secrets)."""
        client_secret = self.msft.client_secret if self.save_secrets else ""
        cert_password = self.msft.cert_password if self.save_secrets else ""
        return {
            "profile": {
                "id": self.id,
                "name": self.name.strip(),
                "group": self.group.strip() or "Default",
                "tags": list(self.tags),
                "verification_status": self.verification_status,
                "last_verified_at": self.last_verified_at,
                "last_verification_summary": self.last_verification_summary,
                "save_secrets": self.save_secrets,
            },
            "msft": {
                "tenant_id": self.msft.tenant_id,
                "client_id": self.msft.client_id,
                "client_secret": client_secret,
                "cert_path": self.msft.cert_path,
                "cert_thumbprint": self.msft.cert_thumbprint,
                "cert_password": cert_password,
                "graph_base_url": self.msft.graph_base_url,
                "exchange_service_plan_ids": list(self.msft.exchange_service_plan_ids),
                "sharepoint_service_plan_ids": list(self.msft.sharepoint_service_plan_ids),
                "concurrency": self.msft.concurrency,
                "max_retries": self.msft.max_retries,
            },
            "google": {
                "service_account_json": self.google.service_account_json,
                "super_admin_email": self.google.super_admin_email,
                "customer_id": self.google.customer_id,
                "deep_probe": self.google.deep_probe,
                "archived_user_sku_ids": list(self.google.archived_user_sku_ids),
                "required_workspace_product_ids": list(
                    self.google.required_workspace_product_ids
                ),
                "concurrency": self.google.concurrency,
                "max_retries": self.google.max_retries,
            },
            "mcct": {
                "enabled_services": list(self.mcct.enabled_services),
                "reject_aliases": self.mcct.reject_aliases,
                "check_folder_paths": self.mcct.check_folder_paths,
            },
            "sp_od": {
                "check_target_permissions": self.sp_od.check_target_permissions,
                "validate_onedrive_provisioning": self.sp_od.validate_onedrive_provisioning,
                "check_target_storage_quota": self.sp_od.check_target_storage_quota,
            },
        }

    @classmethod
    def from_storage_dict(cls, data: dict[str, Any], *, fallback_id: str = "") -> TenantProfile:
        meta = data.get("profile") or {}
        app_cfg = AppConfig.from_dict(data)
        status = str(meta.get("verification_status", PROFILE_STATUS_UNVERIFIED)).lower()
        if status not in VALID_STATUSES:
            status = PROFILE_STATUS_UNVERIFIED
        raw_tags = meta.get("tags") or ()
        tags = tuple(str(t).strip() for t in raw_tags if str(t).strip())
        name = str(meta.get("name", "")).strip() or fallback_id or "Untitled Profile"
        pid = _sanitize_profile_id(str(meta.get("id", "")).strip() or fallback_id or name)
        return cls(
            id=pid,
            name=name,
            group=str(meta.get("group", "Default")).strip() or "Default",
            tags=tags,
            verification_status=status,
            last_verified_at=str(meta.get("last_verified_at", "")).strip(),
            last_verification_summary=str(meta.get("last_verification_summary", "")).strip(),
            save_secrets=bool(meta.get("save_secrets", True)),
            msft=app_cfg.msft,
            google=app_cfg.google,
            mcct=app_cfg.mcct,
            sp_od=app_cfg.sp_od,
        )

    def mark_verification(self, *, verified: bool, summary: str = "") -> None:
        self.verification_status = (
            PROFILE_STATUS_VERIFIED if verified else PROFILE_STATUS_FAILED
        )
        self.last_verified_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        self.last_verification_summary = summary


class ProfileManager:
    """Manages local multi-tenant JSON profile files with strict path & permission hygiene."""

    def __init__(self, profiles_dir: str | Path | None = None) -> None:
        self._dir = Path(profiles_dir) if profiles_dir is not None else _default_profiles_dir()
        self._session_secrets: dict[str, tuple[str, str]] = {}

    @property
    def profiles_dir(self) -> Path:
        return self._dir

    def _ensure_dir(self) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self._dir, 0o700)
        except OSError:
            pass

    def _safe_profile_path(self, profile_id: str) -> Path:
        safe_id = _sanitize_profile_id(profile_id)
        base = self._dir.resolve()
        candidate = (base / f"{safe_id}.json").resolve()
        if candidate.parent != base:
            raise ValueError(f"Invalid profile identifier: '{profile_id}'")
        return candidate

    def list_profiles(self) -> list[TenantProfile]:
        if not self._dir.exists():
            return []
        profiles: list[TenantProfile] = []
        for path in sorted(self._dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                profile = TenantProfile.from_storage_dict(data, fallback_id=path.stem)
                if not profile.save_secrets and profile.id in self._session_secrets:
                    secret, cert_pw = self._session_secrets[profile.id]
                    profile.msft.client_secret = secret
                    profile.msft.cert_password = cert_pw
                profiles.append(profile)
            except (OSError, ValueError):
                continue
        profiles.sort(key=lambda p: (p.group.lower(), p.name.lower()))
        return profiles

    def get_profile(self, profile_id: str) -> TenantProfile | None:
        path = self._safe_profile_path(profile_id)
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        profile = TenantProfile.from_storage_dict(data, fallback_id=path.stem)
        if not profile.save_secrets and profile.id in self._session_secrets:
            secret, cert_pw = self._session_secrets[profile.id]
            profile.msft.client_secret = secret
            profile.msft.cert_password = cert_pw
        return profile

    def save_profile(self, profile: TenantProfile) -> TenantProfile:
        self._ensure_dir()
        if not profile.id.strip():
            base_slug = _sanitize_profile_id(profile.name)
            candidate_id = base_slug
            counter = 2
            while self._safe_profile_path(candidate_id).exists():
                candidate_id = f"{base_slug}-{counter}"
                counter += 1
            profile.id = candidate_id
        else:
            profile.id = _sanitize_profile_id(profile.id)

        if not profile.save_secrets:
            self._session_secrets[profile.id] = (
                profile.msft.client_secret,
                profile.msft.cert_password,
            )
        else:
            self._session_secrets.pop(profile.id, None)

        path = self._safe_profile_path(profile.id)
        payload = json.dumps(profile.to_storage_dict(), indent=2)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(path, flags, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
        finally:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return profile

    def delete_profile(self, profile_id: str) -> bool:
        path = self._safe_profile_path(profile_id)
        self._session_secrets.pop(_sanitize_profile_id(profile_id), None)
        if path.exists():
            path.unlink()
            return True
        return False

    def duplicate_profile(self, profile_id: str, new_name: str = "") -> TenantProfile | None:
        existing = self.get_profile(profile_id)
        if existing is None:
            return None
        copy = TenantProfile.from_storage_dict(existing.to_storage_dict())
        copy.id = ""
        copy.name = new_name.strip() or f"{existing.name} (Copy)"
        copy.verification_status = PROFILE_STATUS_UNVERIFIED
        copy.last_verified_at = ""
        copy.last_verification_summary = ""
        copy.msft.client_secret = existing.msft.client_secret
        copy.msft.cert_password = existing.msft.cert_password
        return self.save_profile(copy)

    def import_yaml_config(
        self,
        yaml_path: str | Path,
        *,
        name: str = "",
        group: str = "Imported",
    ) -> TenantProfile:
        """Imports an existing CLI settings.yaml into a managed TenantProfile."""
        from validator.core.config import load_config

        src = Path(yaml_path)
        cfg = load_config(src)
        profile = TenantProfile(
            name=name.strip() or src.stem.replace("_", " ").replace("-", " ").title(),
            group=group.strip() or "Imported",
            msft=cfg.msft,
            google=cfg.google,
            mcct=cfg.mcct,
            sp_od=cfg.sp_od,
        )
        return self.save_profile(profile)

    def list_groups(self) -> list[str]:
        groups = {p.group for p in self.list_profiles() if p.group}
        return sorted(groups, key=str.lower)

    def filter_profiles(
        self,
        *,
        query: str = "",
        group: str = "",
        status: str = "",
    ) -> list[TenantProfile]:
        q = query.strip().lower()
        g = group.strip().lower()
        s = status.strip().lower()
        matched: list[TenantProfile] = []
        for p in self.list_profiles():
            if g and g != "all" and p.group.lower() != g:
                continue
            if s and s != "all" and p.verification_status.lower() != s:
                continue
            if q:
                haystack = " ".join(
                    [
                        p.name,
                        p.group,
                        " ".join(p.tags),
                        p.msft.tenant_id,
                        p.msft.client_id,
                        p.google.super_admin_email,
                    ]
                ).lower()
                if q not in haystack:
                    continue
            matched.append(p)
        return matched


def make_blank_profile(name: str = "", group: str = "Default") -> TenantProfile:
    """Returns a fresh blank TenantProfile pre-populated with sensible defaults."""
    return TenantProfile(
        name=name,
        group=group,
        msft=MsftConfig(),
        google=GoogleConfig(archived_user_sku_ids=DEFAULT_ARCHIVED_USER_SKUS),
        mcct=McctConfig(enabled_services=DEFAULT_MCCT_SERVICES),
        sp_od=SpOdConfig(),
    )

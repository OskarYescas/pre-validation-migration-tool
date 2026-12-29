"""Configuration loading for MSFT and Google Workspace validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_ARCHIVED_USER_SKUS = ("1010340001", "1010340002")
DEFAULT_MCCT_SERVICES = ("mail", "calendar", "contacts", "tasks")


@dataclass(slots=True)
class MsftConfig:
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    cert_path: str = ""
    cert_thumbprint: str = ""
    cert_password: str = ""
    graph_base_url: str = "https://graph.microsoft.com/v1.0"
    exchange_service_plan_ids: tuple[str, ...] = ()
    sharepoint_service_plan_ids: tuple[str, ...] = ()
    concurrency: int = 24
    max_retries: int = 4
    use_graph_batch: bool = True
    graph_batch_threshold: int = 5
    bulk_prefetch_threshold: int = 25

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.tenant_id:
            errors.append("msft.tenant_id is required")
        if not self.client_id:
            errors.append("msft.client_id is required")
        if not self.client_secret and not self.cert_path:
            errors.append("msft.client_secret or msft.cert_path is required")
        return errors


@dataclass(slots=True)
class GoogleConfig:
    service_account_json: str = ""
    super_admin_email: str = ""
    customer_id: str = "my_customer"
    deep_probe: bool = False
    deep_probe_mode: str = ""  # "", "off", "per_ou", "per_user"
    archived_user_sku_ids: tuple[str, ...] = DEFAULT_ARCHIVED_USER_SKUS
    required_workspace_product_ids: tuple[str, ...] = ()
    concurrency: int = 24
    max_retries: int = 4
    bulk_prefetch_threshold: int = 25

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not self.service_account_json:
            errors.append("google.service_account_json is required")
        if not self.super_admin_email:
            errors.append("google.super_admin_email is required")
        return errors


@dataclass(slots=True)
class McctConfig:
    enabled_services: tuple[str, ...] = DEFAULT_MCCT_SERVICES
    reject_aliases: bool = True
    check_folder_paths: bool = True


@dataclass(slots=True)
class SpOdConfig:
    check_target_permissions: bool = True
    validate_onedrive_provisioning: bool = True
    check_target_storage_quota: bool = True


@dataclass(slots=True)
class AppConfig:
    msft: MsftConfig = field(default_factory=MsftConfig)
    google: GoogleConfig = field(default_factory=GoogleConfig)
    mcct: McctConfig = field(default_factory=McctConfig)
    sp_od: SpOdConfig = field(default_factory=SpOdConfig)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppConfig:
        msft_raw = data.get("msft") or {}
        google_raw = data.get("google") or {}
        mcct_raw = data.get("mcct") or {}
        sp_raw = data.get("sp_od") or {}

        msft = MsftConfig(
            tenant_id=str(msft_raw.get("tenant_id", "")).strip(),
            client_id=str(msft_raw.get("client_id", "")).strip(),
            client_secret=str(msft_raw.get("client_secret", "")).strip(),
            cert_path=str(msft_raw.get("cert_path", "")).strip(),
            cert_thumbprint=str(msft_raw.get("cert_thumbprint", "")).strip(),
            cert_password=str(msft_raw.get("cert_password", "")).strip(),
            graph_base_url=str(
                msft_raw.get("graph_base_url", "https://graph.microsoft.com/v1.0")
            ).rstrip("/"),
            exchange_service_plan_ids=tuple(
                str(x).lower() for x in (msft_raw.get("exchange_service_plan_ids") or ())
            ),
            sharepoint_service_plan_ids=tuple(
                str(x).lower() for x in (msft_raw.get("sharepoint_service_plan_ids") or ())
            ),
            concurrency=max(1, int(msft_raw.get("concurrency", 24))),
            max_retries=max(0, int(msft_raw.get("max_retries", 4))),
            use_graph_batch=bool(msft_raw.get("use_graph_batch", True)),
            graph_batch_threshold=max(1, int(msft_raw.get("graph_batch_threshold", 5))),
            bulk_prefetch_threshold=max(0, int(msft_raw.get("bulk_prefetch_threshold", 25))),
        )
        google = GoogleConfig(
            service_account_json=str(google_raw.get("service_account_json", "")).strip(),
            super_admin_email=str(google_raw.get("super_admin_email", "")).strip(),
            customer_id=str(google_raw.get("customer_id", "my_customer")).strip(),
            deep_probe=bool(google_raw.get("deep_probe", False)),
            deep_probe_mode=str(google_raw.get("deep_probe_mode", "")).strip().lower(),
            archived_user_sku_ids=tuple(
                str(x)
                for x in (
                    google_raw.get("archived_user_sku_ids")
                    or DEFAULT_ARCHIVED_USER_SKUS
                )
            ),
            required_workspace_product_ids=tuple(
                str(x) for x in (google_raw.get("required_workspace_product_ids") or ())
            ),
            concurrency=max(1, int(google_raw.get("concurrency", 24))),
            max_retries=max(0, int(google_raw.get("max_retries", 4))),
            bulk_prefetch_threshold=max(0, int(google_raw.get("bulk_prefetch_threshold", 25))),
        )
        services = tuple(
            str(s).strip().lower()
            for s in (mcct_raw.get("enabled_services") or DEFAULT_MCCT_SERVICES)
        )
        mcct = McctConfig(
            enabled_services=services,
            reject_aliases=bool(mcct_raw.get("reject_aliases", True)),
            check_folder_paths=bool(mcct_raw.get("check_folder_paths", True)),
        )
        sp_od = SpOdConfig(
            check_target_permissions=bool(sp_raw.get("check_target_permissions", True)),
            validate_onedrive_provisioning=bool(
                sp_raw.get("validate_onedrive_provisioning", True)
            ),
            check_target_storage_quota=bool(
                sp_raw.get("check_target_storage_quota", True)
            ),
        )
        return cls(msft=msft, google=google, mcct=mcct, sp_od=sp_od)


def load_config(path: str | Path) -> AppConfig:
    """Loads a YAML configuration file into AppConfig."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError(
            "PyYAML is required to read YAML config files. Run: pip install PyYAML"
        ) from exc
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise TypeError("Configuration root must be a YAML mapping")
    return AppConfig.from_dict(raw)

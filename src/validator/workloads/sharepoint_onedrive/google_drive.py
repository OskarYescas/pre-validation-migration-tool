"""Google Drive / Shared Drive target validator with in-run deduplication caching & Smart OU mode."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from validator.auth.google_dwd import (
    DRIVE_DWD_SCOPES,
    GoogleTokenProvider,
    acquire_google_token,
)
from validator.clients.http import HttpClient, HttpResponse
from validator.core.config import GoogleConfig, SpOdConfig
from validator.core.models import Finding, IssueCode, Severity, Side
from validator.workloads.google_common import (
    check_google_user_licenses,
    format_google_error,
    is_google_quota_error,
)
from validator.workloads.prefetch import GoogleUserDirectory

# Drive API roles that allow migration writes into a Shared Drive.
WRITABLE_SHARED_DRIVE_ROLES = {"organizer", "fileorganizer"}
MAX_PERMISSION_PAGES = 50
OU_CACHEABLE_CODES = frozenset(
    {
        IssueCode.SERVICE_DISABLED_IN_OU,
        IssueCode.API_NOT_ENABLED,
        IssueCode.DWD_NOT_PROPAGATED,
    }
)
STORAGE_QUOTA_WARN_RATIO = 0.90
_GIB = 1024**3


@dataclass(frozen=True, slots=True)
class DriveStorageQuota:
    """Target Google Drive storageQuota returned by Drive API v3 about.get."""

    limit_bytes: int | None
    usage_bytes: int
    usage_in_drive_bytes: int = 0
    usage_in_trash_bytes: int = 0

    @property
    def remaining_bytes(self) -> int | None:
        if self.limit_bytes is None or self.limit_bytes <= 0:
            return None
        return max(0, self.limit_bytes - self.usage_bytes)


def format_bytes_human(num_bytes: int) -> str:
    """Formats byte counts using base-1024 units matching Google Workspace quota limits (e.g. 15.00 GB)."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if val < 1024.0 or unit == "PB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


def _parse_int_opt(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return parsed if parsed >= 0 else None


def parse_drive_storage_quota(payload: dict[str, Any]) -> DriveStorageQuota | None:
    """Parses Google Drive API v3 about.get storageQuota payload; returns None if absent."""
    sq = payload.get("storageQuota")
    if not isinstance(sq, dict) or not sq:
        return None
    limit_val = _parse_int_opt(sq.get("limit"))
    if limit_val is not None and limit_val <= 0:
        limit_val = None
    usage_val = _parse_int_opt(sq.get("usage")) or 0
    drive_val = _parse_int_opt(sq.get("usageInDrive")) or 0
    trash_val = _parse_int_opt(sq.get("usageInDriveTrash")) or 0
    return DriveStorageQuota(
        limit_bytes=limit_val,
        usage_bytes=usage_val,
        usage_in_drive_bytes=drive_val,
        usage_in_trash_bytes=trash_val,
    )


def evaluate_storage_quota(
    target_user: str,
    quota: DriveStorageQuota | None,
    source_used_bytes: int | None = None,
    *,
    warn_ratio: float = STORAGE_QUOTA_WARN_RATIO,
) -> list[Finding]:
    """Compares source used bytes against target Google Drive storageQuota (My Drive targets)."""
    if quota is None or quota.limit_bytes is None or quota.limit_bytes <= 0:
        return []

    limit = quota.limit_bytes
    usage = quota.usage_bytes
    remaining = max(0, limit - usage)
    trash_note = (
        f" (Note: {format_bytes_human(quota.usage_in_trash_bytes)} is currently in Drive Trash.)"
        if quota.usage_in_trash_bytes >= _GIB
        else ""
    )

    if usage >= limit:
        return [
            Finding(
                code=IssueCode.TARGET_STORAGE_QUOTA_EXCEEDED,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="drive",
                message=(
                    f"Target Google user '{target_user}' has already reached or exceeded their "
                    f"Drive storage quota ({format_bytes_human(usage)} used / "
                    f"{format_bytes_human(limit)} limit).{trash_note}"
                ),
                remediation=(
                    "Increase the user's Google Workspace storage limit (OU storage limit or "
                    "license upgrade) or free up space before migrating."
                ),
            )
        ]

    if source_used_bytes is not None and source_used_bytes > remaining:
        return [
            Finding(
                code=IssueCode.TARGET_STORAGE_QUOTA_EXCEEDED,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="drive",
                message=(
                    f"Insufficient Google Drive storage for '{target_user}': source uses "
                    f"{format_bytes_human(source_used_bytes)}, but only "
                    f"{format_bytes_human(remaining)} remains ({format_bytes_human(usage)} used / "
                    f"{format_bytes_human(limit)} limit).{trash_note}"
                ),
                remediation=(
                    "Increase the user's Google Workspace storage limit (OU storage limit or "
                    "license upgrade) or free up space before migrating."
                ),
            )
        ]

    projected = usage + (source_used_bytes or 0)
    ratio = projected / limit
    if ratio >= warn_ratio:
        pct = round(ratio * 100)
        if source_used_bytes is not None and source_used_bytes > 0:
            msg = (
                f"Google Drive storage for '{target_user}' will reach {pct}% of quota after "
                f"migration (source {format_bytes_human(source_used_bytes)} + current "
                f"{format_bytes_human(usage)} / {format_bytes_human(limit)} limit).{trash_note}"
            )
        else:
            msg = (
                f"Google Drive storage for '{target_user}' is already at {pct}% of quota "
                f"({format_bytes_human(usage)} used / {format_bytes_human(limit)} limit).{trash_note}"
            )
        return [
            Finding(
                code=IssueCode.TARGET_STORAGE_QUOTA_LOW,
                severity=Severity.WARNING,
                side=Side.TARGET_GWS,
                service="drive",
                message=msg,
                remediation=(
                    "Consider increasing the user's Google Workspace storage limit before "
                    "migration to leave headroom for metadata and file versions."
                ),
            )
        ]
    return []


def _clone_findings(items: list[Finding]) -> list[Finding]:
    return [
        Finding(
            code=f.code,
            severity=f.severity,
            side=f.side,
            message=f.message,
            remediation=f.remediation,
            service=f.service,
            details=dict(f.details),
        )
        for f in items
    ]


class GoogleDriveValidator:
    """Validates target Google user, Drive license/OU, Shared Drive IDs, and access levels.

    Uses per-run deduplication caches for user checks, OU Drive probes, Shared Drives,
    and target folders so 5,000+ SharePoint rows sharing a handful of migration admins
    execute in seconds instead of making tens of thousands of redundant Google API calls.
    """

    def __init__(
        self,
        http: HttpClient,
        google_config: GoogleConfig,
        sp_config: SpOdConfig,
        token_provider: GoogleTokenProvider,
        admin_token: str,
        *,
        deep_probe: bool = False,
        deep_probe_mode: str = "",
        directory: GoogleUserDirectory | None = None,
        get_admin_headers: Callable[[], Awaitable[dict[str, str]]] | None = None,
    ) -> None:
        self._http = http
        self._cfg = google_config
        self._sp = sp_config
        self._tokens = token_provider
        self._static_admin_headers = {"Authorization": f"Bearer {admin_token}"}
        self._get_admin_headers_cb = get_admin_headers
        self._directory = directory
        if deep_probe_mode in {"off", "per_ou", "per_user"}:
            self._deep_mode = deep_probe_mode
        else:
            self._deep_mode = "per_user" if deep_probe else "off"

        # In-run memoization caches + per-key asyncio locks (tokens stay in expiry-aware GoogleDwdTokenProvider)
        self._user_cache: dict[str, tuple[list[Finding], bool]] = {}
        self._user_locks: dict[str, asyncio.Lock] = {}

        self._ou_drive_cache: dict[str, tuple[str, list[Finding]]] = {}
        self._ou_drive_pending: dict[str, tuple[str, list[Finding]]] = {}
        self._ou_locks: dict[str, asyncio.Lock] = {}

        self._sd_cache: dict[tuple[str, str], list[Finding]] = {}
        self._sd_locks: dict[tuple[str, str], asyncio.Lock] = {}

        self._folder_cache: dict[tuple[str, str, str], tuple[list[Finding], bool]] = {}
        self._folder_locks: dict[tuple[str, str, str], asyncio.Lock] = {}

        self._quota_cache: dict[str, tuple[DriveStorageQuota | None, list[Finding]]] = {}
        self._quota_locks: dict[str, asyncio.Lock] = {}

    async def _admin_headers(self) -> dict[str, str]:
        if self._get_admin_headers_cb is not None:
            return await self._get_admin_headers_cb()
        return self._static_admin_headers

    async def _lookup_user(
        self, target_user: str
    ) -> tuple[dict[str, Any] | None, HttpResponse]:
        if self._directory is not None and self._directory.users_prefetched:
            user = self._directory.lookup_user(target_user)
            if user is not None:
                return user, HttpResponse(status=200, body="{}")
            return None, HttpResponse(status=404, body="{}")

        encoded = quote(target_user.strip(), safe="")
        resp = await self._http.request(
            "GET",
            f"https://admin.googleapis.com/admin/directory/v1/users/{encoded}",
            headers=await self._admin_headers(),
        )
        if resp.ok:
            return resp.json(), resp
        return None, resp

    async def _check_user_and_drive_ou(
        self, target_user: str
    ) -> tuple[list[Finding], bool]:
        """Returns (findings, user_exists) cached per target_user."""
        key = target_user.strip().lower()
        if key not in self._user_cache:
            lock = self._user_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._user_locks[key] = lock
            async with lock:
                if key not in self._user_cache:
                    self._user_cache[key] = await self._compute_user_and_drive_ou(target_user)
        findings, exists = self._user_cache[key]
        return _clone_findings(findings), exists

    async def _compute_user_and_drive_ou(
        self, target_user: str
    ) -> tuple[list[Finding], bool]:
        findings: list[Finding] = []
        user, user_resp = await self._lookup_user(target_user)
        if user is None:
            if user_resp.status == 404:
                findings.append(
                    Finding(
                        code=IssueCode.TARGET_USER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="directory",
                        message=f"Target Google user '{target_user}' does not exist.",
                        remediation="Provision the target user in Google Workspace before migrating.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        code=(
                            IssueCode.TARGET_THROTTLED
                            if is_google_quota_error(user_resp)
                            else IssueCode.TARGET_API_ERROR
                        ),
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="directory",
                        message=(
                            f"Admin SDK users.get returned HTTP {user_resp.status}: "
                            f"{format_google_error(user_resp)}"
                        ),
                    )
                )
            return findings, False

        is_suspended = user.get("suspended") is True
        is_archived = user.get("archived") is True
        if is_suspended:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_SUSPENDED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="directory",
                    message=f"Target user '{target_user}' is suspended.",
                    remediation="Unsuspend the user before migrating Drive content.",
                )
            )
        if is_archived:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_ARCHIVED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="directory",
                    message=f"Target user '{target_user}' is archived (AU status).",
                    remediation="Assign an active Google Workspace license with Drive access.",
                )
            )

        # Enterprise License Manager check (O(1) when bulk-prefetched).
        license_findings = await self._check_licenses(target_user, skip_au_check=is_archived)
        findings.extend(license_findings)
        has_license_issue = any(
            f.code in {IssueCode.TARGET_USER_ARCHIVED, IssueCode.UNLICENSED_TARGET}
            for f in license_findings
        )

        if self._deep_mode == "per_user":
            token_or_err = await self._mint_drive_token(target_user)
            if isinstance(token_or_err, Finding):
                findings.append(token_or_err)
                return findings, True
            findings.extend(await self._probe_drive_service(target_user, token_or_err))
        elif (
            self._deep_mode == "per_ou"
            and not is_suspended
            and not is_archived
            and not has_license_issue
        ):
            ou_path = str(user.get("orgUnitPath") or "/").strip() or "/"
            findings.extend(await self._probe_ou_drive_once(ou_path, target_user))

        return findings, True

    async def _mint_drive_token(self, target_user: str) -> str | Finding:
        try:
            return await acquire_google_token(
                self._tokens, target_user, DRIVE_DWD_SCOPES, http=self._http
            )
        except Exception as exc:  # noqa: BLE001
            return Finding(
                code=IssueCode.DWD_NOT_PROPAGATED,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="drive",
                message=f"Failed to mint Drive DWD token for '{target_user}': {exc}",
                remediation="Authorize drive.readonly scope in DWD and allow up to 24h.",
            )

    async def _probe_ou_drive_once(
        self, ou_path: str, representative_email: str
    ) -> list[Finding]:
        if ou_path not in self._ou_drive_cache:
            lock = self._ou_locks.get(ou_path)
            if lock is None:
                lock = asyncio.Lock()
                self._ou_locks[ou_path] = lock
            async with lock:
                if ou_path not in self._ou_drive_cache:
                    tok = await self._mint_drive_token(representative_email)
                    raw = (
                        [tok]
                        if isinstance(tok, Finding)
                        else await self._probe_drive_service(representative_email, tok)
                    )
                    transient = [f for f in raw if f.code not in OU_CACHEABLE_CODES]
                    structural = [f for f in raw if f.code in OU_CACHEABLE_CODES]

                    pending = self._ou_drive_pending.get(ou_path)
                    if not raw:
                        self._ou_drive_pending.pop(ou_path, None)
                        self._ou_drive_cache[ou_path] = (representative_email, [])
                        return []
                    if transient and not structural:
                        return raw
                    if pending is None:
                        self._ou_drive_pending[ou_path] = (representative_email, structural)
                        return raw

                    first_email, first_structural = pending
                    if first_email.lower() == representative_email.lower():
                        return raw

                    self._ou_drive_pending.pop(ou_path, None)
                    first_keys = {(f.code, f.service) for f in first_structural}
                    confirmed = [f for f in structural if (f.code, f.service) in first_keys]
                    if not transient or confirmed:
                        label = (
                            f"{first_email}, {representative_email}"
                            if confirmed
                            else representative_email
                        )
                        self._ou_drive_cache[ou_path] = (label, confirmed)
                    return raw

        sampled_label, cached_findings = self._ou_drive_cache[ou_path]
        return [
            Finding(
                code=f.code,
                severity=f.severity,
                side=f.side,
                service=f.service,
                message=f"[OU {ou_path}] (confirmed via {sampled_label}) {f.message}",
                remediation=f.remediation,
            )
            for f in cached_findings
        ]

    async def _probe_drive_service(self, target_user: str, drive_token: str) -> list[Finding]:
        probe_resp = await self._http.request(
            "GET",
            "https://www.googleapis.com/drive/v3/files",
            headers={"Authorization": f"Bearer {drive_token}"},
            params={"pageSize": "1", "fields": "files(id)"},
        )
        if probe_resp.ok:
            return []
        lower = probe_resp.body.lower()
        if any(
            marker in lower
            for marker in (
                "service has been disabled",
                "service disabled",
                "drive service",
                "not enabled for",
            )
        ):
            return [
                Finding(
                    code=IssueCode.SERVICE_DISABLED_IN_OU,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=f"Google Drive is disabled or unlicensed for '{target_user}'.",
                    remediation="Enable Drive in the user's OU and assign a Drive-eligible license.",
                )
            ]
        if is_google_quota_error(probe_resp):
            return [
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=(
                        f"Rate/quota limit probing Drive for '{target_user}' "
                        f"(HTTP {probe_resp.status}): {format_google_error(probe_resp)}"
                    ),
                    remediation="Lower google.concurrency and retry.",
                )
            ]
        return [
            Finding(
                code=IssueCode.TARGET_SERVICE_UNREACHABLE,
                severity=Severity.ERROR,
                side=Side.TARGET_GWS,
                service="drive",
                message=(
                    f"Drive probe failed for '{target_user}': HTTP {probe_resp.status} "
                    f"{format_google_error(probe_resp)}"
                ),
            )
        ]

    async def _check_licenses(
        self, target_user: str, *, skip_au_check: bool = False
    ) -> list[Finding]:
        if self._directory is not None and self._directory.au_prefetched:
            findings: list[Finding] = []
            if not skip_au_check:
                au_sku = self._directory.lookup_au_sku(target_user)
                if au_sku and au_sku in set(self._cfg.archived_user_sku_ids):
                    findings.append(
                        Finding(
                            code=IssueCode.TARGET_USER_ARCHIVED,
                            severity=Severity.ERROR,
                            side=Side.TARGET_GWS,
                            service="licensing",
                            message=(
                                f"Target user '{target_user}' holds Archived User SKU '{au_sku}'."
                            ),
                            remediation="Replace Archived User SKU with an active Workspace license.",
                        )
                    )
            for pid in self._cfg.required_workspace_product_ids:
                has_prod = self._directory.has_required_product(pid, target_user)
                if has_prod is False:
                    findings.append(
                        Finding(
                            code=IssueCode.UNLICENSED_TARGET,
                            severity=Severity.ERROR,
                            side=Side.TARGET_GWS,
                            service="licensing",
                            message=(
                                f"Target user '{target_user}' is missing required Google license "
                                f"for productId '{pid}'."
                            ),
                            remediation="Assign the required Workspace license before migration.",
                        )
                    )
            return findings

        return await check_google_user_licenses(
            self._http,
            self._cfg,
            await self._admin_headers(),
            target_user,
            skip_au_check=skip_au_check,
        )

    async def validate_target(
        self,
        target_user: str,
        *,
        shared_drive_id: str = "",
        folder_id: str = "",
        target_meta: dict[str, Any] | None = None,
    ) -> list[Finding]:
        findings, exists = await self._check_user_and_drive_ou(target_user)
        if not exists:
            return findings

        has_non_root_folder = bool(folder_id and folder_id.lower() != "root")
        needs_quota = self._sp.check_target_storage_quota and not shared_drive_id
        needs_drive_token = bool(shared_drive_id or has_non_root_folder or needs_quota)
        drive_token = ""
        if needs_drive_token:
            token_or_err = await self._mint_drive_token(target_user)
            if isinstance(token_or_err, Finding):
                findings.append(token_or_err)
                return findings
            drive_token = token_or_err

        # Validate Shared Drive existence & Manager / Content Manager role (cached per user+drive).
        is_shared_drive_target = bool(shared_drive_id)
        if shared_drive_id and drive_token:
            findings.extend(
                await self._check_shared_drive_cached(target_user, shared_drive_id, drive_token)
            )

        # Validate target folder existence (and ownership when targeting My Drive, cached).
        if has_non_root_folder and drive_token:
            folder_findings, folder_in_sd = await self._check_target_folder_cached(
                target_user,
                folder_id,
                drive_token,
                in_shared_drive=bool(shared_drive_id),
            )
            findings.extend(folder_findings)
            if folder_in_sd:
                is_shared_drive_target = True

        # Check My Drive storageQuota (skipped for Shared Drives, which use org pooled storage).
        if self._sp.check_target_storage_quota and not is_shared_drive_target and drive_token:
            quota, quota_findings = await self._get_storage_quota_cached(target_user, drive_token)
            findings.extend(quota_findings)
            if target_meta is not None:
                target_meta["quota"] = quota
            elif quota is not None:
                findings.extend(evaluate_storage_quota(target_user, quota, None))

        return findings

    async def _get_storage_quota_cached(
        self, target_user: str, drive_token: str
    ) -> tuple[DriveStorageQuota | None, list[Finding]]:
        key = target_user.strip().lower()
        if key not in self._quota_cache:
            lock = self._quota_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._quota_locks[key] = lock
            async with lock:
                if key not in self._quota_cache:
                    self._quota_cache[key] = await self._fetch_storage_quota(
                        target_user, drive_token
                    )
        quota, cached_findings = self._quota_cache[key]
        return quota, _clone_findings(cached_findings)

    async def _fetch_storage_quota(
        self, target_user: str, drive_token: str
    ) -> tuple[DriveStorageQuota | None, list[Finding]]:
        resp = await self._http.request(
            "GET",
            "https://www.googleapis.com/drive/v3/about",
            headers={"Authorization": f"Bearer {drive_token}"},
            params={"fields": "storageQuota"},
        )
        if resp.ok:
            try:
                payload = resp.json()
            except ValueError:
                return None, []
            return parse_drive_storage_quota(payload), []

        lower = resp.body.lower()
        if any(
            marker in lower
            for marker in (
                "service has been disabled",
                "service disabled",
                "drive service",
                "not enabled for",
            )
        ):
            return None, [
                Finding(
                    code=IssueCode.SERVICE_DISABLED_IN_OU,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=f"Google Drive is disabled or unlicensed for '{target_user}'.",
                    remediation="Enable Drive in the user's OU and assign a Drive-eligible license.",
                )
            ]
        if is_google_quota_error(resp):
            return None, [
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=(
                        f"Rate/quota limit checking Drive storage quota for '{target_user}' "
                        f"(HTTP {resp.status}): {format_google_error(resp)}"
                    ),
                    remediation="Lower google.concurrency and retry.",
                )
            ]
        return None, []

    async def _check_shared_drive_cached(
        self, target_user: str, shared_drive_id: str, drive_token: str
    ) -> list[Finding]:
        key = (target_user.strip().lower(), shared_drive_id.strip())
        if key not in self._sd_cache:
            lock = self._sd_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._sd_locks[key] = lock
            async with lock:
                if key not in self._sd_cache:
                    self._sd_cache[key] = await self._check_shared_drive(
                        target_user, shared_drive_id, drive_token
                    )
        return _clone_findings(self._sd_cache[key])

    async def _check_target_folder_cached(
        self,
        target_user: str,
        folder_id: str,
        drive_token: str,
        *,
        in_shared_drive: bool = False,
    ) -> tuple[list[Finding], bool]:
        key = (target_user.strip().lower(), "sd" if in_shared_drive else "md", folder_id.strip())
        if key not in self._folder_cache:
            lock = self._folder_locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._folder_locks[key] = lock
            async with lock:
                if key not in self._folder_cache:
                    self._folder_cache[key] = await self._check_target_folder(
                        target_user, folder_id, drive_token, in_shared_drive=in_shared_drive
                    )
        cached_findings, folder_in_sd = self._folder_cache[key]
        return _clone_findings(cached_findings), folder_in_sd

    async def _check_shared_drive(
        self, target_user: str, shared_drive_id: str, drive_token: str
    ) -> list[Finding]:
        headers = {"Authorization": f"Bearer {drive_token}"}
        resp = await self._http.request(
            "GET",
            f"https://www.googleapis.com/drive/v3/drives/{quote(shared_drive_id, safe='')}",
            headers=headers,
            params={"fields": "id,name,capabilities"},
        )
        if resp.status == 404:
            return [
                Finding(
                    code=IssueCode.SHARED_DRIVE_NOT_FOUND,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=(
                        f"Shared Drive '{shared_drive_id}' not found or not visible to "
                        f"'{target_user}'."
                    ),
                    remediation=(
                        "Verify the Shared Drive ID (0A...) exists and add target user as "
                        "Manager or Content manager."
                    ),
                )
            ]
        if resp.status == 403:
            return [
                Finding(
                    code=IssueCode.SHARED_DRIVE_ACCESS_DENIED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=f"'{target_user}' lacks access to Shared Drive '{shared_drive_id}'.",
                    remediation="Grant Manager or Content manager role on the Shared Drive.",
                )
            ]
        if not resp.ok:
            return [
                Finding(
                    code=(
                        IssueCode.TARGET_THROTTLED
                        if is_google_quota_error(resp)
                        else IssueCode.TARGET_API_ERROR
                    ),
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=(
                        f"Shared Drive lookup failed (HTTP {resp.status}): "
                        f"{format_google_error(resp)}"
                    ),
                )
            ]

        if not self._sp.check_target_permissions:
            return []

        capabilities = resp.json().get("capabilities") or {}
        if capabilities.get("canAddChildren") is False:
            return [
                Finding(
                    code=IssueCode.SHARED_DRIVE_ACCESS_DENIED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="drive",
                    message=(
                        f"'{target_user}' cannot add items to Shared Drive '{shared_drive_id}' "
                        "(requires Manager or Content manager)."
                    ),
                    remediation="Grant Content manager (fileOrganizer) or Manager (organizer).",
                )
            ]

        page_token: str | None = None
        seen_tokens: set[str] = set()
        for _ in range(MAX_PERMISSION_PAGES):
            perm_params = {
                "supportsAllDrives": "true",
                "pageSize": "100",
                "fields": "nextPageToken,permissions(emailAddress,role)",
            }
            if page_token:
                perm_params["pageToken"] = page_token
            perm_resp = await self._http.request(
                "GET",
                f"https://www.googleapis.com/drive/v3/files/{quote(shared_drive_id, safe='')}/permissions",
                headers=headers,
                params=perm_params,
            )
            if not perm_resp.ok:
                break
            payload = perm_resp.json()
            perms = payload.get("permissions") or []
            role = next(
                (
                    str(p.get("role", "")).lower()
                    for p in perms
                    if isinstance(p, dict)
                    and str(p.get("emailAddress", "")).lower() == target_user.lower()
                ),
                "",
            )
            if role:
                if role not in WRITABLE_SHARED_DRIVE_ROLES:
                    return [
                        Finding(
                            code=IssueCode.SHARED_DRIVE_ACCESS_DENIED,
                            severity=Severity.ERROR,
                            side=Side.TARGET_GWS,
                            service="drive",
                            message=(
                                f"'{target_user}' has role '{role}' on Shared Drive "
                                f"'{shared_drive_id}'; requires Manager or Content manager."
                            ),
                            remediation="Upgrade access level to Content manager (fileOrganizer) or Manager (organizer).",
                        )
                    ]
                return []
            next_token = payload.get("nextPageToken")
            if not isinstance(next_token, str) or not next_token or next_token in seen_tokens:
                break
            seen_tokens.add(next_token)
            page_token = next_token
        return []

    async def _check_target_folder(
        self,
        target_user: str,
        folder_id: str,
        drive_token: str,
        *,
        in_shared_drive: bool = False,
    ) -> tuple[list[Finding], bool]:
        params = {
            "supportsAllDrives": "true",
            "fields": "id,name,mimeType,ownedByMe,trashed,driveId",
        }
        resp = await self._http.request(
            "GET",
            f"https://www.googleapis.com/drive/v3/files/{quote(folder_id, safe='')}",
            headers={"Authorization": f"Bearer {drive_token}"},
            params=params,
        )
        if resp.status == 404:
            return (
                [
                    Finding(
                        code=IssueCode.TARGET_FOLDER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="drive",
                        message=f"Target Drive folder '{folder_id}' not found for '{target_user}'.",
                    )
                ],
                in_shared_drive,
            )
        if not resp.ok:
            return (
                [
                    Finding(
                        code=(
                            IssueCode.TARGET_THROTTLED
                            if is_google_quota_error(resp)
                            else IssueCode.TARGET_API_ERROR
                        ),
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="drive",
                        message=(
                            f"Target folder lookup failed (HTTP {resp.status}): "
                            f"{format_google_error(resp)}"
                        ),
                    )
                ],
                in_shared_drive,
            )
        data = resp.json()
        if data.get("trashed") is True:
            return (
                [
                    Finding(
                        code=IssueCode.TARGET_FOLDER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="drive",
                        message=f"Target Drive folder '{folder_id}' is in the Trash.",
                        remediation="Restore the folder or choose a different destination folder ID.",
                    )
                ],
                in_shared_drive,
            )
        parent_drive_id = str(data.get("driveId", "")).strip()
        if parent_drive_id and not in_shared_drive:
            sd_findings = await self._check_shared_drive_cached(
                target_user, parent_drive_id, drive_token
            )
            return sd_findings, True
        if (
            not in_shared_drive
            and not parent_drive_id
            and self._sp.check_target_permissions
            and data.get("ownedByMe") is False
        ):
            return (
                [
                    Finding(
                        code=IssueCode.TARGET_FOLDER_NOT_OWNED,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="drive",
                        message=f"Target user '{target_user}' is not the owner of folder '{folder_id}'.",
                        remediation="Target user must own the destination My Drive folder.",
                    )
                ],
                False,
            )
        return [], bool(in_shared_drive or parent_drive_id)

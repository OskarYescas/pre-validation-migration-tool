"""Microsoft SharePoint Online & OneDrive validator via Microsoft Graph API."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote, unquote, urlparse

from validator.clients.http import HttpClient, HttpResponse
from validator.core.config import MsftConfig, SpOdConfig
from validator.core.csv_engine import NormalizedSpUrl
from validator.core.models import Finding, IssueCode, Severity, Side
from validator.workloads.msft_common import (
    BatchSubrequest,
    build_relative_url,
    execute_graph_batch,
    extract_graph_error,
    fetch_graph_pages,
)
from validator.workloads.prefetch import MsftUserDirectory

SITE_SELECT_FIELDS = "id,name,displayName,webUrl,isPersonalSite,siteCollection"
DRIVE_SELECT_FIELDS = "id,name,driveType,webUrl,quota"


def _extract_quota_used_bytes(drive_payload: dict[str, Any]) -> int | None:
    """Safely extracts Microsoft Graph drive.quota.used in bytes when present."""
    quota = drive_payload.get("quota")
    if not isinstance(quota, dict):
        return None
    raw_used = quota.get("used")
    if raw_used is None or isinstance(raw_used, bool):
        return None
    try:
        used = int(raw_used)
    except (TypeError, ValueError):
        return None
    return used if used >= 0 else None


def _drive_matches_library(drive: dict[str, Any], library_name: str) -> bool:
    target = library_name.strip().lower()
    if str(drive.get("name", "")).strip().lower() == target:
        return True
    web_url = str(drive.get("webUrl", "")).strip()
    if web_url:
        slug = unquote(urlparse(web_url).path).rstrip("/").rsplit("/", 1)[-1].lower()
        if slug == target:
            return True
    return False


def extract_drive_relative_folder_path(
    folder_path: str,
    *,
    site_path: str = "",
    library_name: str = "",
    drive_web_url: str = "",
) -> str:
    """Strips server-relative site + library prefixes from SharePoint ?RootFolder= / ?id= paths."""
    cleaned = re.sub(r"/{2,}", "/", unquote(folder_path).replace("\\", "/")).strip("/")
    if not cleaned:
        return ""

    # 1. Exact match against the resolved drive's webUrl path (most reliable, handles 'Shared Documents').
    if drive_web_url:
        drive_path = re.sub(
            r"/{2,}", "/", unquote(urlparse(drive_web_url).path)
        ).strip("/")
        if drive_path:
            if cleaned.lower() == drive_path.lower():
                return ""
            if cleaned.lower().startswith(drive_path.lower() + "/"):
                return cleaned[len(drive_path) + 1 :].strip("/")

    rel = cleaned

    # 2. Strip site path prefix (e.g., /sites/Eng or /personal/alice_contoso_com).
    norm_site = re.sub(r"/{2,}", "/", unquote(site_path)).strip("/")
    if norm_site:
        if rel.lower() == norm_site.lower():
            return ""
        if rel.lower().startswith(norm_site.lower() + "/"):
            rel = rel[len(norm_site) + 1 :].strip("/")

    # 3. Strip library name prefix (including default 'Shared Documents' alias for 'Documents').
    lib_candidates: list[str] = []
    if library_name.strip():
        lib_clean = library_name.strip().strip("/")
        lib_candidates.append(lib_clean)
        if lib_clean.lower() == "documents":
            lib_candidates.append("Shared Documents")

    for candidate in lib_candidates:
        if rel.lower() == candidate.lower():
            return ""
        if rel.lower().startswith(candidate.lower() + "/"):
            rel = rel[len(candidate) + 1 :].strip("/")
            break

    return rel


def _onedrive_upn_from_url(url_info: NormalizedSpUrl) -> str | None:
    """Attempts to reverse personal OneDrive slug `/personal/user_domain_com`? No, leaves email exact when provided."""
    # Never guess ambiguous underscores in emails; only return raw email if input wasn't a URL.
    if "://" not in url_info.raw and "@" in url_info.raw:
        return url_info.raw.strip()
    return None


class MsftSpOdValidator:
    """Validates SharePoint sites/subsites/libraries/folders and OneDrive provisioning."""

    def __init__(
        self,
        http: HttpClient,
        msft_config: MsftConfig,
        sp_config: SpOdConfig,
        access_token: str,
        *,
        directory: MsftUserDirectory | None = None,
        get_headers: Callable[[], Awaitable[dict[str, str]]] | None = None,
    ) -> None:
        self._http = http
        self._base_url = msft_config.graph_base_url.rstrip("/")
        self._plan_ids = msft_config.sharepoint_service_plan_ids
        self._sp = sp_config
        self._static_headers = {"Authorization": f"Bearer {access_token}"}
        self._get_headers_cb = get_headers
        self._directory = directory

    async def _headers(self) -> dict[str, str]:
        if self._get_headers_cb is not None:
            return await self._get_headers_cb()
        return self._static_headers

    async def batch_resolve_sites(
        self,
        urls: list[NormalizedSpUrl],
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> dict[str, HttpResponse]:
        """Resolves up to 20 SharePoint/OneDrive site URLs per Microsoft Graph $batch POST."""
        subrequests: list[BatchSubrequest] = []
        key_by_req_id: dict[str, str] = {}
        seen: set[str] = set()
        seq = 0
        for info in urls:
            if info.normalized in seen:
                continue
            seen.add(info.normalized)
            encoded_path = quote(info.path, safe="/")
            rel_path = (
                f"/sites/{info.host}:{encoded_path}"
                if info.path != "/"
                else f"/sites/{info.host}"
            )
            seq += 1
            req_id = str(seq)
            subrequests.append(
                BatchSubrequest(
                    id=req_id,
                    url=build_relative_url(rel_path, {"$select": SITE_SELECT_FIELDS}),
                )
            )
            key_by_req_id[req_id] = info.normalized

        raw = await execute_graph_batch(
            self._http,
            self._base_url,
            self._headers,
            subrequests,
            cancel_event=cancel_event,
        )
        return {
            key_by_req_id[req_id]: resp
            for req_id, resp in raw.items()
            if req_id in key_by_req_id
        }

    async def batch_fetch_default_drives(
        self,
        site_ids: list[str],
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> dict[str, HttpResponse]:
        """Fetches default drive metadata for up to 20 site IDs per Graph $batch POST."""
        subrequests: list[BatchSubrequest] = []
        key_by_req_id: dict[str, str] = {}
        seen: set[str] = set()
        seq = 0
        for sid in site_ids:
            if not sid or sid in seen:
                continue
            seen.add(sid)
            seq += 1
            req_id = str(seq)
            subrequests.append(
                BatchSubrequest(
                    id=req_id,
                    url=build_relative_url(
                        f"/sites/{quote(sid, safe='')}/drive",
                        {"$select": DRIVE_SELECT_FIELDS},
                    ),
                )
            )
            key_by_req_id[req_id] = sid

        raw = await execute_graph_batch(
            self._http,
            self._base_url,
            self._headers,
            subrequests,
            cancel_event=cancel_event,
        )
        return {
            key_by_req_id[req_id]: resp
            for req_id, resp in raw.items()
            if req_id in key_by_req_id
        }

    async def validate_onedrive_account(
        self,
        user_email: str,
        *,
        metrics: dict[str, int] | None = None,
    ) -> list[Finding]:
        """Validates a OneDrive for Business account given user email / UPN."""
        findings: list[Finding] = []
        headers = await self._headers()
        user: dict[str, Any] | None = None
        if self._directory is not None:
            user = self._directory.lookup(user_email)
            if user is None:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_USER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="onedrive",
                        message=f"OneDrive owner '{user_email}' was not found in Entra ID.",
                    )
                )
                return findings
        else:
            encoded = quote(user_email.strip(), safe="")
            user_resp = await self._http.request(
                "GET",
                f"{self._base_url}/users/{encoded}",
                headers=headers,
                params={"$select": "id,accountEnabled,assignedLicenses,assignedPlans"},
            )
            if user_resp.status == 404:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_USER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="onedrive",
                        message=f"OneDrive owner '{user_email}' was not found in Entra ID.",
                    )
                )
                return findings
            if not user_resp.ok:
                code, msg = extract_graph_error(user_resp)
                findings.append(
                    Finding(
                        code=IssueCode.SITE_ACCESS_DENIED if user_resp.status == 403 else IssueCode.SOURCE_SERVICE_UNREACHABLE,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="onedrive",
                        message=f"Failed reading OneDrive user '{user_email}': HTTP {user_resp.status} {code} {msg}",
                    )
                )
                return findings
            user = user_resp.json()
        if user.get("accountEnabled") is False:
            findings.append(
                Finding(
                    code=IssueCode.SOURCE_USER_DISABLED,
                    severity=Severity.WARNING,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"OneDrive owner '{user_email}' is disabled (accountEnabled=false).",
                )
            )

        if not (user.get("assignedLicenses") or []):
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_SOURCE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"OneDrive owner '{user_email}' has no M365 license assigned.",
                    remediation="Assign a license including OneDrive/SharePoint before migrating.",
                )
            )
        elif self._plan_ids and not any(
            str(p.get("capabilityStatus", "")).lower() == "enabled"
            and str(p.get("servicePlanId", "")).lower() in self._plan_ids
            for p in (user.get("assignedPlans") or [])
            if isinstance(p, dict)
        ):
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_SOURCE,
                    severity=Severity.WARNING,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"No configured SharePoint/OneDrive service plan enabled for '{user_email}'.",
                )
            )

        if not self._sp.validate_onedrive_provisioning:
            return findings

        user_id = quote(str(user.get("id") or user_email.strip()), safe="")
        drive_resp = await self._http.request(
            "GET",
            f"{self._base_url}/users/{user_id}/drive",
            headers=await self._headers(),
            params={"$select": DRIVE_SELECT_FIELDS},
        )
        if drive_resp.status == 404:
            findings.append(
                Finding(
                    code=IssueCode.ONEDRIVE_NOT_PROVISIONED,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"OneDrive site is not provisioned for '{user_email}'.",
                    remediation="Ensure the user is licensed and OneDrive has been provisioned.",
                )
            )
        elif drive_resp.status == 403:
            code, msg = extract_graph_error(drive_resp)
            findings.append(
                Finding(
                    code=IssueCode.SITE_ACCESS_DENIED,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"Access denied to OneDrive for '{user_email}': {code} {msg}",
                    remediation="Grant Sites.Read.All or Sites.FullControl.All with admin consent.",
                )
            )
        elif not drive_resp.ok:
            code, msg = extract_graph_error(drive_resp)
            findings.append(
                Finding(
                    code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="onedrive",
                    message=f"OneDrive probe failed for '{user_email}': HTTP {drive_resp.status} {code} {msg}",
                )
            )
        else:
            drive_payload = drive_resp.json()
            if metrics is not None:
                used_bytes = _extract_quota_used_bytes(drive_payload)
                if used_bytes is not None:
                    metrics["source_used_bytes"] = used_bytes
            quota = drive_payload.get("quota") or {}
            state = str(quota.get("state", "")).lower()
            if state in {"locked", "readonly"}:
                findings.append(
                    Finding(
                        code=IssueCode.SITE_LOCKED_OR_READONLY,
                        severity=Severity.WARNING,
                        side=Side.SOURCE_MSFT,
                        service="onedrive",
                        message=f"OneDrive for '{user_email}' reports quota state '{state}'.",
                    )
                )
        return findings

    async def _detect_library_url_on_parent_site(
        self, url_info: NormalizedSpUrl
    ) -> Finding | None:
        """When a deeper URL returns 404, checks whether the parent site exists and owns that library/list."""
        norm_path = url_info.path.rstrip("/") or "/"
        norm_coll = url_info.collection_path.rstrip("/") or "/"
        if norm_path == norm_coll:
            return None

        coll_segs = [s for s in norm_coll.split("/") if s]
        path_segs = [s for s in norm_path.split("/") if s]
        if len(path_segs) <= len(coll_segs):
            return None

        tail_segs = path_segs[len(coll_segs) :]
        first_seg = tail_segs[0]
        encoded_coll = quote(norm_coll, safe="/")
        parent_endpoint = (
            f"{self._base_url}/sites/{url_info.host}:{encoded_coll}"
            if norm_coll != "/"
            else f"{self._base_url}/sites/{url_info.host}"
        )
        parent_resp = await self._http.request(
            "GET",
            parent_endpoint,
            headers=await self._headers(),
            params={"$select": SITE_SELECT_FIELDS},
        )
        if not parent_resp.ok:
            return None

        parent_site = parent_resp.json()
        parent_id = str(parent_site.get("id", "")).strip()
        suggested_site_url = f"https://{url_info.host}{'' if norm_coll == '/' else norm_coll}"
        service = "onedrive" if url_info.is_onedrive else "sharepoint"

        if first_seg.lower() == "lists":
            list_hint = tail_segs[1] if len(tail_segs) > 1 else ""
            list_note = f" '{list_hint}'" if list_hint else ""
            return Finding(
                code=IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN,
                severity=Severity.WARNING,
                side=Side.SOURCE_MSFT,
                service=service,
                message=(
                    f"Parent site '{suggested_site_url}' exists, but '{url_info.normalized}' "
                    f"points to a SharePoint List{list_note} URL instead of the site root."
                ),
                remediation=(
                    f"Verify the URL: use '{suggested_site_url}' in Source SharePoint URL"
                    + (f" and '{list_hint}' in Source SPList." if list_hint else ".")
                ),
            )

        if not parent_id:
            return None

        drives, _ = await fetch_graph_pages(
            self._http,
            f"{self._base_url}/sites/{quote(parent_id, safe='')}/drives",
            headers=await self._headers(),
            get_headers=self._headers,
            params={"$select": "id,name,driveType,webUrl"},
        )
        if not drives:
            return None

        matched = next((d for d in drives if _drive_matches_library(d, first_seg)), None)
        if matched is None and first_seg.lower() in {"shared documents", "documents"}:
            matched = next(
                (
                    d
                    for d in drives
                    if _drive_matches_library(d, "Documents")
                    or _drive_matches_library(d, "Shared Documents")
                ),
                None,
            )
        if matched is None:
            return None

        lib_name = str(matched.get("name") or first_seg).strip()
        return Finding(
            code=IssueCode.SP_LIBRARY_URL_IN_SITE_COLUMN,
            severity=Severity.WARNING,
            side=Side.SOURCE_MSFT,
            service=service,
            message=(
                f"Parent site '{suggested_site_url}' exists and contains Document Library "
                f"'{lib_name}', but a library/view URL was pasted directly in Source SharePoint URL."
            ),
            remediation=(
                f"Verify the URL: use '{suggested_site_url}' in Source SharePoint URL and "
                f"put '{lib_name}' in Source SPLibrary (or omit the library path to validate the site)."
            ),
        )

    async def validate_site(
        self,
        url_info: NormalizedSpUrl,
        *,
        expect_root_collection: bool = False,
        expected_library: str = "",
        expected_list: str = "",
        source_folder_path: str = "",
        prefetched_site_resp: HttpResponse | None = None,
        prefetched_drive_resp: HttpResponse | None = None,
        check_default_drive_quota: bool = False,
        metrics: dict[str, int] | None = None,
    ) -> list[Finding]:
        """Validates a SharePoint site (or OneDrive personal URL) and optional library/list/folder."""
        findings: list[Finding] = []
        if prefetched_site_resp is not None:
            site_resp = prefetched_site_resp
        else:
            encoded_path = quote(url_info.path, safe="/")
            site_endpoint = (
                f"{self._base_url}/sites/{url_info.host}:{encoded_path}"
                if url_info.path != "/"
                else f"{self._base_url}/sites/{url_info.host}"
            )
            site_resp = await self._http.request(
                "GET",
                site_endpoint,
                headers=await self._headers(),
                params={"$select": SITE_SELECT_FIELDS},
            )
        if site_resp.status == 404:
            lib_warning = await self._detect_library_url_on_parent_site(url_info)
            if lib_warning is not None:
                findings.append(lib_warning)
                return findings
            code = (
                IssueCode.ONEDRIVE_NOT_PROVISIONED
                if url_info.is_onedrive
                else IssueCode.SITE_NOT_FOUND
            )
            findings.append(
                Finding(
                    code=code,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="onedrive" if url_info.is_onedrive else "sharepoint",
                    message=f"Site/OneDrive URL not found: '{url_info.normalized}'.",
                    remediation="Verify the exact URL and confirm the site/OneDrive is provisioned.",
                )
            )
            return findings
        if site_resp.status == 403:
            err_code, err_msg = extract_graph_error(site_resp)
            findings.append(
                Finding(
                    code=IssueCode.SITE_ACCESS_DENIED,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=f"Access denied to '{url_info.normalized}': {err_code} {err_msg}",
                    remediation="Verify Sites.Read.All / Sites.FullControl.All and site lock state.",
                )
            )
            return findings
        if not site_resp.ok:
            err_code, err_msg = extract_graph_error(site_resp)
            findings.append(
                Finding(
                    code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=(
                        f"Graph site lookup failed for '{url_info.normalized}': "
                        f"HTTP {site_resp.status} {err_code} {err_msg}"
                    ),
                )
            )
            return findings

        site = site_resp.json()
        site_id = str(site.get("id", ""))
        if expect_root_collection and url_info.is_subsite_candidate:
            findings.append(
                Finding(
                    code=IssueCode.SUBSITE_IN_COLLECTION_COLUMN,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=(
                        f"URL '{url_info.normalized}' appears to be a subsite or child path "
                        "inside a Source SPSite (root site collection) column."
                    ),
                    remediation="Use the root site collection URL in Source SPSite or move to Source SPSubsite.",
                )
            )

        effective_folder = source_folder_path.strip() or url_info.folder_path
        if site_id:
            if expected_library:
                findings.extend(
                    await self._check_library_exists(
                        site_id,
                        expected_library,
                        effective_folder,
                        site_path=url_info.path,
                        metrics=metrics,
                    )
                )
            elif (
                effective_folder
                or (url_info.is_onedrive and self._sp.validate_onedrive_provisioning)
                or check_default_drive_quota
            ):
                findings.extend(
                    await self._check_default_drive_and_folder(
                        site_id,
                        effective_folder,
                        site_path=url_info.path,
                        is_onedrive=url_info.is_onedrive,
                        prefetched_drive_resp=prefetched_drive_resp,
                        metrics=metrics,
                    )
                )
            if expected_list:
                findings.extend(await self._check_list_exists(site_id, expected_list))

        return findings

    async def _check_default_drive_and_folder(
        self,
        site_id: str,
        folder_path: str,
        *,
        site_path: str = "",
        is_onedrive: bool = False,
        prefetched_drive_resp: HttpResponse | None = None,
        metrics: dict[str, int] | None = None,
    ) -> list[Finding]:
        """Checks the site/OneDrive default drive (provisioning/quota) and optional folder path."""
        findings: list[Finding] = []
        service = "onedrive" if is_onedrive else "sharepoint"
        if prefetched_drive_resp is not None:
            drive_resp = prefetched_drive_resp
        else:
            drive_resp = await self._http.request(
                "GET",
                f"{self._base_url}/sites/{quote(site_id, safe='')}/drive",
                headers=await self._headers(),
                params={"$select": DRIVE_SELECT_FIELDS},
            )
        if drive_resp.status == 404:
            findings.append(
                Finding(
                    code=(
                        IssueCode.ONEDRIVE_NOT_PROVISIONED
                        if is_onedrive
                        else IssueCode.LIBRARY_OR_LIST_NOT_FOUND
                    ),
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service=service,
                    message=(
                        f"OneDrive default library is not provisioned for site '{site_id}'."
                        if is_onedrive
                        else f"Default document library was not found on site '{site_id}'."
                    ),
                    remediation="Confirm the OneDrive/SharePoint site has an active default document library.",
                )
            )
            return findings
        if drive_resp.status == 403:
            code, msg = extract_graph_error(drive_resp)
            findings.append(
                Finding(
                    code=IssueCode.SITE_ACCESS_DENIED,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service=service,
                    message=f"Access denied reading default drive for site '{site_id}': {code} {msg}",
                    remediation="Ensure Microsoft Graph Sites.Read.All (with admin consent) is granted.",
                )
            )
            return findings
        if not drive_resp.ok:
            code, msg = extract_graph_error(drive_resp)
            findings.append(
                Finding(
                    code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service=service,
                    message=(
                        f"Default drive probe failed for site '{site_id}': "
                        f"HTTP {drive_resp.status} {code} {msg}"
                    ),
                )
            )
            return findings

        drive = drive_resp.json()
        if metrics is not None and not folder_path:
            used_bytes = _extract_quota_used_bytes(drive)
            if used_bytes is not None:
                metrics["source_used_bytes"] = used_bytes
        quota = drive.get("quota") or {}
        state = str(quota.get("state", "")).lower()
        if state in {"locked", "readonly"}:
            findings.append(
                Finding(
                    code=IssueCode.SITE_LOCKED_OR_READONLY,
                    severity=Severity.WARNING,
                    side=Side.SOURCE_MSFT,
                    service=service,
                    message=f"Drive for site '{site_id}' reports quota state '{state}'.",
                )
            )

        if folder_path:
            drive_id = quote(str(drive.get("id", "")), safe="")
            library_name = str(drive.get("name", "Documents"))
            rel = extract_drive_relative_folder_path(
                folder_path,
                site_path=site_path,
                library_name=library_name,
                drive_web_url=str(drive.get("webUrl", "")),
            )
            if rel:
                if any(seg == ".." for seg in rel.split("/")):
                    findings.append(
                        Finding(
                            code=IssueCode.INVALID_URL_FORMAT,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service=service,
                            message=f"Invalid source folder path '{folder_path}' contains traversal segments.",
                        )
                    )
                    return findings
                f_resp = await self._http.request(
                    "GET",
                    f"{self._base_url}/drives/{drive_id}/root:/{quote(rel, safe='/')}",
                    headers=await self._headers(),
                    params={"$select": "id,name,folder"},
                )
                if f_resp.status == 404:
                    findings.append(
                        Finding(
                            code=IssueCode.SOURCE_FOLDER_NOT_FOUND,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service=service,
                            message=f"Source folder path '{folder_path}' was not found.",
                            remediation="Verify the exact folder path inside the source OneDrive/SharePoint library.",
                        )
                    )
                elif f_resp.status == 403:
                    code, msg = extract_graph_error(f_resp)
                    findings.append(
                        Finding(
                            code=IssueCode.SITE_ACCESS_DENIED,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service=service,
                            message=f"Access denied reading folder '{folder_path}': {code} {msg}",
                        )
                    )
                elif not f_resp.ok:
                    code, msg = extract_graph_error(f_resp)
                    findings.append(
                        Finding(
                            code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service=service,
                            message=(
                                f"Folder probe failed for '{folder_path}': "
                                f"HTTP {f_resp.status} {code} {msg}"
                            ),
                        )
                    )
        return findings

    async def _check_library_exists(
        self,
        site_id: str,
        library_name: str,
        folder_path: str,
        *,
        site_path: str = "",
        metrics: dict[str, int] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        drives, resp = await fetch_graph_pages(
            self._http,
            f"{self._base_url}/sites/{quote(site_id, safe='')}/drives",
            headers=await self._headers(),
            get_headers=self._headers,
            params={"$select": "id,name,driveType,webUrl,quota"},
        )
        if drives is None:
            findings.append(
                Finding(
                    code=IssueCode.SITE_ACCESS_DENIED if resp.status == 403 else IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=f"Could not list document libraries for site '{site_id}' (HTTP {resp.status}).",
                )
            )
            return findings
        match = next(
            (d for d in drives if _drive_matches_library(d, library_name)),
            None,
        )
        if match is None:
            findings.append(
                Finding(
                    code=IssueCode.LIBRARY_OR_LIST_NOT_FOUND,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=f"Document library '{library_name}' was not found on site '{site_id}'.",
                    remediation="Confirm the library name and ensure it is a Document Library (not a generic List).",
                )
            )
            return findings

        if metrics is not None and not folder_path:
            used_bytes = _extract_quota_used_bytes(match)
            if used_bytes is not None:
                metrics["source_used_bytes"] = used_bytes

        if folder_path:
            drive_id = quote(str(match.get("id", "")), safe="")
            rel = extract_drive_relative_folder_path(
                folder_path,
                site_path=site_path,
                library_name=library_name,
                drive_web_url=str(match.get("webUrl", "")),
            )
            if rel:
                if any(seg == ".." for seg in rel.split("/")):
                    findings.append(
                        Finding(
                            code=IssueCode.INVALID_URL_FORMAT,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service="sharepoint",
                            message=f"Invalid folder path '{folder_path}' contains traversal segments.",
                        )
                    )
                    return findings
                f_resp = await self._http.request(
                    "GET",
                    f"{self._base_url}/drives/{drive_id}/root:/{quote(rel, safe='/')}",
                    headers=await self._headers(),
                    params={"$select": "id,name,folder"},
                )
                if f_resp.status == 404:
                    findings.append(
                        Finding(
                            code=IssueCode.SOURCE_FOLDER_NOT_FOUND,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service="sharepoint",
                            message=f"Folder '{folder_path}' not found in library '{library_name}'.",
                        )
                    )
                elif f_resp.status == 403:
                    code, msg = extract_graph_error(f_resp)
                    findings.append(
                        Finding(
                            code=IssueCode.SITE_ACCESS_DENIED,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service="sharepoint",
                            message=(
                                f"Access denied reading folder '{folder_path}' in library "
                                f"'{library_name}': {code} {msg}"
                            ),
                        )
                    )
                elif not f_resp.ok:
                    code, msg = extract_graph_error(f_resp)
                    findings.append(
                        Finding(
                            code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                            severity=Severity.ERROR,
                            side=Side.SOURCE_MSFT,
                            service="sharepoint",
                            message=(
                                f"Folder probe failed for '{folder_path}' in library "
                                f"'{library_name}': HTTP {f_resp.status} {code} {msg}"
                            ),
                        )
                    )
        return findings

    async def _check_list_exists(self, site_id: str, list_name: str) -> list[Finding]:
        lists, resp = await fetch_graph_pages(
            self._http,
            f"{self._base_url}/sites/{quote(site_id, safe='')}/lists",
            headers=await self._headers(),
            get_headers=self._headers,
            params={"$select": "id,name,displayName,list"},
        )
        if lists is None:
            return [
                Finding(
                    code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=f"Could not list SharePoint lists for site '{site_id}' (HTTP {resp.status}).",
                )
            ]
        match = next(
            (
                item
                for item in lists
                if list_name.lower()
                in {
                    str(item.get("name", "")).lower(),
                    str(item.get("displayName", "")).lower(),
                }
            ),
            None,
        )
        if match is None:
            return [
                Finding(
                    code=IssueCode.LIBRARY_OR_LIST_NOT_FOUND,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=f"SharePoint list '{list_name}' was not found on site '{site_id}'.",
                )
            ]
        template = str((match.get("list") or {}).get("template", "")).lower()
        if template == "documentlibrary":
            return [
                Finding(
                    code=IssueCode.LIBRARY_TYPE_MISMATCH,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="sharepoint",
                    message=(
                        f"'{list_name}' is a document library, but was mapped under Source SPList."
                    ),
                    remediation="Move this item to the Source SPLibrary column.",
                )
            ]
        return []

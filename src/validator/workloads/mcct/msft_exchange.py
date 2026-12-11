"""Microsoft Exchange Online (MCCT: Mail, Calendar, Contacts, Tasks) validator via Graph."""

from __future__ import annotations

import asyncio
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

from validator.clients.http import HttpClient, HttpResponse
from validator.core.config import McctConfig, MsftConfig
from validator.core.models import Finding, IssueCode, Severity, Side
from validator.workloads.msft_common import (
    BatchSubrequest,
    build_relative_url,
    escape_odata_string,
    execute_graph_batch,
    extract_graph_error,
    fetch_graph_pages,
)
from validator.workloads.prefetch import MsftUserDirectory

USER_SELECT_FIELDS = (
    "id,displayName,mail,userPrincipalName,accountEnabled,"
    "proxyAddresses,assignedLicenses,assignedPlans"
)

# Graph endpoints used for lightweight 1-item reachability probes per MCCT workload.
SERVICE_PROBES: dict[str, tuple[str, dict[str, str]]] = {
    "mail": ("/mailFolders", {"$top": "1", "$select": "id,displayName"}),
    "calendar": ("/calendars", {"$top": "1", "$select": "id,name"}),
    "contacts": ("/contacts", {"$top": "1", "$select": "id,displayName"}),
    "tasks": ("/todo/lists", {}),
}


def _extract_primary_smtp(user_payload: dict[str, Any]) -> str:
    """Returns primary SMTP from proxyAddresses (`SMTP:` uppercase) or `mail` fallback."""
    for addr in user_payload.get("proxyAddresses") or []:
        if isinstance(addr, str) and addr.startswith("SMTP:"):
            return addr[5:].strip()
    return str(user_payload.get("mail") or "").strip()


def _has_active_exchange_plan(
    user_payload: dict[str, Any],
    configured_plan_ids: tuple[str, ...],
) -> bool:
    plans = user_payload.get("assignedPlans") or []
    for plan in plans:
        if not isinstance(plan, dict):
            continue
        status = str(plan.get("capabilityStatus", "")).lower()
        if status != "enabled":
            continue
        plan_id = str(plan.get("servicePlanId", "")).lower()
        service = str(plan.get("service", "")).lower()
        if configured_plan_ids:
            if plan_id in configured_plan_ids:
                return True
        elif "exchange" in service:
            return True
    return False


class MsftExchangeValidator:
    """Validates Exchange Online users, primary SMTP, licenses, and MCCT reachability."""

    def __init__(
        self,
        http: HttpClient,
        msft_config: MsftConfig,
        mcct_config: McctConfig,
        access_token: str,
        *,
        directory: MsftUserDirectory | None = None,
        get_headers: Callable[[], Awaitable[dict[str, str]]] | None = None,
    ) -> None:
        self._http = http
        self._base_url = msft_config.graph_base_url.rstrip("/")
        self._plan_ids = msft_config.exchange_service_plan_ids
        self._mcct = mcct_config
        self._static_headers = {"Authorization": f"Bearer {access_token}"}
        self._get_headers_cb = get_headers
        self._directory = directory

    async def _headers(self) -> dict[str, str]:
        if self._get_headers_cb is not None:
            return await self._get_headers_cb()
        return self._static_headers

    async def _resolve_user(
        self, source_email: str
    ) -> tuple[dict[str, Any] | None, HttpResponse]:
        """Resolves a user via prefetched directory or Graph /users/{upn} + proxyAddresses fallback."""
        if self._directory is not None:
            user = self._directory.lookup(source_email)
            if user is not None:
                return user, HttpResponse(status=200, body="{}")
            return None, HttpResponse(status=404, body="{}")

        cleaned = source_email.strip()
        encoded = quote(cleaned, safe="")
        headers = await self._headers()
        user_resp = await self._http.request(
            "GET",
            f"{self._base_url}/users/{encoded}",
            headers=headers,
            params={"$select": USER_SELECT_FIELDS},
        )
        if user_resp.ok:
            return user_resp.json(), user_resp
        if user_resp.status != 404:
            return None, user_resp

        # Direct /users/{upn} returns 404 for secondary SMTP aliases or when primary SMTP != UPN.
        escaped = escape_odata_string(cleaned)
        filter_expr = (
            f"proxyAddresses/any(p:p eq 'smtp:{escaped}') "
            f"or proxyAddresses/any(p:p eq 'SMTP:{escaped}') "
            f"or mail eq '{escaped}'"
        )
        fallback_resp = await self._http.request(
            "GET",
            f"{self._base_url}/users",
            headers={**headers, "ConsistencyLevel": "eventual"},
            params={
                "$filter": filter_expr,
                "$select": USER_SELECT_FIELDS,
                "$count": "true",
                "$top": "2",
            },
        )
        if fallback_resp.ok:
            users = fallback_resp.json().get("value") or []
            if isinstance(users, list) and users and isinstance(users[0], dict):
                return users[0], fallback_resp
            return None, user_resp
        if fallback_resp.status == 404:
            return None, user_resp
        return None, fallback_resp

    async def batch_probe_services(
        self,
        user_ids: list[str],
        *,
        cancel_event: asyncio.Event | None = None,
    ) -> dict[tuple[str, str], HttpResponse]:
        """Executes MCCT probes for a chunk of user IDs packed into 20-request Graph $batch calls."""
        subrequests: list[BatchSubrequest] = []
        key_by_req_id: dict[str, tuple[str, str]] = {}
        seq = 0
        for uid in user_ids:
            encoded_uid = quote(uid, safe="")
            for svc in self._mcct.enabled_services:
                probe = SERVICE_PROBES.get(svc)
                if probe is None:
                    continue
                path, params = probe
                seq += 1
                req_id = str(seq)
                subrequests.append(
                    BatchSubrequest(
                        id=req_id,
                        url=build_relative_url(f"/users/{encoded_uid}{path}", params),
                    )
                )
                key_by_req_id[req_id] = (uid, svc)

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

    async def validate_user(
        self,
        source_email: str,
        *,
        folder_path: str = "",
        prefetched_probes: dict[tuple[str, str], HttpResponse] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        user, user_resp = await self._resolve_user(source_email)
        if user is None:
            if user_resp.status == 404:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_USER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="directory",
                        message=f"Source user '{source_email}' was not found in Entra ID.",
                        remediation="Verify the mailbox email or provision the user in Microsoft 365.",
                    )
                )
                return findings
            if user_resp.status == 403:
                err_code, err_msg = extract_graph_error(user_resp)
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_ACCESS_DENIED,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="directory",
                        message=f"Access denied reading source user '{source_email}': {err_code} {err_msg}",
                        remediation="Ensure Entra ID app has User.Read.All and Directory.Read.All.",
                    )
                )
                return findings
            err_code, err_msg = extract_graph_error(user_resp)
            findings.append(
                Finding(
                    code=(
                        IssueCode.SOURCE_THROTTLED
                        if user_resp.status == 429
                        else IssueCode.SOURCE_SERVICE_UNREACHABLE
                    ),
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="directory",
                    message=f"Graph user lookup returned HTTP {user_resp.status}: {err_code} {err_msg}",
                )
            )
            return findings

        if user.get("accountEnabled") is False:
            findings.append(
                Finding(
                    code=IssueCode.SOURCE_USER_DISABLED,
                    severity=Severity.WARNING,
                    side=Side.SOURCE_MSFT,
                    service="directory",
                    message=f"Source account '{source_email}' is disabled (accountEnabled=false).",
                    remediation="Confirm whether disabled accounts should be migrated or re-enabled.",
                )
            )

        # Primary SMTP vs alias check (rejects aliases).
        primary_smtp = _extract_primary_smtp(user)
        if (
            self._mcct.reject_aliases
            and primary_smtp
            and primary_smtp.lower() != source_email.strip().lower()
        ):
            findings.append(
                Finding(
                    code=IssueCode.ALIAS_NOT_PRIMARY_SMTP,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="exchange",
                    message=(
                        f"'{source_email}' is an alias; Primary SMTP address is "
                        f"'{primary_smtp}'."
                    ),
                    remediation=f"Replace '{source_email}' with '{primary_smtp}' in the CSV.",
                    details={"primary_smtp": primary_smtp},
                )
            )

        # License & Exchange service plan check.
        assigned_licenses = user.get("assignedLicenses") or []
        if not assigned_licenses:
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_SOURCE,
                    severity=Severity.ERROR,
                    side=Side.SOURCE_MSFT,
                    service="exchange",
                    message=f"Source user '{source_email}' has no Microsoft 365 licenses assigned.",
                    remediation="Assign a valid Exchange Online / M365 license before migration.",
                )
            )
        elif not _has_active_exchange_plan(user, self._plan_ids):
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_SOURCE,
                    severity=Severity.WARNING,
                    side=Side.SOURCE_MSFT,
                    service="exchange",
                    message=(
                        f"Source user '{source_email}' has M365 license(s), but no enabled "
                        "Exchange service plan was detected in assignedPlans."
                    ),
                    remediation="Verify Exchange Online plan is enabled for this user.",
                )
            )

        # Live MCCT reachability probes (reuses $batch results when provided, else runs in parallel).
        raw_user_id = str(user.get("id") or source_email.strip())
        user_id = quote(raw_user_id, safe="")
        services_to_probe = [
            svc for svc in self._mcct.enabled_services if svc in SERVICE_PROBES
        ]
        if services_to_probe:
            if prefetched_probes is not None and all(
                (raw_user_id, svc) in prefetched_probes for svc in services_to_probe
            ):
                for svc in services_to_probe:
                    resp = prefetched_probes[(raw_user_id, svc)]
                    if not resp.ok:
                        findings.append(self._classify_service_error(svc, source_email, resp))
            else:
                headers = await self._headers()

                async def _probe(svc: str) -> tuple[str, HttpResponse]:
                    path, params = SERVICE_PROBES[svc]
                    resp = await self._http.request(
                        "GET",
                        f"{self._base_url}/users/{user_id}{path}",
                        headers=headers,
                        params=params,
                    )
                    return svc, resp

                probe_results = await asyncio.gather(*(_probe(svc) for svc in services_to_probe))
                for svc, resp in probe_results:
                    if not resp.ok:
                        findings.append(self._classify_service_error(svc, source_email, resp))

        # Optional Exchange mail folder path check + duplicate sibling folder detection.
        if folder_path and self._mcct.check_folder_paths and "mail" in self._mcct.enabled_services:
            findings.extend(await self._check_mail_folder_path(user_id, folder_path))

        return findings

    def _classify_service_error(
        self, service: str, source_email: str, resp: HttpResponse
    ) -> Finding:
        err_code, err_msg = extract_graph_error(resp)
        combined = f"{err_code} {err_msg}"
        if "MailboxNotEnabledForRESTAPI" in combined or "MailboxNotHostedInExchangeOnline" in combined:
            return Finding(
                code=IssueCode.MAILBOX_NOT_ENABLED,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service=service,
                message=f"Mailbox for '{source_email}' is not enabled for REST/Graph ({err_code}).",
                remediation="Verify the user has an active Exchange Online mailbox (not inactive/on-prem).",
            )
        if "ErrorMailboxMoveInProgress" in combined:
            return Finding(
                code=IssueCode.MAILBOX_MOVE_IN_PROGRESS,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service=service,
                message=f"Mailbox move is in progress for '{source_email}'.",
                remediation="Wait until mailbox move finishes and re-run validation.",
            )
        if "ErrorInvalidUser" in combined or resp.status == 404:
            return Finding(
                code=IssueCode.SOURCE_USER_NOT_FOUND,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service=service,
                message=f"Exchange {service} resource not found for '{source_email}': {err_code}",
            )
        if "ErrorAccessDenied" in combined or resp.status == 403:
            return Finding(
                code=IssueCode.SOURCE_ACCESS_DENIED,
                severity=Severity.ERROR,
                side=Side.SOURCE_MSFT,
                service=service,
                message=f"Access denied probing {service} for '{source_email}': {err_code} {err_msg}",
                remediation=f"Check Graph application permission for '{service}' and RBAC scope.",
            )
        if resp.status == 429:
            return Finding(
                code=IssueCode.SOURCE_THROTTLED,
                severity=Severity.WARNING,
                side=Side.SOURCE_MSFT,
                service=service,
                message=f"Throttled probing {service} for '{source_email}' (HTTP 429).",
                remediation="Lower msft.concurrency and retry.",
            )
        return Finding(
            code=IssueCode.SOURCE_SERVICE_UNREACHABLE,
            severity=Severity.ERROR,
            side=Side.SOURCE_MSFT,
            service=service,
            message=f"Failed probing {service} for '{source_email}': HTTP {resp.status} {err_code} {err_msg}",
        )

    async def _check_mail_folder_path(
        self, user_id: str, folder_path: str
    ) -> list[Finding]:
        segments = [s.strip() for s in folder_path.replace("\\", "/").split("/") if s.strip()]
        if not segments:
            return []
        findings: list[Finding] = []
        parent_id: str | None = None
        for idx, segment in enumerate(segments):
            url = (
                f"{self._base_url}/users/{user_id}/mailFolders"
                if parent_id is None
                else f"{self._base_url}/users/{user_id}/mailFolders/{quote(parent_id, safe='')}/childFolders"
            )
            folders, resp = await fetch_graph_pages(
                self._http,
                url,
                headers=await self._headers(),
                get_headers=self._headers,
                params={"$select": "id,displayName", "$top": "250"},
            )
            if folders is None:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_FOLDER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="mail",
                        message=f"Could not inspect mail folder path '{folder_path}' (HTTP {resp.status}).",
                    )
                )
                return findings
            name_counts = Counter(
                str(f.get("displayName", "")).lower() for f in folders
            )
            matches = [
                f
                for f in folders
                if str(f.get("displayName", "")).lower() == segment.lower()
            ]
            if not matches:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_FOLDER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="mail",
                        message=(
                            f"Mail folder segment '{segment}' in '{folder_path}' was not found."
                        ),
                    )
                )
                return findings
            if name_counts[segment.lower()] > 1:
                findings.append(
                    Finding(
                        code=IssueCode.SOURCE_DUPLICATE_FOLDER_NAME,
                        severity=Severity.ERROR,
                        side=Side.SOURCE_MSFT,
                        service="mail",
                        message=(
                            f"Duplicate sibling mail folder name '{segment}' found under "
                            f"'{'/'.join(segments[:idx]) or 'root'}'."
                        ),
                        remediation="Rename duplicate sibling folders before migrating.",
                    )
                )
                return findings
            parent_id = str(matches[0].get("id", ""))
        return findings

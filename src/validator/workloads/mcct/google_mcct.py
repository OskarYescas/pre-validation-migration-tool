"""Google Workspace target validator for MCCT (Gmail, Calendar, Contacts, Tasks)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

from validator.auth.google_dwd import GoogleTokenProvider, acquire_google_token
from validator.clients.http import HttpClient, HttpResponse
from validator.core.config import GoogleConfig, McctConfig
from validator.core.models import Finding, IssueCode, Severity, Side
from validator.workloads.google_common import check_google_user_licenses
from validator.workloads.prefetch import GoogleUserDirectory

# Lightweight 1-item DWD probes to catch missing per-product license or OU service OFF.
TARGET_MCCT_PROBES: dict[str, tuple[str, str, dict[str, str]]] = {
    "mail": (
        "https://www.googleapis.com/auth/gmail.readonly",
        "https://gmail.googleapis.com/gmail/v1/users/me/messages",
        {"maxResults": "1"},
    ),
    "calendar": (
        "https://www.googleapis.com/auth/calendar.readonly",
        "https://www.googleapis.com/calendar/v3/users/me/calendarList",
        {"maxResults": "1"},
    ),
    "contacts": (
        "https://www.googleapis.com/auth/contacts.readonly",
        "https://people.googleapis.com/v1/people/me/connections",
        {"pageSize": "1", "personFields": "names"},
    ),
    "tasks": (
        "https://www.googleapis.com/auth/tasks.readonly",
        "https://tasks.googleapis.com/tasks/v1/users/@me/lists",
        {"maxResults": "1"},
    ),
}


def _extract_google_error_detail(resp: HttpResponse) -> tuple[str, str]:
    """Extracts concise (reason, message) from a Google API JSON error response."""
    try:
        payload = resp.json()
        err = payload.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message", "")).strip()
            reasons: list[str] = []
            for item in err.get("errors") or []:
                if isinstance(item, dict) and item.get("reason"):
                    reasons.append(str(item["reason"]))
            return ",".join(reasons), msg
        if isinstance(err, str):
            return err, str(payload.get("error_description", "")).strip()
    except ValueError:
        pass
    collapsed = " ".join(resp.body[:300].split())
    return "", collapsed


def _classify_google_probe_error(service: str, target_email: str, resp: HttpResponse) -> Finding:
    reason, clean_msg = _extract_google_error_detail(resp)
    lower = f"{reason} {clean_msg} {resp.body[:400]}".lower()
    if any(
        marker in lower
        for marker in (
            "mail service not enabled",
            "service has been disabled",
            "service disabled",
            "not enabled for",
            "notacalendaruser",
            "must be signed up for google calendar",
        )
    ):
        detail = f" ({clean_msg})" if clean_msg else ""
        return Finding(
            code=IssueCode.SERVICE_DISABLED_IN_OU,
            severity=Severity.ERROR,
            side=Side.TARGET_GWS,
            service=service,
            message=f"Google {service} service is disabled or unlicensed for '{target_email}'{detail}.",
            remediation=f"Enable {service} in the user's OU in Google Admin Console and confirm an active Workspace license.",
        )
    if "accessnotconfigured" in lower or "has not been used in project" in lower:
        return Finding(
            code=IssueCode.API_NOT_ENABLED,
            severity=Severity.ERROR,
            side=Side.TARGET_GWS,
            service=service,
            message=f"Google {service} API is not enabled in the GCP project.",
            remediation="Enable the API in Google Cloud Console for the service account project.",
        )
    if resp.status == 401 or "unauthorized_client" in lower or "invalid_grant" in lower:
        return Finding(
            code=IssueCode.DWD_NOT_PROPAGATED,
            severity=Severity.ERROR,
            side=Side.TARGET_GWS,
            service=service,
            message=f"DWD authorization failed probing {service} for '{target_email}'.",
            remediation="Verify DWD client ID and scopes in Admin Console (allow up to 24h).",
        )
    if resp.status == 429:
        return Finding(
            code=IssueCode.TARGET_THROTTLED,
            severity=Severity.WARNING,
            side=Side.TARGET_GWS,
            service=service,
            message=f"Rate-limited probing {service} for '{target_email}' (HTTP 429).",
            remediation="Lower google.concurrency and retry.",
        )
    detail = clean_msg or " ".join(resp.body[:200].split())
    return Finding(
        code=IssueCode.TARGET_SERVICE_UNREACHABLE,
        severity=Severity.ERROR,
        side=Side.TARGET_GWS,
        service=service,
        message=f"Google {service} probe failed for '{target_email}': HTTP {resp.status} {detail}",
    )


# Only structural OU/DWD findings are eligible for OU-wide caching; transient errors (429/5xx) never poison an OU.
OU_CACHEABLE_CODES = frozenset(
    {
        IssueCode.SERVICE_DISABLED_IN_OU,
        IssueCode.API_NOT_ENABLED,
        IssueCode.DWD_NOT_PROPAGATED,
    }
)


class GoogleMcctValidator:
    """Validates target Google Workspace users, status, licenses, and MCCT service readiness."""

    def __init__(
        self,
        http: HttpClient,
        google_config: GoogleConfig,
        mcct_config: McctConfig,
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
        self._mcct = mcct_config
        self._tokens = token_provider
        self._static_admin_headers = {"Authorization": f"Bearer {admin_token}"}
        self._get_admin_headers_cb = get_admin_headers
        self._directory = directory
        if deep_probe_mode in {"off", "per_ou", "per_user"}:
            self._deep_mode = deep_probe_mode
        else:
            self._deep_mode = "per_user" if deep_probe else "off"

        # OU-level probe cache for Smart OU ("per_ou") mode:
        # - _ou_cache: confirmed OU result (passes on 1st user, or failures confirmed by 2 distinct users).
        # - _ou_pending: 1st user's structural failure awaiting 2nd-user confirmation (prevents 1 unlicensed user poisoning an OU).
        self._ou_cache: dict[str, tuple[str, list[Finding]]] = {}
        self._ou_pending: dict[str, tuple[str, list[Finding]]] = {}
        self._ou_locks: dict[str, asyncio.Lock] = {}

    async def _admin_headers(self) -> dict[str, str]:
        if self._get_admin_headers_cb is not None:
            return await self._get_admin_headers_cb()
        return self._static_admin_headers

    async def _lookup_user(
        self, target_email: str
    ) -> tuple[dict[str, Any] | None, HttpResponse]:
        if self._directory is not None:
            user = self._directory.lookup_user(target_email)
            if user is not None:
                return user, HttpResponse(status=200, body="{}")
            return None, HttpResponse(status=404, body="{}")

        encoded = quote(target_email.strip(), safe="")
        resp = await self._http.request(
            "GET",
            f"https://admin.googleapis.com/admin/directory/v1/users/{encoded}",
            headers=await self._admin_headers(),
        )
        if resp.ok:
            return resp.json(), resp
        return None, resp

    async def validate_user(self, target_email: str) -> list[Finding]:
        findings: list[Finding] = []
        user, resp = await self._lookup_user(target_email)
        if user is None:
            if resp.status == 404:
                findings.append(
                    Finding(
                        code=IssueCode.TARGET_USER_NOT_FOUND,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="directory",
                        message=f"Target Google Workspace user '{target_email}' does not exist.",
                        remediation="Provision the user in Google Admin Console before migrating.",
                    )
                )
                return findings
            findings.append(
                Finding(
                    code=(
                        IssueCode.TARGET_THROTTLED
                        if resp.status == 429
                        else IssueCode.TARGET_API_ERROR
                    ),
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="directory",
                    message=f"Admin SDK users.get returned HTTP {resp.status}: {resp.body[:300]}",
                )
            )
            return findings

        is_suspended = user.get("suspended") is True
        is_archived = user.get("archived") is True
        if is_suspended:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_SUSPENDED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="directory",
                    message=f"Target user '{target_email}' is suspended.",
                    remediation="Restore/unsuspend the user before migrating.",
                )
            )
        if is_archived:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_ARCHIVED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="directory",
                    message=f"Target user '{target_email}' is archived (AU status).",
                    remediation="Unarchive the user and assign an active Google Workspace license.",
                )
            )

        # Enterprise License Manager check (O(1) when bulk-prefetched, else API call).
        license_findings = await self._check_licenses(target_email)
        findings.extend(license_findings)
        has_license_issue = any(
            f.code in {IssueCode.TARGET_USER_ARCHIVED, IssueCode.UNLICENSED_TARGET}
            for f in license_findings
        )

        # Deep service probes: either Full Per-User or Smart OU (1 active licensed probe per orgUnitPath).
        if self._deep_mode == "per_user":
            findings.extend(await self._run_dwd_probes(target_email))
        elif (
            self._deep_mode == "per_ou"
            and not is_suspended
            and not is_archived
            and not has_license_issue
        ):
            ou_path = str(user.get("orgUnitPath") or "/").strip() or "/"
            findings.extend(await self._probe_ou_once(ou_path, target_email))

        return findings

    async def _probe_ou_once(self, ou_path: str, representative_email: str) -> list[Finding]:
        """Probes active users per OU with transient-error protection and 2-user failure confirmation.

        - Healthy OU: 1st user passes -> immediately cached as healthy (1 probe for the whole OU).
        - Transient errors (429 / 5xx): returned for this user only; never cached into the OU.
        - Structural failures (SERVICE_DISABLED_IN_OU / API_NOT_ENABLED / DWD_NOT_PROPAGATED):
          recorded as pending on user #1 and confirmed against user #2 before applying OU-wide,
          preventing a single individually unlicensed user from flagging the entire OU.
        """
        if ou_path not in self._ou_cache:
            lock = self._ou_locks.get(ou_path)
            if lock is None:
                lock = asyncio.Lock()
                self._ou_locks[ou_path] = lock
            async with lock:
                if ou_path not in self._ou_cache:
                    raw = await self._run_dwd_probes(representative_email)
                    transient = [f for f in raw if f.code not in OU_CACHEABLE_CODES]
                    structural = [f for f in raw if f.code in OU_CACHEABLE_CODES]

                    pending = self._ou_pending.get(ou_path)
                    if not raw:
                        # Clean pass proves OU services are enabled (clears any 1st-user individual quirk).
                        self._ou_pending.pop(ou_path, None)
                        self._ou_cache[ou_path] = (representative_email, [])
                        return []

                    if transient and not structural:
                        # Purely transient error (e.g. 429 throttle): report only for this user.
                        return raw

                    if pending is None:
                        self._ou_pending[ou_path] = (representative_email, structural)
                        return raw

                    first_email, first_structural = pending
                    if first_email.lower() == representative_email.lower():
                        return raw

                    # 2nd distinct user probed: cache only structural failures reproduced by BOTH users.
                    self._ou_pending.pop(ou_path, None)
                    first_keys = {(f.code, f.service) for f in first_structural}
                    confirmed = [f for f in structural if (f.code, f.service) in first_keys]
                    if not transient or confirmed:
                        label = (
                            f"{first_email}, {representative_email}"
                            if confirmed
                            else representative_email
                        )
                        self._ou_cache[ou_path] = (label, confirmed)
                    return raw

        sampled_label, template_findings = self._ou_cache[ou_path]
        cloned: list[Finding] = []
        for f in template_findings:
            cloned.append(
                Finding(
                    code=f.code,
                    severity=f.severity,
                    side=f.side,
                    service=f.service,
                    message=(
                        f"[OU {ou_path}] Google {f.service} service check failed "
                        f"(confirmed via {sampled_label}): {f.message}"
                    ),
                    remediation=f.remediation,
                )
            )
        return cloned

    async def _run_dwd_probes(self, target_email: str) -> list[Finding]:
        """Runs enabled MCCT probes in parallel using ONE combined multi-scope DWD token."""
        services = [s for s in self._mcct.enabled_services if s in TARGET_MCCT_PROBES]
        if not services:
            return []

        combined_scopes = tuple(TARGET_MCCT_PROBES[s][0] for s in services)
        shared_token: str | None = None
        try:
            shared_token = await acquire_google_token(
                self._tokens, target_email, combined_scopes, http=self._http
            )
        except Exception:  # noqa: BLE001
            # Fall back to per-service token exchange so we pinpoint the exact failing scope.
            shared_token = None

        async def _probe_service(svc: str) -> Finding | None:
            scope, url, params = TARGET_MCCT_PROBES[svc]
            token = shared_token
            if token is None:
                try:
                    token = await acquire_google_token(
                        self._tokens, target_email, (scope,), http=self._http
                    )
                except Exception as exc:  # noqa: BLE001
                    return Finding(
                        code=IssueCode.DWD_NOT_PROPAGATED,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service=svc,
                        message=f"Failed to mint DWD token for '{target_email}' ({svc}): {exc}",
                        remediation="Confirm DWD scopes and allow up to 24h for propagation.",
                    )
            probe_resp = await self._http.request(
                "GET",
                url,
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            if not probe_resp.ok:
                return _classify_google_probe_error(svc, target_email, probe_resp)
            return None

        results = await asyncio.gather(*(_probe_service(svc) for svc in services))
        return [f for f in results if f is not None]

    async def _check_licenses(self, target_email: str) -> list[Finding]:
        if self._directory is not None and self._directory.au_prefetched:
            findings: list[Finding] = []
            au_sku = self._directory.lookup_au_sku(target_email)
            if au_sku and au_sku in set(self._cfg.archived_user_sku_ids):
                findings.append(
                    Finding(
                        code=IssueCode.TARGET_USER_ARCHIVED,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="licensing",
                        message=(
                            f"Target user '{target_email}' holds Archived User SKU '{au_sku}'."
                        ),
                        remediation="Replace Archived User SKU with an active Workspace license.",
                    )
                )
            for pid in self._cfg.required_workspace_product_ids:
                has_prod = self._directory.has_required_product(pid, target_email)
                if has_prod is False:
                    findings.append(
                        Finding(
                            code=IssueCode.UNLICENSED_TARGET,
                            severity=Severity.ERROR,
                            side=Side.TARGET_GWS,
                            service="licensing",
                            message=(
                                f"Target user '{target_email}' is missing required Google license "
                                f"for productId '{pid}'."
                            ),
                            remediation="Assign the required Workspace license before migration.",
                        )
                    )
            return findings

        return await check_google_user_licenses(
            self._http, self._cfg, await self._admin_headers(), target_email
        )

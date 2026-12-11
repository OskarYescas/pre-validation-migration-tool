"""Stage 1 connection & permission preflight checks for MSFT Graph and Google DWD."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

from validator.auth.google_dwd import (
    ADMIN_SCOPES,
    DRIVE_DWD_SCOPES,
    MCCT_DWD_SCOPES,
    GoogleTokenProvider,
)
from validator.auth.msft_graph import (
    OPTIONAL_MCCT_ROLES,
    REQUIRED_MCCT_ROLES,
    REQUIRED_SP_OD_ROLES,
    MsftTokenProvider,
)
from validator.clients.http import HttpClient
from validator.core.config import AppConfig
from validator.core.models import Finding, IssueCode, Severity, Side, ValidationReport, Workload


async def run_preflight(
    config: AppConfig,
    http: HttpClient,
    msft_auth: MsftTokenProvider,
    google_auth: GoogleTokenProvider,
) -> ValidationReport:
    """Checks Entra ID roles, Graph reachability, Google DWD scopes, and API enablement."""
    report = ValidationReport(workload=Workload.PREFLIGHT)

    # 1. Microsoft Graph auth & JWT role check.
    msft_token = ""
    try:
        msft_token = await asyncio.to_thread(msft_auth.get_access_token)
        roles = await asyncio.to_thread(msft_auth.get_granted_roles)
        missing_mcct = sorted(REQUIRED_MCCT_ROLES - roles)
        if missing_mcct:
            report.global_findings.append(
                Finding(
                    code=IssueCode.PERMISSION_MISSING,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service="msft_graph",
                    message=f"Entra ID app is missing MCCT Graph role(s): {', '.join(missing_mcct)}.",
                    remediation="Grant application permissions in Entra ID and click Grant admin consent.",
                )
            )
        missing_opt = sorted(OPTIONAL_MCCT_ROLES - roles)
        if missing_opt:
            report.global_findings.append(
                Finding(
                    code=IssueCode.PERMISSION_MISSING,
                    severity=Severity.WARNING,
                    side=Side.CONNECTION,
                    service="msft_graph",
                    message=(
                        f"Optional MCCT Graph role(s) not present: {', '.join(missing_opt)} "
                        "(Tasks/mailbox settings checks may be skipped or fail)."
                    ),
                )
            )
        if not (roles & REQUIRED_SP_OD_ROLES):
            report.global_findings.append(
                Finding(
                    code=IssueCode.PERMISSION_MISSING,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service="msft_graph",
                    message=(
                        "Entra ID app is missing Microsoft Graph SharePoint/OneDrive role "
                        "(Sites.Read.All or Sites.FullControl.All under Microsoft Graph — "
                        "not the legacy SharePoint API)."
                    ),
                    remediation=(
                        "In Entra ID -> API permissions -> Microsoft Graph (NOT SharePoint) -> "
                        "Application permissions, grant Sites.Read.All (or Sites.FullControl.All) "
                        "and click Grant admin consent."
                    ),
                )
            )
    except Exception as exc:  # noqa: BLE001
        report.global_findings.append(
            Finding(
                code=IssueCode.AUTH_FAILED,
                severity=Severity.ERROR,
                side=Side.CONNECTION,
                service="msft_graph",
                message=f"Microsoft Entra ID authentication failed: {exc}",
                remediation="Verify tenant_id, client_id, and client_secret or certificate.",
            )
        )

    if msft_token:
        resp = await http.request(
            "GET",
            f"{config.msft.graph_base_url}/organization",
            headers={"Authorization": f"Bearer {msft_token}"},
            params={"$select": "id,displayName"},
        )
        if not resp.ok:
            report.global_findings.append(
                Finding(
                    code=IssueCode.CONNECTION_ERROR,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service="msft_graph",
                    message=f"Graph /organization probe returned HTTP {resp.status}: {resp.body[:300]}",
                    remediation="Verify Directory.Read.All consent and network egress.",
                )
            )

    # 2. Google Admin SDK DWD check.
    admin_email = config.google.super_admin_email
    try:
        admin_token = await asyncio.to_thread(
            google_auth.get_access_token, admin_email, ADMIN_SCOPES
        )
        resp = await http.request(
            "GET",
            f"https://admin.googleapis.com/admin/directory/v1/users/{quote(admin_email, safe='')}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        if resp.status == 403:
            report.global_findings.append(
                Finding(
                    code=IssueCode.API_NOT_ENABLED,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service="google_admin_sdk",
                    message=f"Admin SDK Directory probe returned 403: {resp.body[:300]}",
                    remediation="Enable Admin SDK API in GCP and authorize admin scopes in DWD.",
                )
            )
        elif not resp.ok:
            report.global_findings.append(
                Finding(
                    code=IssueCode.CONNECTION_ERROR,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service="google_admin_sdk",
                    message=f"Admin SDK probe returned HTTP {resp.status}: {resp.body[:300]}",
                )
            )
    except Exception as exc:  # noqa: BLE001
        report.global_findings.append(
            Finding(
                code=IssueCode.DWD_NOT_PROPAGATED,
                severity=Severity.ERROR,
                side=Side.CONNECTION,
                service="google_admin_sdk",
                message=f"Google Admin DWD token exchange failed: {exc}",
                remediation=(
                    "Verify Service Account JSON, super_admin_email, and DWD scopes in "
                    "Google Admin Console (allow up to 24h for DWD propagation)."
                ),
            )
        )

    # 3. Check DWD delegation for MCCT & Drive scopes using super_admin_email as smoke probe.
    for label, scopes in (
        ("google_mcct_dwd", MCCT_DWD_SCOPES),
        ("google_drive_dwd", DRIVE_DWD_SCOPES),
    ):
        try:
            await asyncio.to_thread(google_auth.get_access_token, admin_email, scopes)
        except Exception as exc:  # noqa: BLE001
            report.global_findings.append(
                Finding(
                    code=IssueCode.DWD_NOT_PROPAGATED,
                    severity=Severity.ERROR,
                    side=Side.CONNECTION,
                    service=label,
                    message=f"DWD token exchange failed for {label} scopes: {exc}",
                    remediation=f"Authorize scopes in Admin Console DWD: {', '.join(scopes)}",
                )
            )

    report.finish()
    return report

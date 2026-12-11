"""Shared Google Workspace helpers (Enterprise License Manager AU/product checks)."""

from __future__ import annotations

from urllib.parse import quote

from validator.clients.http import HttpClient
from validator.core.config import GoogleConfig
from validator.core.models import Finding, IssueCode, Severity, Side

ARCHIVED_USER_PRODUCT_ID = "101034"


async def check_google_user_licenses(
    http: HttpClient,
    config: GoogleConfig,
    admin_headers: dict[str, str],
    target_email: str,
) -> list[Finding]:
    """Checks Archived User (101034) SKUs and required Workspace product IDs via Licensing API."""
    findings: list[Finding] = []
    encoded = quote(target_email.strip(), safe="")

    au_skus = set(config.archived_user_sku_ids)
    if au_skus:
        resp = await http.request(
            "GET",
            (
                f"https://licensing.googleapis.com/apps/licensing/v1/"
                f"product/{ARCHIVED_USER_PRODUCT_ID}/users/{encoded}"
            ),
            headers=admin_headers,
        )
        if resp.ok:
            sku_id = str(resp.json().get("skuId", ""))
            if sku_id in au_skus:
                findings.append(
                    Finding(
                        code=IssueCode.TARGET_USER_ARCHIVED,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="licensing",
                        message=(
                            f"Target user '{target_email}' holds Archived User SKU '{sku_id}'."
                        ),
                        remediation="Replace Archived User SKU with an active Workspace license.",
                    )
                )
        elif resp.status == 429:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Rate-limited checking Archived User license for '{target_email}' "
                        "(HTTP 429)."
                    ),
                    remediation="Lower google.concurrency and retry.",
                )
            )
        elif resp.status != 404:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Licensing API AU check for '{target_email}' returned HTTP "
                        f"{resp.status}: {resp.body[:200]}"
                    ),
                    remediation="Ensure Enterprise License Manager API is enabled and apps.licensing scope is authorized.",
                )
            )

    for product_id in config.required_workspace_product_ids:
        resp = await http.request(
            "GET",
            (
                f"https://licensing.googleapis.com/apps/licensing/v1/"
                f"product/{quote(product_id, safe='')}/users/{encoded}"
            ),
            headers=admin_headers,
        )
        if resp.status == 404:
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_TARGET,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Target user '{target_email}' is missing required Google license "
                        f"for productId '{product_id}'."
                    ),
                    remediation="Assign the required Workspace license before migration.",
                )
            )
        elif resp.status == 429:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Rate-limited checking license productId '{product_id}' for "
                        f"'{target_email}' (HTTP 429)."
                    ),
                    remediation="Lower google.concurrency and retry.",
                )
            )
        elif not resp.ok:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Licensing API check for productId '{product_id}' returned HTTP "
                        f"{resp.status}: {resp.body[:200]}"
                    ),
                )
            )
    return findings

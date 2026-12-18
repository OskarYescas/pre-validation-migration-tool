"""Shared Google Workspace helpers (Enterprise License Manager AU/product checks)."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

from validator.clients.http import HttpClient, HttpResponse
from validator.core.config import GoogleConfig
from validator.core.models import Finding, IssueCode, Severity, Side

ARCHIVED_USER_PRODUCT_ID = "101034"
LICENSING_BASE_URL = "https://licensing.googleapis.com/apps/licensing/v1"


async def _get_license_assignment(
    http: HttpClient,
    admin_headers: dict[str, str],
    product_id: str,
    sku_id: str,
    encoded_email: str,
) -> HttpResponse:
    """Calls the official Enterprise License Manager licenseAssignments.get endpoint."""
    url = (
        f"{LICENSING_BASE_URL}/product/{quote(product_id, safe='')}"
        f"/sku/{quote(sku_id, safe='')}/user/{encoded_email}"
    )
    return await http.request("GET", url, headers=admin_headers)


async def check_google_user_licenses(
    http: HttpClient,
    config: GoogleConfig,
    admin_headers: dict[str, str],
    target_email: str,
) -> list[Finding]:
    """Checks Archived User (101034) SKUs and required Workspace licenses via Licensing API.

    Uses `GET /product/{productId}/sku/{skuId}/user/{userId}` (licenseAssignments.get).
    For `required_workspace_product_ids`, pass `productId:skuId` (e.g. `101002:1010020020`)
    when relying on per-user fallback checks; bare `productId` values are checked during bulk
    directory prefetch (`listForProduct`).
    """
    findings: list[Finding] = []
    encoded = quote(target_email.strip(), safe="")

    au_sku_list = sorted({s.strip() for s in config.archived_user_sku_ids if s.strip()})
    if au_sku_list:
        responses = await asyncio.gather(
            *(
                _get_license_assignment(
                    http, admin_headers, ARCHIVED_USER_PRODUCT_ID, sku, encoded
                )
                for sku in au_sku_list
            )
        )
        matched_sku = ""
        throttled = False
        api_error_resp: HttpResponse | None = None
        for requested_sku, resp in zip(au_sku_list, responses, strict=True):
            if resp.ok:
                try:
                    sku_id = str(resp.json().get("skuId", "")).strip() or requested_sku
                except ValueError:
                    sku_id = requested_sku
                if sku_id in au_sku_list:
                    matched_sku = sku_id
                    break
            elif resp.status == 429:
                throttled = True
            elif resp.status != 404 and api_error_resp is None:
                api_error_resp = resp

        if matched_sku:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_ARCHIVED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Target user '{target_email}' holds Archived User SKU '{matched_sku}'."
                    ),
                    remediation="Replace Archived User SKU with an active Workspace license.",
                )
            )
        elif throttled:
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
        elif api_error_resp is not None:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Licensing API AU check for '{target_email}' returned HTTP "
                        f"{api_error_resp.status}: {api_error_resp.body[:200]}"
                    ),
                    remediation="Ensure Enterprise License Manager API is enabled and apps.licensing scope is authorized.",
                )
            )

    for entry in config.required_workspace_product_ids:
        raw_entry = entry.strip()
        if not raw_entry:
            continue
        if ":" not in raw_entry:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Skipped per-user license check for bare productId '{raw_entry}': "
                        "Google's licenseAssignments.get API requires 'productId:skuId' "
                        "(e.g. '101002:1010020020') when bulk prefetch is not active."
                    ),
                    remediation=(
                        "Specify required_workspace_product_ids as 'productId:skuId' "
                        "or run with Full Per-User / bulk prefetch enabled."
                    ),
                )
            )
            continue

        product_id, _, sku_id = raw_entry.partition(":")
        resp = await _get_license_assignment(
            http, admin_headers, product_id.strip(), sku_id.strip(), encoded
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
                        f"'{raw_entry}'."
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
                        f"Rate-limited checking license '{raw_entry}' for "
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
                        f"Licensing API check for '{raw_entry}' returned HTTP "
                        f"{resp.status}: {resp.body[:200]}"
                    ),
                )
            )
    return findings

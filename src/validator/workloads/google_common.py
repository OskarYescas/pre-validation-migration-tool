"""Shared Google Workspace helpers (error parsing, quota detection, Licensing AU/product checks)."""

from __future__ import annotations

import asyncio
from urllib.parse import quote
from weakref import WeakKeyDictionary

from validator.clients.http import HttpClient, HttpResponse, is_quota_exceeded_403
from validator.core.config import GoogleConfig
from validator.core.models import Finding, IssueCode, Severity, Side

ARCHIVED_USER_PRODUCT_ID = "101034"
LICENSING_BASE_URL = "https://licensing.googleapis.com/apps/licensing/v1"
# Enterprise License Manager enforces a tight per-user QPM limit (~250-300 QPM); cap per-user fallback concurrency.
PER_USER_LICENSING_CONCURRENCY = 4
_LICENSING_SEMAPHORES: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    WeakKeyDictionary()
)


def _get_licensing_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _LICENSING_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(PER_USER_LICENSING_CONCURRENCY)
        _LICENSING_SEMAPHORES[loop] = sem
    return sem


def extract_google_error_detail(resp: HttpResponse) -> tuple[str, str]:
    """Extracts concise single-line (reason, message) from a Google API JSON error response."""
    try:
        payload = resp.json()
        err = payload.get("error")
        if isinstance(err, dict):
            msg = " ".join(str(err.get("message", "")).split())
            reasons: list[str] = []
            for item in err.get("errors") or []:
                if isinstance(item, dict) and item.get("reason"):
                    reasons.append(str(item["reason"]).strip())
            return ",".join(reasons), msg
        if isinstance(err, str):
            return err.strip(), " ".join(str(payload.get("error_description", "")).split())
    except ValueError:
        pass
    collapsed = " ".join(resp.body.split())
    return "", collapsed[:500]


def format_google_error(resp: HttpResponse, *, max_len: int = 500) -> str:
    """Formats a Google API error response into a complete, single-line summary without raw JSON newlines."""
    reason, clean_msg = extract_google_error_detail(resp)
    if reason and clean_msg:
        detail = f"({reason}) {clean_msg}"
    elif clean_msg:
        detail = clean_msg
    elif reason:
        detail = f"({reason})"
    else:
        detail = " ".join(resp.body.split())
    if len(detail) > max_len:
        return detail[: max_len - 3].rstrip() + "..."
    return detail


def is_google_quota_error(resp: HttpResponse) -> bool:
    """Returns True when a Google API response indicates rate-limiting or QPM quota exhaustion."""
    return resp.status == 429 or is_quota_exceeded_403(resp.status, resp.body)


def group_required_license_entries(
    entries: tuple[str, ...] | list[str],
) -> list[tuple[str, tuple[str, ...]]]:
    """Groups `required_workspace_product_ids` by productId preserving order.

    Multiple `productId:skuId` entries sharing the same `productId` use OR semantics
    (a user satisfies that product requirement if they hold ANY listed SKU).
    A bare `productId` entry (without `:skuId`) matches any SKU under that product.
    Distinct `productId` groups remain ANDed together.
    """
    order: list[str] = []
    skus_by_pid: dict[str, list[str] | None] = {}
    for raw in entries:
        cleaned = raw.strip()
        if not cleaned:
            continue
        if ":" in cleaned:
            pid, _, sku = cleaned.partition(":")
            pid = pid.strip()
            sku = sku.strip()
            if not pid:
                continue
            if pid not in skus_by_pid:
                order.append(pid)
                skus_by_pid[pid] = []
            bucket = skus_by_pid[pid]
            if bucket is not None and sku and sku not in bucket:
                bucket.append(sku)
        else:
            pid = cleaned
            if pid not in skus_by_pid:
                order.append(pid)
            skus_by_pid[pid] = None
    return [
        (pid, () if skus_by_pid[pid] is None else tuple(skus_by_pid[pid] or ()))
        for pid in order
    ]


def evaluate_prefetched_licenses(
    directory: object,
    config: GoogleConfig,
    target_email: str,
    *,
    skip_au_check: bool = False,
) -> list[Finding]:
    """Evaluates Archived User and required Workspace licenses against a prefetched GoogleUserDirectory.

    Applies OR semantics across multiple `productId:skuId` entries sharing the same `productId`,
    and AND semantics across distinct `productId` groups.
    """
    findings: list[Finding] = []
    if not skip_au_check:
        au_sku = directory.lookup_au_sku(target_email)  # type: ignore[attr-defined]
        if au_sku and au_sku in set(config.archived_user_sku_ids):
            findings.append(
                Finding(
                    code=IssueCode.TARGET_USER_ARCHIVED,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=f"Target user '{target_email}' holds Archived User SKU '{au_sku}'.",
                    remediation="Replace Archived User SKU with an active Workspace license.",
                )
            )

    for base_pid, allowed_skus in group_required_license_entries(
        config.required_workspace_product_ids
    ):
        if not allowed_skus:
            has_prod = directory.has_required_product(base_pid, target_email)  # type: ignore[attr-defined]
            if has_prod is False:
                findings.append(
                    Finding(
                        code=IssueCode.UNLICENSED_TARGET,
                        severity=Severity.ERROR,
                        side=Side.TARGET_GWS,
                        service="licensing",
                        message=(
                            f"Target user '{target_email}' is missing required Google license "
                            f"for productId '{base_pid}'."
                        ),
                        remediation="Assign the required Workspace license before migration.",
                    )
                )
            continue

        # Multi-SKU OR semantics within the same productId: user passes if they hold ANY listed SKU.
        sku_results = [
            directory.has_required_product(f"{base_pid}:{sku}", target_email)  # type: ignore[attr-defined]
            for sku in allowed_skus
        ]
        if any(r is True for r in sku_results):
            continue
        if any(r is False for r in sku_results):
            sku_label = (
                f"{base_pid}:{allowed_skus[0]}"
                if len(allowed_skus) == 1
                else f"{base_pid} (accepted SKUs: {', '.join(allowed_skus)})"
            )
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_TARGET,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Target user '{target_email}' is missing required Google license "
                        f"for '{sku_label}'."
                    ),
                    remediation="Assign the required Workspace license before migration.",
                )
            )
    return findings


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
    async with _get_licensing_semaphore():
        return await http.request("GET", url, headers=admin_headers)


async def check_google_user_licenses(
    http: HttpClient,
    config: GoogleConfig,
    admin_headers: dict[str, str],
    target_email: str,
    *,
    skip_au_check: bool = False,
) -> list[Finding]:
    """Checks Archived User (101034) SKUs and required Workspace licenses via Licensing API.

    Uses `GET /product/{productId}/sku/{skuId}/user/{userId}` (licenseAssignments.get).
    For `required_workspace_product_ids`, pass `productId:skuId` (e.g. `101002:1010020020`)
    when relying on per-user fallback checks; bare `productId` values are checked during bulk
    directory prefetch (`listForProduct`).
    """
    findings: list[Finding] = []
    encoded = quote(target_email.strip(), safe="")

    au_sku_list = (
        []
        if skip_au_check
        else sorted({s.strip() for s in config.archived_user_sku_ids if s.strip()})
    )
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
        throttled_resp: HttpResponse | None = None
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
            elif is_google_quota_error(resp):
                if throttled_resp is None:
                    throttled_resp = resp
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
        elif throttled_resp is not None:
            detail = format_google_error(throttled_resp)
            findings.append(
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Rate/quota limit checking Archived User license for '{target_email}' "
                        f"(HTTP {throttled_resp.status}): {detail}"
                    ),
                    remediation=(
                        "Re-validate affected rows, lower google.concurrency, or request a "
                        "higher Queries per minute quota for licensing.googleapis.com in GCP."
                    ),
                )
            )
        elif api_error_resp is not None:
            detail = format_google_error(api_error_resp)
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Licensing API AU check for '{target_email}' returned HTTP "
                        f"{api_error_resp.status}: {detail}"
                    ),
                    remediation="Ensure Enterprise License Manager API is enabled and apps.licensing scope is authorized.",
                )
            )

    for base_pid, allowed_skus in group_required_license_entries(
        config.required_workspace_product_ids
    ):
        if not allowed_skus:
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Skipped per-user license check for bare productId '{base_pid}': "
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

        # Multi-SKU OR semantics within the same productId: user passes if ANY listed SKU returns 200.
        responses = await asyncio.gather(
            *(
                _get_license_assignment(http, admin_headers, base_pid, sku, encoded)
                for sku in allowed_skus
            )
        )
        if any(resp.ok for resp in responses):
            continue

        sku_label = (
            f"{base_pid}:{allowed_skus[0]}"
            if len(allowed_skus) == 1
            else f"{base_pid} (accepted SKUs: {', '.join(allowed_skus)})"
        )
        throttled_resp = next((r for r in responses if is_google_quota_error(r)), None)
        api_error_resp = next(
            (r for r in responses if r.status != 404 and not is_google_quota_error(r)),
            None,
        )
        if throttled_resp is not None:
            detail = format_google_error(throttled_resp)
            findings.append(
                Finding(
                    code=IssueCode.TARGET_THROTTLED,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Rate/quota limit checking license '{sku_label}' for "
                        f"'{target_email}' (HTTP {throttled_resp.status}): {detail}"
                    ),
                    remediation=(
                        "Re-validate affected rows, lower google.concurrency, or request a "
                        "higher Queries per minute quota for licensing.googleapis.com in GCP."
                    ),
                )
            )
        elif api_error_resp is not None:
            detail = format_google_error(api_error_resp)
            findings.append(
                Finding(
                    code=IssueCode.TARGET_API_ERROR,
                    severity=Severity.WARNING,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Licensing API check for '{sku_label}' returned HTTP "
                        f"{api_error_resp.status}: {detail}"
                    ),
                )
            )
        else:
            findings.append(
                Finding(
                    code=IssueCode.UNLICENSED_TARGET,
                    severity=Severity.ERROR,
                    side=Side.TARGET_GWS,
                    service="licensing",
                    message=(
                        f"Target user '{target_email}' is missing required Google license "
                        f"'{sku_label}'."
                    ),
                    remediation="Assign the required Workspace license before migration.",
                )
            )
    return findings

"""Bulk tenant directory & license prefetchers for 10K-100K+ scale validation."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from validator.clients.http import HttpClient
from validator.core.config import GoogleConfig, MsftConfig
from validator.workloads.google_common import (
    ARCHIVED_USER_PRODUCT_ID,
    group_required_license_entries,
)
from validator.workloads.msft_common import fetch_graph_pages

BULK_USER_MAX_PAGES = 2000  # Up to ~2M users in Entra ID or ~1M users in Google Workspace.


def compute_prefetch_page_budget(row_count: int) -> int:
    """Caps sequential directory prefetch pages relative to CSV wave size.

    Prevents stalling for several minutes downloading a 400K+ user tenant when validating
    a small wave (e.g. 2,000 rows), while still prefetching the entire tenant whenever the
    CSV covers a large share of the directory.
    """
    return min(BULK_USER_MAX_PAGES, max(20, row_count // 60))


@dataclass(slots=True)
class MsftUserDirectory:
    """In-memory index of Entra ID users keyed by lowercase UPN, mail, and proxyAddresses."""

    by_address: dict[str, dict[str, Any]] = field(default_factory=dict)
    user_count: int = 0

    def lookup(self, email: str) -> dict[str, Any] | None:
        return self.by_address.get(email.strip().lower())


@dataclass(slots=True)
class GoogleUserDirectory:
    """In-memory index of Google Workspace users + Archived User / required license assignments."""

    by_email: dict[str, dict[str, Any]] = field(default_factory=dict)
    au_sku_by_email: dict[str, str] = field(default_factory=dict)
    licensed_emails_by_product: dict[str, set[str]] = field(default_factory=dict)
    users_prefetched: bool = True
    au_prefetched: bool = False
    user_count: int = 0

    def lookup_user(self, email: str) -> dict[str, Any] | None:
        return self.by_email.get(email.strip().lower())

    def lookup_au_sku(self, email: str) -> str | None:
        return self.au_sku_by_email.get(email.strip().lower())

    def has_required_product(self, product_id: str, email: str) -> bool | None:
        bucket = self.licensed_emails_by_product.get(product_id)
        if bucket is None:
            return None
        return email.strip().lower() in bucket


async def prefetch_msft_users(
    http: HttpClient,
    config: MsftConfig,
    get_headers: Callable[[], Awaitable[dict[str, str]]],
    *,
    cancel_event: asyncio.Event | None = None,
    max_pages: int = BULK_USER_MAX_PAGES,
    on_page: Callable[[int, int], None] | None = None,
) -> MsftUserDirectory | None:
    """Bulk-fetches Entra ID users ($top=999) into an O(1) lookup table (UPN + mail + aliases).

    Returns None if interrupted or truncated at `max_pages` so partial indexes never cause
    false SOURCE_USER_NOT_FOUND errors. Primary UPN/mail/SMTP addresses always take precedence
    over secondary `smtp:` aliases.
    """
    items, resp = await fetch_graph_pages(
        http,
        f"{config.graph_base_url.rstrip('/')}/users",
        headers=await get_headers(),
        get_headers=get_headers,
        params={
            "$top": "999",
            "$select": (
                "id,mail,userPrincipalName,accountEnabled,"
                "proxyAddresses,assignedLicenses,assignedPlans"
            ),
        },
        max_pages=max_pages,
        cancel_event=cancel_event,
        require_complete=True,
        on_page=on_page,
    )
    if items is None or not resp.ok:
        return None

    directory = MsftUserDirectory(user_count=len(items))
    # Pass 1: Index primary addresses (UPN, mail, and primary uppercase SMTP: proxy).
    for user in items:
        upn = str(user.get("userPrincipalName") or "").strip().lower()
        mail = str(user.get("mail") or "").strip().lower()
        if upn:
            directory.by_address[upn] = user
        if mail:
            directory.by_address[mail] = user
        for addr in user.get("proxyAddresses") or []:
            if isinstance(addr, str) and addr.strip().startswith("SMTP:"):
                clean_primary = addr.strip()[5:].strip().lower()
                if clean_primary:
                    directory.by_address[clean_primary] = user

    # Pass 2: Index secondary smtp: aliases with setdefault so aliases never overwrite primary keys.
    for user in items:
        for addr in user.get("proxyAddresses") or []:
            if not isinstance(addr, str):
                continue
            stripped = addr.strip()
            if stripped.lower().startswith("smtp:") and not stripped.startswith("SMTP:"):
                clean_alias = stripped[5:].strip().lower()
                if clean_alias:
                    directory.by_address.setdefault(clean_alias, user)
    return directory


async def _fetch_google_license_assignments(
    http: HttpClient,
    get_admin_headers: Callable[[], Awaitable[dict[str, str]]],
    product_id: str,
    customer_id: str,
    *,
    cancel_event: asyncio.Event | None = None,
    max_pages: int = BULK_USER_MAX_PAGES,
) -> dict[str, str] | None:
    """Bulk-lists all license assignments for a Google productId via listForProduct.

    Returns None if interrupted or truncated at `max_pages` (never returns partial assignments).
    """
    assignments: dict[str, str] = {}
    page_token: str | None = None
    seen_tokens: set[str] = set()
    completed_cleanly = False
    url = (
        f"https://licensing.googleapis.com/apps/licensing/v1/"
        f"product/{quote(product_id, safe='')}/users"
    )

    for _ in range(max(1, max_pages)):
        if cancel_event is not None and cancel_event.is_set():
            return None
        params = {
            "customerId": customer_id,
            "maxResults": "1000",
        }
        if page_token:
            params["pageToken"] = page_token
        resp = await http.request(
            "GET",
            url,
            headers=await get_admin_headers(),
            params=params,
        )
        if not resp.ok:
            return None
        payload = resp.json()
        for item in payload.get("items") or []:
            if not isinstance(item, dict):
                continue
            uid = str(item.get("userId", "")).strip().lower()
            sku = str(item.get("skuId", "")).strip()
            if uid:
                assignments[uid] = sku
        next_token = payload.get("nextPageToken")
        if not isinstance(next_token, str) or not next_token:
            completed_cleanly = True
            break
        if next_token in seen_tokens:
            return None
        seen_tokens.add(next_token)
        page_token = next_token

    if not completed_cleanly:
        return None
    return assignments


async def prefetch_google_directory(
    http: HttpClient,
    config: GoogleConfig,
    get_admin_headers: Callable[[], Awaitable[dict[str, str]]],
    *,
    cancel_event: asyncio.Event | None = None,
    max_pages: int = BULK_USER_MAX_PAGES,
    on_page: Callable[[int, int], None] | None = None,
) -> GoogleUserDirectory | None:
    """Bulk-fetches Google Workspace users (maxResults=500) + AU/required license assignments.

    Returns None if interrupted or truncated at `max_pages` so partial directories never cause
    false TARGET_USER_NOT_FOUND errors.
    """
    customer = config.customer_id or "my_customer"
    fetched_users: list[dict[str, Any]] = []
    page_token: str | None = None
    seen_tokens: set[str] = set()
    completed_cleanly = False

    for page_idx in range(1, max(1, max_pages) + 1):
        if cancel_event is not None and cancel_event.is_set():
            return None
        params = {
            "customer": customer,
            "maxResults": "500",
            "projection": "basic",
            "fields": "nextPageToken,users(primaryEmail,aliases,suspended,archived,orgUnitPath)",
        }
        if page_token:
            params["pageToken"] = page_token
        resp = await http.request(
            "GET",
            "https://admin.googleapis.com/admin/directory/v1/users",
            headers=await get_admin_headers(),
            params=params,
        )
        if not resp.ok:
            return None
        payload = resp.json()
        for user in payload.get("users") or []:
            if isinstance(user, dict):
                fetched_users.append(user)
        if on_page is not None:
            on_page(page_idx, len(fetched_users))
        next_token = payload.get("nextPageToken")
        if not isinstance(next_token, str) or not next_token:
            completed_cleanly = True
            break
        if next_token in seen_tokens:
            return None
        seen_tokens.add(next_token)
        page_token = next_token

    if not completed_cleanly:
        return None

    # Pass 1: primary emails; Pass 2: aliases via setdefault so aliases never clobber primaries.
    users_by_email: dict[str, dict[str, Any]] = {}
    for user in fetched_users:
        primary = str(user.get("primaryEmail", "")).strip().lower()
        if primary:
            users_by_email[primary] = user
    for user in fetched_users:
        for alias in user.get("aliases") or []:
            if isinstance(alias, str) and alias.strip():
                users_by_email.setdefault(alias.strip().lower(), user)

    directory = GoogleUserDirectory(
        by_email=users_by_email, users_prefetched=True, user_count=len(fetched_users)
    )
    await _populate_google_licenses(
        directory,
        http,
        config,
        get_admin_headers,
        customer=customer,
        cancel_event=cancel_event,
        max_pages=max_pages,
    )
    return directory


async def _populate_google_licenses(
    directory: GoogleUserDirectory,
    http: HttpClient,
    config: GoogleConfig,
    get_admin_headers: Callable[[], Awaitable[dict[str, str]]],
    *,
    customer: str,
    cancel_event: asyncio.Event | None = None,
    max_pages: int = BULK_USER_MAX_PAGES,
) -> None:
    """Populates Archived User (101034) and required product license maps via deduplicated listForProduct calls."""
    grouped_required = group_required_license_entries(config.required_workspace_product_ids)

    # Deduplicate unique base productIds so multiple productId:skuId entries only call listForProduct once.
    unique_pids: list[str] = []
    if config.archived_user_sku_ids:
        unique_pids.append(ARCHIVED_USER_PRODUCT_ID)
    for base_pid, _ in grouped_required:
        if base_pid not in unique_pids:
            unique_pids.append(base_pid)

    if not unique_pids:
        return

    results = await asyncio.gather(
        *(
            _fetch_google_license_assignments(
                http,
                get_admin_headers,
                pid,
                customer,
                cancel_event=cancel_event,
                max_pages=max_pages,
            )
            for pid in unique_pids
        )
    )
    mappings_by_pid: dict[str, dict[str, str]] = {
        pid: mapping
        for pid, mapping in zip(unique_pids, results, strict=True)
        if mapping is not None
    }

    if config.archived_user_sku_ids and ARCHIVED_USER_PRODUCT_ID in mappings_by_pid:
        directory.au_sku_by_email = mappings_by_pid[ARCHIVED_USER_PRODUCT_ID]
        directory.au_prefetched = True

    for base_pid, allowed_skus in grouped_required:
        mapping = mappings_by_pid.get(base_pid)
        if mapping is None:
            continue
        if not allowed_skus:
            directory.licensed_emails_by_product[base_pid] = set(mapping.keys())
        else:
            for sku in allowed_skus:
                directory.licensed_emails_by_product[f"{base_pid}:{sku}"] = {
                    uid for uid, assigned_sku in mapping.items() if assigned_sku == sku
                }


async def prefetch_google_licenses(
    http: HttpClient,
    config: GoogleConfig,
    get_admin_headers: Callable[[], Awaitable[dict[str, str]]],
    *,
    cancel_event: asyncio.Event | None = None,
    max_pages: int = 50,
) -> GoogleUserDirectory | None:
    """Standalone bulk fetch of Google Archived User (101034) / required licenses without users.list.

    Used on very large tenants where `admin/directory/v1/users` exceeds the wave page budget so
    runs still avoid exhausting Enterprise License Manager's low per-user QPM quota.
    """
    if not config.archived_user_sku_ids and not config.required_workspace_product_ids:
        return None
    if cancel_event is not None and cancel_event.is_set():
        return None
    customer = config.customer_id or "my_customer"
    directory = GoogleUserDirectory(users_prefetched=False, user_count=0)
    await _populate_google_licenses(
        directory,
        http,
        config,
        get_admin_headers,
        customer=customer,
        cancel_event=cancel_event,
        max_pages=max_pages,
    )
    if not directory.au_prefetched and not directory.licensed_emails_by_product:
        return None
    return directory

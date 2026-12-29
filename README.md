# `msft-gws-validator`

Pre-migration validation tool (Desktop UI + CLI) for **Microsoft 365 → Google Workspace** migrations.

Validate source Microsoft 365 environments (**Exchange Online MCCT** and **SharePoint Online / OneDrive**) against destination **Google Workspace** (**Gmail, Calendar, Contacts, Tasks, My Drive, Shared Drives**) *before* migration day — catching missing accounts, aliases, missing licenses, archived/suspended users, services turned off in Google OUs, unprovisioned OneDrive sites, broken SharePoint paths, and missing Shared Drive permissions at enterprise scale (**20K–100K+ users** and **5K–50K+ sites**).

> **Scope:** Pre-migration validation only — this tool is strictly read-only against both tenants and never modifies, migrates, or batches data.

---

## Key Features

- **Desktop UI (`msft-gws-ui`) + Optional CLI (`msft-gws-validate`)** — Cleanly separated architecture: all GUI code lives in `src/validator_ui/`, while the headless async validation engine lives in `src/validator/`.
- **Multi-Tenant Connection Profiles** — Store and switch between multiple customer tenants (`Name`, `Group`, `Tags/Filters`, verification badge) with masked secrets, `0600` local file permissions, live **Save & Validate** preflight checks, and built-in **Azure Entra ID** & **Google Cloud Shell / DWD** setup guides.
- **Automatic Offline CSV Pre-Checks** — Selecting a CSV immediately checks UTF-8 plain text (rejects renamed `.xlsx` binaries), RFC-4180 syntax, headers, blank cells, email syntax, duplicate sources, `0A...` Shared Drive IDs, and SharePoint URL/folder hierarchy overlaps — before making a single live API call.
- **One Clean CSV Template per Workload** — Standardized 2-column MCCT template and 5-column SharePoint/OneDrive template (matching Google Workspace's Data Import Tool format) with one-click export.
- **Built for High Scale** — Bulk directory & license prefetch, Microsoft Graph `$batch` (20 probes per HTTP POST), **Smart OU** probing, native async RS256 Google DWD token signing, in-run SharePoint/OneDrive target deduplication, `O(N · depth)` URL conflict checking, auto-refreshing OAuth tokens for >1-hour runs, and a paginated 500-row/page Reports UI.
- **Actionable Reports Overview Dashboard** — Clickable per-data-type readiness cards (`Accounts & CSV`, `Mail`, `Calendar`, `Contacts`, `Tasks`, `SharePoint`, `OneDrive`, `Google Drive`), concise **Key Takeaways**, remediation detail inspector, `.json` report reload, **Re-validate Failed/Warned Rows**, and sliced exports (**Full CSV/JSON**, **Failures-Only CSV**, **Clean PASS-Only CSV**).
- **Troubleshooting Logs & Support Bundle** — Automatically writes secret-redacted rotating logs to `logs/validator.log`, auto-saves live report backups to `reports/`, and includes a one-click **Export Support Bundle (`.zip`)** button in the bottom-left sidebar (with optional report inclusion — zero keys, tokens, or secrets are ever exported).

---

## Quick Start

### Prerequisites

- **Python 3.10+** (on macOS, install Python with Tk support via Homebrew if using the Desktop UI, e.g. `brew install python-tk`).
- Read-only Microsoft Entra ID app registration + Google Workspace Service Account with Domain-Wide Delegation (the Desktop UI includes guided setup + a ready-to-paste Google Cloud Shell script).

### Install & Launch

```bash
# 1. Clone the repository
git clone https://github.com/OskarYescas/pre-validation-migration-tool.git
cd pre-validation-migration-tool

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
# .venv\Scripts\activate         # Windows

# 3. Install the package (including dev/test tools)
pip install -e ".[dev]"

# 4. Launch the Desktop UI
msft-gws-ui
# Or double-click:
#   macOS:   scripts/launch_ui.command
#   Windows: scripts/launch_ui.bat
```

### Updating to the Latest Version

If you already cloned and installed with `pip install -e ".[dev]"`, close the app and run:

```bash
git pull
```

Your saved tenant profiles (`config/profiles/`), logs, and reports stay untouched.

---

## What's New

### Standardized Reporting, High-DPI UI & Documentation
- **Google Drive Storage Quota Pre-Checks (Full Per-User Mode, My Drive):** Available in **Full Per-User** (`per_user`) mode (automatically skipped in **Fast (Admin)** and **Smart OU** modes to avoid minting per-user DWD tokens at scale). Compares source OneDrive / SharePoint used space (`drive.quota.used`) against destination Google Drive `storageQuota` via `drive/v3/about?fields=storageQuota`, which simultaneously serves as the Drive reachability/OU probe (skipping the redundant `drive/v3/files?pageSize=1` call and cutting Drive API calls in half; skipped for Shared Drives). Flags users who are already full or lack remaining space (`TARGET_STORAGE_QUOTA_EXCEEDED`, `ERROR`) and accounts projected to reach >=90% capacity (`TARGET_STORAGE_QUOTA_LOW`, `WARNING`).
- **SharePoint Document Library / View URL Warnings:** Detects SharePoint/OneDrive library, list, or `.aspx` view URLs pasted directly into `Source SharePoint URL` both offline and via live parent-site drive verification (`SP_LIBRARY_URL_IN_SITE_COLUMN`, `WARNING`), recommending the clean site root URL and `Source SPLibrary` value instead of failing with a generic `SITE_NOT_FOUND`.
- **Google Drive & Shared Drive URL Support:** `Target Drive FolderID` (as well as `Target GSharedDrive` and `Target Drive URL`) now accepts full Google Drive URLs (`https://drive.google.com/drive/folders/<ID>`, `/drive/u/0/folders/<ID>`, `/a/<domain>/drive/folders/<ID>`, `/open?id=<ID>`, `/folderview?id=<ID>`) in addition to raw Drive/Shared Drive IDs, automatically extracting and routing `0A...` Shared Drives and rejecting non-folder/file URLs offline.
- **Standardized Sorted 1-Row-Per-User CSV Exports:** Both **Export Full** CSV and **Export Failures CSV** now roll up all findings into one row per user/site, auto-sorted by `status` (`FAIL` → `WARN` → `SKIPPED` → `PASS`) → `owner` → `primary_issue` → `row_number`, with dedicated `msft_issues`, `gws_issues`, and `suggested_source` (Primary SMTP for alias replacements) columns. Companion `.json` exports preserve the full structured per-finding array.
- **Complete Single-Line API Error Messages:** Parsed Google JSON error payloads cleanly into single-line summaries (up to 500 characters, zero embedded newlines) so full error details display cleanly in both the UI table and Windows Excel exports.
- **High-DPI & Small-Screen Reports Table Fixes:** Treeview row height now scales dynamically from actual rendered DPI font metrics (preventing compressed rows on Windows 125%–200% scaling), data columns use non-crushing scrollable widths, initial window size fits within laptop monitor bounds, and the Reports view adds a **`▾ Hide Overview`** collapse toggle plus a draggable split divider above the remediation pane.
- **Blocked Data-Type Card Filtering:** Clicking any Overview readiness card (for example, `Google Drive` with `blocked` rows) now displays both direct service findings and upstream account/CSV-blocked rows.
- **Complete Status & Error Code Reference:** Added a full reference table covering row statuses, ownership routing (`owner` / `side`), CSV columns, and all canonical `IssueCode` values.

### Google Licensing Quota Safety & Prefetch
- **Decoupled Bulk Archived User License Prefetch:** On very large Google Workspace tenants where `admin/directory/v1/users` exceeds the wave page budget, the engine now independently bulk-fetches Archived User (`101034`) licenses (`1,000`/page) instead of issuing thousands of per-user Licensing calls.
- **Automatic Retry & Pacing on Google `403` Quota Errors:** `AiohttpClient` now detects Google's HTTP `403` `Quota exceeded` / `rateLimitExceeded` responses (excluding `accessNotConfigured`), applies exponential backoff and per-host adaptive throttling, caps per-user Licensing fallback concurrency, skips redundant AU checks when Admin SDK already reports `archived=true`, and classifies exhausted quota responses accurately as `TARGET_THROTTLED`.
- **Official Per-User Licensing Endpoint Path:** Fixed fallback per-user license lookups to use Google's `GET /product/{productId}/sku/{skuId}/user/{userId}` (`licenseAssignments.get`) path.

### Reliability, Diagnostics & Multi-Tenant Polish
- **One-Click `Export Support Bundle` & Automatic Debug Logs:** Packages secret-redacted rotating logs (`logs/validator.log`), `system_info.json` (OS, Python, app version, Git commit), a sanitized profile status summary (booleans only — zero keys, UUIDs, file paths, or emails), and an optional copy of the latest report JSON into a single `.zip`.
- **Automatic Live Report Backups:** Every completed (or cancelled) live run automatically writes a timestamped backup JSON to `reports/autosave_<workload>_<timestamp>.json` so results are preserved even if the app is closed before exporting.
- **Completion & Offline Pre-Check Guards:** Fixed a thread-handoff race condition (most visible on Windows) on run completion, disabled **View Full Report →** during active runs and after clean offline checks, labeled offline reports `[OFFLINE CSV PRE-CHECK ONLY — NO LIVE CHECKS]`, and scoped offline Overview cards to a single **CSV Pre-Check** card.
- **Accurate `SKIPPED` Status on Cancelled Runs:** Rows not reached before clicking **Cancel** are marked `SKIPPED` (never `PASS`), excluded from **Export Clean PASS CSV**, and never overwrite prior `FAIL` rows during a cancelled re-validation.
- **Faster Prefetch on Very Large Tenants:** Added live `"Loading tenant directory..."` status updates during prefetch plus a wave-proportional page budget so small waves against massive directories transition quickly to parallel lookups.
- **Exact Missing DWD Scope & Licensing API Preflight:** Connection preflight probes scopes individually on failure to identify the exact rejected DWD scope URL (noting that `apps.licensing` has no `.readonly` suffix) and verifies `licensing.googleapis.com` is enabled in GCP.
- **UI & Windows Excel Polish:** Locked **Browse CSV** during active runs, added **`Profile: <name>`** to the Reports header, and wrote Full/Failures CSV exports as UTF-8 with BOM (`utf-8-sig`) while keeping **Clean PASS CSV** as plain UTF-8 for upload compatibility.

### High-Scale Engine & Quota Safety
- **Incremental JSONL Checkpointing & Resume (`--checkpoint`):** CLI runs support crash-tolerant resume with automatic workload, CSV SHA-256 hash, and row source/target verification.
- **Dynamic `$batch` Sizing & Wave Deduplication:** MCCT dynamically packs up to `20 / enabled_services` users per Microsoft Graph `$batch` POST; SharePoint/OneDrive deduplicates repeated site URLs and default drives within each wave.
- **Adaptive Throttling & Retry Safety:** RFC 7231 HTTP-date `Retry-After` parsing (honored up to 120s with jitter), per-host adaptive `429` pacing, unified `$batch` retry budgeting (eliminating outer × inner retry multiplication), and per-row exception isolation so a single unexpected error never aborts a full run.
- **Wave Pipelining, Batched Checkpoints & In-Memory MSFT JWT Caching:** Prefetches wave `N+1`'s Microsoft Graph `$batch` in the background while wave `N` runs per-row checks (keeping concurrency and API quotas bounded), flushes JSONL checkpoints to disk in batches of 50 rows (plus on exit), caches Microsoft Graph access tokens in memory using the JWT `exp` claim (60s refresh buffer) to eliminate per-request thread-pool hops, and deduplicates Google `listForProduct` license prefetches across multi-SKU entries sharing the same `productId` (with OR semantics per `productId`).
- **Prefetch, Smart OU & LRU Hardening:** Incomplete/cancelled directory prefetches return `None` instead of partial indexes; primary addresses take precedence over secondary `smtp:` aliases; Smart OU mode requires 2-user confirmation before caching structural failures and never caches transient `429`/`5xx` errors; async Google DWD token cache uses true LRU eviction; GitHub Actions CI runs `ruff` and `pytest`.

---

## Tenant Credentials & Required Permissions

### 1. Microsoft 365 (Entra ID App Registration)

Only three values are required: **Tenant ID**, **Client ID**, and **Client Secret** (optional certificate auth is supported via YAML for CLI runs).

Grant these **Microsoft Graph → Application permissions** with **Admin Consent**:

| Permission (Microsoft Graph — Application) | Purpose |
| :--- | :--- |
| `User.Read.All` | User lookup, `accountEnabled`, Primary SMTP vs. `proxyAddresses` aliases, licenses |
| `Directory.Read.All` | Bulk Entra ID directory prefetch & tenant metadata |
| `Mail.Read` | Exchange Online mailbox reachability probe |
| `Calendars.Read` | Exchange Online calendar reachability probe |
| `Contacts.Read` | Exchange Online contacts reachability probe |
| `Tasks.Read.All` | Microsoft To Do / Tasks reachability probe |
| `Sites.Read.All` *(or `Sites.FullControl.All`)* | SharePoint sites, libraries, folders & OneDrive provisioning probes |

> **Important:** `Sites.Read.All` must be added under **Microsoft Graph** (Application permissions), **not** under the legacy **SharePoint** API.

### 2. Google Workspace (Service Account + Domain-Wide Delegation)

Only two values are required: **Service Account JSON key path** and **Super Admin Email**.

Inside the Desktop UI (**Connections → Setup Guide (DWD & Azure)**), you can generate a one-click **Google Cloud Shell** bash script that creates/reuses your GCP project, enables all required APIs, creates the Service Account, prints the exact Client ID & scopes, and downloads the JSON key.

**Required GCP APIs:**
`iam.googleapis.com`, `admin.googleapis.com`, `licensing.googleapis.com`, `gmail.googleapis.com`, `calendar-json.googleapis.com`, `people.googleapis.com`, `tasks.googleapis.com`, `drive.googleapis.com`

**Required Domain-Wide Delegation (DWD) Scopes** (`Admin Console → Security → API Controls → Domain-wide Delegation`):

```text
https://www.googleapis.com/auth/admin.directory.user.readonly,https://www.googleapis.com/auth/apps.licensing,https://www.googleapis.com/auth/gmail.readonly,https://www.googleapis.com/auth/calendar.readonly,https://www.googleapis.com/auth/contacts.readonly,https://www.googleapis.com/auth/tasks.readonly,https://www.googleapis.com/auth/drive.readonly
```

*(Allow up to 15–60 minutes — occasionally up to 24 hours — for new DWD scopes or OU service changes to propagate in Google Workspace.)*

---

## Mapping CSV Formats

Each workload uses one standard CSV format (also downloadable via **Export CSV Template** in the UI or found under `examples/`).

### Exchange / MCCT (`examples/mcct_sample.csv`)

| Column | Required | Example |
| :--- | :---: | :--- |
| `Source Exchange Email` | Yes | `alice@contoso.com` |
| `Target GUser` | Yes | `alice@example.com` |

### SharePoint & OneDrive (`examples/sp_od_sample.csv`)

Matches Google Workspace's Data Import Tool 5-column layout:

| Column | Required | Example |
| :--- | :---: | :--- |
| `Source SharePoint URL` | Yes | `https://contoso.sharepoint.com/sites/Engineering` or `https://contoso-my.sharepoint.com/personal/alice_contoso_com` |
| `Target GUser` | Yes | `alice@example.com` (or migration admin email for Shared Drives) |
| `Target Drive FolderID (Optional)` | No | Shared Drive ID (`0A...`), existing Drive Folder ID (`AABc25...`), or full Google Drive URL (`https://drive.google.com/drive/folders/<ID>`, `/drive/u/0/folders/<ID>`, `/open?id=<ID>`) |
| `Source Folder Path (Optional)` | No | `Folder1/Subfolder` (relative to source library/OneDrive) |
| `Target Custom Folder Path (Optional)` | No | `Projects/2026` |

- **Google Drive URL & Shared Drive Auto-Detection:** `Target Drive FolderID` (and optional `Target Drive URL` / `Target GSharedDrive` columns) accepts either raw IDs or full `drive.google.com` folder/Shared Drive URLs. Whenever the extracted ID starts with `0A`, the validator automatically treats it as a **Google Shared Drive** and verifies the target user holds **Manager** (`organizer`) or **Content manager** (`fileOrganizer`) access.
- **Document Library & List Validation:** Without extra columns, SharePoint/OneDrive validation checks the site/OneDrive root, default document library, and optional `Source Folder Path` (or `?RootFolder=` URL parameter). Adding optional `Source SPLibrary` or `Source SPList` columns validates named Document Libraries (and folders inside them) or SharePoint Lists as well.

---

## High-Scale Performance & Google OU Probe Modes

You can choose the right speed vs. depth trade-off per run (in the UI segmented control or via CLI `--deep-mode`):

| Mode | CLI Flag | What Google Checks Run | Best For |
| :--- | :--- | :--- | :--- |
| **Smart OU** *(Default)* | `--deep-mode per_ou` | Admin SDK directory + Archived User / license check + **active DWD probe per Google OU** (2-user confirmation on failures; transient errors never cached) | **20K–100K+ users & 5K–50K+ sites** — catches OU-disabled services in minutes |
| **Full Per-User** | `--deep-mode per_user` *(or `--deep`)* | Admin SDK + Licensing + **1 combined multi-scope DWD probe for every user** (also enables per-user My Drive storage quota checks via `drive/v3/about` in SharePoint/OneDrive validation, replacing the separate `/files?pageSize=1` probe) | Smaller batches, storage quota checks, or strict per-user app license audits |
| **Fast (Admin)** | `--deep-mode off` | Admin SDK user status (exists, suspended, archived) + Licensing API only *(Shared Drive / folder checks still run via DWD cache; per-user storage quota skipped)* | Fastest directory & license sweep |

> **Note on individually unlicensed users & multi-SKU licensing:** Because `google.required_workspace_product_ids` defaults to empty, **`Smart OU`** and **`Fast (Admin)`** catch OU-disabled services and Archived User (AU) SKUs, but won't flag an individual non-archived user who has no Workspace license at all. To catch individually unlicensed users, either use **`Full Per-User`** mode or configure `google.required_workspace_product_ids` using `productId:skuId` format (e.g., `["101002:1010020020", "101002:1010020026"]`) in `config/settings.yaml` so checks work seamlessly across both bulk prefetch and per-user fallback. Multiple `productId:skuId` entries sharing the same `productId` use **OR semantics** (a user passes if they hold *any* listed SKU for that product, and bulk prefetch calls `listForProduct` only once per unique `productId`), while distinct `productId` values use **AND semantics**.

### Under-the-Hood Optimizations

- **Bulk Directory & License Prefetch (`>= 25` rows):** Pulls Entra ID users (`$top=999`), Google Workspace users (`maxResults=500`), and Google Archived User / Workspace license assignments (`maxResults=1000`) into `O(1)` lookup maps instead of making per-user directory GETs.
- **Microsoft Graph `$batch` (`>= 5` rows):** Packs up to **20** Exchange service probes, SharePoint site lookups, or OneDrive drive checks into each `POST /v1.0/$batch` request, retrying only throttled (`429`/`503`) sub-requests with `Retry-After`.
- **In-Run SP/OD Deduplication Cache:** When thousands of SharePoint rows target a small pool of migration admins and Shared Drives, user status, Shared Drive roles, and folder metadata are verified once per unique target and reused across rows.
- **Wave Pipelining & In-Memory Token Caching:** Prefetches wave `N+1`'s Microsoft Graph `$batch` concurrently while wave `N` processes rows (respecting concurrency limits and cancellation), caches Microsoft Graph access tokens in memory using the JWT `exp` claim with a 60s refresh buffer, and batches JSONL checkpoint disk flushes every 50 rows.
- **Bounded Worker Pool & Paginated UI:** Uses a fixed `O(concurrency)` worker pool (`24` default), pooled `aiohttp` connections (`limit=120`), coalesced progress updates with milestone logging, and a 500-row/page Reports table that surfaces `FAIL` rows first on Page 1.

---

## How a Validation Run Flows

1. **Credentials & Preflight:** Loads the active profile (UI) or `config/settings.yaml` (CLI) and validates MSFT Graph + Google DWD tokens.
2. **Offline CSV Validation (`core/csv_engine.py`):** Verifies plain-text UTF-8 encoding, headers, required cells, email/URL/Shared Drive ID formats, duplicates, and SharePoint path overlaps (`O(N · depth)`). File-level blocking errors stop immediately; row-level CSV errors are marked `FAIL` while valid rows proceed.
3. **Live Source & Target Checks (Parallel Waves):**
   - Prefetches tenant directories & licenses in parallel when row count meets threshold.
   - Runs Microsoft Graph checks (batched 20 per `$batch` POST) and Google Workspace checks concurrently per row with automatic exponential backoff on `429`/`5xx`.
4. **Dashboard & Reports (`core/report.py` & `validator_ui/views/reports_view.py`):**
   - Computes per-data-type readiness cards and Key Takeaways.
   - Exports full timestamped `.csv` + `.json` reports, **Failures-Only Remediation CSV**, or **Clean PASS-Only CSV** (preserving original input headers).

---

## Project Structure

```text
msft-gws-validator/
├── README.md                              This guide
├── pyproject.toml                         Package metadata, dependencies, CLI/UI entrypoints
├── config/
│   ├── settings.example.yaml              Template config for CLI runs (copy to settings.yaml)
│   └── profiles/                          Local UI tenant profiles (git-ignored, 0600 perms)
├── examples/                              Sample CSVs (MCCT, SharePoint/OneDrive, Identity)
├── scripts/                               Double-click Desktop UI launchers (macOS & Windows)
├── src/
│   ├── validator/                         Headless async validation engine (zero GUI deps)
│   │   ├── cli.py                         CLI entrypoint (`msft-gws-validate`)
│   │   ├── auth/
│   │   │   ├── msft_graph.py              Entra ID MSAL token provider (secret or cert)
│   │   │   └── google_dwd.py              Async RS256 Google DWD JWT signer + bounded cache
│   │   ├── clients/
│   │   │   └── http.py                    Pooled aiohttp client with Retry-After backoff
│   │   ├── core/
│   │   │   ├── checkpoint.py              Incremental JSONL checkpoint & resume (with SHA-256 guard)
│   │   │   ├── config.py                  Dataclasses & YAML loader
│   │   │   ├── csv_engine.py              Offline CSV checks & O(N·depth) SP URL conflict check
│   │   │   ├── diagnostics.py             Secret-redacting rotating logs, autosave & support ZIP
│   │   │   ├── models.py                  RowResult, Finding, IssueCode, Severity, Progress
│   │   │   ├── rate_limiter.py            Fixed worker pool, HTTP-date Retry-After & adaptive throttle
│   │   │   └── report.py                  Console summary + CSV/JSON writers
│   │   └── workloads/
│   │       ├── preflight.py               Live MSFT Graph roles & Google DWD preflight checks
│   │       ├── msft_common.py             Graph $batch engine & same-origin nextLink pagination
│   │       ├── google_common.py           Shared Google Licensing (AU SKU & required products)
│   │       ├── prefetch.py                Bulk Entra ID + Google Directory/Licensing prefetch
│   │       ├── mcct/                      Exchange Online <-> Google MCCT engine
│   │       │   ├── msft_exchange.py       User, Primary SMTP, license & batched M/C/C/T probes
│   │       │   ├── google_mcct.py         Directory, AU SKU, Smart OU & multi-scope DWD probes
│   │       │   └── runner.py              Wave-batched async MCCT orchestrator
│   │       └── sharepoint_onedrive/       SharePoint / OneDrive <-> Google Drive engine
│   │           ├── msft_sp_od.py          Batched site/drive lookup, library/folder & lock check
│   │           ├── google_drive.py        Cached user/OU Drive, Shared Drive roles & folder owner
│   │           └── runner.py              Wave-batched async SP/OD orchestrator
│   └── validator_ui/                      Desktop GUI package (`msft-gws-ui`)
│       ├── app.py                         Main CustomTkinter window & sidebar navigation
│       ├── profiles.py                    Multi-tenant JSON profile manager (0600 permissions)
│       ├── setup_guides.py                Azure guide, DWD scopes, Cloud Shell script & templates
│       ├── report_export.py               Overview dashboard, filters, JSON reload, sliced CSVs
│       ├── worker.py                      Background asyncio thread bridge & cancellation
│       ├── layout_metrics.py              Headless-safe DPI row-height sizing helpers
│       ├── theme.py                       Light/Dark palette & Treeview styling
│       ├── widgets.py                     Reusable hover `?` HelpBadge tooltips
│       └── views/
│           ├── connections_view.py        Profile CRUD, filters, Save & Validate preflight
│           ├── workload_base.py           Auto offline check, coalesced KPIs, milestone logs
│           ├── mcct_view.py               Exchange / MCCT options & Smart OU selector
│           ├── sp_od_view.py              SharePoint / OneDrive options & Smart OU selector
│           └── reports_view.py            Overview cards, Key Takeaways & 500-row pagination
└── tests/                                 Automated unit & scale tests (no live tenant needed)
```

---

## CLI Reference (Optional / Automation)

Copy `config/settings.example.yaml` to `config/settings.yaml`, fill in credentials, and run:

```bash
# Offline CSV checks only (no credentials or network needed)
msft-gws-validate csv --workload mcct --csv examples/mcct_sample.csv
msft-gws-validate csv --workload sp-od --csv examples/sp_od_sample.csv

# Live connection & permission preflight
msft-gws-validate preflight --config config/settings.yaml

# Live Exchange / MCCT validation (Smart OU recommended for large tenants; optional --checkpoint for resume)
msft-gws-validate mcct --config config/settings.yaml --csv my_users.csv --deep-mode per_ou --checkpoint reports/mcct.ckpt.jsonl --out reports/

# Live SharePoint / OneDrive validation
msft-gws-validate sp-od --config config/settings.yaml --csv my_sites.csv --deep-mode per_ou --checkpoint reports/sp_od.ckpt.jsonl --out reports/
```

---

## Validation Report Reference: Statuses & Error Codes

Each input CSV row is evaluated across CSV syntax, source Microsoft 365 state, and target Google Workspace state, producing a single **row status** along with zero or more structured **findings** (`severity`, `side`, `service`, `issue_code`, `message`, and `remediation`).

### Row Statuses & Severity Precedence

Row status is determined strictly by the highest-severity finding recorded on that row (`ERROR` > `WARNING` > `SKIPPED` > `PASS`):

| Row Status | Criteria | Included in *Clean PASS CSV* | Action |
| :--- | :--- | :---: | :--- |
| **`PASS`** | Validated completely with zero `ERROR` and zero `WARNING` findings. | Yes | Ready for migration import. |
| **`WARN`** | Zero `ERROR` findings, but one or more `WARNING` findings (e.g., disabled source account, API throttling, or non-blocking licensing API error). | No | Review findings; remediate, re-validate transient issues, or explicitly accept expected states. |
| **`FAIL`** | One or more `ERROR` findings that will block or degrade migration. | No | Route to the responsible administrator by `side`, remediate, and run **Re-validate Failed/Warned**. |
| **`SKIPPED`** | Row was not evaluated because the run was cancelled prior to completion. | No | Re-run validation; skipped rows are never counted as `PASS`. |

> **Multi-finding rows & counts:** A single user or site row can emit multiple findings of different severities (for example, one `ERROR` and one `WARNING`). In that case, the row is counted under **`FAIL`** while the aggregate findings counter tallies all errors and warnings independently. Both **Export Full** CSV and **Export Failures CSV** consolidate all findings into **one sorted row per user/site** (`error_count`, `warning_count`, `msft_issues`, `gws_issues`, `details`, `recommended_action`), while the companion `.json` export retains the full structured per-finding array for automated tooling and UI reload.

### Report Ownership (`owner` / `side`), CSV Schema & Exports

Both **Export Full** CSV and **Export Failures CSV** emit a standardized **1-row-per-user** schema, automatically sorted by `status` (`FAIL` → `WARN` → `SKIPPED` → `PASS`) → `owner` → `primary_issue` → `row_number`:

`row_number`, `status`, `owner`, `primary_issue`, `error_count`, `warning_count`, `source`, `target`, `suggested_source`, `msft_issues`, `gws_issues`, `details`, `recommended_action`

- **`suggested_source`** is populated automatically with the user's Primary SMTP address whenever `ALIAS_NOT_PRIMARY_SMTP` is detected.
- **`msft_issues` / `gws_issues`** list each side's issue codes independently (tagging warnings with `(WARN)`) so teams can filter by owner without splitting rows.

| `owner` / `side` | Remediation Scope | Typical Root Causes |
| :--- | :--- | :--- |
| **`CSV`** | Migration Operations / Input Data | File encoding/format, mismatched headers, malformed addresses/URLs, duplicates, overlapping SharePoint paths. |
| **`CONNECTION`** | App Registration & GCP / DWD Setup | Invalid credentials, missing Entra ID Graph roles/admin consent, unauthorized DWD scopes, disabled GCP APIs. |
| **`SOURCE_MSFT`** | Microsoft 365 Administration | Missing/disabled/unlicensed users, secondary aliases, inactive mailboxes, unprovisioned OneDrive, missing sites/libraries/folders. |
| **`TARGET_GWS`** | Google Workspace Administration | Unprovisioned, suspended, archived, or unlicensed accounts; OU-disabled services; missing Shared Drives or insufficient roles. |
| **`BOTH (MSFT + GWS)`** | Microsoft 365 + Google Workspace | Row has findings on both the source and destination tenants. |

- **Overview Dashboard Cards (`Failed` vs. `Blocked`):** Per-data-type cards (`Mail`, `Calendar`, `Contacts`, `Tasks`, `SharePoint`, `OneDrive`, `Google Drive`) distinguish between **Failed** (the service-specific probe returned an error) and **Blocked** (an upstream CSV or account-level error such as `TARGET_USER_NOT_FOUND`, `TARGET_USER_SUSPENDED`, `TARGET_USER_ARCHIVED`, `SOURCE_USER_NOT_FOUND`, or `SOURCE_ACCESS_DENIED` prevented service probing). Clicking any card filters the table to both its direct failures and its blocked rows.
- **Sliced Exports & Targeted Re-Runs:**
  - **Export Clean PASS CSV** — Verified `PASS` rows only, preserving original input headers in plain UTF-8 (no BOM) for direct migration tool upload.
  - **Export Failures CSV** — Actionable `FAIL` and `WARN` rows only, consolidated to 1 sorted row per user/site (UTF-8 with BOM for clean Excel rendering).
  - **Export Full (CSV + JSON)** — Complete run output: 1-row-per-user sorted CSV (including `PASS` and `SKIPPED` rows) plus the full per-finding `.json` archive.
  - **Re-validate Failed/Warned** — Re-checks only non-passing rows and merges newly passing rows into the active report.

---

### Error Codes — Target Google Workspace (`TARGET_GWS`)

| Issue Code | Severity | Cause | Recommended Remediation |
| :--- | :---: | :--- | :--- |
| `TARGET_USER_NOT_FOUND` | `ERROR` | Google Admin SDK returned `404`; destination account does not exist. | Provision the user in Google Admin Console or correct the email address in the CSV. |
| `TARGET_USER_SUSPENDED` | `ERROR` | Destination Google Workspace account is suspended. | Restore/unsuspend the account prior to migration. |
| `TARGET_USER_ARCHIVED` | `ERROR` | Destination user is archived (`archived=true`) or holds an Archived User (`101034`) SKU. | Unarchive the user and assign an active Google Workspace license. |
| `UNLICENSED_TARGET` | `ERROR` | Destination user lacks a configured required Workspace license (`google.required_workspace_product_ids`). | Assign the required Google Workspace SKU. |
| `SERVICE_DISABLED_IN_OU` | `ERROR` | Gmail, Calendar, Contacts, Tasks, or Drive is turned OFF in the user's OU or not included in their license. *(In Smart OU mode, messages include `[OU <path>] (confirmed via ...)`.)* | Enable the service for the target Organizational Unit in Google Admin Console and confirm licensing. |
| `TARGET_SERVICE_UNREACHABLE` | `ERROR` | Service probe returned an unexpected non-2xx HTTP response. | Inspect the HTTP status/message detail and re-validate after addressing any upstream Google service or authorization issue. |
| `SHARED_DRIVE_NOT_FOUND` | `ERROR` | Shared Drive ID (`0A...`) does not exist or is not visible to `Target GUser`. | Verify the Shared Drive ID and add `Target GUser` as a member. |
| `SHARED_DRIVE_ACCESS_DENIED` | `ERROR` | `Target GUser` lacks write capability on the target Shared Drive. | Grant **Manager** (`organizer`) or **Content manager** (`fileOrganizer`) role on the Shared Drive. |
| `TARGET_FOLDER_NOT_FOUND` | `ERROR` | Destination Drive folder ID does not exist, is inaccessible, or is in the Trash. | Restore the folder or provide a valid destination folder ID. |
| `TARGET_FOLDER_NOT_OWNED` | `ERROR` | Destination My Drive folder is not owned by `Target GUser`. | Target a folder owned by `Target GUser`, map to a Shared Drive, or omit the folder ID to target root. |
| `TARGET_STORAGE_QUOTA_EXCEEDED` | `ERROR` | Destination Google My Drive user has already reached their storage cap, or source OneDrive/SharePoint used bytes exceed remaining available Google Drive quota. | Increase the user's Google Workspace storage limit (OU storage limit or license upgrade) or free up space before migrating. |
| `TARGET_STORAGE_QUOTA_LOW` | `WARNING` | Destination Google My Drive user is already at, or projected to reach, >=90% of their storage limit after migration. | Consider increasing the user's Google Workspace storage limit before migration to leave headroom for metadata and versions. |
| `TARGET_THROTTLED` | `WARNING` *(probes/licensing)*<br>`ERROR` *(directory lookup)* | Google API rate limit (`HTTP 429` or `HTTP 403` quota exceeded) persisted after automatic backoff. | Re-run affected rows via **Re-validate Failed/Warned** or lower `google.concurrency`. |
| `TARGET_API_ERROR` | `WARNING` *(licensing)*<br>`ERROR` *(directory/Drive)* | Unexpected Google API error (for example, `licensing.googleapis.com` disabled in GCP or transient 5xx). | Review the response detail; verify required GCP APIs are enabled and re-validate. |

---

### Error Codes — Source Microsoft 365: Exchange Online / MCCT (`SOURCE_MSFT`)

| Issue Code | Severity | Cause | Recommended Remediation |
| :--- | :---: | :--- | :--- |
| `SOURCE_USER_NOT_FOUND` | `ERROR` | Source account or Exchange resource was not found in Entra ID (`HTTP 404`). | Verify the mailbox address in Microsoft 365 or remove obsolete entries from the CSV. |
| `SOURCE_USER_DISABLED` | `WARNING` | Entra ID account is disabled (`accountEnabled=false`). | Confirm whether disabled accounts are in migration scope or should be excluded/re-enabled. |
| `ALIAS_NOT_PRIMARY_SMTP` | `ERROR` | Input email is a secondary proxy/alias rather than the user's Primary SMTP address (with *Reject Aliases* enabled). | Replace the CSV value with the Primary SMTP address reported in the finding. |
| `UNLICENSED_SOURCE` | `ERROR` *(no license)*<br>`WARNING` *(no Exchange plan)* | User has no assigned M365 license (`ERROR`), or holds a license without an active Exchange Online service plan (`WARNING`). | Assign or enable an Exchange Online license, or verify shared/inactive mailbox handling. |
| `MAILBOX_NOT_ENABLED` | `ERROR` | Mailbox is not enabled for REST/Graph (`MailboxNotEnabledForRESTAPI` / `MailboxNotHostedInExchangeOnline`). | Confirm an active Exchange Online mailbox is provisioned (not on-premises or soft-deleted). |
| `MAILBOX_MOVE_IN_PROGRESS` | `ERROR` | Exchange reported `ErrorMailboxMoveInProgress`. | Wait for the mailbox move to complete and re-validate. |
| `SOURCE_SERVICE_UNREACHABLE` | `ERROR` | Graph reachability probe for Mail, Calendar, Contacts, or Tasks returned an unexpected error. | Inspect the Graph error code in the message (often missing optional `Tasks.Read.All` permission or transient 5xx). |
| `SOURCE_FOLDER_NOT_FOUND` | `ERROR` | Specified source mail folder path (or SharePoint/OneDrive folder path) does not exist. | Verify exact folder path spelling and hierarchy in the source mailbox or library. |
| `SOURCE_DUPLICATE_FOLDER_NAME` | `ERROR` | Multiple sibling Exchange mail folders share the same case-insensitive display name. | Rename duplicate sibling folders prior to migration. |
| `SOURCE_ACCESS_DENIED` | `ERROR` | Microsoft Graph returned `HTTP 403` reading the user or workload. | Verify Entra ID application permissions, Admin Consent, and Exchange Application Access Policies / RBAC scope. |
| `SOURCE_THROTTLED` | `WARNING` *(probes)*<br>`ERROR` *(directory lookup)* | Microsoft Graph returned `HTTP 429` after automatic retries. | Run **Re-validate Failed/Warned** or lower `msft.concurrency`. |

---

### Error Codes — Source Microsoft 365: SharePoint Online & OneDrive (`SOURCE_MSFT`)

| Issue Code | Severity | Cause | Recommended Remediation |
| :--- | :---: | :--- | :--- |
| `ONEDRIVE_NOT_PROVISIONED` | `ERROR` | User's OneDrive for Business site or default library is not provisioned (`HTTP 404`). | Assign a SharePoint/OneDrive license and initialize OneDrive, or remove empty accounts from scope. |
| `SITE_NOT_FOUND` | `ERROR` | SharePoint site URL returned `HTTP 404`. | Verify exact site URL spelling and confirm the site is active (not deleted). |
| `SITE_LOCKED_OR_READONLY` | `WARNING` | Site or OneDrive drive quota reports `locked` or `readonly` state. | Confirm read-only access satisfies migration requirements, or unlock the site if locked. |
| `SUBSITE_IN_COLLECTION_COLUMN` | `ERROR` | Subsite or child path was supplied in a root site collection (`Source SPSite`) column. | Provide the root site collection URL or move the entry to the subsite column. |
| `LIBRARY_OR_LIST_NOT_FOUND` | `ERROR` | Specified Document Library, default library, or SharePoint List does not exist on the site. | Confirm exact library/list name on the target site. |
| `LIBRARY_TYPE_MISMATCH` | `ERROR` | A Document Library was mapped under `Source SPList`. | Move the mapping to the `Source SPLibrary` column. |
| `SITE_ACCESS_DENIED` | `ERROR` | Microsoft Graph returned `HTTP 403` for the site, drive, library, or folder. | Confirm **Microsoft Graph** `Sites.Read.All` (with Admin Consent) is granted and verify site lock state. |
| `SP_LIBRARY_URL_IN_SITE_COLUMN` | `WARNING` | A SharePoint/OneDrive Document Library, List, or `.aspx` view URL (e.g., `.../Shared Documents/Forms/AllItems.aspx` or `.../sites/Eng/FinanceDocs`) was placed directly in `Source SharePoint URL`. | Verify the URL; use the clean site root URL in `Source SharePoint URL` and place any specific library/list/folder in `Source SPLibrary`, `Source SPList`, or `Source Folder Path`. |

*(Folder-level path misses under SharePoint/OneDrive emit `SOURCE_FOLDER_NOT_FOUND`, listed above.)*

---

### Error Codes — Connection & Preflight (`CONNECTION`)

| Issue Code | Severity | Cause | Recommended Remediation |
| :--- | :---: | :--- | :--- |
| `AUTH_FAILED` | `ERROR` | Entra ID token acquisition failed. | Verify `Tenant ID`, `Client ID`, and `Client Secret` / certificate (confirm the secret is active and not expired). |
| `PERMISSION_MISSING` | `ERROR` *(required)*<br>`WARNING` *(optional)* | Entra ID access token is missing required or optional Microsoft Graph application roles. | Add the listed Graph application permissions in Entra ID and click **Grant admin consent**. |
| `DWD_NOT_PROPAGATED` | `ERROR` | Google Domain-Wide Delegation rejected token exchange for one or more scopes (specific rejected scopes are listed in the message). | Authorize the exact scope(s) on the Service Account numeric Client ID in Google Admin Console (`apps.licensing` has no `.readonly` suffix) and allow propagation time. |
| `API_NOT_ENABLED` | `ERROR` | A required Google Cloud API (e.g., `admin.googleapis.com`, `licensing.googleapis.com`, `gmail.googleapis.com`) is disabled in the GCP project. | Enable the named API in Google Cloud Console for the Service Account's project, wait 1–2 minutes, and click **Save & Validate**. |
| `CONNECTION_ERROR` | `ERROR` | Network/DNS failure, unexpected preflight HTTP status, or an isolated unexpected per-row exception. | Verify outbound HTTPS egress and re-test; attach an **Export Support Bundle** archive if the error persists. |

---

### Error Codes — Offline CSV & Schema Validation (`CSV`)

Offline checks execute immediately upon selecting a CSV file, prior to any live API calls:

| Issue Code(s) | Severity | Cause | Recommended Remediation |
| :--- | :---: | :--- | :--- |
| `CSV_INVALID_EXTENSION`, `CSV_BINARY_OR_ENCODING`, `CSV_EMPTY`, `CSV_INVALID_SYNTAX` | `ERROR` | Input is not a valid UTF-8 plain-text `.csv` (e.g., binary `.xlsx` renamed to `.csv`, null bytes, empty file, or RFC-4180 quoting error). | Re-export from Excel or Sheets as plain-text UTF-8 CSV. |
| `CSV_TRAILING_HEADER_COMMA`, `CSV_INVALID_HEADER`, `CSV_DUPLICATE_HEADER`, `CSV_WORKLOAD_MISMATCH` | `ERROR` | Header row contains blank/trailing columns, duplicate names, invalid prefixes, or columns for a different workload. | Generate a clean header via **Export CSV Template** for the selected workload. |
| `CSV_COLUMN_COUNT_MISMATCH`, `CSV_EMPTY_REQUIRED_CELL` | `ERROR` | Row column count does not match the header row, or a required source/target cell is empty. | Correct malformed delimiters/quotes and populate all required cells. |
| `INVALID_EMAIL_FORMAT`, `INVALID_URL_FORMAT`, `INVALID_DESTINATION_ID` | `ERROR` *(WARN when `http://` is normalized to `https://`)* | Invalid email syntax, malformed SharePoint/OneDrive URL or traversal segment (`..`), invalid `0A...` Shared Drive ID, or non-folder/malformed Google Drive destination URL (e.g., `/file/d/...` or `/drive/my-drive`). | Correct the address, URL, or destination folder/Shared Drive ID (`https://drive.google.com/drive/folders/<ID>` or `0A...`). |
| `DUPLICATE_SOURCE_KEY` | `ERROR` | Duplicate source user or identical SharePoint/OneDrive URL + folder path in the same CSV. | Deduplicate rows so each source entity appears once. |
| `SP_SITE_SUBSITE_CONFLICT`, `SP_SITE_LIBRARY_CONFLICT`, `SP_NESTED_FOLDER_CONFLICT`, `SP_LIBRARY_REQUIRED_FOR_FOLDER` | `ERROR` | CSV maps both a parent site/folder and a nested subsite/library/subfolder concurrently, or specifies a folder without `Source SPLibrary`. | Remove overlapping parent/child mappings or supply `Source SPLibrary`. |
| `SP_OVERLAPPING_URL_DUPLICATE` | `WARNING` | Overlapping OneDrive parent and child paths detected in the same CSV. | Review and remove redundant child paths to prevent duplicate data transfer. |

---

## Development & Testing

```bash
# Lint check
ruff check src tests

# Run full automated unit & performance test suite
pytest -v
```

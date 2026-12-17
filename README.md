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
- **Actionable Reports Overview Dashboard** — Clickable per-data-type readiness cards (`Accounts & CSV`, `Mail`, `Calendar`, `Contacts`, `Tasks`, `SharePoint`, `OneDrive`, `Google Drive`), plain-English **Key Takeaways**, remediation detail inspector, `.json` report reload, **Re-validate Failed/Warned Rows**, and sliced exports (**Full CSV/JSON**, **Failures-Only CSV**, **Clean PASS-Only CSV**).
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

## What's New (Recent Updates)

### December 17, 2026 — Reliability, Diagnostics & Multi-Tenant Polish
- **One-Click `Export Support Bundle` & Automatic Debug Logs:** Added a button in the bottom-left sidebar that packages secret-redacted rotating logs (`logs/validator.log`), `system_info.json` (OS, Python, app version, Git commit), a sanitized profile status summary (booleans only — zero keys, UUIDs, file paths, or emails), and an optional copy of the latest report JSON into a single `.zip`.
- **Automatic Live Report Backups:** Every completed (or cancelled) live run automatically writes a timestamped backup JSON to `reports/autosave_<workload>_<timestamp>.json` so results are never lost if the app is closed before exporting.
- **Fixed Completion & Stale Offline Report Bug:** Fixed a race condition (most visible on Windows) where a completed run could miss its final handoff event and keep **View Full Report →** enabled on the earlier offline CSV pre-check. The button is now disabled after clean offline checks and during active runs, and offline reports are clearly labeled `[OFFLINE CSV PRE-CHECK ONLY — NO LIVE CHECKS]`.
- **Accurate `SKIPPED` Status on Cancelled Runs:** Rows not reached before clicking **Cancel** are now marked `SKIPPED` (instead of `PASS`), excluded from `PASS` counts and **Export Clean PASS CSV**, and will no longer overwrite prior `FAIL` rows during a cancelled re-validation.
- **Faster Prefetch on Very Large Tenants:** Added live `"Loading tenant directory..."` status updates during prefetch plus a wave-proportional page budget so validating a small wave (e.g., 2,000 rows) against a massive directory exits prefetch quickly and falls back to parallel direct lookups.
- **Clearer Offline Overview Cards:** Offline CSV pre-checks now show only a single **CSV Pre-Check** card rather than `100% Ready` cards for Mail/Calendar/Contacts/Tasks/Drive.
- **Exact Missing DWD Scope & Licensing API Check:** Connection preflight now probes scopes individually on failure to name the exact rejected DWD scope URL (including a hint that `apps.licensing` has no `.readonly` suffix) and verifies `licensing.googleapis.com` is enabled in GCP.
- **UI & Windows Excel Polish:** Locked **Browse CSV** during active runs, added **`Profile: <name>`** to the Reports header, and switched full/failure CSV exports to UTF-8 with BOM (`utf-8-sig`) so accented names render cleanly in Windows Excel (keeping **Clean PASS CSV** as plain UTF-8 for upload compatibility).

### December 11, 2026 — High-Scale Engine & Quota Safety
- **Incremental JSONL Checkpointing & Resume (`--checkpoint`):** CLI runs now support crash-tolerant resume with automatic workload, CSV SHA-256 hash, and row source/target verification.
- **Dynamic `$batch` Sizing & Wave Deduplication:** MCCT dynamically packs up to `20 / enabled_services` users per Microsoft Graph `$batch` POST; SharePoint/OneDrive deduplicates repeated site URLs and default drives within each wave.
- **Adaptive Throttling & Retry Safety:** Added RFC 7231 HTTP-date `Retry-After` parsing (honored up to 120s with jitter), per-host adaptive `429` pacing, unified `$batch` retry budgeting (eliminating outer × inner retry multiplication), and per-row exception isolation so a single unexpected error never aborts a full run.
- **Prefetch, Smart OU & LRU Hardening:** Incomplete/cancelled directory prefetches return `None` instead of partial indexes; primary addresses take precedence over secondary `smtp:` aliases; Smart OU mode requires 2-user confirmation before caching structural failures and never caches transient `429`/`5xx` errors; async Google DWD token cache uses true LRU eviction; added GitHub Actions CI (`ruff` + `pytest`).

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
| `Target Drive FolderID (Optional)` | No | Shared Drive ID (`0A...`) or existing Drive Folder ID (`AABc25...`) |
| `Source Folder Path (Optional)` | No | `Folder1/Subfolder` (relative to source library/OneDrive) |
| `Target Custom Folder Path (Optional)` | No | `Projects/2026` |

*(If `Target Drive FolderID` starts with `0A`, the validator automatically treats it as a **Google Shared Drive** and verifies the target user holds **Manager** (`organizer`) or **Content manager** (`fileOrganizer`) access.)*

---

## High-Scale Performance & Google OU Probe Modes

You can choose the right speed vs. depth trade-off per run (in the UI segmented control or via CLI `--deep-mode`):

| Mode | CLI Flag | What Google Checks Run | Best For |
| :--- | :--- | :--- | :--- |
| **Smart OU** *(Default)* | `--deep-mode per_ou` | Admin SDK directory + Archived User / license check + **active DWD probe per Google OU** (2-user confirmation on failures; transient errors never cached) | **20K–100K+ users & 5K–50K+ sites** — catches OU-disabled services in minutes |
| **Full Per-User** | `--deep-mode per_user` *(or `--deep`)* | Admin SDK + Licensing + **1 combined multi-scope DWD probe for every user** | Smaller batches or strict per-user app license audits |
| **Fast (Admin)** | `--deep-mode off` | Admin SDK user status (exists, suspended, archived) + Licensing API only *(Shared Drive / folder checks still run via DWD cache)* | Fastest directory & license sweep |

> **Note on individually unlicensed users (e.g., Cloud Identity Free):** Because `google.required_workspace_product_ids` defaults to empty, **`Smart OU`** and **`Fast (Admin)`** catch OU-disabled services and Archived User (AU) SKUs, but won't flag an individual non-archived user who has no Workspace license at all. To catch individually unlicensed users, either use **`Full Per-User`** mode or configure `google.required_workspace_product_ids` (e.g., `["101002"]`) in `config/settings.yaml`.

### Under-the-Hood Optimizations

- **Bulk Directory & License Prefetch (`>= 25` rows):** Pulls Entra ID users (`$top=999`), Google Workspace users (`maxResults=500`), and Google Archived User / Workspace license assignments (`maxResults=1000`) into `O(1)` lookup maps instead of making per-user directory GETs.
- **Microsoft Graph `$batch` (`>= 5` rows):** Packs up to **20** Exchange service probes, SharePoint site lookups, or OneDrive drive checks into each `POST /v1.0/$batch` request, retrying only throttled (`429`/`503`) sub-requests with `Retry-After`.
- **In-Run SP/OD Deduplication Cache:** When thousands of SharePoint rows target a small pool of migration admins and Shared Drives, user status, Shared Drive roles, and folder metadata are verified once per unique target and reused across rows.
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

## Reading Reports & Common Issue Codes

Each row receives a status:
- **`PASS`** — Ready for migration (no errors or warnings).
- **`WARN`** — Likely migratable, review before launch (e.g., disabled source account, transient `429` throttle).
- **`SKIPPED`** — Not checked because the run was cancelled before reaching this row (excluded from **Clean PASS CSV**).
- **`FAIL`** — Fix before migration (blocking issue on CSV, Microsoft 365 source, or Google Workspace target).

| Issue Code | Side | Meaning | Recommended Fix |
| :--- | :--- | :--- | :--- |
| `ALIAS_NOT_PRIMARY_SMTP` | Source | Source email is a secondary alias | Replace with the Primary SMTP address shown in the finding. |
| `UNLICENSED_SOURCE` / `MAILBOX_NOT_ENABLED` | Source | Missing M365 license or inactive Exchange mailbox | Assign an Exchange Online license and verify mailbox provisioning. |
| `ONEDRIVE_NOT_PROVISIONED` | Source | User's OneDrive site has not been provisioned | Assign a SharePoint/OneDrive license and provision OneDrive. |
| `SITE_NOT_FOUND` / `SOURCE_FOLDER_NOT_FOUND` | Source | SharePoint site, library, or folder path not reachable | Check URL spelling/path and verify `Sites.Read.All` under Microsoft Graph. |
| `SP_SITE_SUBSITE_CONFLICT` / `SP_NESTED_FOLDER_CONFLICT` | CSV | CSV maps both a parent site/folder and a nested child | Remove the overlap or split into separate runs. |
| `INVALID_DESTINATION_ID` | CSV | `Target GSharedDrive` is not a valid `0A...` ID | Paste the Shared Drive ID from the Drive URL (starts with `0A`). |
| `TARGET_USER_NOT_FOUND` | Target | Target Google Workspace user does not exist | Provision the account in Google Admin Console. |
| `TARGET_USER_SUSPENDED` / `TARGET_USER_ARCHIVED` | Target | Account is suspended or holds an Archived User (AU) SKU | Restore/unarchive and assign an active Google Workspace license. |
| `SERVICE_DISABLED_IN_OU` | Target | App (Gmail, Calendar, Contacts, Tasks, or Drive) is OFF in OU or unlicensed | Enable the service in the user's OU in Google Admin Console and confirm licensing. |
| `SHARED_DRIVE_ACCESS_DENIED` | Target | Target user lacks write role on the Shared Drive | Grant **Manager** (`organizer`) or **Content manager** (`fileOrganizer`). |
| `TARGET_FOLDER_NOT_OWNED` | Target | Target user does not own the My Drive destination folder | Target a folder owned by `Target GUser` (or omit folder ID to use root). |
| `DWD_NOT_PROPAGATED` | Target | Google rejected DWD impersonation for the scope | Confirm DWD Client ID & scopes in Admin Console (allow propagation time). |

---

## Development & Testing

```bash
# Lint check
ruff check src tests

# Run full automated unit & performance test suite
pytest -v
```

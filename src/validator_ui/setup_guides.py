"""Setup guides (Google DWD & Microsoft Entra ID) and CSV template exporters."""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from pathlib import Path

from validator.auth.google_dwd import ADMIN_SCOPES, DRIVE_DWD_SCOPES, MCCT_DWD_SCOPES
from validator.auth.msft_graph import (
    OPTIONAL_MCCT_ROLES,
    REQUIRED_MCCT_ROLES,
    REQUIRED_SP_OD_ROLES,
)

ALL_GOOGLE_DWD_SCOPES: tuple[str, ...] = (
    *ADMIN_SCOPES,
    *MCCT_DWD_SCOPES,
    *DRIVE_DWD_SCOPES,
)
DWD_SCOPES_COMMA_SEPARATED = ",".join(ALL_GOOGLE_DWD_SCOPES)
ADMIN_ONLY_DWD_SCOPES_COMMA_SEPARATED = ",".join(ADMIN_SCOPES)

REQUIRED_GCP_SERVICE_IDS: tuple[str, ...] = (
    "iam.googleapis.com",
    "admin.googleapis.com",
    "licensing.googleapis.com",
    "gmail.googleapis.com",
    "calendar-json.googleapis.com",
    "people.googleapis.com",
    "tasks.googleapis.com",
    "drive.googleapis.com",
)

CLOUD_SHELL_URL = "https://shell.cloud.google.com"
GOOGLE_ADMIN_DWD_URL = "https://admin.google.com/ac/owl/domainwidedelegation"

_GCP_ID_SANITIZE_RE = re.compile(r"[^a-z0-9-]+")


def _sanitize_gcp_identifier(raw: str, fallback: str) -> str:
    cleaned = _GCP_ID_SANITIZE_RE.sub("-", raw.strip().lower())
    cleaned = re.sub(r"-{2,}", "-", cleaned).strip("-")
    return cleaned[:30].strip("-") if cleaned else fallback


def build_gcp_cloudshell_script(
    project_id: str = "",
    *,
    create_project: bool = True,
    service_account_name: str = "msft-gws-validator",
) -> str:
    """Builds a safe Google Cloud Shell script to provision the GCP project, APIs, and SA."""
    sa_name = _sanitize_gcp_identifier(service_account_name, "msft-gws-validator")
    if project_id.strip():
        proj_expr = f'"{_sanitize_gcp_identifier(project_id, "gws-val-project")}"'
    elif create_project:
        proj_expr = '"gws-val-$(date +%y%m%d%H%M%S)"'
    else:
        proj_expr = '"${DEVSHELL_PROJECT_ID:-$(gcloud config get-value project 2>/dev/null || true)}"'

    body_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        f"PROJECT_ID={proj_expr}",
        f'SA_NAME="{sa_name}"',
        "",
    ]
    if create_project:
        body_lines.extend(
            [
                "# 1. Reuse the GCP project if you already own it; otherwise create it",
                'if gcloud projects describe "$PROJECT_ID" >/dev/null 2>&1; then',
                '  echo "GCP project \'$PROJECT_ID\' already exists — reusing it..."',
                "else",
                '  echo "Creating GCP project: $PROJECT_ID ..."',
                '  if ! gcloud projects create "$PROJECT_ID" --name="MSFT-GWS Validator" --quiet; then',
                '    echo "ERROR: Could not create project \'$PROJECT_ID\'."',
                '    echo "TIP: GCP project IDs are globally unique. Pick a different ID or leave Project ID blank to auto-generate one."',
                "    exit 1",
                "  fi",
                "fi",
                'gcloud config set project "$PROJECT_ID" --quiet',
                "",
            ]
        )
    else:
        body_lines.extend(
            [
                "# 1. Select your existing GCP project",
                'if [ -z "$PROJECT_ID" ] || [ "$PROJECT_ID" = "(unset)" ]; then',
                '  echo "ERROR: No existing GCP project selected. Enter your Project ID or run: gcloud config set project <PROJECT_ID>"',
                "  exit 1",
                "fi",
                'echo "Using existing GCP project: $PROJECT_ID ..."',
                'gcloud config set project "$PROJECT_ID" --quiet',
                "",
            ]
        )

    apis_block = " \\\n  ".join(REQUIRED_GCP_SERVICE_IDS)
    body_lines.extend(
        [
            "# 2. Enable IAM and required Google Workspace APIs",
            'echo "Enabling Google Cloud & Workspace APIs..."',
            f'gcloud services enable --project="$PROJECT_ID" --quiet \\\n  {apis_block}',
            "",
            "# 3. Create Service Account (idempotent) and wait for IAM propagation",
            'SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"',
            'if ! gcloud iam service-accounts describe "$SA_EMAIL" --project="$PROJECT_ID" >/dev/null 2>&1; then',
            '  echo "Creating Service Account: $SA_EMAIL ..."',
            '  gcloud iam service-accounts create "$SA_NAME" \\',
            '    --project="$PROJECT_ID" \\',
            '    --display-name="MSFT-GWS Pre-Migration Validator" \\',
            "    --quiet",
            "fi",
            "",
            'CLIENT_ID=""',
            "for _ in 1 2 3 4 5 6; do",
            '  CLIENT_ID=$(gcloud iam service-accounts describe "$SA_EMAIL" --project="$PROJECT_ID" --format="value(uniqueId)" 2>/dev/null || true)',
            '  if [ -n "$CLIENT_ID" ]; then',
            "    break",
            "  fi",
            "  sleep 2",
            "done",
            "",
            'if [ -z "$CLIENT_ID" ]; then',
            '  echo "ERROR: Timed out waiting for Service Account $SA_EMAIL to propagate."',
            "  exit 1",
            "fi",
            "",
            "# 4. Generate Service Account JSON key",
            'KEY_FILE="${PROJECT_ID}-sa-key.json"',
            'echo "Creating JSON key: $KEY_FILE ..."',
            'gcloud iam service-accounts keys create "$KEY_FILE" \\',
            '  --iam-account="$SA_EMAIL" \\',
            '  --project="$PROJECT_ID" \\',
            "  --quiet",
            "",
            'echo ""',
            'echo "=== Paste into Google Admin Console -> Domain-Wide Delegation ==="',
            f'echo "URL:       {GOOGLE_ADMIN_DWD_URL}"',
            'echo "Client ID: $CLIENT_ID"',
            f'echo "Scopes:    {DWD_SCOPES_COMMA_SEPARATED}"',
            'echo ""',
            "",
            "# 5. Download JSON key from Cloud Shell (or print path locally)",
            "if command -v cloudshell >/dev/null 2>&1; then",
            '  cloudshell download "$KEY_FILE"',
            "else",
            '  echo "Key saved locally to: $(pwd)/$KEY_FILE"',
            "fi",
        ]
    )

    body = "\n".join(body_lines)
    return (
        "# Paste into Google Cloud Shell (https://shell.cloud.google.com)\n"
        "cat <<'EOF' > setup_gws_validator.sh\n"
        f"{body}\n"
        "EOF\n"
        "bash setup_gws_validator.sh"
    )


REQUIRED_GCP_APIS: tuple[str, ...] = (
    "Admin SDK API (admin.googleapis.com)",
    "Enterprise License Manager API (licensing.googleapis.com)",
    "Gmail API (gmail.googleapis.com) — required for --deep MCCT",
    "Google Calendar API (calendar-json.googleapis.com) — required for --deep MCCT",
    "Google People API (people.googleapis.com) — required for --deep MCCT",
    "Google Tasks API (tasks.googleapis.com) — required for --deep MCCT",
    "Google Drive API (drive.googleapis.com) — required for SharePoint/OneDrive targets",
)

ALL_ENTRA_REQUIRED_PERMISSIONS: tuple[str, ...] = tuple(
    sorted(REQUIRED_MCCT_ROLES | {"Sites.Read.All (or Sites.FullControl.All)"})
)
ALL_ENTRA_OPTIONAL_PERMISSIONS: tuple[str, ...] = tuple(sorted(OPTIONAL_MCCT_ROLES))
ENTRA_PERMISSIONS_CLIPBOARD = "\n".join(
    [
        *sorted(REQUIRED_MCCT_ROLES),
        *sorted(REQUIRED_SP_OD_ROLES),
        *sorted(OPTIONAL_MCCT_ROLES),
    ]
)

GOOGLE_DWD_GUIDE_STEPS = """\
1. Create or choose a Google Cloud Project (console.cloud.google.com).
2. Enable the required APIs under APIs & Services → Library:
   • Admin SDK API
   • Enterprise License Manager API
   • Gmail API, Google Calendar API, Google People API, Google Tasks API (for --deep MCCT)
   • Google Drive API (for SharePoint / OneDrive Shared Drive & folder checks)
3. Create a Service Account under IAM & Admin → Service Accounts:
   • No IAM project roles are required.
   • Open Keys → Add Key → Create new key → JSON, and save the file securely.
   • Copy the Service Account's numeric Client ID (Unique ID).
4. Authorize Domain-Wide Delegation (DWD) in Google Admin Console (admin.google.com):
   • Go to Security → Access and data control → API controls → Manage Domain Wide Delegation.
   • Click Add new → paste the Service Account Client ID.
   • Paste the comma-separated OAuth Scopes below and click Authorize.
   • Note: DWD propagation can take up to 24 hours (typically 5–15 minutes).
5. In the Connections screen:
   • Select the downloaded Service Account JSON file.
   • Enter a Google Workspace Super Admin email (e.g., admin@yourdomain.com).
"""

AZURE_APP_GUIDE_STEPS = """\
1. Open the Microsoft Entra Admin Center (entra.microsoft.com) → Identity → Applications → App registrations.
2. Click + New registration:
   • Name: e.g. "MSFT-GWS Pre-Migration Validator"
   • Supported account types: Single tenant (this organizational directory only).
   • Click Register, then copy the Directory (tenant) ID and Application (client) ID.
3. Create a Client Secret under Manage → Certificates & secrets:
   • Click + New client secret, choose an expiration, and copy the Value (not the Secret ID).
4. Add Microsoft Graph Application Permissions under Manage → API permissions:
   • Click + Add a permission → Microsoft Graph → Application permissions (NOT Delegated, and NOT the separate SharePoint API).
   • Add the required permissions listed below:
     - MCCT (Exchange): User.Read.All, Directory.Read.All, Mail.Read, Calendars.Read, Contacts.Read
     - MCCT Optional: MailboxSettings.Read, Tasks.Read.All
     - SharePoint / OneDrive: Sites.Read.All (under Microsoft Graph — NOT SharePoint)
5. Click "Grant admin consent for <Tenant>" and confirm every permission shows a green checkmark.
6. In the Connections screen, enter Tenant ID, Client ID, and Client Secret, then click Save & Validate.
"""


@dataclass(frozen=True, slots=True)
class CsvTemplateSpec:
    key: str
    label: str
    default_filename: str
    headers: tuple[str, ...]
    sample_rows: tuple[tuple[str, ...], ...]
    description: str


CSV_TEMPLATES: dict[str, CsvTemplateSpec] = {
    "mcct": CsvTemplateSpec(
        key="mcct",
        label="Users / Mailboxes (MCCT)",
        default_filename="mcct_users_template.csv",
        headers=("Source Exchange Email", "Target GUser"),
        sample_rows=(
            ("alice@contoso.com", "alice@example.com"),
            ("bob@contoso.com", "bob@example.com"),
        ),
        description="Maps Microsoft 365 Exchange mailboxes to destination Google Workspace users.",
    ),
    "sp_od": CsvTemplateSpec(
        key="sp_od",
        label="SharePoint Sites & OneDrive",
        default_filename="sp_od_sites_template.csv",
        headers=(
            "Source SharePoint URL",
            "Target GUser",
            "Target Drive FolderID",
            "Source Folder Path",
            "Target Custom Folder Path",
        ),
        sample_rows=(
            (
                "https://example-my.sharepoint.com/personal/terry_acme_com",
                "terry@contoso.com",
                "",
                "",
                "Projects/2026",
            ),
            (
                "https://example-my.sharepoint.com/personal/john_acme_com",
                "john@contoso.com",
                "AABc25J3DzFb",
                "Folder1",
                "",
            ),
            (
                "https://example.sharepoint.com/sites/Engineering",
                "mig-admin@contoso.com",
                "0ABcDeFgHiJkLmNoP",
                "",
                "",
            ),
        ),
        description=(
            "Maps SharePoint site or OneDrive URLs to Target GUser. Optional columns: "
            "Target Drive FolderID (My Drive folder ID, 0A... Shared Drive ID, or drive.google.com folder URL), "
            "Source Folder Path, Source SPLibrary, and Target Custom Folder Path."
        ),
    ),
}


def export_csv_template(template_key: str, dest_path: str | Path) -> Path:
    """Writes a ready-to-fill UTF-8 CSV template to dest_path."""
    if template_key not in CSV_TEMPLATES:
        raise ValueError(f"Unknown CSV template key: '{template_key}'")
    spec = CSV_TEMPLATES[template_key]
    target = Path(dest_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(spec.headers)
        for row in spec.sample_rows:
            writer.writerow(row)
    return target

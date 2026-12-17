"""Secret-redacting rotating file logging, autosave helpers, and support bundle export."""

from __future__ import annotations

import json
import logging
import os
import platform
import re
import subprocess
import sys
import zipfile
from contextlib import suppress
from datetime import datetime, timezone
from importlib import metadata
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from validator.core.models import ValidationReport

LOG_FILENAME = "validator.log"
MAX_LOG_BYTES = 5 * 1024 * 1024  # 5 MB per file
LOG_BACKUP_COUNT = 5
_HANDLER_MARKER = "_msft_gws_validator_file_handler"

_KEYED_SECRET_RE = re.compile(
    r"""((["']?)\b(?:client_secret|access_token|refresh_token|id_token|assertion|private_key|cert_password|password)\2\s*[:=]\s*)(["']?)([^"'&,\s}\]]+)(\3)""",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{12,}", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]*\b")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_ENTRA_SECRET_RE = re.compile(r"\b[A-Za-z0-9_.-]{3}~[A-Za-z0-9_~.-]{25,}\b")
_GOOGLE_API_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")


def redact_secrets(text: str) -> str:
    """Replaces tokens, passwords, client secrets, JWTs, and private keys with placeholders."""
    if not text:
        return text
    cleaned = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    cleaned = _KEYED_SECRET_RE.sub(r"\1\3[REDACTED]\5", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _ENTRA_SECRET_RE.sub("[REDACTED_SECRET]", cleaned)
    cleaned = _GOOGLE_API_KEY_RE.sub("[REDACTED_KEY]", cleaned)
    return cleaned


class SecretRedactingFormatter(logging.Formatter):
    """Formatter that ensures both formatted messages and tracebacks are scrubbed before write."""

    def format(self, record: logging.LogRecord) -> str:
        return redact_secrets(super().format(record))


class SecretRedactingFilter(logging.Filter):
    """Filter that redacts secrets on LogRecord attributes as defense-in-depth."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:  # noqa: BLE001
            rendered = str(record.msg)
        record.msg = redact_secrets(rendered)
        record.args = None
        if record.exc_text:
            record.exc_text = redact_secrets(record.exc_text)
        return True


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def default_logs_dir() -> Path:
    root = _repo_root()
    if (root / "config").is_dir():
        return root / "logs"
    return Path.home() / ".msft-gws-validator" / "logs"


def default_reports_dir() -> Path:
    root = _repo_root()
    if (root / "config").is_dir():
        return root / "reports"
    return Path.home() / ".msft-gws-validator" / "reports"


def _restrict_file_permissions(path: Path) -> None:
    if os.name == "posix":
        with suppress(OSError):
            os.chmod(path, 0o600)


def configure_logging(
    log_dir: str | Path | None = None,
    *,
    level: int = logging.INFO,
) -> Path:
    """Configures an idempotent rotating, secret-redacting file logger for validator packages."""
    target_dir = Path(log_dir) if log_dir is not None else default_logs_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    log_file = target_dir / LOG_FILENAME

    root_logger = logging.getLogger()
    if root_logger.level == logging.NOTSET or root_logger.level > level:
        root_logger.setLevel(level)

    resolved_target = str(log_file.resolve())
    for handler in list(root_logger.handlers):
        if getattr(handler, _HANDLER_MARKER, None) == resolved_target:
            return log_file

    handler = RotatingFileHandler(
        log_file,
        maxBytes=MAX_LOG_BYTES,
        backupCount=LOG_BACKUP_COUNT,
        encoding="utf-8",
    )
    setattr(handler, _HANDLER_MARKER, resolved_target)
    handler.setLevel(level)
    handler.addFilter(SecretRedactingFilter())
    handler.setFormatter(
        SecretRedactingFormatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
    )
    root_logger.addHandler(handler)
    _restrict_file_permissions(log_file)
    return log_file


def _pkg_version(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not-installed"


def _git_short_commit(repo_root: Path) -> str:
    if not (repo_root / ".git").exists():
        return "unavailable"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:  # noqa: BLE001
        return "unavailable"
    return "unavailable"


def collect_system_info(*, repo_root: Path | None = None) -> dict[str, Any]:
    """Collects non-sensitive environment & version details for troubleshooting bundles."""
    root = repo_root if repo_root is not None else _repo_root()
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "app_version": _pkg_version("msft-gws-validator"),
        "git_commit": _git_short_commit(root),
        "os": platform.platform(),
        "os_system": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "python_version": sys.version.split()[0],
        "packages": {
            "aiohttp": _pkg_version("aiohttp"),
            "customtkinter": _pkg_version("customtkinter"),
            "google-auth": _pkg_version("google-auth"),
            "msal": _pkg_version("msal"),
            "cryptography": _pkg_version("cryptography"),
            "PyYAML": _pkg_version("PyYAML"),
            "requests": _pkg_version("requests"),
        },
    }


def autosave_report_json(
    report: ValidationReport,
    output_dir: str | Path | None = None,
) -> Path | None:
    """Silently saves a timestamped JSON backup of a finished live report (returns None on I/O error)."""
    try:
        out_dir = Path(output_dir) if output_dir is not None else default_reports_dir()
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = out_dir / f"autosave_{report.workload.value}_{ts}.json"
        dest.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        _restrict_file_permissions(dest)
        return dest
    except OSError:
        return None


def flush_file_logs() -> None:
    """Flushes all registered validator file log handlers before archiving logs."""
    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        if getattr(handler, _HANDLER_MARKER, None):
            with suppress(OSError):
                handler.flush()


def export_support_bundle(
    dest_zip: str | Path,
    *,
    log_dir: str | Path | None = None,
    profiles_summary: list[dict[str, Any]] | None = None,
    latest_report: ValidationReport | None = None,
    include_report: bool = False,
) -> Path:
    """Exports a scrubbed `.zip` support bundle (logs, system info, profile status, optional report).

    Secrets, client keys, tokens, and private keys are never included.
    """
    flush_file_logs()
    dest = Path(dest_zip)
    dest.parent.mkdir(parents=True, exist_ok=True)
    src_logs = Path(log_dir) if log_dir is not None else default_logs_dir()

    sys_info = collect_system_info()
    safe_profiles = profiles_summary or []

    with zipfile.ZipFile(dest, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("system_info.json", json.dumps(sys_info, indent=2) + "\n")
        zf.writestr(
            "profiles_summary.json",
            redact_secrets(json.dumps(safe_profiles, indent=2) + "\n"),
        )
        if src_logs.is_dir():
            for log_file in sorted(src_logs.glob(f"{LOG_FILENAME}*")):
                if not log_file.is_file():
                    continue
                raw_text = log_file.read_text(encoding="utf-8", errors="replace")
                zf.writestr(f"logs/{log_file.name}", redact_secrets(raw_text))
        if include_report and latest_report is not None:
            zf.writestr(
                "latest_report.json",
                json.dumps(latest_report.to_dict(), indent=2) + "\n",
            )

    _restrict_file_permissions(dest)
    return dest

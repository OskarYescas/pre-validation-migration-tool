"""Entra ID app-only token provider for Microsoft Graph API."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol

from validator.core.config import MsftConfig

GRAPH_DEFAULT_SCOPE = ["https://graph.microsoft.com/.default"]

# Application permissions expected in JWT `roles` claim for MCCT & SP/OD validation.
REQUIRED_MCCT_ROLES = {
    "User.Read.All",
    "Directory.Read.All",
    "Mail.Read",
    "Calendars.Read",
    "Contacts.Read",
}
OPTIONAL_MCCT_ROLES = {"MailboxSettings.Read", "Tasks.Read.All"}
REQUIRED_SP_OD_ROLES = {"Sites.Read.All", "Sites.FullControl.All"}


class MsftTokenProvider(Protocol):
    def get_access_token(self) -> str: ...
    def get_granted_roles(self) -> set[str]: ...


def _decode_jwt_payload(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def decode_jwt_roles(token: str) -> set[str]:
    """Extracts the `roles` claim from a JWT access token without external JWT deps."""
    roles = _decode_jwt_payload(token).get("roles") or []
    return {str(r) for r in roles}


def decode_jwt_exp(token: str) -> float | None:
    """Extracts the numeric `exp` Unix timestamp from a JWT access token, or None if unavailable."""
    raw_exp = _decode_jwt_payload(token).get("exp")
    if raw_exp is None or isinstance(raw_exp, bool):
        return None
    try:
        return float(raw_exp)
    except (TypeError, ValueError):
        return None


def make_cached_msft_headers_getter(
    msft_auth: MsftTokenProvider,
    *,
    refresh_buffer_s: float = 60.0,
) -> Callable[[], Awaitable[dict[str, str]]]:
    """Returns an async header getter that caches the MSFT JWT in memory until `exp - refresh_buffer_s`.

    Avoids hopping into `asyncio.to_thread(msft_auth.get_access_token)` on every Graph request
    while automatically refreshing before expiry on multi-hour validation runs.
    """
    cached_token = ""
    expires_at = 0.0
    lock = asyncio.Lock()

    async def _get_msft_headers() -> dict[str, str]:
        nonlocal cached_token, expires_at
        if cached_token and time.time() < (expires_at - refresh_buffer_s):
            return {"Authorization": f"Bearer {cached_token}"}

        async with lock:
            if cached_token and time.time() < (expires_at - refresh_buffer_s):
                return {"Authorization": f"Bearer {cached_token}"}
            tok = await asyncio.to_thread(msft_auth.get_access_token)
            exp = decode_jwt_exp(tok)
            cached_token = tok
            expires_at = exp if exp is not None else 0.0
            return {"Authorization": f"Bearer {tok}"}

    return _get_msft_headers


def _load_certificate_credential(cfg: MsftConfig) -> dict[str, Any]:
    cert_path = Path(cfg.cert_path)
    raw = cert_path.read_bytes()
    if cert_path.suffix.lower() in {".pfx", ".p12"}:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs12

        password = cfg.cert_password.encode("utf-8") if cfg.cert_password else None
        private_key, certificate, _ = pkcs12.load_key_and_certificates(raw, password)
        if private_key is None or certificate is None:
            raise ValueError(f"PFX file is missing private key or certificate: {cert_path}")
        pem_key = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        thumbprint = cfg.cert_thumbprint or hashlib.sha1(
            certificate.public_bytes(serialization.Encoding.DER),
            usedforsecurity=False,
        ).hexdigest().upper()
        return {"private_key": pem_key, "thumbprint": thumbprint}

    # Assume PEM private key with explicit thumbprint.
    if not cfg.cert_thumbprint:
        raise ValueError("msft.cert_thumbprint is required when using a PEM private key.")
    return {"private_key": raw.decode("utf-8"), "thumbprint": cfg.cert_thumbprint}


class EntraIdTokenProvider:
    """Acquires and caches app-only Graph tokens via MSAL."""

    def __init__(self, config: MsftConfig) -> None:
        self._config = config
        self._app: Any = None
        self._cached_token: str = ""
        self._lock = threading.Lock()

    def _build_app(self) -> Any:
        try:
            import msal  # type: ignore[import-untyped]
        except ImportError as exc:
            raise RuntimeError("msal is required for Entra ID auth. Run: pip install msal") from exc

        authority = f"https://login.microsoftonline.com/{self._config.tenant_id}"
        if self._config.client_secret:
            credential: str | dict[str, Any] = self._config.client_secret
        else:
            credential = _load_certificate_credential(self._config)
        return msal.ConfidentialClientApplication(
            client_id=self._config.client_id,
            authority=authority,
            client_credential=credential,
        )

    def get_access_token(self) -> str:
        with self._lock:
            if self._app is None:
                self._app = self._build_app()
            result = self._app.acquire_token_for_client(scopes=GRAPH_DEFAULT_SCOPE)
            token = result.get("access_token")
            if not token:
                err = result.get("error_description") or result.get("error") or "Unknown MSAL error"
                raise RuntimeError(f"Failed to acquire Microsoft Graph token: {err}")
            self._cached_token = str(token)
            return self._cached_token

    def get_granted_roles(self) -> set[str]:
        with self._lock:
            token = self._cached_token
        if not token:
            token = self.get_access_token()
        return decode_jwt_roles(token)

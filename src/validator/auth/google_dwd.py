"""Google Workspace Service Account + Domain-Wide Delegation (DWD) token provider.

Optimized for high-scale runs (20K-100K+ users):
- Parses Service Account JSON and RSA private key ONCE in memory (never re-reads per user).
- Supports pure-async JWT token exchange over pooled aiohttp (zero thread-pool overhead).
- Caches minted access tokens with expiry tracking and per-key locking.
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Protocol

from validator.clients.http import HttpClient
from validator.core.config import GoogleConfig

ADMIN_SCOPES = (
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    "https://www.googleapis.com/auth/apps.licensing",
)
MCCT_DWD_SCOPES = (
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/contacts.readonly",
    "https://www.googleapis.com/auth/tasks.readonly",
)
DRIVE_DWD_SCOPES = (
    "https://www.googleapis.com/auth/drive.readonly",
)

DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
JWT_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
MAX_TOKEN_CACHE_ENTRIES = 5000


class GoogleTokenProvider(Protocol):
    def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str: ...


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


async def acquire_google_token(
    provider: GoogleTokenProvider,
    subject_email: str,
    scopes: tuple[str, ...],
    *,
    http: HttpClient | None = None,
) -> str:
    """Acquires a Google DWD token using native async aiohttp when supported, else to_thread."""
    async_fn = getattr(provider, "get_access_token_async", None)
    if callable(async_fn) and http is not None:
        return str(await async_fn(subject_email, scopes, http=http))
    return await asyncio.to_thread(provider.get_access_token, subject_email, scopes)


class GoogleDwdTokenProvider:
    """Mints and caches DWD-delegated OAuth access tokens for a given subject email."""

    def __init__(self, config: GoogleConfig) -> None:
        self._config = config
        self._sa_info: dict[str, Any] | None = None
        self._private_key: Any = None
        self._init_lock = threading.Lock()

        # Sync credentials cache + pooled requests.Session
        self._sync_cache: dict[tuple[str, tuple[str, ...]], Any] = {}
        self._sync_session: Any = None
        self._cache_lock = threading.Lock()
        self._key_locks: dict[tuple[str, tuple[str, ...]], threading.Lock] = {}

        # Bounded async token cache (LRU/FIFO): keeps memory flat even on 100K+ user runs.
        self._async_tokens: OrderedDict[tuple[str, tuple[str, ...]], tuple[str, float]] = OrderedDict()
        self._async_locks: dict[tuple[str, tuple[str, ...]], asyncio.Lock] = {}

    def _load_sa_info(self) -> dict[str, Any]:
        with self._init_lock:
            if self._sa_info is None:
                raw = Path(self._config.service_account_json).read_text(encoding="utf-8")
                info = json.loads(raw)
                if not isinstance(info, dict):
                    raise ValueError("Service Account JSON must be a JSON object.")
                self._sa_info = info
            return self._sa_info

    def _load_private_key(self) -> Any:
        with self._init_lock:
            if self._private_key is None:
                from cryptography.hazmat.primitives import serialization

                info = self._sa_info or json.loads(
                    Path(self._config.service_account_json).read_text(encoding="utf-8")
                )
                self._sa_info = info
                pem = str(info["private_key"]).encode("utf-8")
                self._private_key = serialization.load_pem_private_key(pem, password=None)
            return self._private_key

    def _build_signed_jwt(self, subject_email: str, scopes: tuple[str, ...]) -> tuple[str, str]:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        info = self._load_sa_info()
        private_key = self._load_private_key()
        token_uri = str(info.get("token_uri") or DEFAULT_TOKEN_URI)
        now = int(time.time())
        header: dict[str, str] = {"alg": "RS256", "typ": "JWT"}
        if info.get("private_key_id"):
            header["kid"] = str(info["private_key_id"])
        claims = {
            "iss": str(info["client_email"]),
            "sub": subject_email,
            "scope": " ".join(scopes),
            "aud": token_uri,
            "iat": now,
            "exp": now + 3600,
        }
        signing_input = (
            f"{_b64url(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
            f"{_b64url(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
        ).encode("ascii")
        signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        assertion = f"{signing_input.decode('ascii')}.{_b64url(signature)}"
        return token_uri, assertion

    async def get_access_token_async(
        self,
        subject_email: str,
        scopes: tuple[str, ...],
        *,
        http: HttpClient,
    ) -> str:
        """Exchanges a locally signed JWT for an OAuth access token via pooled async HTTP."""
        normalized_subject = subject_email.strip().lower()
        sorted_scopes = tuple(sorted(scopes))
        key = (normalized_subject, sorted_scopes)

        now_mono = time.monotonic()
        cached = self._async_tokens.get(key)
        if cached is not None and cached[1] > now_mono + 60.0:
            self._async_tokens.move_to_end(key)
            return cached[0]

        lock = self._async_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._async_locks[key] = lock

        async with lock:
            now_mono = time.monotonic()
            cached = self._async_tokens.get(key)
            if cached is not None and cached[1] > now_mono + 60.0:
                self._async_tokens.move_to_end(key)
                return cached[0]

            token_uri, assertion = self._build_signed_jwt(normalized_subject, sorted_scopes)
            resp = await http.request(
                "POST",
                token_uri,
                data={"grant_type": JWT_GRANT_TYPE, "assertion": assertion},
                timeout=30.0,
            )
            if not resp.ok:
                raise RuntimeError(
                    f"Google DWD token exchange failed (HTTP {resp.status}): {resp.body[:300]}"
                )
            payload = resp.json()
            access_token = str(payload.get("access_token", ""))
            if not access_token:
                raise RuntimeError(f"Google DWD token response missing access_token: {resp.body[:200]}")
            expires_in = float(payload.get("expires_in", 3600))
            self._async_tokens[key] = (access_token, time.monotonic() + expires_in)
            self._async_tokens.move_to_end(key)
            while len(self._async_tokens) > MAX_TOKEN_CACHE_ENTRIES:
                self._async_tokens.popitem(last=False)
            if len(self._async_locks) > MAX_TOKEN_CACHE_ENTRIES:
                idle_keys = [k for k, lk in self._async_locks.items() if not lk.locked() and k != key]
                for k in idle_keys[: len(idle_keys) // 2 + 1]:
                    self._async_locks.pop(k, None)
            return access_token

    def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str:
        try:
            import requests
            from google.auth.transport.requests import Request  # type: ignore[import-untyped]
            from google.oauth2 import service_account  # type: ignore[import-untyped]
            from requests.adapters import HTTPAdapter
        except ImportError as exc:
            raise RuntimeError(
                "google-auth and requests are required for Google DWD auth. "
                "Run: pip install google-auth requests"
            ) from exc

        normalized_subject = subject_email.strip().lower()
        key = (normalized_subject, tuple(sorted(scopes)))
        with self._cache_lock:
            key_lock = self._key_locks.setdefault(key, threading.Lock())
            if self._sync_session is None:
                sess = requests.Session()
                adapter = HTTPAdapter(pool_connections=64, pool_maxsize=64)
                sess.mount("https://", adapter)
                self._sync_session = sess
            session = self._sync_session

        info = self._load_sa_info()
        with key_lock:
            creds = self._sync_cache.get(key)
            if creds is None:
                creds = service_account.Credentials.from_service_account_info(
                    info,
                    scopes=list(scopes),
                    subject=normalized_subject,
                )
                self._sync_cache[key] = creds

            if not creds.valid or creds.expired or not creds.token:
                creds.refresh(Request(session=session))
            return str(creds.token)

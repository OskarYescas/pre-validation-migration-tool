"""Shared test fakes for HTTP, MSFT Graph auth, and Google DWD auth."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from validator.clients.http import HttpResponse

Handler = Callable[[str, str, dict[str, str] | None, dict[str, str] | None], HttpResponse]


def json_response(status: int, payload: dict[str, Any]) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(payload))


class FakeHttpClient:
    def __init__(self, handler: Handler) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str, dict[str, str] | None]] = []
        self.payloads: list[Any] = []
        self.max_retries_args: list[int | None] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        json_body: Any | None = None,
        data: dict[str, str] | str | None = None,
        timeout: float = 30.0,
        max_retries: int | None = None,
    ) -> HttpResponse:
        self.calls.append((method, url, params))
        self.payloads.append(json_body if json_body is not None else data)
        self.max_retries_args.append(max_retries)
        if json_body is not None:
            # Allow handlers that inspect json_body via optional 5th arg, or standard 4-arg handlers.
            try:
                return self._handler(method, url, headers, params, json_body)  # type: ignore[call-arg]
            except TypeError:
                pass
        return self._handler(method, url, headers, params)


class FakeMsftAuth:
    def __init__(self, token: str = "fake-msft-token", roles: set[str] | None = None) -> None:
        self._token = token
        self._roles = roles or set()

    def get_access_token(self) -> str:
        return self._token

    def get_granted_roles(self) -> set[str]:
        return set(self._roles)


class FakeGoogleAuth:
    def __init__(self, fail_subjects: set[str] | None = None) -> None:
        self._fail_subjects = fail_subjects or set()

    def get_access_token(self, subject_email: str, scopes: tuple[str, ...]) -> str:
        if subject_email in self._fail_subjects:
            raise RuntimeError("unauthorized_client: Client is unauthorized")
        return f"fake-google-token:{subject_email}"

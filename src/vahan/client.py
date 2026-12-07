"""The HTTP client for the Vahak server. Every request leaves the Vahan; none come in."""

import base64
import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ValidationError

from vahak_protocol.errors import ErrorBody, ErrorCode
from vahak_protocol.events import AckStatus, CommandAckRequest
from vahak_protocol.jobs import (
    RETRY_AFTER_MS_HEADER,
    AttemptResultResponse,
    Grant,
    HeartbeatRequest,
    HeartbeatResponse,
    NextAttemptRequest,
)
from vahak_protocol.pairing import (
    PairingCompleteRequest,
    PairingCompleteResponse,
    PairingRequestRequest,
    PairingRequestResponse,
    TokenRotateResponse,
)
from vahak_protocol.purge import PurgeAckRequest, PurgedLocalNotice
from vahak_protocol.relay import PageContentUploadResponse, RelayUploadResponse
from vahak_protocol.sandbox import BUNDLE_SIGNATURE_HEADER
from vahak_protocol.version import PROTOCOL_HEADER, PROTOCOL_VERSION


class Unreachable(Exception):
    """The server could not be reached, or its answer made no sense. Try again later."""


class ServerError(Exception):
    def __init__(
        self, status: int, code: str, message: str, details: dict, retry_after_s: int | None
    ) -> None:
        super().__init__(f"{message} ({code})")
        self.status, self.code, self.message = status, code, message
        self.details, self.retry_after_s = details, retry_after_s


class DeviceRevoked(ServerError):
    """The admin revoked this device. The Vahan stops and tells its owner."""


@dataclass(frozen=True)
class NoGrant:
    retry_after_ms: int


def check_server_url(url: str) -> tuple[str, str | None]:
    """(the URL to use, a warning). Plain http is accepted only on a private network."""
    url = url.strip().rstrip("/")
    if "://" not in url:
        url = f"https://{url}"
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc:
        raise ValueError("give the server address like https://vahak.example.org")
    if parts.scheme == "https":
        return url, None
    private = host == "localhost" or host.endswith((".local", ".lan", ".home.arpa"))
    if not private:
        try:
            address = ipaddress.ip_address(host)
            private = address.is_private or address.is_loopback or address.is_link_local
        except ValueError:
            private = False
    if not private:
        raise ValueError("plain http is only accepted for a server on your own network. Use https.")
    return url, (
        "This connection is not encrypted. Anyone on the network can read your device token."
    )


def parse_error(response: httpx.Response) -> ServerError:
    retry = response.headers.get("retry-after", "")
    try:
        detail = ErrorBody.model_validate_json(response.content).error
        code, message, details = detail.code, detail.message, detail.details
    except ValidationError:
        code, message, details = "unknown", f"HTTP {response.status_code}", {}
    kind = DeviceRevoked if code == ErrorCode.device_revoked.value else ServerError
    return kind(
        response.status_code, code, message, details, int(retry) if retry.isdigit() else None
    )


class Client:
    def __init__(
        self,
        server_url: str,
        token: str | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 30,
    ) -> None:
        self.http = httpx.AsyncClient(
            base_url=server_url,
            transport=transport,
            timeout=timeout,
            # The token is never carried to another address.
            follow_redirects=False,
            # A proxy from the environment must not see a token sent over plain http.
            trust_env=server_url.startswith("https://"),
            headers={PROTOCOL_HEADER: PROTOCOL_VERSION},
        )
        self.token = token

    @property
    def token(self) -> str | None:
        return self._token

    @token.setter
    def token(self, value: str | None) -> None:
        self._token = value
        if value:
            self.http.headers["Authorization"] = f"Bearer {value}"
        else:
            self.http.headers.pop("Authorization", None)

    async def close(self) -> None:
        await self.http.aclose()

    async def _send(
        self,
        method: str,
        path: str,
        body: BaseModel | str | bytes | None = None,
        *,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        content, merged = None, dict(headers or {})
        if isinstance(body, bytes):
            content = body
            merged.setdefault("Content-Type", "application/octet-stream")
        elif body is not None:
            content = body if isinstance(body, str) else body.model_dump_json(exclude_none=True)
            merged.setdefault("Content-Type", "application/json")
        try:
            response = await self.http.request(method, path, content=content, headers=merged)
        except httpx.HTTPError as problem:
            raise Unreachable(f"{type(problem).__name__}: {problem}") from None
        if response.status_code >= 400:
            raise parse_error(response)
        if response.status_code >= 300:
            raise Unreachable("the server answered with a redirect. Check the server address.")
        return response

    async def _model(
        self, model, method: str, path: str, body=None, *, headers: dict[str, str] | None = None
    ):
        response = await self._send(method, path, body, headers=headers)
        try:
            return model.model_validate_json(response.content)
        except ValidationError:
            raise Unreachable("the server's answer was not understood") from None

    async def pairing_request(self, body: PairingRequestRequest) -> PairingRequestResponse:
        return await self._model(PairingRequestResponse, "POST", "/v1/pairing/requests", body)

    async def pairing_complete(self, body: PairingCompleteRequest) -> PairingCompleteResponse:
        return await self._model(PairingCompleteResponse, "POST", "/v1/pairing/complete", body)

    async def rotate_token(self) -> TokenRotateResponse:
        return await self._model(TokenRotateResponse, "POST", "/v1/token/rotate")

    async def next_attempt(self, body: NextAttemptRequest) -> Grant | NoGrant:
        response = await self._send("POST", "/v1/attempts/next", body)
        if response.status_code == 204:
            value = response.headers.get(RETRY_AFTER_MS_HEADER, "")
            return NoGrant(int(value) if value.isdigit() else 5000)
        try:
            return Grant.model_validate_json(response.content)
        except ValidationError:
            raise Unreachable("the grant was not understood") from None

    async def report(self, attempt_id: str, body: str) -> AttemptResultResponse:
        """``body`` is the JSON kept in the outbox."""
        return await self._model(
            AttemptResultResponse, "POST", f"/v1/attempts/{attempt_id}/result", body
        )

    async def bundle(self, sha256: str) -> tuple[bytes, str]:
        """The archive, and its signature envelope as JSON text."""
        response = await self._send("GET", f"/v1/bundles/{sha256}")
        try:
            envelope = base64.b64decode(response.headers[BUNDLE_SIGNATURE_HEADER], validate=True)
            return response.content, envelope.decode("utf-8")
        except (KeyError, ValueError):
            raise Unreachable("the bundle came without a readable signature") from None

    async def heartbeat(self, body: HeartbeatRequest) -> HeartbeatResponse:
        return await self._model(HeartbeatResponse, "POST", "/v1/heartbeat", body)

    async def ack(self, command_id, status: AckStatus, detail: str | None = None) -> None:
        await self._send(
            "POST",
            f"/v1/commands/{command_id}/ack",
            CommandAckRequest(status=status, detail=detail),
        )

    async def upload_relay(
        self, request_id, content: bytes, client_uid: str | None = None
    ) -> RelayUploadResponse:
        headers = {"X-Vahak-Page-Uid": client_uid} if client_uid else {}
        return await self._model(
            RelayUploadResponse, "POST", f"/v1/relay/{request_id}", content, headers=headers
        )

    async def upload_page_content(
        self, page_id, content: bytes, *, relay_request_id=None
    ) -> PageContentUploadResponse:
        headers = {"X-Vahak-Relay-Request": str(relay_request_id)} if relay_request_id else {}
        return await self._model(
            PageContentUploadResponse,
            "POST",
            f"/v1/pages/{page_id}/content",
            content,
            headers=headers,
        )

    async def ack_purge(self, purge_request_id, body: PurgeAckRequest) -> None:
        await self._send("POST", f"/v1/purges/{purge_request_id}/ack", body)

    async def report_purged(self, client_uids: list[str]) -> None:
        if client_uids:
            await self._send("POST", "/v1/pages/purged", PurgedLocalNotice(client_uids=client_uids))

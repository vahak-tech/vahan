"""What the Vahan checks for itself before any page request, whatever runs the request.

The owner's policy, no private addresses, and robots.txt. The egress proxy and the
sandbox manager both ask this module, so the rules are written once.
"""

import asyncio
import logging
import socket
import time
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from protego import Protego

from vahak_protocol.jobs import (
    ERROR_BLOCKED_BY_OWNER,
    ERROR_BLOCKED_BY_ROBOTS,
    ERROR_ROBOTS_UNAVAILABLE,
)
from vahan import __version__, policy
from vahan.config import Policy

AGENT_TOKEN = "Vahan"
USER_AGENT = f"{AGENT_TOKEN}/{__version__} (+https://vahak.tech)"
MAX_BODY = 10_000_000  # the most of any answer this module reads
MAX_ROBOTS = 500_000
MAX_ROBOTS_REDIRECTS = 5
DEADLINE_S = 30
ROBOTS_LIFE_S = 24 * 3600
ROBOTS_FAILURE_LIFE_S = 300
# The longest a site's Retry-After keeps robots.txt from being read again.
MAX_ROBOTS_WAIT_S = 3600
# Any longer Retry-After means the same thing to the server: stop.
MAX_RETRY_AFTER_S = 7 * 24 * 3600
REDIRECTS = (301, 302, 303, 307, 308)

BLOCKED_BY_OWNER = ERROR_BLOCKED_BY_OWNER
BLOCKED_BY_ROBOTS = ERROR_BLOCKED_BY_ROBOTS
ROBOTS_UNAVAILABLE = ERROR_ROBOTS_UNAVAILABLE

Resolver = Callable[[str, int], Awaitable[list[str]]]

log = logging.getLogger("vahan")


class Refused(Exception):
    def __init__(
        self,
        reason: str,
        why: str,
        retry_after_s: int | None = None,
        detail: str = "",
    ) -> None:
        super().__init__(why)
        self.reason, self.why, self.retry_after_s, self.detail = (
            reason,
            why,
            retry_after_s,
            detail or why,
        )


@dataclass(frozen=True)
class Unreadable:
    """robots.txt could not be read, so nothing on the origin may be requested yet."""

    retry_after_s: int | None = None
    detail: str = ""


class Failed(Exception):
    def __init__(self, error: str, detail: str = "") -> None:
        super().__init__(error)
        self.error = error
        self.detail = detail or error


@dataclass
class Response:
    status: int
    headers: httpx.Headers
    body: bytes


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    found = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(info[4][0] for info in found))


def retry_after_seconds(value: str | None) -> int | None:
    """Retry-After as seconds, whether it came as seconds or as a date."""
    if not value:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit():
        # A very long number is never converted: Python refuses to, with an error.
        return MAX_RETRY_AFTER_S if len(value) > 9 else min(int(value), MAX_RETRY_AFTER_S)
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = (when - datetime.now(timezone.utc)).total_seconds()
    except (TypeError, ValueError, OverflowError):
        return None
    return min(MAX_RETRY_AFTER_S, max(0, int(seconds + 0.999)))


def redirect_target(url: str, location: str) -> str:
    try:
        return urljoin(url, location)
    except ValueError as error:
        raise Failed(
            "invalid_redirect", f"Invalid redirect target {location!r} from {url}: {error}"
        ) from None


GZIP_MAGIC = b"\x1f\x8b"


async def read_body(response: httpx.Response, limit: int) -> bytes:
    """The body, decompressed as it arrives and never held beyond ``limit``.

    The library's own decoding expands a whole chunk, through any number of layers,
    before the size can be checked. So the raw bytes are read and decoded here, one
    layer only, with a ceiling on every step.
    """
    encoding = response.headers.get("content-encoding", "").strip().lower()
    if encoding not in ("", "identity", "gzip", "x-gzip", "deflate"):
        raise Failed("unsupported_encoding", f"Unsupported content-encoding: {encoding!r}")
    compressed = encoding not in ("", "identity")
    # 32 + MAX_WBITS accepts a gzip or a zlib header.
    inflate = zlib.decompressobj(32 + zlib.MAX_WBITS) if compressed else None
    body = bytearray()
    received = 0
    async for chunk in response.aiter_raw():
        first = received == 0
        received += len(chunk)
        if received > limit:
            raise Failed("too_large", f"Compressed response exceeded {limit} byte limit")
        if inflate is None:
            body += chunk
            continue
        data = chunk
        while data:
            if inflate.eof:
                if not data.startswith(GZIP_MAGIC):
                    break  # padding after the end
                inflate = zlib.decompressobj(32 + zlib.MAX_WBITS)
            try:
                body += inflate.decompress(data, limit + 1 - len(body))
            except zlib.error as error:
                if not (first and encoding == "deflate" and not body):
                    raise Failed(
                        "bad_encoding", f"Failed to decompress {encoding} body: {error}"
                    ) from None
                # Some servers send deflate without the zlib header.
                first = False
                inflate = zlib.decompressobj(-zlib.MAX_WBITS)
                continue
            first = False
            if len(body) > limit:
                raise Failed("too_large", f"Decompressed response exceeded {limit} byte limit")
            data = inflate.unused_data if inflate.eof else inflate.unconsumed_tail
    if inflate is not None and received and not inflate.eof:
        raise Failed("bad_encoding", f"Truncated {encoding} body before gzip/zlib EOF")
    return bytes(body)


class Gate:
    def __init__(
        self,
        resolver: Resolver = system_resolver,
        is_public: Callable[[str], bool] = policy.is_public,
        deadline_s: float = DEADLINE_S,
        max_body: int = MAX_BODY,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._resolve, self._is_public = resolver, is_public
        self.deadline_s, self.max_body = deadline_s, max_body
        self._clock = clock
        # origin -> (valid until, rules). None allows everything.
        self._robots: dict[str, tuple[float, Protego | None | Unreadable]] = {}

    async def _guard(self, rules: Policy, url: str) -> tuple[str, int, list[str]]:
        """Check one hop. Returns the host, the port and the addresses it may connect to."""
        why = policy.refusal(rules, url)
        if why:
            raise Refused(BLOCKED_BY_OWNER, why)
        try:
            parts = urlsplit(url)
            host, port = parts.hostname, parts.port
            port = port or (443 if parts.scheme == "https" else 80)
            addresses = await self._resolve(host, port)
        except ValueError as error:
            raise Failed("invalid_url", f"Invalid URL {url}: {error}") from None
        except OSError as error:
            raise Failed(
                "dns_error",
                f"Resolving host {host}:{port} failed ({type(error).__name__}): {error}",
            ) from None
        if not addresses:
            raise Failed("dns_error", f"Resolving host {host}:{port} returned no addresses")
        if rules.refuse_private_network and not all(self._is_public(a) for a in addresses):
            raise Refused(BLOCKED_BY_OWNER, f"{host} points to a private or local address")
        return host, port, addresses

    async def _send(
        self, url: str, host: str, port: int, addresses: list[str], limit: int
    ) -> Response:
        """Connect to a checked address only, whatever the name resolves to by now."""
        parts = urlsplit(url)
        problem: Exception | None = None
        last_detail = ""
        for address in addresses[:3]:
            literal = f"[{address}]" if ":" in address else address
            pinned = urlunsplit(
                (parts.scheme, f"{literal}:{port}", parts.path or "/", parts.query, "")
            )
            try:
                # A new client each time: no cookies, and no connection shared between hosts.
                async with httpx.AsyncClient(
                    trust_env=False, follow_redirects=False, timeout=self.deadline_s
                ) as client:
                    request = client.build_request(
                        "GET",
                        pinned,
                        headers={
                            "Host": parts.netloc.encode("idna").decode()
                            if not parts.netloc.isascii()
                            else parts.netloc,
                            "User-Agent": USER_AGENT,
                            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                            "Accept-Encoding": "gzip, deflate",
                        },
                        extensions={"sni_hostname": host},
                    )
                    response = await client.send(request, stream=True)
                    try:
                        if not 100 <= response.status_code <= 599:
                            raise Failed(
                                "invalid_status",
                                f"{url} returned invalid HTTP status {response.status_code}",
                            )
                        body = await read_body(response, limit)
                    finally:
                        await response.aclose()
                    return Response(response.status_code, response.headers, body)
            except (httpx.ConnectError, httpx.ConnectTimeout) as error:
                problem = error  # nothing was sent, so another address may be tried
                last_detail = f"{literal}:{port} ({type(error).__name__}): {error}"
            except httpx.TimeoutException as error:
                raise Failed(
                    "timeout",
                    f"Request to {host}:{port} timed out ({type(error).__name__}): {error}",
                ) from None
            except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as error:
                raise Failed(
                    "network_error",
                    f"Network error requesting {host}:{port} ({type(error).__name__}): {error}",
                ) from None
        raise Failed(
            "connect_error",
            f"Connecting to {host}:{port} failed ({last_detail or 'no reachable address'})",
        ) from problem

    async def _load_robots(self, rules: Policy, origin: str) -> Protego | None | Unreadable:
        """4xx allows everything. A server error or no answer allows nothing, for a while."""
        url = f"{origin}/robots.txt"
        try:
            for _ in range(MAX_ROBOTS_REDIRECTS + 1):
                host, port, addresses = await self._guard(rules, url)
                response = await self._send(url, host, port, addresses, MAX_ROBOTS)
                if response.status in REDIRECTS and "location" in response.headers:
                    url = redirect_target(url, response.headers["location"])
                    continue
                if 200 <= response.status < 300:
                    return Protego.parse(response.body.decode("utf-8", errors="replace"))
                if 400 <= response.status < 500 and response.status != 429:
                    return None
                return Unreadable(
                    retry_after_seconds(response.headers.get("retry-after")),
                    detail=f"{url} returned HTTP {response.status}",
                )
            return Unreadable(
                detail=f"{origin}/robots.txt exceeded {MAX_ROBOTS_REDIRECTS} redirects"
            )
        except Failed as failure:
            return Unreadable(detail=f"{url}: {failure.error} ({failure.detail})")
        except Refused as refusal:
            return Unreadable(detail=f"{url}: {refusal.reason} ({refusal.detail})")
        except Exception as error:
            log.exception("robots.txt of %s could not be understood", origin)
            return Unreadable(detail=f"{url}: {type(error).__name__}: {error}")

    async def _check_robots(self, rules: Policy, url: str) -> float | None:
        """Raises Refused if robots.txt disallows the URL. Returns the Crawl-delay."""
        parts = urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc.lower()}"
        until, robots = self._robots.get(origin, (0.0, None))
        if until <= self._clock():
            robots = await self._load_robots(rules, origin)
            life = ROBOTS_LIFE_S
            if isinstance(robots, Unreadable):
                asked = min(robots.retry_after_s or 0, MAX_ROBOTS_WAIT_S)
                life = max(ROBOTS_FAILURE_LIFE_S, asked)
            self._robots[origin] = (self._clock() + life, robots)
        if isinstance(robots, Unreadable):
            raise Refused(
                ROBOTS_UNAVAILABLE,
                f"robots.txt of {parts.netloc} could not be read",
                robots.retry_after_s,
                detail=robots.detail,
            )
        if robots is None:
            return None
        if not robots.can_fetch(url, AGENT_TOKEN):
            raise Refused(BLOCKED_BY_ROBOTS, f"robots.txt of {parts.netloc} disallows this URL")
        delay = robots.crawl_delay(AGENT_TOKEN)
        return float(delay) if delay is not None and delay > 0 else None

    async def guard(self, rules: Policy, url: str) -> tuple[str, int, list[str]]:
        return await self._guard(rules, url)

    async def preflight(self, rules: Policy, url: str) -> float | None:
        """Policy, address and robots.txt for one URL. Returns the Crawl-delay.

        Raises Refused, with the reason the server records, or Failed.
        """
        await self._guard(rules, url)
        return await self._check_robots(rules, url)

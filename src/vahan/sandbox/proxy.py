"""The only way out of the container, and it is open only while a grant is.

With no window open it refuses everything and counts what it refused. A window names the
hosts the grant covers. Every connection goes to an address this Vahan checked itself, so
a name that points at the owner's router never gets through.
"""

import asyncio
import base64
import contextlib
import hmac
import logging
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from vahan.config import Policy
from vahan.gate import Failed, Gate, Refused

log = logging.getLogger("vahan")

USER = "vahan"
MAX_HEAD = 16_384
HEAD_TIMEOUT_S = 10
CONNECT_TIMEOUT_S = 10
PORTS = (80, 443)
# Bounds on what one window may do. A page's own sub-requests cannot be spaced, so these
# cap them instead.
MAX_CONNECTIONS = 100
MAX_BYTES = 200_000_000
MAX_REFUSED_HOSTS = 50


@dataclass
class Stats:
    connections: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    refused: int = 0
    refused_hosts: list[str] = field(default_factory=list)


class EgressProxy:
    def __init__(
        self,
        gate: Gate,
        policy: Callable[[], Policy],
        bind: str = "0.0.0.0",  # noqa: S104 - the container reaches the host's gateway address
        clock: Callable[[], float] = time.monotonic,
        ports: tuple[int, ...] = PORTS,
    ) -> None:
        self._ports = ports
        self._gate, self._policy, self._bind, self._clock = gate, policy, bind, clock
        self.password = secrets.token_urlsafe(24)
        self.stats = Stats()
        self._hosts: frozenset[str] = frozenset()
        self._until = 0.0
        self._open = False
        self._server: asyncio.AbstractServer | None = None
        self._tasks: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self.port = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, self._bind, 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        self.close_window()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    # --- the grant window -------------------------------------------------------

    def open_window(self, hosts: set[str], seconds: float) -> None:
        self.stats = Stats()
        self._hosts = frozenset(h.lower().rstrip(".") for h in hosts)
        self._until = self._clock() + seconds
        self._open = True

    def close_window(self) -> Stats:
        self._open = False
        self._hosts = frozenset()
        for writer in list(self._writers):
            writer.close()
        return self.stats

    def _window_open(self) -> bool:
        if self._open and self._clock() >= self._until:
            self._open = False
        return self._open

    # --- one connection ---------------------------------------------------------

    def _refuse(self, host: str) -> None:
        self.stats.refused += 1
        if (
            host
            and host not in self.stats.refused_hosts
            and (len(self.stats.refused_hosts) < MAX_REFUSED_HOSTS)
        ):
            self.stats.refused_hosts.append(host[:253])

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        self._tasks.add(task)
        self._writers.add(writer)
        try:
            await self._serve(reader, writer)
        except (asyncio.CancelledError, ConnectionError, asyncio.IncompleteReadError):
            pass
        except Exception:
            log.exception("the egress proxy failed on a connection")
        finally:
            self._writers.discard(writer)
            self._tasks.discard(task)
            with contextlib.suppress(Exception):
                writer.close()

    @staticmethod
    async def _answer(writer: asyncio.StreamWriter, status: str, extra_headers: str = "") -> None:
        raw = f"HTTP/1.1 {status}\r\n{extra_headers}Connection: close\r\nContent-Length: 0\r\n\r\n"
        writer.write(raw.encode())
        with contextlib.suppress(ConnectionError):
            await writer.drain()

    async def _serve(self, reader, writer) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT_S)
        except (asyncio.LimitOverrunError, asyncio.IncompleteReadError, asyncio.TimeoutError):
            return
        if len(head) > MAX_HEAD:
            return
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, _version = lines[0].split(" ", 2)
        except ValueError:
            await self._answer(writer, "400 Bad Request")
            return
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        expected = "Basic " + base64.b64encode(f"{USER}:{self.password}".encode()).decode()
        if not hmac.compare_digest(headers.get("proxy-authorization", ""), expected):
            await self._answer(
                writer,
                "407 Proxy Authentication Required",
                'Proxy-Authenticate: Basic realm="vahan"\r\n',
            )
            return

        try:
            if method.upper() == "CONNECT":
                host, _, port_text = target.rpartition(":")
                host, port = host.strip("[]"), int(port_text)
                scheme, request_head = "https", None
            else:
                parts = urlsplit(target)
                if parts.scheme != "http" or not parts.hostname:
                    await self._answer(writer, "400 Bad Request")
                    return
                host, port = parts.hostname.lower().rstrip("."), parts.port or 80
                path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
                bracketed = f"[{host}]" if ":" in host else host
                host_header = bracketed if port == 80 else f"{bracketed}:{port}"
                dropped = ("proxy-authorization", "proxy-connection", "connection", "host")
                kept = [f"Host: {host_header}"] + [
                    f"{name}: {value}" for name, value in headers.items() if name not in dropped
                ]
                request_head = (
                    f"{method} {path} HTTP/1.1\r\n"
                    + "\r\n".join(kept)
                    + "\r\nConnection: close\r\n\r\n"
                ).encode("latin-1")
                scheme = "http"
        except ValueError:
            await self._answer(writer, "400 Bad Request")
            return
        host = host.lower().rstrip(".")

        if not self._window_open() or host not in self._hosts or port not in self._ports:
            # Outside a window, or to a host the grant does not cover.
            self._refuse(host)
            await self._answer(writer, "403 Forbidden")
            return
        if self.stats.connections >= MAX_CONNECTIONS or self._total() >= MAX_BYTES:
            self._refuse(host)
            await self._answer(writer, "429 Too Many Requests")
            return
        self.stats.connections += 1
        try:
            _, _, addresses = await self._gate.guard(self._policy(), f"{scheme}://{host}:{port}/")
        except Refused:
            self._refuse(host)
            await self._answer(writer, "403 Forbidden")
            return
        except Failed:
            await self._answer(writer, "502 Bad Gateway")
            return
        upstream = await self._connect(addresses, port)
        if upstream is None:
            await self._answer(writer, "502 Bad Gateway")
            return
        up_reader, up_writer = upstream
        self._writers.add(up_writer)
        try:
            if request_head is None:
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await writer.drain()
            else:
                up_writer.write(request_head)
                self.stats.bytes_out += len(request_head)
                await up_writer.drain()
            await asyncio.gather(
                self._pipe(reader, up_writer, out=True),
                self._pipe(up_reader, writer, out=False),
            )
        finally:
            self._writers.discard(up_writer)
            with contextlib.suppress(Exception):
                up_writer.close()

    def _total(self) -> int:
        return self.stats.bytes_in + self.stats.bytes_out

    @staticmethod
    async def _connect(addresses: list[str], port: int):
        for address in addresses[:3]:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(address, port), CONNECT_TIMEOUT_S
                )
            except (OSError, asyncio.TimeoutError):
                continue
        return None

    async def _pipe(self, source, sink, *, out: bool) -> None:
        try:
            while True:
                data = await source.read(65536)
                if not data:
                    break
                if out:
                    self.stats.bytes_out += len(data)
                else:
                    self.stats.bytes_in += len(data)
                if self._total() > MAX_BYTES or not self._window_open():
                    break
                sink.write(data)
                await sink.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            with contextlib.suppress(Exception):
                sink.close()

"""What a script sees: ctx.fetch, ctx.render, ctx.save and ctx.endpoints.

Every request leaves through the Vahan's proxy. A page is one navigation: the first
fetch of the granted URL, with its redirects. A second navigation ends the run.
"""

import base64
import http.client
import json
import os
import ssl
import time
import zlib
from urllib.parse import urljoin, urlsplit

from . import wire

MAX_BODY = 10_000_000
MAX_REDIRECTS = 10
TIMEOUT_S = 30
MAX_ENDPOINTS = 5000
REDIRECTS = (301, 302, 303, 307, 308)
GZIP_MAGIC = b"\x1f\x8b"
USER_AGENT = "Vahan (+https://vahak.tech)"


class Stop(Exception):
    """The run ends here. ``kind`` is reported to the Vahan as the error."""

    def __init__(self, kind: str, message: str = "") -> None:
        super().__init__(message or kind)
        self.kind = kind


def read_body(response: http.client.HTTPResponse, limit: int) -> bytes:
    """Decoded one layer at a time and never held beyond ``limit``."""
    encoding = (response.getheader("content-encoding") or "").strip().lower()
    if encoding not in ("", "identity", "gzip", "x-gzip", "deflate"):
        raise Stop("unsupported_encoding")
    compressed = encoding not in ("", "identity")
    inflate = zlib.decompressobj(32 + zlib.MAX_WBITS) if compressed else None
    body = bytearray()
    received = 0
    while True:
        chunk = response.read(65536)
        if not chunk:
            break
        first = received == 0
        received += len(chunk)
        if received > limit:
            raise Stop("too_large")
        if inflate is None:
            body += chunk
            continue
        data = chunk
        while data:
            if inflate.eof:
                if not data.startswith(GZIP_MAGIC):
                    break
                inflate = zlib.decompressobj(32 + zlib.MAX_WBITS)
            try:
                body += inflate.decompress(data, limit + 1 - len(body))
            except zlib.error:
                if not (first and encoding == "deflate" and not body):
                    raise Stop("bad_encoding") from None
                first = False
                inflate = zlib.decompressobj(-zlib.MAX_WBITS)
                continue
            first = False
            if len(body) > limit:
                raise Stop("too_large")
            data = inflate.unused_data if inflate.eof else inflate.unconsumed_tail
    if inflate is not None and received and not inflate.eof:
        raise Stop("bad_encoding")
    return bytes(body)


class Response:
    def __init__(self, url: str, status: int, headers: dict, body: bytes) -> None:
        self.url, self.status, self.headers, self.content = url, status, headers, body
        self._selector = None

    @property
    def text(self) -> str:
        charset = "utf-8"
        kind = self.headers.get("content-type", "")
        if "charset=" in kind:
            charset = kind.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.content.decode(charset, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")

    def json(self):
        return json.loads(self.content)

    def _sel(self):
        if self._selector is None:
            try:
                from parsel import Selector
            except ImportError:  # pragma: no cover - the image ships parsel
                raise Stop("parser_missing", "parsel is not installed in this image") from None
            self._selector = Selector(text=self.text, base_url=self.url)
        return self._selector

    def css(self, query: str):
        return self._sel().css(query)

    def xpath(self, query: str):
        return self._sel().xpath(query)


class Endpoint:
    def __init__(self, url: str) -> None:
        self.url = url


def _same(a: str, b: str) -> bool:
    return urlsplit(a)._replace(fragment="") == urlsplit(b)._replace(fragment="")


class Context:
    def __init__(self, proxy: str, endpoint: str, params: dict, out_dir: str, limit: int) -> None:
        self.params = params
        self.endpoint = Endpoint(endpoint)
        self._proxy = urlsplit(proxy)
        self._granted = endpoint
        self._navigations = 0
        self._out = out_dir
        self._limit = limit
        self._saved = 0
        self._endpoints: list[str] = []
        self._auth = (
            "Basic "
            + base64.b64encode(f"{self._proxy.username}:{self._proxy.password}".encode()).decode()
        )

    # --- navigations ------------------------------------------------------------

    def _begin(self, url: str) -> None:
        if self._navigations >= 1:
            wire.send(t="extra_navigation", url=url[:2000])
            raise Stop("extra_navigation", "a second navigation was started")
        if not _same(url, self._granted):
            wire.send(t="extra_navigation", url=url[:2000])
            raise Stop("extra_navigation", "only the granted URL may be requested")
        self._navigations = 1
        wire.send(t="nav_start", url=url[:2000])

    def _hop(self, url: str) -> None:
        """Ask the Vahan, which reads robots.txt and keeps the spacing, before each hop."""
        wire.send(t="hop", url=url[:2000])
        answer = wire.read_line()
        if answer.get("t") != "hop_ok":
            raise Stop(str(answer.get("reason") or "hop_refused"))

    def _once(self, url: str):
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        proxy_host, proxy_port = self._proxy.hostname, self._proxy.port
        try:
            if parts.scheme == "https":
                connection = http.client.HTTPSConnection(
                    proxy_host, proxy_port, timeout=TIMEOUT_S, context=ssl.create_default_context()
                )
                connection.set_tunnel(
                    host, port or 443, headers={"Proxy-Authorization": self._auth}
                )
                target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            else:
                connection = http.client.HTTPConnection(proxy_host, proxy_port, timeout=TIMEOUT_S)
                headers["Proxy-Authorization"] = self._auth
                target = url.split("#")[0]
            try:
                connection.request("GET", target, headers=headers)
                response = connection.getresponse()
                if not 100 <= response.status <= 599:
                    raise Stop("invalid_status")
                body = read_body(response, MAX_BODY)
                return response.status, {k.lower(): v for k, v in response.getheaders()}, body
            finally:
                connection.close()
        except Stop:
            raise
        except (TimeoutError, OSError, http.client.HTTPException, ssl.SSLError) as problem:
            text = str(problem)
            raise Stop(
                "timeout" if isinstance(problem, TimeoutError) else "network_error", text[:200]
            ) from None

    def fetch(self, url: str) -> Response:
        """One navigation: the granted URL and its redirects."""
        self._begin(url)
        current = url
        started = time.monotonic()
        for hop in range(MAX_REDIRECTS + 1):
            if hop:
                self._hop(current)
            status, headers, body = self._once(current)
            location = headers.get("location")
            if status in REDIRECTS and location:
                try:
                    current = urljoin(current, location)
                except ValueError:
                    raise Stop("invalid_redirect") from None
                if urlsplit(current).scheme not in ("http", "https"):
                    raise Stop("invalid_redirect")
                continue
            wire.send(
                t="nav",
                status=status,
                final_url=current[:2000],
                bytes=len(body),
                retry_after=headers.get("retry-after", "")[:100],
                challenge=headers.get("cf-mitigated") == "challenge",
                ms=int((time.monotonic() - started) * 1000),
            )
            return Response(current, status, headers, body)
        raise Stop("too_many_redirects")

    def render(
        self,
        url: str,
        *,
        wait_until: str = "load",
        wait_for: str | None = None,
        timeout_s: float = TIMEOUT_S,
    ) -> Response:
        """Render one page in headless Chromium through the Vahan proxy.

        Enforces the same single-navigation limit and redirect hop checks as ``fetch``.
        """
        if wait_until not in ("load", "domcontentloaded", "networkidle", "commit"):
            raise Stop("bad_wait_until", f"unsupported wait_until: {wait_until}")
        self._begin(url)
        try:
            from playwright.sync_api import Error as PlaywrightError
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise Stop("render_unavailable", "this runtime image has no browser") from None

        started = time.monotonic()
        proxy_server = f"{self._proxy.scheme}://{self._proxy.hostname}:{self._proxy.port}"
        proxy_cfg = {
            "server": proxy_server,
            "username": self._proxy.username or "",
            "password": self._proxy.password or "",
        }
        timeout_ms = max(1000, int(timeout_s * 1000))
        nav_error: Stop | None = None

        def handle_route(route) -> None:
            nonlocal nav_error
            req = route.request
            req_url = req.url
            scheme = urlsplit(req_url).scheme.lower()
            if scheme in ("data", "blob"):
                route.continue_()
                return
            if scheme not in ("http", "https"):
                route.abort("blockedbyclient")
                return
            is_main_nav = False
            try:
                is_main_nav = req.is_navigation_request() and req.frame == page.main_frame
            except Exception:
                is_main_nav = False
            if is_main_nav:
                if req.redirected_from is not None:
                    try:
                        self._hop(req_url)
                    except Stop as problem:
                        nav_error = problem
                        route.abort("blockedbyclient")
                        return
                elif not _same(req_url, url):
                    wire.send(t="extra_navigation", url=req_url[:2000])
                    nav_error = Stop("extra_navigation", "a second navigation was started")
                    route.abort("blockedbyclient")
                    return
            route.continue_()

        with sync_playwright() as pw:
            browser = pw.chromium.launch(
                headless=True,
                proxy=proxy_cfg,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
            )
            context = browser.new_context(user_agent=USER_AGENT)
            page = context.new_page()
            try:
                page.route("**/*", handle_route)
                try:
                    response = page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                except PlaywrightError as problem:
                    if nav_error is not None:
                        raise nav_error from None
                    raise Stop("fetch_failed", str(problem)[:300]) from None
                if nav_error is not None:
                    raise nav_error
                if response is None:
                    raise Stop("fetch_failed", "no response from browser")
                if wait_for:
                    try:
                        page.wait_for_selector(wait_for, timeout=timeout_ms)
                    except PlaywrightError as problem:
                        raise Stop("wait_failed", str(problem)[:300]) from None
                final_url = page.url or url
                status = int(response.status)
                headers = {k.lower(): v for k, v in response.all_headers().items()}
                body = page.content().encode("utf-8")
            finally:
                try:
                    context.close()
                finally:
                    browser.close()

        if len(body) > MAX_BODY:
            raise Stop("too_large")
        wire.send(
            t="nav",
            status=status,
            final_url=final_url[:2000],
            bytes=len(body),
            retry_after=headers.get("retry-after", "")[:100],
            challenge=headers.get("cf-mitigated") == "challenge",
            ms=int((time.monotonic() - started) * 1000),
        )
        return Response(final_url, status, headers, body)

    # --- output -----------------------------------------------------------------

    def save(self, data, name: str = "result") -> None:
        if not name.replace("_", "").replace("-", "").isalnum() or len(name) > 60:
            raise Stop("bad_output_name")
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        if self._saved + len(raw) > self._limit:
            raise Stop("output_too_large")
        self._saved += len(raw)
        with open(os.path.join(self._out, f"{name}.json"), "wb") as output:
            output.write(raw)

    def endpoints(self, urls) -> None:
        for url in urls:
            if isinstance(url, str) and len(self._endpoints) < MAX_ENDPOINTS:
                self._endpoints.append(url[:2048])

    def log(self, message) -> None:
        wire.send(t="log", message=str(message)[:500])

    def collected(self) -> list[str]:
        return self._endpoints

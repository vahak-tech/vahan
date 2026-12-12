"""Tests for ctx.render(), browser image selection/install, and telemetry fields."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from vahak_protocol.common import PurgeMode
from vahak_protocol.sandbox import BundleLimits, SandboxState
from vahan import cli, config, heartbeat, pairing
from vahan.gate import Gate
from vahan.sandbox import podman
from vahan.sandbox.harness import ctx as harness_ctx
from vahan.sandbox.harness import wire
from vahan.sandbox.manager import SandboxManager


def test_ctx_render_raises_render_unavailable_when_playwright_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sent: list[dict] = []
    monkeypatch.setattr(wire, "send", lambda **kw: sent.append(kw))
    monkeypatch.setitem(sys.modules, "playwright", None)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)

    c = harness_ctx.Context(
        "http://vahan:pw@127.0.0.1:8080", "https://example.com/p", {}, str(tmp_path), 100_000
    )
    with pytest.raises(harness_ctx.Stop) as exc:
        c.render("https://example.com/p")
    assert exc.value.kind == "render_unavailable"
    assert sent[0]["t"] == "nav_start"


def test_ctx_render_renders_with_proxy_and_enforces_navigation_guard(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sent: list[dict] = []
    monkeypatch.setattr(wire, "send", lambda **kw: sent.append(kw))
    responses = iter([{"t": "hop_ok"}])
    monkeypatch.setattr(wire, "read_line", lambda: next(responses))

    launched: dict = {}

    class DummyResponse:
        status = 200

        def all_headers(self):
            return {"Content-Type": "text/html; charset=utf-8"}

    class DummyRequest:
        def __init__(self, url: str, frame, *, nav: bool = True, redirected_from=None) -> None:
            self.url = url
            self.frame = frame
            self._nav = nav
            self.redirected_from = redirected_from

        def is_navigation_request(self) -> bool:
            return self._nav

    class DummyRoute:
        def __init__(self, req: DummyRequest) -> None:
            self.request = req
            self.aborted: str | None = None
            self.continued = False

        def abort(self, reason: str = "") -> None:
            self.aborted = reason

        def continue_(self) -> None:
            self.continued = True

    class DummyPage:
        def __init__(self) -> None:
            self.main_frame = object()
            self.url = "https://example.com/final"
            self._handler = None
            self.closed = False

        def route(self, _pattern: str, handler) -> None:
            self._handler = handler

        def goto(self, url: str, wait_until: str = "load", timeout: int = 30000):
            r1 = DummyRoute(DummyRequest(url, self.main_frame))
            self._handler(r1)
            assert r1.continued

            # Redirect triggers wire hop check
            r2 = DummyRoute(
                DummyRequest(
                    "https://example.com/final",
                    self.main_frame,
                    redirected_from=r1.request,
                )
            )
            self._handler(r2)
            assert r2.continued

            # Secondary non-redirect navigation is blocked
            r3 = DummyRoute(DummyRequest("https://other.example.com/", self.main_frame))
            self._handler(r3)
            assert r3.aborted == "blockedbyclient"
            raise DummyError("navigation aborted")

        def wait_for_selector(self, _sel: str, timeout: int = 30000) -> None:
            return None

        def content(self) -> str:
            return "<html><body><h1>Rendered</h1></body></html>"

    class DummyError(Exception):
        pass

    class DummyContext:
        def __init__(self, page: DummyPage) -> None:
            self._page = page

        def new_page(self) -> DummyPage:
            return self._page

        def close(self) -> None:
            self._page.closed = True

    class DummyBrowser:
        def __init__(self, page: DummyPage) -> None:
            self._page = page
            self.closed = False

        def new_context(self, **_kw) -> DummyContext:
            return DummyContext(self._page)

        def close(self) -> None:
            self.closed = True

    class DummyPlaywright:
        def __init__(self, page: DummyPage) -> None:
            self._page = page
            self.chromium = SimpleNamespace(launch=self._launch)

        def _launch(self, **kw):
            launched.update(kw)
            return DummyBrowser(self._page)

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    # Case 1: Blocked secondary navigation raises Stop("extra_navigation")
    page1 = DummyPage()
    fake_sync_api = SimpleNamespace(
        sync_playwright=lambda: DummyPlaywright(page1),
        Error=DummyError,
    )
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace(sync_api=fake_sync_api))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api)

    c1 = harness_ctx.Context(
        "http://vahan:pw@127.0.0.1:8080", "https://example.com/p", {}, str(tmp_path), 100_000
    )
    with pytest.raises(harness_ctx.Stop) as exc:
        c1.render("https://example.com/p")
    assert exc.value.kind == "extra_navigation"
    assert launched["proxy"] == {
        "server": "http://127.0.0.1:8080",
        "username": "vahan",
        "password": "pw",
    }

    # Case 2: Clean render returns Response and sends nav summary
    class CleanPage(DummyPage):
        def goto(self, url: str, wait_until: str = "load", timeout: int = 30000):
            r1 = DummyRoute(DummyRequest(url, self.main_frame))
            self._handler(r1)
            return DummyResponse()

    sent.clear()
    page2 = CleanPage()
    fake_sync_api2 = SimpleNamespace(
        sync_playwright=lambda: DummyPlaywright(page2),
        Error=DummyError,
    )
    monkeypatch.setitem(sys.modules, "playwright", SimpleNamespace(sync_api=fake_sync_api2))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", fake_sync_api2)

    c2 = harness_ctx.Context(
        "http://vahan:pw@127.0.0.1:8080", "https://example.com/p", {}, str(tmp_path), 100_000
    )
    resp = c2.render("https://example.com/p", wait_until="domcontentloaded")
    assert resp.status == 200
    assert resp.url == "https://example.com/final"
    assert "<h1>Rendered</h1>" in resp.text
    assert [m["t"] for m in sent] == ["nav_start", "nav"]

    # Calling render or fetch a second time stops
    with pytest.raises(harness_ctx.Stop) as exc2:
        c2.render("https://example.com/p")
    assert exc2.value.kind == "extra_navigation"


@pytest.mark.asyncio
async def test_manager_uses_browser_image_and_browser_podman_args(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    info = podman.PodmanInfo(
        path="/usr/bin/podman",
        version=(5, 0, 1),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=False,
    )
    limits = BundleLimits(memory_mb=512, cpus=1, pids=128, timeout_s=60, output_bytes=1_000_000)
    args = podman.run_args(info, "box", "sha256:browser", limits, needs_browser=True)
    assert "--shm-size=64m" in args
    assert any(a.startswith("--tmpfs=/tmp:") and "size=64m" in a for a in args)

    settings = config.Settings(
        runtime_image="sha256:base",
        browser_image="sha256:browser",
        podman_path="/usr/bin/podman",
    )
    manager = SandboxManager(Gate(), lambda: settings)
    manager.info = info
    manager.browser_image = "sha256:browser"

    seen_images: list[str | None] = []
    seen_browser_flags: list[bool] = []

    async def fake_run_container(self, _limits, *, image=None, needs_browser=False, **_kw):
        seen_images.append(image)
        seen_browser_flags.append(needs_browser)
        return SimpleNamespace()

    monkeypatch.setattr(SandboxManager, "_run_container", fake_run_container)

    async def allow(_u: str):
        return None

    await manager.run(
        bundle=b"zip",
        entrypoint="s.py",
        limits=limits,
        endpoint="https://example.com",
        params={},
        hosts={"example.com"},
        window_s=30,
        hop=allow,
        needs_browser=True,
    )
    await manager.run(
        bundle=b"zip",
        entrypoint="s.py",
        limits=limits,
        endpoint="https://example.com",
        params={},
        hosts={"example.com"},
        window_s=30,
        hop=allow,
        needs_browser=False,
    )
    assert seen_images == ["sha256:browser", "sha256:base"]
    assert seen_browser_flags == [True, False]
    assert manager._set(SandboxState.ok, "ok").has_browser is True

    manager.browser_image = None
    assert manager._set(SandboxState.ok, "ok").has_browser is False
    report = await manager.run(
        bundle=b"zip",
        entrypoint="s.py",
        limits=limits,
        endpoint="https://example.com",
        params={},
        hosts={"example.com"},
        window_s=30,
        hop=allow,
        needs_browser=True,
    )
    assert report.error == "browser_unavailable"


def test_cli_sandbox_install_with_browser_builds_and_saves_both_images(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = CliRunner()
    monkeypatch.setenv("VAHAN_HOME", str(tmp_path))
    config.save(tmp_path, config.Settings())

    info = podman.PodmanInfo(
        path="/usr/bin/podman",
        version=(5, 0, 1),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=False,
    )
    probe = podman.PodmanProbe(
        path="/usr/bin/podman",
        cli_version=(5, 0, 1),
        desktop_path=None,
        uses_machine=False,
        info=info,
    )
    build_tags: list[str] = []

    async def fake_inspect(*_a, **_kw):
        return probe

    async def fake_run(_binary, *args: str, **_kw):
        if args[0] == "build":
            build_tags.append(args[args.index("-t") + 1])
        return (0, "", "")

    async def fake_image_id(_binary, ref: str):
        return "sha256:browser" if "browser" in ref else "sha256:base"

    monkeypatch.setattr(podman, "inspect_environment", fake_inspect)
    monkeypatch.setattr(podman, "run_podman", fake_run)
    monkeypatch.setattr(podman, "image_id", fake_image_id)

    res = runner.invoke(cli.app, ["sandbox", "install", "--browser"])
    assert res.exit_code == 0, res.output
    assert len(build_tags) == 2
    assert any("vahak-runtime-browser" in t for t in build_tags)

    saved = config.load(tmp_path)
    assert saved.runtime_image == "sha256:base"
    assert saved.browser_image == "sha256:browser"


def test_heartbeat_and_pairing_populate_network_and_purge_mode(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(pairing, "local_ip", lambda: "192.168.1.44")
    hb = heartbeat.build(config.Settings(), tmp_path)
    assert hb.purge_mode == PurgeMode.off
    assert hb.network is not None
    assert hb.network.local_ip == "192.168.1.44"
    payload = json.loads(hb.model_dump_json())
    assert payload["purge_mode"] == "off"
    assert payload["network"]["local_ip"] == "192.168.1.44"


@pytest.mark.asyncio
async def test_sandbox_pump_records_script_log_messages(caplog):
    import json
    import logging

    from vahan.sandbox.manager import RunReport

    class DummyProcess:
        def __init__(self, lines):
            self._lines = iter(lines)
            self.stdout = self
            self.stdin = self

        async def readline(self):
            return next(self._lines, b"")

        def write(self, _data):
            pass

        async def drain(self):
            pass

    manager = SandboxManager(Gate(), config.Settings)
    report = RunReport()
    lines = [
        json.dumps({"t": "log", "message": "parsed 4 items"}).encode() + b"\n",
        json.dumps({"t": "done"}).encode() + b"\n",
    ]
    with caplog.at_level(logging.INFO, logger="vahan"):
        await manager._pump(
            DummyProcess(lines),
            report,
            {},
            BundleLimits(memory_mb=64, cpus=0.5, pids=32, timeout_s=30, output_bytes=1000),
            None,
        )
    assert report.logs == ["parsed 4 items"]
    assert "script: parsed 4 items" in caplog.text


def test_heartbeat_includes_policy_tags_when_configured(tmp_path: Path) -> None:
    assert heartbeat.build(config.Settings(), tmp_path).tags is None
    settings = config.Settings(policy=config.Policy(tags=("us-east", "browser")))
    assert heartbeat.build(settings, tmp_path).tags == ["us-east", "browser"]


def test_ctx_markdown_save_text_and_pdf_text(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setitem(sys.modules, "bs4", None)
    monkeypatch.setitem(sys.modules, "markdownify", None)
    c = harness_ctx.Context(
        "http://vahan:pw@127.0.0.1:8080", "https://example.com/p", {}, str(tmp_path), 10_000
    )
    resp = harness_ctx.Response(
        "https://example.com/p",
        200,
        {"content-type": "text/html"},
        b"<html><body><main><h1>Title</h1><script>alert(1)</script></main></body></html>",
    )
    with pytest.raises(harness_ctx.Stop) as exc:
        resp.markdown()
    assert exc.value.kind == "markdown_unavailable"

    class FakeNode:
        def __init__(self, html_str: str) -> None:
            self.html = html_str

        def find_all(self, name: str):
            return []

        def __str__(self) -> str:
            return self.html

    class FakeSoup:
        def __init__(self, html_str: str, _parser: str) -> None:
            self._html = html_str
            self.body = FakeNode(html_str)

        def select(self, selector: str):
            return [FakeNode("<main><h1>Title</h1></main>")] if selector == "main" else []

        def find_all(self, name: str):
            return []

    fake_bs4 = SimpleNamespace(BeautifulSoup=FakeSoup)
    fake_md = SimpleNamespace(markdownify=lambda html_str, **_kw: "# Title\n\nBody")
    monkeypatch.setitem(sys.modules, "bs4", fake_bs4)
    monkeypatch.setitem(sys.modules, "markdownify", fake_md)
    assert c.markdown(resp, selector="main") == "# Title\n\nBody"
    assert resp.markdown(selector=".missing") == ""

    c.save_text("# Title\n", name="article", ext="md")
    assert (tmp_path / "article.md").read_text(encoding="utf-8") == "# Title\n"
    c.save_bytes(b"\x01\x02", name="raw", ext="bin")
    assert (tmp_path / "raw.bin").read_bytes() == b"\x01\x02"

    fake_pypdf = SimpleNamespace(
        PdfReader=lambda _bio: SimpleNamespace(
            pages=[SimpleNamespace(extract_text=lambda: "Page 1")]
        )
    )
    monkeypatch.setitem(sys.modules, "pypdf", fake_pypdf)
    assert c.pdf_text(b"%PDF-1.4") == "Page 1"


def test_sandbox_test_cli_dry_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from vahan.sandbox.manager import RunReport, Stats

    home_dir = tmp_path / "home"
    home_dir.mkdir()
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "script.py").write_text(
        "def handle(ctx, ep):\n    ctx.save({'ok': True})\n", encoding="utf-8"
    )
    (bundle_dir / "manifest.json").write_text(
        json.dumps(
            {
                "entrypoint": "script.py",
                "python_version": "3.12",
                "needs_browser": False,
                "limits": {
                    "memory_mb": 128,
                    "cpus": 0.5,
                    "pids": 32,
                    "timeout_s": 10,
                    "output_bytes": 100000,
                },
            }
        ),
        encoding="utf-8",
    )

    seen: dict = {}

    class FakeManager:
        def __init__(self, _home: Path, _settings) -> None:
            self.status = SimpleNamespace(status=SandboxState.ok)
            self.reason = "ok"

        async def start(self) -> None:
            pass

        async def check(self) -> None:
            pass

        async def stop(self) -> None:
            pass

        async def run(self, **kwargs):
            seen.update(kwargs)
            return RunReport(
                outputs={"result.json": b'{"ok": true}'},
                logs=["fetched 1 page"],
                endpoints=["https://example.com/item/1"],
                navigations=1,
                stats=Stats(bytes_in=512, bytes_out=64),
            )

    monkeypatch.setenv("VAHAN_HOME", str(home_dir))
    monkeypatch.setattr(cli, "SandboxManager", FakeManager)

    res = CliRunner().invoke(
        cli.app,
        ["sandbox", "test", str(bundle_dir), "https://example.com/start", "--params", '{"q":"a"}'],
    )
    assert res.exit_code == 0, res.output
    assert seen["params"] == {"q": "a"}
    assert seen["endpoint"] == "https://example.com/start"
    assert "[log] fetched 1 page" in res.output
    assert "Output result.json" in res.output


@pytest.mark.asyncio
async def test_proxy_407_emits_proxy_authenticate_and_ctx_same_normalizes_root_slash() -> None:
    import asyncio

    from vahan.sandbox.proxy import EgressProxy

    assert harness_ctx._same("https://example.com", "https://example.com/")
    assert harness_ctx._same("https://example.com#sec", "https://example.com/")
    assert not harness_ctx._same("https://example.com/a", "https://example.com/b")

    proxy = EgressProxy(Gate(), config.Policy)
    port = await proxy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(4096), timeout=5)
        writer.close()
        text = raw.decode("latin-1")
        assert "407 Proxy Authentication Required" in text
        assert 'Proxy-Authenticate: Basic realm="vahan"' in text
    finally:
        await proxy.stop()

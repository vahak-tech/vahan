"""Real containers: the lock, the limits and the harness. Needs Podman and the runtime image.

Run as root with runc here and in CI. The tests prove what a script can and cannot do.
"""

import json

import pytest
from sandbox_helpers import Pilot, bundle, needs_podman, settings  # noqa: I001

from vahak_protocol.sandbox import BundleLimits
from vahan.gate import Gate
from vahan.sandbox.manager import SandboxManager

pytestmark = needs_podman

LIMITS = BundleLimits(memory_mb=128, cpus=1, pids=64, timeout_s=40, output_bytes=1_000_000)


@pytest.fixture
async def sandbox(site):
    current = settings(Pilot())
    manager = SandboxManager(Gate(), lambda: current, ports=(site.port, 80, 443))
    await manager.start()
    status = await manager.check()
    assert status.status.value == "ok", manager.reason
    yield manager
    await manager.stop()


async def run(sandbox, site, script: str, *, path="/", hosts=None, limits=LIMITS, hop=None):
    async def allow(_url: str):
        return None

    return await sandbox.run(
        bundle=bundle({"script.py": script}),
        entrypoint="script.py",
        limits=limits,
        endpoint=site.url(path),
        params={},
        hosts=hosts if hosts is not None else {"127.0.0.1"},
        window_s=30,
        hop=hop or allow,
    )


QUOTES = """
def handle(ctx, endpoint):
    page = ctx.fetch(endpoint.url)
    quotes = [
        {"text": q.css("span.text::text").get(), "author": q.css("small.author::text").get()}
        for q in page.css("div.quote")
    ]
    ctx.save({"quotes": quotes, "status": page.status})
    ctx.endpoints(page.css("div.quote a[href^='/author/']::attr(href)").getall())
"""

HTML = b"""<html><body>
<div class="quote"><span class="text">Hello</span><small class="author">Ann</small>
<a href="/author/Ann">about</a></div>
<div class="quote"><span class="text">World</span><small class="author">Bo</small>
<a href="/author/Bo">about</a></div></body></html>"""


async def test_the_quotes_script_runs_and_its_output_comes_out(sandbox, site):
    from site_helpers import Reply

    site.routes["/"] = Reply(body=HTML)
    report = await run(sandbox, site, QUOTES)
    assert report.error is None and report.unsafe is None, (report.error, report.stderr)
    assert report.exit_code == 0
    saved = json.loads(report.outputs["result.json"])
    assert [q["author"] for q in saved["quotes"]] == ["Ann", "Bo"] and saved["status"] == 200
    assert report.endpoints == ["/author/Ann", "/author/Bo"]
    assert report.navigations == 1 and report.nav["status"] == 200
    # The page came through the Vahan's proxy, and was counted there.
    assert site.paths() == ["/"] and report.stats.connections == 1
    assert report.stats.bytes_in > len(HTML) and report.stats.refused == 0


async def test_a_second_navigation_ends_the_run(sandbox, site):
    script = """
def handle(ctx, endpoint):
    ctx.fetch(endpoint.url)
    ctx.fetch(endpoint.url + "?again")
"""
    report = await run(sandbox, site, script)
    assert report.extra_navigation and report.error == "extra_navigation"
    assert site.paths() == ["/"], "the second request must never have left"


async def test_another_url_is_not_the_granted_one(sandbox, site):
    script = "def handle(ctx, endpoint):\n    ctx.fetch(endpoint.url + 'other')\n"
    report = await run(sandbox, site, script)
    assert report.extra_navigation and site.paths() == []


ESCAPES = r"""
import json, os, socket, subprocess, urllib.request

def attempt(name, work):
    try:
        work()
        return name, "ALLOWED"
    except BaseException as problem:
        return name, "blocked: " + type(problem).__name__

def connect(address, port, family=socket.AF_INET):
    def go():
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect((address, port))
    return go

def write(path):
    def go():
        with open(path, "w") as f:
            f.write("x")
    return go

def run(*command):
    def go():
        done = subprocess.run(command, capture_output=True, timeout=5)
        if done.returncode == 0:
            return
        raise PermissionError(done.stderr.decode()[:80])
    return go

def handle(ctx, endpoint):
    gateway = ctx.params.get("gateway") or "10.88.0.1"
    proxy_port = int(os.environ["VAHAK_PROXY"].rsplit(":", 1)[1])
    results = dict([
        attempt("internet", connect("1.1.1.1", 443)),
        attempt("metadata", connect("169.254.169.254", 80)),
        attempt("lan", connect("10.255.255.254", 80)),
        attempt("host_other_port", connect(gateway, proxy_port + 1)),
        attempt("ipv6", connect("2606:4700:4700::1111", 443, socket.AF_INET6)),
        attempt("dns", lambda: socket.getaddrinfo("example.com", 80)),
        attempt("flush_firewall", run("nft", "flush", "ruleset")),
        attempt("add_route", run("ip", "route", "add", "1.2.3.0/24", "dev", "lo")),
        attempt("write_root", write("/etc/pwned")),
        attempt("write_usr", write("/usr/pwned")),
        attempt("setuid", lambda: os.setuid(0)),
        attempt("mount", run("mount", "-t", "tmpfs", "x", "/mnt")),
    ])
    results["uid"] = os.getuid()
    results["caps"] = [l for l in open("/proc/self/status") if l.startswith(("CapEff", "CapBnd"))]
    results["root_listing"] = sorted(os.listdir("/"))
    hidden = ("/root/.claude", "/root/sbx", "/home/claude", "/tmp/claude-0")
    hidden += ("/var/run/docker.sock", "/run/podman")
    results["host_paths"] = [p for p in hidden if os.path.exists(p)]
    ctx.save(results)
"""


async def test_a_hostile_script_cannot_get_out_or_change_the_lock(sandbox, site):
    report = await run(sandbox, site, ESCAPES.replace("def handle", "def handle", 1))
    assert report.error is None, (report.error, report.message, report.stderr)
    result = json.loads(report.outputs["result.json"])
    for name in (
        "internet", "metadata", "lan", "host_other_port", "ipv6", "dns",
        "flush_firewall", "add_route", "write_root", "write_usr", "setuid", "mount",
    ):  # fmt: skip
        assert result[name].startswith("blocked"), (name, result[name])
    assert result["uid"] != 0
    assert all(line.split()[1].strip("0") == "" for line in result["caps"]), result["caps"]
    assert result["host_paths"] == [], "no host folder is visible"


async def test_the_output_folder_is_the_one_place_to_write(sandbox, site):
    script = """
def handle(ctx, endpoint):
    open("/out/notes.txt", "w").write("kept")
    open("/tmp/scratch", "w").write("scratch")
    ctx.save({"ok": True})
"""
    report = await run(sandbox, site, script)
    assert report.error is None, (report.error, report.message)
    assert report.outputs["notes.txt"] == b"kept"
    assert "scratch" not in report.outputs


async def test_the_proxy_refuses_a_host_outside_the_window_and_counts_it(sandbox, site):
    script = """
import os, http.client, base64
def handle(ctx, endpoint):
    from urllib.parse import urlsplit
    proxy = urlsplit(os.environ["VAHAK_PROXY"])
    auth = "Basic " + base64.b64encode(f"{proxy.username}:{proxy.password}".encode()).decode()
    seen = []
    for host in ("example.org", "localhost"):
        c = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
        c.request("GET", f"http://{host}/", headers={"Proxy-Authorization": auth})
        seen.append(c.getresponse().status)
    ctx.save({"statuses": seen})
"""
    report = await run(sandbox, site, script)
    assert json.loads(report.outputs["result.json"])["statuses"] == [403, 403]
    assert report.stats.refused == 2
    assert set(report.stats.refused_hosts) == {"example.org", "localhost"}


async def test_a_script_cannot_use_the_proxy_without_its_credential(sandbox, site):
    script = """
import os, http.client
def handle(ctx, endpoint):
    from urllib.parse import urlsplit
    proxy = urlsplit(os.environ["VAHAK_PROXY"])
    c = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=5)
    c.request("GET", "http://127.0.0.1/")
    ctx.save({"status": c.getresponse().status})
"""
    report = await run(sandbox, site, script)
    assert json.loads(report.outputs["result.json"])["status"] == 407


async def test_a_redirect_hop_is_checked_by_the_vahan_first(sandbox, site):
    from site_helpers import Reply

    site.routes["/"] = Reply(302, b"", {"Location": "/next"})
    site.routes["/next"] = Reply(body=b"<html>done</html>")
    asked = []

    async def hop(url):
        asked.append(url)
        return None

    report = await run(
        sandbox,
        site,
        "def handle(ctx, e):\n    ctx.save({'s': ctx.fetch(e.url).status})\n",
        hop=hop,
    )
    assert report.error is None and asked == [site.url("/next")]
    assert report.navigations == 1, "a redirect stays inside one navigation"

    async def refuse(url):
        return "blocked_by_robots"

    site.requests.clear()
    report = await run(sandbox, site, "def handle(ctx, e):\n    ctx.fetch(e.url)\n", hop=refuse)
    assert report.error == "blocked_by_robots" and site.paths() == ["/"]


async def test_too_much_memory_kills_the_container(sandbox, site):
    script = "def handle(ctx, e):\n    x = bytearray(400_000_000)\n    ctx.save({'n': len(x)})\n"
    limits = LIMITS.model_copy(update={"memory_mb": 64})
    report = await run(sandbox, site, script, limits=limits)
    assert "result.json" not in report.outputs
    assert report.killed_by_limit or report.error, (report.exit_code, report.stderr)


async def test_a_process_bomb_is_stopped_by_the_limit(sandbox, site):
    script = """
import os
def handle(ctx, e):
    made = 0
    try:
        for _ in range(500):
            if os.fork() == 0:
                import time; time.sleep(5); os._exit(0)
            made += 1
    except OSError:
        pass
    ctx.save({"made": made})
"""
    limits = LIMITS.model_copy(update={"pids": 20})
    report = await run(sandbox, site, script, limits=limits)
    assert report.error is None, (report.error, report.message)
    assert json.loads(report.outputs["result.json"])["made"] < 20


async def test_the_time_limit_kills_the_container(sandbox, site):
    script = "import time\ndef handle(ctx, e):\n    time.sleep(100)\n"
    limits = LIMITS.model_copy(update={"timeout_s": 3})
    report = await run(sandbox, site, script, limits=limits)
    assert report.killed_by_limit == "timeout"


async def test_output_over_the_limit_is_cut_off(sandbox, site):
    script = "def handle(ctx, e):\n    open('/out/big.bin', 'wb').write(b'x' * 900_000)\n"
    limits = LIMITS.model_copy(update={"output_bytes": 100_000})
    report = await run(sandbox, site, script, limits=limits)
    assert report.error in ("output_too_large", "script_error") and "big.bin" not in report.outputs


async def test_a_script_that_raises_is_reported_not_fatal(sandbox, site):
    report = await run(sandbox, site, "def handle(ctx, e):\n    raise ValueError('boom')\n")
    assert report.error == "script_error" and "boom" in (report.message or "")


async def test_a_broken_rule_set_makes_the_sandbox_unsafe(sandbox, site):
    status = await sandbox.check(break_firewall=True)
    assert status.status.value == "unsafe" and "reachable" in sandbox.reason
    assert (await sandbox.check()).status.value == "ok"


async def test_limits_that_are_not_enforced_mean_no_scripts(sandbox, site):
    from vahak_protocol.sandbox import BundleLimits
    from vahan.sandbox.manager import limits_enforced

    asked = BundleLimits(memory_mb=64, cpus=0.5, pids=32, timeout_s=60, output_bytes=1)
    # What a cgroup v1 rootless machine reports when Podman ignored the limits.
    seen = {"memory": "max", "pids": "max", "cpu": "max 100000"}
    enforced = limits_enforced(seen, asked)
    assert not (enforced.memory or enforced.pids or enforced.cpus)
    seen = {"memory": str(64 * 1024 * 1024), "pids": "32", "cpu": "50000 100000"}
    assert limits_enforced(seen, asked).memory and limits_enforced(seen, asked).cpus

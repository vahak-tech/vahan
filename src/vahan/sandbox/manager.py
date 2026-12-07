"""Starts one locked container per attempt, feeds it the bundle, and watches it."""

import asyncio
import base64
import contextlib
import json
import logging
import os
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from vahak_protocol.sandbox import BundleLimits, LimitsEnforced, SandboxState, SandboxStatus
from vahan import config
from vahan.gate import Gate
from vahan.sandbox import podman
from vahan.sandbox.podman import PodmanInfo
from vahan.sandbox.proxy import EgressProxy, Stats

log = logging.getLogger("vahan")

READY_TIMEOUT_S = 45
# After the navigation ends the window stays open this long, then closes.
SETTLE_S = 0.5
PROBE_LIMITS = BundleLimits(memory_mb=64, cpus=0.5, pids=32, timeout_s=60, output_bytes=1_000_000)
MAX_STDERR = 4000

# Asked before every redirect hop. Returns None to allow it, or the reason it is refused.
HopCheck = Callable[[str], Awaitable["str | None"]]


@dataclass
class RunReport:
    error: str | None = None  # a script or harness error kind; None means it finished
    message: str | None = None
    unsafe: str | None = None  # the lock could not be trusted, so nothing ran
    navigations: int = 0
    nav: dict | None = None
    endpoints: list[str] = field(default_factory=list)
    outputs: dict[str, bytes] = field(default_factory=dict)
    stats: Stats = field(default_factory=Stats)
    exit_code: int | None = None
    killed_by_limit: str | None = None
    extra_navigation: bool = False
    stderr: str = ""
    probe_limits: dict = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)


def limits_enforced(seen: dict, asked: BundleLimits) -> LimitsEnforced:
    """Compare what the container's cgroup reports with what was asked for."""

    def number(value: str | None) -> int | None:
        try:
            return int((value or "").split()[0])
        except (ValueError, IndexError):
            return None

    memory, pids = number(seen.get("memory")), number(seen.get("pids"))
    cpu = seen.get("cpu", "")
    quota = number(cpu)
    period = number(seen.get("cpu_period")) or (
        number(cpu.split()[1]) if len(cpu.split()) > 1 else None
    )
    return LimitsEnforced(
        memory=memory is not None and 0 < memory <= asked.memory_mb * 1024 * 1024,
        pids=pids is not None and 0 < pids <= asked.pids,
        cpus=bool(quota and period and 0 < quota / period <= asked.cpus + 0.01),
        # These two are enforced by the Vahan itself: it kills the container at the time
        # limit, and the output directory is a size-limited memory filesystem.
        timeout=True,
        output=True,
    )


def default_ports() -> tuple[int, ...]:
    """Scripts reach websites on 80 and 443 only.

    VAHAN_EXTRA_PORTS adds more, for development against a site on this machine. It is the
    owner's environment setting, never something the server can change.
    """
    extra = []
    for part in os.environ.get("VAHAN_EXTRA_PORTS", "").split(","):
        if part.strip().isdigit() and 0 < int(part) < 65536:
            extra.append(int(part))
    return (80, 443, *extra)


class SandboxManager:
    def __init__(
        self,
        gate: Gate,
        settings: Callable[[], config.Settings],
        ports: tuple[int, ...] | None = None,
    ) -> None:
        self._settings = settings
        self.proxy = EgressProxy(gate, lambda: settings().policy, ports=ports or default_ports())
        self._decoy: asyncio.AbstractServer | None = None
        self.info: PodmanInfo | None = None
        self.status = SandboxStatus(status=SandboxState.unavailable)
        self.reason = "not checked yet"

    async def start(self) -> None:
        await self.proxy.start()
        # A port that is open on the host and that the lock must keep closed. The firewall
        # self-test tries it: if it connects, the rules do not do what they should.
        self._decoy = await asyncio.start_server(self._close, "0.0.0.0", 0)  # noqa: S104

    @staticmethod
    async def _close(_reader, writer) -> None:
        writer.close()

    async def stop(self) -> None:
        await self.proxy.stop()
        if self._decoy:
            self._decoy.close()
            await self._decoy.wait_closed()

    # --- is this machine fit to run a script? -----------------------------------

    def _set(self, state: SandboxState, reason: str, enforced=None, image=None) -> SandboxStatus:
        settings = self._settings()
        self.reason = reason
        self.status = SandboxStatus(
            status=state,
            podman_version=self.info.version_text if self.info else None,
            image_digest=image,
            limits_enforced=enforced or LimitsEnforced(),
            pinned_key_fingerprint=settings.pilot_key_fingerprint,
            has_browser=bool(getattr(self, "browser_image", None)),
        )
        return self.status

    async def check(self, *, break_firewall: bool = False) -> SandboxStatus:
        """Run a probe container. Anything short of a sound lock means no scripts run."""
        settings = self._settings()
        if not settings.policy.execution:
            return self._set(SandboxState.disabled_by_owner, "execution is off in your policy")
        probe = await podman.inspect_environment(settings.podman_path)
        if (
            probe.uses_machine
            and probe.path
            and not probe.too_old
            and probe.info is None
            and probe.machines
        ):
            started, detail = await podman.ensure_machine(
                probe.path, init_if_missing=False, start_stopped=True
            )
            if not started:
                return self._set(SandboxState.unavailable, detail)
            probe = await podman.inspect_environment(probe.path)
        self.info = probe.info
        if self.info is None or probe.too_old:
            return self._set(SandboxState.unavailable, probe.status_summary())
        if not settings.runtime_image:
            return self._set(SandboxState.unavailable, "run `vahan sandbox install` first")
        found = await podman.image_id(self.info.path, settings.runtime_image)
        if found is None:
            return self._set(SandboxState.unavailable, "the runtime image is not installed")
        self.browser_image = (
            await podman.image_id(self.info.path, settings.browser_image)
            if settings.browser_image
            else None
        )
        report = await self._run_container(
            PROBE_LIMITS, probe=True, break_firewall=break_firewall, image=settings.runtime_image
        )
        if report.unsafe:
            return self._set(SandboxState.unsafe, report.unsafe, image=found)
        if report.error or report.exit_code not in (0, None):
            why = report.error or f"the probe exited with {report.exit_code}"
            return self._set(SandboxState.unavailable, f"the probe failed: {why}", image=found)
        enforced = limits_enforced(report.probe_limits, PROBE_LIMITS)
        missing = [name for name, ok in enforced.model_dump().items() if not ok]
        if missing:
            return self._set(
                SandboxState.unavailable,
                "this machine does not enforce: "
                + ", ".join(missing)
                + (" (Podman needs cgroups v2 to limit memory and processes)"),
                enforced,
                found,
            )
        return self._set(SandboxState.ok, "the lock and the limits were tested", enforced, found)

    # --- one container -----------------------------------------------------------

    async def run(
        self,
        *,
        bundle: bytes,
        entrypoint: str,
        limits: BundleLimits,
        endpoint: str,
        params: dict,
        hosts: set[str],
        window_s: float,
        hop: HopCheck,
        needs_browser: bool = False,
    ) -> RunReport:
        settings = self._settings()
        if needs_browser and not getattr(self, "browser_image", None):
            return RunReport(
                error="browser_unavailable", message="this device has no browser runtime image"
            )
        image = settings.browser_image if needs_browser else settings.runtime_image
        return await self._run_container(
            limits, bundle=bundle, entrypoint=entrypoint, endpoint=endpoint, params=params,
            hosts=hosts, window_s=window_s, hop=hop, image=image, needs_browser=needs_browser,
        )  # fmt: skip

    async def _run_container(
        self,
        limits: BundleLimits,
        *,
        image: str | None,
        probe: bool = False,
        break_firewall: bool = False,
        needs_browser: bool = False,
        bundle: bytes = b"",
        entrypoint: str = "",
        endpoint: str = "",
        params: dict | None = None,
        hosts: set[str] | None = None,
        window_s: float = 0,
        hop: HopCheck | None = None,
    ) -> RunReport:
        report = RunReport()
        info = self.info
        if info is None or image is None:
            report.unsafe = "the sandbox has not been checked"
            return report
        name = f"vahan-{secrets.token_hex(6)}"
        args = podman.run_args(info, name, image, limits, needs_browser=needs_browser)
        process = await asyncio.create_subprocess_exec(
            info.path, *args,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE, limit=256_000,
        )  # fmt: skip
        stderr_task = asyncio.create_task(self._read_stderr(process, report))
        files: dict[str, bytearray] = {}
        try:
            self._send(process, {
                "proxy_port": self.proxy.port, "proxy_user": "vahan",
                "proxy_password": self.proxy.password, "probe": probe,
                "proxy_host": "host.containers.internal" if info.using_machine else "",
                "decoy_port": self._decoy.sockets[0].getsockname()[1] if self._decoy else 0,
                "break_firewall": break_firewall,
            })  # fmt: skip
            await asyncio.wait_for(self._until_ready(process, report), READY_TIMEOUT_S)
            if report.unsafe or report.error:
                return report
            if not probe:
                self.proxy.open_window(hosts or set(), window_s)
                job = {
                    "bundle_size": len(bundle), "entrypoint": entrypoint, "endpoint": endpoint,
                    "params": params or {}, "limits": limits.model_dump(),
                }  # fmt: skip
                self._send(process, job, raw=bundle)
            await asyncio.wait_for(
                self._pump(process, report, files, limits, hop), limits.timeout_s
            )
        except asyncio.TimeoutError:
            report.killed_by_limit = "timeout"
        except (ConnectionError, BrokenPipeError):
            pass
        finally:
            await self._finish(process, name, report, stderr_task)
            if not probe:
                report.stats = self.proxy.close_window()
        for file_name, data in files.items():
            report.outputs[file_name] = bytes(data)
        return report

    @staticmethod
    def _send(process, message: dict, raw: bytes = b"") -> None:
        line = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        process.stdin.write(line + raw)

    @staticmethod
    async def _read_stderr(process, report: RunReport) -> None:
        with contextlib.suppress(Exception):
            data = await process.stderr.read(MAX_STDERR)
            report.stderr = data.decode(errors="replace")
            while await process.stderr.read(65536):
                pass

    @staticmethod
    async def _lines(process):
        while True:
            try:
                line = await process.stdout.readline()
            except (ValueError, asyncio.LimitOverrunError):
                yield {"t": "error", "error": "bad_message"}
                return
            if not line:
                return
            try:
                message = json.loads(line)
            except ValueError:
                continue  # an ordinary print from the boot process or a library
            if isinstance(message, dict):
                yield message

    async def _until_ready(self, process, report: RunReport) -> None:
        async for message in self._lines(process):
            kind = message.get("t")
            if kind == "ready":
                return
            if kind == "sandbox_unsafe":
                report.unsafe = str(message.get("why", "the lock failed"))[:300]
                return
            if kind == "error":
                report.error = str(message.get("error", "error"))[:100]
                return
        report.error = "container_exited"

    async def _pump(self, process, report, files, limits: BundleLimits, hop) -> None:
        total = 0
        closer = None
        loop = asyncio.get_running_loop()
        async for message in self._lines(process):
            kind = message.get("t")
            if kind == "probe":
                report.probe_limits = message.get("limits", {})
            elif kind == "nav_start":
                report.navigations += 1
            elif kind == "extra_navigation":
                report.extra_navigation = True
                report.navigations += 1
            elif kind == "nav":
                report.nav = message
                closer = loop.call_later(SETTLE_S, self.proxy.close_window)
            elif kind == "hop":
                reason = await hop(str(message.get("url", ""))) if hop else "no_hop_check"
                self._send(process, {"t": "hop_ok"} if reason is None else
                           {"t": "hop_no", "reason": reason})  # fmt: skip
                await process.stdin.drain()
            elif kind == "endpoints":
                urls = message.get("urls", [])
                report.endpoints = [u for u in urls if isinstance(u, str)][:5000]
            elif kind == "output":
                try:
                    chunk = base64.b64decode(message.get("b64", ""), validate=True)
                except ValueError:
                    continue
                total += len(chunk)
                if total > limits.output_bytes:
                    report.error, report.killed_by_limit = "output_too_large", "output"
                    break
                files.setdefault(str(message.get("name", ""))[:80], bytearray()).extend(chunk)
            elif kind == "sandbox_unsafe":
                report.unsafe = str(message.get("why", ""))[:300]
                break
            elif kind == "error":
                report.error = str(message.get("error", "script_error"))[:100]
                report.message = str(message.get("message", ""))[:300]
            elif kind == "log":
                text = str(message.get("message", ""))[:500]
                if text:
                    log.info("script: %s", text)
                    if len(report.logs) < 50:
                        report.logs.append(text)
            elif kind == "done":
                break
        if closer:
            closer.cancel()

    async def _finish(self, process, name: str, report: RunReport, stderr_task) -> None:
        if process.returncode is None:
            with contextlib.suppress(Exception):
                process.stdin.close()
            try:
                # A container that broke a limit is not given time to finish.
                await asyncio.wait_for(process.wait(), 0.01 if report.killed_by_limit else 3)
            except asyncio.TimeoutError:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
                await podman.force_remove(self.info.path, name)
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(process.wait(), 5)
        report.exit_code = process.returncode
        if report.killed_by_limit is None and process.returncode in (137, -9):
            report.killed_by_limit = "memory_or_killed"
        with contextlib.suppress(asyncio.TimeoutError, asyncio.CancelledError):
            await asyncio.wait_for(stderr_task, 2)
        await podman.force_remove(self.info.path, name)

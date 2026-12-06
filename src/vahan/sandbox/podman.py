"""Talking to Podman: CLI/Desktop discovery, machine lifecycle, and container flags."""

import asyncio
import json
import os
import re
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from vahak_protocol.sandbox import BundleLimits

MIN_VERSION = (4, 4)
IMAGE_DIR = Path(__file__).parent
USER = 10001
MACHINE_PLATFORMS = ("win32", "darwin")


def uses_machine(platform: str | None = None) -> bool:
    """True on OSes where Podman CLI drives containers inside a Linux VM."""
    return (platform or sys.platform) in MACHINE_PLATFORMS


def _is_executable(candidate: str | Path, platform: str) -> bool:
    path = Path(candidate)
    if not path.is_file():
        return False
    return platform == "win32" or os.access(path, os.X_OK)


def _cli_candidates(platform: str) -> list[Path]:
    if platform == "win32":
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            Path(program_files) / "RedHat" / "Podman" / "podman.exe",
            Path(program_files_x86) / "RedHat" / "Podman" / "podman.exe",
        ]
        if local_app_data:
            candidates += [
                Path(local_app_data) / "Programs" / "Podman" / "podman.exe",
                Path(local_app_data) / "Microsoft" / "WindowsApps" / "podman.exe",
            ]
        return candidates
    if platform == "darwin":
        return [
            Path("/opt/homebrew/bin/podman"),
            Path("/usr/local/bin/podman"),
            Path("/opt/podman/bin/podman"),
        ]
    return [Path("/usr/bin/podman"), Path("/usr/local/bin/podman")]


def find_binary(configured: str | None = None, platform: str | None = None) -> str | None:
    """Locate the Podman CLI binary from config, PATH, or standard OS install folders."""
    target_platform = platform or sys.platform
    if configured and _is_executable(configured, target_platform):
        return str(Path(configured))
    on_path = shutil.which("podman")
    if on_path:
        return on_path
    for candidate in _cli_candidates(target_platform):
        if _is_executable(candidate, target_platform):
            return str(candidate)
    return None


def detect_desktop(platform: str | None = None) -> str | None:
    """Return the Podman Desktop (GUI) install path if present, else None."""
    target_platform = platform or sys.platform
    if target_platform == "win32":
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates = [Path(program_files) / "Podman Desktop" / "podman-desktop.exe"]
        if local_app_data:
            candidates.insert(
                0, Path(local_app_data) / "Programs" / "Podman Desktop" / "podman-desktop.exe"
            )
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        return shutil.which("podman-desktop")
    if target_platform == "darwin":
        for app in (
            Path("/Applications/Podman Desktop.app"),
            Path.home() / "Applications" / "Podman Desktop.app",
        ):
            if app.is_dir():
                return str(app)
        return shutil.which("podman-desktop")
    on_path = shutil.which("podman-desktop")
    if on_path:
        return on_path
    for candidate in (
        Path("/usr/bin/podman-desktop"),
        Path("/var/lib/flatpak/app/io.podman_desktop.PodmanDesktop"),
        Path.home() / ".local" / "share" / "flatpak" / "app" / "io.podman_desktop.PodmanDesktop",
        Path.home()
        / ".local"
        / "share"
        / "applications"
        / "io.podman_desktop.PodmanDesktop.desktop",
    ):
        if candidate.exists():
            return str(candidate)
    return None


def parse_version(text: str) -> tuple[int, int, int] | None:
    match = re.search(r"(\d+)\.(\d+)\.?(\d*)", text or "")
    if not match:
        return None
    return (int(match[1]), int(match[2]), int(match[3] or 0))


@dataclass(frozen=True)
class PodmanMachine:
    name: str
    running: bool
    starting: bool = False
    default: bool = False
    vm_type: str = ""
    user_mode_networking: bool = False
    last_up: str = ""


@dataclass(frozen=True)
class PodmanInfo:
    path: str
    version: tuple[int, int, int]
    rootless: bool
    cgroup_version: str
    runtime: str
    using_machine: bool = False
    desktop_path: str | None = None
    machine_name: str | None = None
    machine_vm_type: str | None = None

    @property
    def version_text(self) -> str:
        return ".".join(str(n) for n in self.version)

    @property
    def too_old(self) -> bool:
        return self.version[:2] < MIN_VERSION


@dataclass(frozen=True)
class PodmanProbe:
    path: str | None
    cli_version: tuple[int, int, int] | None
    desktop_path: str | None
    uses_machine: bool
    machines: tuple[PodmanMachine, ...] = ()
    info: PodmanInfo | None = None
    info_error: str | None = None

    @property
    def version_text(self) -> str | None:
        if self.info is not None:
            return self.info.version_text
        if self.cli_version is not None:
            return ".".join(str(n) for n in self.cli_version)
        return None

    @property
    def too_old(self) -> bool:
        version = self.info.version if self.info else self.cli_version
        return version is not None and version[:2] < MIN_VERSION

    @property
    def active_machine(self) -> PodmanMachine | None:
        for predicate in (
            lambda m: m.running and m.default,
            lambda m: m.running,
            lambda m: m.default,
            lambda _m: True,
        ):
            for machine in self.machines:
                if predicate(machine):
                    return machine
        return None

    def status_summary(self) -> str:
        if self.path is None:
            if self.desktop_path:
                return (
                    f"Podman Desktop was found ({self.desktop_path}), but the Podman CLI "
                    "was not found. Finish Podman setup in Podman Desktop or install the "
                    "Podman CLI (4.4+)."
                )
            return "Podman CLI is not installed. Install Podman 4.4+ (CLI only is enough)."
        if self.too_old:
            return f"Podman {self.version_text} is too old. Install 4.4 or newer."
        if self.info is not None:
            return f"Podman {self.info.version_text} is ready"
        if self.uses_machine:
            if not self.machines:
                via = " (Podman Desktop detected)" if self.desktop_path else ""
                return (
                    f"Podman CLI {self.version_text or ''} is installed{via}, "
                    "but no Podman machine exists. Run `vahan sandbox install` or "
                    "`podman machine init && podman machine start`."
                )
            machine = self.active_machine
            if machine and not machine.running:
                state = "starting" if machine.starting else "stopped"
                return (
                    f"Podman machine '{machine.name}' is {state}. "
                    f"Run `podman machine start {machine.name}` or `vahan sandbox check`."
                )
        detail = f": {self.info_error}" if self.info_error else ""
        return f"Podman CLI at {self.path} is not responding{detail}"


async def run_podman(binary: str, *args: str, timeout: float = 60, stdin: bytes | None = None):
    """(exit code, stdout, stderr). Never raises for a failing command."""
    process: asyncio.subprocess.Process | None = None
    try:
        process = await asyncio.create_subprocess_exec(
            binary,
            *args,
            stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(process.communicate(stdin), timeout)
        return process.returncode, out.decode(errors="replace"), err.decode(errors="replace")
    except asyncio.TimeoutError as problem:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
        return 127, "", str(problem) or f"timed out after {timeout}s"
    except OSError as problem:
        return 127, "", str(problem)


def parse_machines(raw_json: str) -> tuple[PodmanMachine, ...]:
    try:
        items = json.loads(raw_json or "[]")
    except ValueError:
        return ()
    if not isinstance(items, list):
        return ()
    machines: list[PodmanMachine] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_name = str(item.get("Name") or "")
        name = raw_name.rstrip("*")
        if not name:
            continue
        machines.append(
            PodmanMachine(
                name=name,
                running=bool(item.get("Running", False)),
                starting=bool(item.get("Starting", False)),
                default=bool(item.get("Default", False)) or raw_name.endswith("*"),
                vm_type=str(item.get("VMType") or ""),
                user_mode_networking=bool(item.get("UserModeNetworking", False)),
                last_up=str(item.get("LastUp") or ""),
            )
        )
    return tuple(machines)


async def list_machines(binary: str, *, timeout: float = 30) -> tuple[PodmanMachine, ...]:
    code, out, _ = await run_podman(binary, "machine", "list", "--format", "json", timeout=timeout)
    if code != 0:
        return ()
    return parse_machines(out)


async def ensure_machine(
    binary: str,
    *,
    init_if_missing: bool = False,
    start_stopped: bool = True,
    notify: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    """Ensure a Podman machine is running on Windows/macOS, respecting existing VMs."""
    machines = await list_machines(binary)
    running = next((m for m in machines if m.running and m.default), None) or next(
        (m for m in machines if m.running), None
    )
    if running is not None:
        return True, f"using running Podman machine '{running.name}'"

    starting = next((m for m in machines if m.starting), None)
    if starting is not None:
        if notify:
            notify(f"Waiting for Podman machine '{starting.name}' to finish starting...")
        for _ in range(15):
            await asyncio.sleep(2)
            refreshed = await list_machines(binary)
            if any(m.name == starting.name and m.running for m in refreshed):
                return True, f"Podman machine '{starting.name}' is running"
        return False, f"Podman machine '{starting.name}' is still starting"

    if not machines:
        if not init_if_missing:
            return False, "no Podman machine exists"
        if notify:
            notify("Initializing Podman machine (this may download a VM image once)...")
        code, out, err = await run_podman(binary, "machine", "init", timeout=600)
        if code != 0:
            detail = (err or out).strip()[-400:]
            return False, f"could not initialize Podman machine: {detail}"
        machines = await list_machines(binary)

    target = next((m for m in machines if m.default), None) or (machines[0] if machines else None)
    if target is None:
        return False, "no Podman machine was found after initialization"
    if not start_stopped:
        return False, f"Podman machine '{target.name}' is stopped"
    if notify:
        notify(f"Starting Podman machine '{target.name}'...")
    code, out, err = await run_podman(binary, "machine", "start", target.name, timeout=180)
    if code != 0:
        detail = (err or out).strip()[-400:]
        return False, f"could not start Podman machine '{target.name}': {detail}"
    return True, f"started Podman machine '{target.name}'"


async def inspect_environment(
    configured: str | None = None, *, platform: str | None = None, timeout: float = 30
) -> PodmanProbe:
    """Inspect Podman CLI, Podman Desktop (GUI), machine state, and engine readiness."""
    target_platform = platform or sys.platform
    vm_needed = uses_machine(target_platform)
    desktop_path = detect_desktop(target_platform)
    binary = find_binary(configured, target_platform)
    if not binary:
        return PodmanProbe(
            path=None,
            cli_version=None,
            desktop_path=desktop_path,
            uses_machine=vm_needed,
        )

    cmd_timeout = min(timeout, 15.0)
    v_code, v_out, v_err = await run_podman(binary, "--version", timeout=cmd_timeout)
    cli_version = parse_version(v_out or v_err) if v_code == 0 else None
    machines = await list_machines(binary, timeout=timeout) if vm_needed else ()

    code, out, err = await run_podman(binary, "info", "--format", "json", timeout=timeout)
    if code != 0:
        return PodmanProbe(
            path=binary,
            cli_version=cli_version,
            desktop_path=desktop_path,
            uses_machine=vm_needed,
            machines=machines,
            info=None,
            info_error=(err or out).strip()[:300] or None,
        )

    try:
        data = json.loads(out)
        version = parse_version(str(data["version"]["Version"])) or cli_version
        if version is None:
            raise ValueError("missing Podman version")
        host = data.get("host", {})
        security = host.get("security") or {}
        active = next((m for m in machines if m.running and m.default), None) or next(
            (m for m in machines if m.running), None
        )
        info = PodmanInfo(
            path=binary,
            version=version,
            rootless=bool(security.get("rootless", False)),
            cgroup_version=str(host.get("cgroupVersion", "")),
            runtime=str(host.get("ociRuntime", {}).get("name", "")),
            using_machine=vm_needed,
            desktop_path=desktop_path,
            machine_name=active.name if active else None,
            machine_vm_type=active.vm_type if active else None,
        )
        return PodmanProbe(
            path=binary,
            cli_version=version,
            desktop_path=desktop_path,
            uses_machine=vm_needed,
            machines=machines,
            info=info,
        )
    except (ValueError, KeyError, TypeError) as problem:
        return PodmanProbe(
            path=binary,
            cli_version=cli_version,
            desktop_path=desktop_path,
            uses_machine=vm_needed,
            machines=machines,
            info=None,
            info_error=str(problem),
        )


async def detect(binary: str | None = None) -> PodmanInfo | None:
    """Return PodmanInfo when Podman is ready to run containers, else None."""
    return (await inspect_environment(binary)).info


def network_args(info: PodmanInfo) -> list[str]:
    """How the container reaches the host: the proxy sits on the host's side of its gateway."""
    chosen = os.environ.get("VAHAN_PODMAN_NETWORK")
    if chosen:
        return [f"--network={chosen}"]
    if info.using_machine:
        # Inside a Podman Machine VM, Linux loopback flags point at the VM rather than the host;
        # default container networking reaches the Windows/macOS host via host.containers.internal.
        return []
    if not info.rootless:
        return []  # the default bridge, whose gateway is the host
    if info.version >= (5, 0):
        return ["--network=pasta:--map-gw"]
    return ["--network=slirp4netns:allow_host_loopback=true"]


def run_args(
    info: PodmanInfo,
    name: str,
    image: str,
    limits: BundleLimits,
    *,
    needs_browser: bool = False,
    extra: list[str] | None = None,
) -> list[str]:
    """The locked container: read-only, no host files, no privileges beyond locking itself in."""
    tmp = "rw,nosuid,nodev,noexec,mode=1777"
    memory = f"{limits.memory_mb}m"
    out_mb = max(1, limits.output_bytes // 1_000_000 + 1)
    tmp_mb = 64 if needs_browser else 16
    shm_flags = ["--shm-size=64m"] if needs_browser else []
    host_flags = [] if info.using_machine else ["--no-hosts"]
    return [
        "run", "--rm", "-i", "--name", name, "--pull=never", "--read-only",
        "--cap-drop=all", "--cap-add=NET_ADMIN", "--cap-add=SETUID", "--cap-add=SETGID",
        "--cap-add=SETPCAP", "--security-opt=no-new-privileges",
        f"--memory={memory}", f"--memory-swap={memory}", f"--cpus={limits.cpus}",
        f"--pids-limit={limits.pids}", "--ulimit=nofile=1024:1024", "--ulimit=core=0",
        f"--tmpfs=/out:{tmp},size={out_mb}m", f"--tmpfs=/work:{tmp},size=64m",
        f"--tmpfs=/tmp:{tmp},size={tmp_mb}m", *shm_flags, "--log-driver=none", *host_flags,
        "--hostname=sandbox", "--label=vahak=1", "--stop-signal=SIGKILL", "--stop-timeout=1",
        *network_args(info), *(extra or []), image,
    ]  # fmt: skip


async def image_id(binary: str, reference: str) -> str | None:
    code, out, _ = await run_podman(
        binary, "image", "inspect", "--format", "{{.Id}}", reference, timeout=30
    )
    return ("sha256:" + out.strip().removeprefix("sha256:")) if code == 0 and out.strip() else None


async def force_remove(binary: str, name: str) -> None:
    await run_podman(binary, "rm", "-f", "-t", "0", name, timeout=30)

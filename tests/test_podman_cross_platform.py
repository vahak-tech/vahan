"""Cross-platform Podman CLI, Podman Desktop GUI, Podman Machine, and Windows lock tests."""

from __future__ import annotations

import json
import socket
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import typer
from typer.testing import CliRunner

from vahak_protocol.sandbox import BundleLimits, SandboxState
from vahan import cli, config
from vahan.gate import Gate
from vahan.sandbox import podman
from vahan.sandbox.harness import boot
from vahan.sandbox.manager import SandboxManager


def test_find_binary_prefers_configured_then_path_then_os_candidates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    custom = tmp_path / "podman.exe"
    custom.write_text("stub")
    fallback = tmp_path / "Program Files" / "RedHat" / "Podman" / "podman.exe"
    fallback.parent.mkdir(parents=True)
    fallback.write_text("stub")

    monkeypatch.setattr(podman.shutil, "which", lambda _name: None)
    monkeypatch.setattr(podman, "_is_executable", lambda p, _plat: Path(p).is_file())
    monkeypatch.setattr(podman, "_cli_candidates", lambda _plat: [fallback])

    assert podman.find_binary(str(custom), platform="win32") == str(custom)
    assert podman.find_binary(str(tmp_path / "missing.exe"), platform="win32") == str(fallback)

    monkeypatch.setattr(podman.shutil, "which", lambda _name: "/usr/local/bin/podman")
    assert podman.find_binary(None, platform="darwin") == "/usr/local/bin/podman"


def test_detect_desktop_windows_macos_linux(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    local_app = tmp_path / "LocalAppData"
    win_gui = local_app / "Programs" / "Podman Desktop" / "podman-desktop.exe"
    win_gui.parent.mkdir(parents=True)
    win_gui.write_text("gui")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "ProgramFiles"))
    monkeypatch.setattr(podman.shutil, "which", lambda _name: None)

    assert podman.detect_desktop(platform="win32") == str(win_gui)

    fake_app = Path("/Applications/Podman Desktop.app")
    orig_is_dir = Path.is_dir
    monkeypatch.setattr(Path, "is_dir", lambda self: self == fake_app or orig_is_dir(self))
    assert podman.detect_desktop(platform="darwin") == str(fake_app)


def test_parse_machines_handles_default_star_and_metadata() -> None:
    raw = json.dumps(
        [
            {
                "Name": "podman-machine-default*",
                "Running": False,
                "Starting": False,
                "Default": False,
                "VMType": "wsl",
                "UserModeNetworking": True,
                "LastUp": "2 hours ago",
            },
            {
                "Name": "custom-vm",
                "Running": True,
                "Default": False,
                "VMType": "applehv",
            },
        ]
    )
    machines = podman.parse_machines(raw)
    assert len(machines) == 2
    assert machines[0].name == "podman-machine-default"
    assert machines[0].default is True
    assert machines[0].vm_type == "wsl"
    assert machines[0].user_mode_networking is True
    assert machines[1].running is True
    assert machines[1].vm_type == "applehv"


@pytest.mark.asyncio
async def test_ensure_machine_respects_existing_and_inits_when_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []
    machine_list_outputs = [json.dumps([])]

    async def fake_run(binary: str, *args: str, **_kw):
        calls.append(args)
        if args[:2] == ("machine", "list"):
            return (0, machine_list_outputs.pop(0), "")
        if args == ("machine", "init"):
            machine_list_outputs.append(
                json.dumps([{"Name": "podman-machine-default", "Running": False, "Default": True}])
            )
            return (0, "", "")
        if len(args) == 3 and args[:2] == ("machine", "start"):
            return (0, "", "")
        raise AssertionError(f"unexpected podman args: {args}")

    monkeypatch.setattr(podman, "run_podman", fake_run)

    # No init when init_if_missing=False
    ok, detail = await podman.ensure_machine("podman.exe", init_if_missing=False)
    assert ok is False
    assert "no Podman machine" in detail

    # Init + start when init_if_missing=True
    machine_list_outputs[:] = [json.dumps([])]
    calls.clear()
    notices: list[str] = []
    ok, detail = await podman.ensure_machine(
        "podman.exe", init_if_missing=True, start_stopped=True, notify=notices.append
    )
    assert ok is True
    assert ("machine", "init") in calls
    assert ("machine", "start", "podman-machine-default") in calls
    assert len(notices) == 2

    # Already-stopped VM (e.g. created by Podman Desktop): starts without init
    calls.clear()
    machine_list_outputs[:] = [
        json.dumps([{"Name": "desktop-vm", "Running": False, "Default": True}])
    ]
    ok, detail = await podman.ensure_machine("podman.exe", init_if_missing=True)
    assert ok is True
    assert ("machine", "init") not in calls
    assert ("machine", "start", "desktop-vm") in calls


@pytest.mark.asyncio
async def test_inspect_environment_reports_desktop_and_machine_states(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Podman Desktop GUI installed without CLI binary
    monkeypatch.setattr(podman, "find_binary", lambda *_a, **_kw: None)
    monkeypatch.setattr(podman, "detect_desktop", lambda *_a, **_kw: r"C:\Podman Desktop.exe")
    probe = await podman.inspect_environment(platform="win32")
    assert probe.info is None
    assert "Podman Desktop was found" in probe.status_summary()

    # 2. Podman CLI found, Windows machine stopped
    monkeypatch.setattr(podman, "find_binary", lambda *_a, **_kw: r"C:\podman.exe")

    async def stopped_run(_binary: str, *args: str, **_kw):
        if args == ("--version",):
            return (0, "podman version 5.2.1\n", "")
        if args[:2] == ("machine", "list"):
            return (
                0,
                json.dumps([{"Name": "podman-machine-default", "Running": False, "Default": True}]),
                "",
            )
        if args[:2] == ("info", "--format"):
            return (125, "", "Cannot connect to Podman")
        raise AssertionError(args)

    monkeypatch.setattr(podman, "run_podman", stopped_run)
    probe = await podman.inspect_environment(platform="win32")
    assert probe.info is None
    assert "stopped" in probe.status_summary()
    assert "podman-machine-default" in probe.status_summary()

    # 3. Running machine on Windows returns full PodmanInfo
    async def running_run(_binary: str, *args: str, **_kw):
        if args == ("--version",):
            return (0, "podman version 5.2.1\n", "")
        if args[:2] == ("machine", "list"):
            return (
                0,
                json.dumps(
                    [
                        {
                            "Name": "podman-machine-default",
                            "Running": True,
                            "Default": True,
                            "VMType": "wsl",
                        }
                    ]
                ),
                "",
            )
        if args[:2] == ("info", "--format"):
            return (
                0,
                json.dumps(
                    {
                        "version": {"Version": "5.2.1"},
                        "host": {
                            "security": {"rootless": True},
                            "cgroupVersion": "v2",
                            "ociRuntime": {"name": "crun"},
                        },
                    }
                ),
                "",
            )
        raise AssertionError(args)

    monkeypatch.setattr(podman, "run_podman", running_run)
    probe = await podman.inspect_environment(platform="win32")
    assert probe.info is not None
    assert probe.info.using_machine is True
    assert probe.info.machine_name == "podman-machine-default"
    assert probe.info.machine_vm_type == "wsl"
    assert probe.info.desktop_path == r"C:\Podman Desktop.exe"


def test_network_args_and_run_args_for_machine_vs_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VAHAN_PODMAN_NETWORK", raising=False)
    limits = BundleLimits(memory_mb=256, cpus=1, pids=64, timeout_s=30, output_bytes=1_000_000)

    win_info = podman.PodmanInfo(
        path=r"C:\podman.exe",
        version=(5, 2, 1),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=True,
    )
    win_args = podman.run_args(win_info, "box", "img", limits)
    assert "--no-hosts" not in win_args
    assert not any(a.startswith("--network=") for a in win_args)

    linux_pasta = podman.PodmanInfo(
        path="/usr/bin/podman",
        version=(5, 0, 2),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=False,
    )
    linux_args = podman.run_args(linux_pasta, "box", "img", limits)
    assert "--no-hosts" in linux_args
    assert "--network=pasta:--map-gw" in linux_args

    linux_slirp = podman.PodmanInfo(
        path="/usr/bin/podman",
        version=(4, 6, 0),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=False,
    )
    assert podman.network_args(linux_slirp) == ["--network=slirp4netns:allow_host_loopback=true"]


@pytest.mark.asyncio
async def test_manager_check_autostarts_stopped_machine_and_sends_proxy_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    win_info = podman.PodmanInfo(
        path=r"C:\podman.exe",
        version=(5, 2, 1),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=True,
        machine_name="podman-machine-default",
    )
    probes = [
        podman.PodmanProbe(
            path=r"C:\podman.exe",
            cli_version=(5, 2, 1),
            desktop_path=None,
            uses_machine=True,
            machines=(podman.PodmanMachine(name="podman-machine-default", running=False),),
            info=None,
        ),
        podman.PodmanProbe(
            path=r"C:\podman.exe",
            cli_version=(5, 2, 1),
            desktop_path=None,
            uses_machine=True,
            machines=(podman.PodmanMachine(name="podman-machine-default", running=True),),
            info=win_info,
        ),
    ]
    ensured: list[tuple[bool, bool]] = []

    async def fake_inspect(*_a, **_kw):
        return probes.pop(0)

    async def fake_ensure(_binary, *, init_if_missing=False, start_stopped=True, **_kw):
        ensured.append((init_if_missing, start_stopped))
        return (True, "started")

    monkeypatch.setattr(podman, "inspect_environment", fake_inspect)
    monkeypatch.setattr(podman, "ensure_machine", fake_ensure)

    async def fake_image_id(_binary, _ref):
        return "sha256:abc"

    async def fake_force_remove(*_a, **_kw):
        return None

    monkeypatch.setattr(podman, "image_id", fake_image_id)
    monkeypatch.setattr(podman, "force_remove", fake_force_remove)

    settings = config.Settings(runtime_image="sha256:abc", podman_path=r"C:\podman.exe")
    manager = SandboxManager(Gate(), lambda: settings)

    captured_payloads: list[dict] = []

    class DummyStdin:
        def write(self, data: bytes) -> None:
            first_line = data.split(b"\n", 1)[0]
            captured_payloads.append(json.loads(first_line))

        async def drain(self) -> None:
            return None

        def close(self) -> None:
            return None

    class DummyStdout:
        def __init__(self) -> None:
            self._lines = [
                json.dumps({"t": "ready"}).encode() + b"\n",
                json.dumps(
                    {
                        "t": "probe",
                        "limits": {
                            "memory": str(64 * 1024 * 1024),
                            "pids": "32",
                            "cpu": "50000 100000",
                        },
                    }
                ).encode()
                + b"\n",
                b"",
            ]

        async def readline(self) -> bytes:
            return self._lines.pop(0)

    class DummyStderr:
        async def read(self, _n: int = -1) -> bytes:
            return b""

    class DummyProcess:
        def __init__(self) -> None:
            self.stdin = DummyStdin()
            self.stdout = DummyStdout()
            self.stderr = DummyStderr()
            self.returncode = 0

        async def wait(self) -> int:
            return 0

    async def fake_exec(*_a, **_kw):
        return DummyProcess()

    monkeypatch.setattr("vahan.sandbox.manager.asyncio.create_subprocess_exec", fake_exec)
    await manager.start()
    try:
        status = await manager.check()
    finally:
        await manager.stop()

    assert ensured == [(False, True)]
    assert status.status == SandboxState.ok
    assert captured_payloads[0]["proxy_host"] == "host.containers.internal"


def test_boot_pre_lockdown_resolution_and_vm_gateway_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        boot.socket,
        "getaddrinfo",
        lambda host, port, *_a: (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.127.254", 0))]
            if host == "host.containers.internal"
            else (_ for _ in ()).throw(OSError("dns disabled"))
        ),
    )
    assert boot.resolve_proxy_host("host.containers.internal", "10.0.2.2") == "192.168.127.254"
    assert boot.resolve_proxy_host("", "10.0.2.2") == "10.0.2.2"

    monkeypatch.setattr(
        boot.subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(["nft"], 0, b"", b""),
    )

    # Succeeds when target_ip:8080 is reachable and decoy + vm_gw + outside + DNS are blocked
    monkeypatch.setattr(
        boot,
        "reaches",
        lambda addr, port, family=socket.AF_INET: (addr, port) == ("192.168.127.254", 8080),
    )
    assert (
        boot.apply_and_test("192.168.127.254", 8080, 9090, broken=False, vm_gw="10.0.2.2") is None
    )

    # Fails if VM gateway is reachable too
    monkeypatch.setattr(
        boot,
        "reaches",
        lambda addr, port, family=socket.AF_INET: (
            (addr, port) in {("192.168.127.254", 8080), ("10.0.2.2", 8080)}
        ),
    )
    err = boot.apply_and_test("192.168.127.254", 8080, 9090, broken=False, vm_gw="10.0.2.2")
    assert err is not None and "VM gateway" in err

    # Fails with helpful message when target_ip cannot be reached inside Podman machine
    monkeypatch.setattr(boot, "reaches", lambda *_a, **_kw: False)
    err = boot.apply_and_test("192.168.127.254", 8080, 9090, broken=False, vm_gw="10.0.2.2")
    assert err is not None and "Podman machine networking" in err


def test_only_one_running_prevents_concurrent_lock(tmp_path: Path) -> None:
    with cli._only_one_running(tmp_path):
        with pytest.raises(typer.Exit):
            with cli._only_one_running(tmp_path):
                pytest.fail("second concurrent lock should have failed")

    # Lock is released cleanly after exiting the context
    with cli._only_one_running(tmp_path):
        pass


def test_cli_sandbox_install_and_status_persist_and_display_podman(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    runner = CliRunner()
    monkeypatch.setenv("VAHAN_HOME", str(tmp_path))
    config.save(tmp_path, config.Settings())

    win_info = podman.PodmanInfo(
        path=r"C:\Program Files\RedHat\Podman\podman.exe",
        version=(5, 2, 1),
        rootless=True,
        cgroup_version="v2",
        runtime="crun",
        using_machine=True,
        desktop_path=r"C:\Podman Desktop.exe",
        machine_name="podman-machine-default",
        machine_vm_type="wsl",
    )
    probes = [
        podman.PodmanProbe(
            path=win_info.path,
            cli_version=(5, 2, 1),
            desktop_path=win_info.desktop_path,
            uses_machine=True,
            machines=(),
            info=None,
        ),
        podman.PodmanProbe(
            path=win_info.path,
            cli_version=(5, 2, 1),
            desktop_path=win_info.desktop_path,
            uses_machine=True,
            machines=(podman.PodmanMachine(name="podman-machine-default", running=True),),
            info=win_info,
        ),
        podman.PodmanProbe(
            path=win_info.path,
            cli_version=(5, 2, 1),
            desktop_path=win_info.desktop_path,
            uses_machine=True,
            machines=(podman.PodmanMachine(name="podman-machine-default", running=True),),
            info=win_info,
        ),
    ]

    async def fake_inspect(*_a, **_kw):
        return probes.pop(0)

    async def fake_ensure(_binary, *, init_if_missing=False, start_stopped=True, notify=None):
        assert init_if_missing is True
        assert start_stopped is True
        if notify:
            notify("Initialized VM")
        return (True, "started")

    async def fake_run(*_a, **_kw):
        return (0, "built\n", "")

    async def fake_image_id(*_a, **_kw):
        return "sha256:deadbeef"

    monkeypatch.setattr(podman, "inspect_environment", fake_inspect)
    monkeypatch.setattr(podman, "ensure_machine", fake_ensure)
    monkeypatch.setattr(podman, "run_podman", fake_run)
    monkeypatch.setattr(podman, "image_id", fake_image_id)

    res = runner.invoke(cli.app, ["sandbox", "install"])
    assert res.exit_code == 0, res.output
    saved = config.load(tmp_path)
    assert saved.podman_path == win_info.path
    assert saved.runtime_image == "sha256:deadbeef"

    status_res = runner.invoke(cli.app, ["status"])
    assert status_res.exit_code == 0, status_res.output
    assert "Podman Desktop detected" in status_res.output
    assert "podman-machine-default, wsl" in status_res.output
    with patch.object(podman, "find_binary", return_value=win_info.path):
        assert podman.find_binary(win_info.path, platform="win32") == win_info.path

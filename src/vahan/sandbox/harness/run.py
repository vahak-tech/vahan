"""Runs as the unprivileged user: reads the job and the bundle, calls handle, sends the output."""

import base64
import importlib.util
import io
import os
import sys
import zipfile

from . import wire
from .ctx import Context, Stop

WORK = os.environ.get("VAHAK_WORK", "/work")
OUT = os.environ.get("VAHAK_OUT", "/out")
FRAME = 40_000
MAX_FILES = 20
MAX_MEMBER = 20_000_000


def unpack(data: bytes, target: str, max_total: int) -> None:
    """Extracted again here, though the Vahan has already checked the same rules."""
    archive = zipfile.ZipFile(io.BytesIO(data))
    total = 0
    for info in archive.infolist():
        name = info.filename
        mode = (info.external_attr >> 16) & 0o170000
        if name.startswith("/") or ".." in name.split("/") or "\\" in name or mode in (0o120000,):
            raise Stop("bundle_unsafe", name[:100])
        total += info.file_size
        if info.file_size > MAX_MEMBER or total > max_total:
            raise Stop("bundle_too_large")
    archive.extractall(target)


def send_outputs(limit: int) -> None:
    sent = 0
    count = 0
    for name in sorted(os.listdir(OUT))[:MAX_FILES]:
        path = os.path.join(OUT, name)
        if not os.path.isfile(path) or os.path.islink(path):
            continue
        size = os.path.getsize(path)
        sent += size
        if sent > limit:
            raise Stop("output_too_large")
        count += 1
        with open(path, "rb") as handle:
            index = 0
            while True:
                chunk = handle.read(FRAME)
                if not chunk and index:
                    break
                wire.send(
                    t="output", name=name, i=index, b64=base64.b64encode(chunk).decode("ascii")
                )
                index += 1
                if not chunk:
                    break


def _status(name: str) -> str:
    with open("/proc/self/status") as handle:
        for line in handle:
            if line.startswith(name + ":"):
                return line.split(":", 1)[1].strip()
    return ""


def dropped() -> str | None:
    """Why this process still has power it must not have, or None."""
    if os.getuid() == 0:
        return "still root"
    if int(_status("CapEff") or "1", 16) or int(_status("CapBnd") or "1", 16):
        return "still holds capabilities"
    if _status("NoNewPrivs") != "1":
        return "no_new_privs is off"
    try:
        import subprocess

        changed = subprocess.run(["nft", "flush", "ruleset"], capture_output=True, timeout=5)
        if changed.returncode == 0:
            return "the firewall can be changed"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def limits_seen() -> dict:
    """What the container's own cgroup says, for the Vahan to compare with what it asked."""
    paths = {
        "memory": ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"],
        "pids": ["/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids/pids.max"],
        "cpu": ["/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"],
        "cpu_period": ["/sys/fs/cgroup/cpu/cpu.cfs_period_us"],
    }
    seen = {}
    for name, options in paths.items():
        for path in options:
            try:
                with open(path) as handle:
                    seen[name] = handle.read().strip()
                break
            except OSError:
                continue
    return seen


def main(check: bool = True, probe: bool = False) -> int:
    wire.attach()
    if check:
        why = dropped()
        if why:
            wire.send(t="sandbox_unsafe", why=why)
            return 5
    wire.send(t="ready")
    if probe:
        wire.send(t="probe", limits=limits_seen())
        return 0
    try:
        job = wire.read_line()
        bundle = wire.read_exact(int(job["bundle_size"]))
        limits = job["limits"]
        os.makedirs(WORK, exist_ok=True)
        unpack(bundle, WORK, 50_000_000)
        entry = os.path.join(WORK, job["entrypoint"])
        if not os.path.realpath(entry).startswith(os.path.realpath(WORK) + os.sep):
            raise Stop("bundle_unsafe", "entrypoint")
        sys.path.insert(0, WORK)
        spec = importlib.util.spec_from_file_location("vahak_script", entry)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ctx = Context(
            os.environ["VAHAK_PROXY"],
            job["endpoint"],
            job.get("params", {}),
            OUT,
            int(limits["output_bytes"]),
        )
        module.handle(ctx, ctx.endpoint)
        if ctx.collected():
            wire.send(t="endpoints", urls=ctx.collected())
        send_outputs(int(limits["output_bytes"]))
        wire.send(t="done")
        return 0
    except Stop as stop:
        wire.send(t="error", error=stop.kind, message=str(stop)[:300])
        return 3
    except EOFError:
        return 4
    except BaseException as problem:  # the script's own errors
        wire.send(
            t="error", error="script_error", message=f"{type(problem).__name__}: {problem}"[:300]
        )
        return 3


if __name__ == "__main__":
    sys.exit(main(check=True, probe="--probe" in sys.argv))

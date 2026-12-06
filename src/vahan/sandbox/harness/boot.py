"""The container's first process, as root with only the capabilities it needs to lock itself in.

It applies a firewall that allows one destination, tests it, drops every privilege and
starts the harness as an ordinary user. The script never has the power to change the rules.
"""

import json
import os
import socket
import struct
import subprocess
import sys

USER_ID = 10001
OUTSIDE = (("1.1.1.1", 443), ("8.8.8.8", 53), ("10.255.255.254", 80), ("169.254.169.254", 80))
OUTSIDE_V6 = ("2606:4700:4700::1111", 443)


def header() -> dict:
    """The first line on stdin, read byte by byte so nothing after it is consumed."""
    line = bytearray()
    while True:
        byte = os.read(0, 1)
        if not byte:
            raise SystemExit(4)
        if byte == b"\n":
            return json.loads(line)
        line += byte
        if len(line) > 4096:
            raise SystemExit(4)


def gateway() -> str:
    with open("/proc/net/route") as table:
        next(table)
        for row in table:
            fields = row.split()
            if fields[1] == "00000000" and int(fields[3], 16) & 2:
                return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    raise RuntimeError("no default route")


def rules(gw: str, port: int) -> str:
    return f"""
flush ruleset
table inet vahak {{
  chain input {{
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
  }}
  chain output {{
    type filter hook output priority 0; policy drop;
    oif lo accept
    ip daddr {gw} tcp dport {port} accept
    ct state established,related accept
    meta l4proto tcp reject with tcp reset
    reject
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
  }}
}}
"""


def reaches(address: str, port: int, family=socket.AF_INET) -> bool:
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(1.5)
            probe.connect((address, port))
        return True
    except OSError:
        return False


def resolve_proxy_host(name: str, default_gw: str) -> str:
    """Resolve the proxy host before nftables drops DNS, or fall back to the default gateway."""
    if not name:
        return default_gw
    infos = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise RuntimeError(f"cannot resolve proxy host {name!r}")
    return str(infos[0][4][0])


def apply_and_test(
    target_ip: str, port: int, decoy: int, *, broken: bool, vm_gw: str | None = None
) -> str | None:
    """Returns why the lock cannot be trusted, or None when it holds."""
    text = rules(target_ip, port)
    if broken:
        # A deliberately wrong rule set, to prove the Vahan refuses to run on one.
        text = (
            "flush ruleset\ntable inet vahak {\n chain output {\n"
            "  type filter hook output priority 0; policy accept;\n }\n}\n"
        )
    done = subprocess.run(["nft", "-f", "-"], input=text.encode(), capture_output=True)
    if done.returncode != 0:
        return "the firewall could not be applied: " + done.stderr.decode()[:200]
    if not reaches(target_ip, port):
        if vm_gw:
            return (
                "the proxy cannot be reached through the firewall "
                "(check host firewall or Podman machine networking)"
            )
        return "the proxy cannot be reached through the firewall"
    if decoy and reaches(target_ip, decoy):
        return "another port on the host is reachable"
    if vm_gw and vm_gw != target_ip and reaches(vm_gw, port):
        return "the Podman VM gateway is still reachable through the firewall"
    for address, other in OUTSIDE:
        if reaches(address, other):
            return f"{address}:{other} is reachable"
    if reaches(*OUTSIDE_V6, family=socket.AF_INET6):
        return "an IPv6 address is reachable"
    try:
        socket.getaddrinfo("example.com", 80)
        return "names can be resolved"
    except OSError:
        pass
    return None


def main() -> int:
    job = header()
    target_ip = ""
    try:
        gw = gateway()
        proxy_host = str(job.get("proxy_host") or "").strip()
        target_ip = resolve_proxy_host(proxy_host, gw)
        broken = bool(job.get("break_firewall"))
        problem = apply_and_test(
            target_ip,
            int(job["proxy_port"]),
            int(job.get("decoy_port", 0)),
            broken=broken,
            vm_gw=gw if proxy_host else None,
        )
    except Exception as error:  # noqa: BLE001 - anything unexpected means do not run
        problem = f"the lock check failed: {error}"
    if problem:
        sys.stdout.write(json.dumps({"t": "sandbox_unsafe", "why": problem}) + "\n")
        sys.stdout.flush()
        return 5
    environment = dict(
        os.environ,
        VAHAK_PROXY=(
            f"http://{job['proxy_user']}:{job['proxy_password']}@{target_ip}:{job['proxy_port']}"
        ),
        HOME="/tmp",
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONPATH="/opt/vahak",
    )
    command = [
        "setpriv",
        f"--reuid={USER_ID}",
        f"--regid={USER_ID}",
        "--clear-groups",
        "--bounding-set=-all",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--no-new-privs",
        sys.executable,
        "-m",
        "harness.run",
    ]
    if job.get("probe"):
        command.append("--probe")
    os.execvpe("setpriv", command, environment)
    return 6


if __name__ == "__main__":
    sys.exit(main())

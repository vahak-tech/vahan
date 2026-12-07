"""Pairing from the Vahan's side. The owner confirms the pilot's key before it is stored."""

import socket
import sys
from collections.abc import Callable
from pathlib import Path

from vahak_protocol.common import Network, PurgeMode
from vahak_protocol.pairing import (
    Owner,
    PairingCompleteRequest,
    PairingRequestRequest,
)
from vahak_protocol.sandbox import PilotKey, key_fingerprint
from vahak_protocol.version import PROTOCOL_VERSION
from vahan import __version__, config
from vahan.client import Client


def default_name() -> str:
    return socket.gethostname()[:100] or "vahan"


def local_ip() -> str | None:
    """Best-effort outbound LAN IP without transmitting any packet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.1)
            sock.connect(("192.0.2.1", 80))
            ip = sock.getsockname()[0]
            return ip if ip and not ip.startswith("127.") else None
    except OSError:
        return None


def local_network() -> Network:
    return Network(local_ip=local_ip())


def identity(name: str) -> dict:
    return {
        "protocol_version": PROTOCOL_VERSION,
        "device_name": name,
        "vahan_version": __version__,
        "platform": sys.platform,
    }


async def request_code(client: Client, name: str, owner: Owner | None = None):
    """Ask the admin to let this machine in. No code comes back here."""
    return await client.pairing_request(PairingRequestRequest(**identity(name), owner=owner))


def verify_pilot_key(offered: PilotKey | None) -> PilotKey | None:
    """The fingerprint is computed here. The server's own claim is never shown."""
    if offered is None:
        return None
    try:
        computed = key_fingerprint(offered.public_key)
    except ValueError:
        return None
    return PilotKey(public_key=offered.public_key, fingerprint=computed)


async def complete(
    client: Client,
    directory: Path,
    server_url: str,
    code: str,
    name: str,
    confirm_key: Callable[[str], bool],
) -> config.Settings:
    current = config.load(directory)
    done = await client.pairing_complete(
        PairingCompleteRequest(
            **identity(name),
            code=code.strip(),
            network=local_network(),
            purge_mode=PurgeMode(current.policy.purge_mode),
        )
    )
    # Saved first: the code is spent, so the token must not be lost to a closed prompt.
    settings = config.update(
        directory,
        server_url=server_url,
        token=done.token,
        device_id=str(done.device_id),
        org_id=str(done.server.org_id),
        device_name=name,
        heartbeat_interval_s=done.server.heartbeat_interval_s,
        pilot_public_key=None,
        pilot_key_fingerprint=None,
        paused=False,
    )
    key = verify_pilot_key(done.pilot_key)
    if key and confirm_key(key.fingerprint):
        settings = config.update(
            directory, pilot_public_key=key.public_key, pilot_key_fingerprint=key.fingerprint
        )
    return settings

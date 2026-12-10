"""Every few seconds: a sign of life, this machine's load and the state of its sandbox."""

import shutil
from datetime import datetime, timezone
from pathlib import Path

import psutil

from vahak_protocol.common import PurgeMode
from vahak_protocol.jobs import HeartbeatRequest
from vahak_protocol.sandbox import SandboxState, SandboxStatus
from vahan import pairing
from vahan.config import Settings


def build(
    settings: Settings,
    directory: Path,
    active_attempt_id=None,
    sandbox: SandboxStatus | None = None,
    *,
    paused: bool | None = None,
) -> HeartbeatRequest:
    return HeartbeatRequest(
        at=datetime.now(timezone.utc),
        cpu_percent=psutil.cpu_percent(interval=None),
        ram_percent=psutil.virtual_memory().percent,
        active_attempt_id=active_attempt_id,
        paused=paused,
        disk_free_bytes=shutil.disk_usage(directory).free,
        network=pairing.local_network(),
        purge_mode=PurgeMode(settings.policy.purge_mode),
        tags=list(settings.policy.tags) if settings.policy.tags else None,
        sandbox=sandbox
        or SandboxStatus(
            status=SandboxState.unavailable, pinned_key_fingerprint=settings.pilot_key_fingerprint
        ),
    )

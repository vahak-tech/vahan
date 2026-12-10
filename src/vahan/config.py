"""The owner's config file: where the server is, the device token and the local policy.

It lives in the operating system's config directory, readable only by the owner.
The server never writes to the policy in it.
"""

import json
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Policy:
    """What the owner allows on this machine."""

    execution: bool = True
    # Empty means any public site. A name also covers its subdomains.
    allowed_domains: tuple[str, ...] = ()
    refuse_private_network: bool = True
    # Ceilings for sandboxed scripts. A bundle asking for more gets these.
    max_memory_mb: int = 2048
    max_cpus: float = 2.0
    max_pids: int = 256
    max_run_s: int = 120
    max_output_bytes: int = 50_000_000
    purge_mode: str = "off"
    purge_after_hours: int = 24
    # Operator-declared node tags reported on heartbeats (e.g. ("us-east", "residential")).
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Settings:
    server_url: str | None = None
    token: str | None = None
    device_id: str | None = None
    org_id: str | None = None
    device_name: str | None = None
    heartbeat_interval_s: int = 15
    pilot_public_key: str | None = None
    pilot_key_fingerprint: str | None = None
    # The resolved Podman CLI binary path, and the runtime image `vahan sandbox install` built.
    podman_path: str | None = None
    runtime_image: str | None = None
    browser_image: str | None = None
    # Set by the pilot's pause command, and kept across restarts.
    paused: bool = False
    policy: Policy = field(default_factory=Policy)

    @property
    def paired(self) -> bool:
        return bool(self.server_url and self.token)


def home() -> Path:
    if os.environ.get("VAHAN_HOME"):
        return Path(os.environ["VAHAN_HOME"]).expanduser().resolve()
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "vahan"
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / "vahan"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "vahan"


def _path(directory: Path) -> Path:
    return directory / "config.json"


def _check_policy(data: object) -> Policy:
    """Strict on purpose: a typo must never quietly loosen the owner's rules."""
    if not isinstance(data, dict):
        raise ConfigError("policy must be an object")
    known = {f.name: f for f in fields(Policy)}
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"unknown policy setting: {', '.join(sorted(unknown))}")
    values = dict(data)
    for name in ("execution", "refuse_private_network"):
        if name in values and not isinstance(values[name], bool):
            raise ConfigError(f"policy.{name} must be true or false")
    domains = values.get("allowed_domains", [])
    if not isinstance(domains, list | tuple) or not all(isinstance(d, str) for d in domains):
        raise ConfigError("policy.allowed_domains must be a list of host names")
    values["allowed_domains"] = tuple(d.strip().rstrip(".").lower() for d in domains)
    for name in (
        "max_memory_mb",
        "max_cpus",
        "max_pids",
        "max_run_s",
        "max_output_bytes",
        "purge_after_hours",
    ):
        value = values.get(name)
        if name in values and (
            isinstance(value, bool) or not isinstance(value, int | float) or value <= 0
        ):
            raise ConfigError(f"policy.{name} must be a positive number")
    if "purge_mode" in values and values["purge_mode"] not in ("off", "reactive", "periodic"):
        raise ConfigError("policy.purge_mode must be off, reactive, or periodic")
    if "purge_after_hours" in values:
        values["purge_after_hours"] = int(values["purge_after_hours"])
    raw_tags = values.get("tags", [])
    if not isinstance(raw_tags, list | tuple) or not all(isinstance(t, str) for t in raw_tags):
        raise ConfigError("policy.tags must be a list of tag names")
    normalized_tags: list[str] = []
    seen_tags: set[str] = set()
    for raw in raw_tags:
        tag = raw.strip().lower()
        if not tag or not _TAG_RE.match(tag):
            raise ConfigError(f"policy.tags invalid tag name: {raw!r}")
        if tag not in seen_tags:
            seen_tags.add(tag)
            normalized_tags.append(tag)
    if len(normalized_tags) > 20:
        raise ConfigError("policy.tags supports at most 20 tags")
    values["tags"] = tuple(normalized_tags)
    return Policy(**values)


def load(directory: Path) -> Settings:
    path = _path(directory)
    if not path.exists():
        return Settings()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        policy = _check_policy(data.pop("policy", {}))
        known = {f.name for f in fields(Settings)}
        return Settings(**{k: v for k, v in data.items() if k in known}, policy=policy)
    except (OSError, ValueError, TypeError, AttributeError) as problem:
        raise ConfigError(f"{path} cannot be read: {problem}") from None


def save(directory: Path, settings: Settings) -> None:
    """Written to a new file readable only by the owner, then moved into place."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".config-")  # mode 0600
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as output:
            json.dump(asdict(settings), output, indent=2)
        os.replace(temporary, _path(directory))
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def update(directory: Path, **changes) -> Settings:
    """Re-read first, so a change never overwrites what the owner has just edited."""
    settings = replace(load(directory), **changes)
    save(directory, settings)
    return settings


def set_policy(directory: Path, **changes) -> Policy:
    current = asdict(load(directory).policy)
    policy = _check_policy({**current, **changes})
    update(directory, policy=policy)
    return policy

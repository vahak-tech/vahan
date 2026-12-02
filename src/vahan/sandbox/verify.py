"""Before any container starts: is this bundle the pilot's, for this organisation, unaltered?"""

import base64
import hashlib
import io
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError

from vahak_protocol.sandbox import (
    BundleLimits,
    BundleManifest,
    BundleRef,
    BundleSignature,
    key_fingerprint,
    signing_payload,
)
from vahan.config import Policy, Settings

MAX_MEMBERS = 1000
MAX_UNPACKED = 50_000_000
MAX_MEMBER = 20_000_000
MAX_BUNDLE = 20_000_000


class Rejected(Exception):
    """The bundle will not run. The message is for the owner's log and the pilot."""


@dataclass(frozen=True)
class Verified:
    manifest: BundleManifest
    limits: BundleLimits  # what will be applied: the bundle's, lowered to the owner's ceilings


def effective_limits(asked: BundleLimits, policy: Policy) -> BundleLimits:
    return BundleLimits(
        memory_mb=min(asked.memory_mb, policy.max_memory_mb),
        cpus=min(asked.cpus, policy.max_cpus),
        pids=min(asked.pids, policy.max_pids),
        timeout_s=min(asked.timeout_s, policy.max_run_s),
        output_bytes=min(asked.output_bytes, policy.max_output_bytes),
    )


def check_archive(data: bytes, entrypoint: str) -> None:
    if len(data) > MAX_BUNDLE:
        raise Rejected("the bundle is too large")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError):
        raise Rejected("the bundle is not a zip archive") from None
    if len(infos) > MAX_MEMBERS:
        raise Rejected("the bundle has too many files")
    total = 0
    names = set()
    for info in infos:
        name = info.filename
        mode = (info.external_attr >> 16) & 0o170000
        if name.startswith("/") or ".." in name.split("/") or "\\" in name or "\x00" in name:
            raise Rejected(f"an unsafe file name: {name[:60]!r}")
        if mode == 0o120000:
            raise Rejected("the bundle contains a symbolic link")
        if info.flag_bits & 0x1:
            raise Rejected("the bundle is encrypted")
        total += info.file_size
        if info.file_size > MAX_MEMBER or total > MAX_UNPACKED:
            raise Rejected("the bundle unpacks to too much")
        names.add(name)
    if entrypoint not in names:
        raise Rejected("the entrypoint is not in the bundle")


def verify(
    data: bytes,
    ref: BundleRef,
    signature_text: str,
    settings: Settings,
    now: datetime | None = None,
) -> Verified:
    """Raises Rejected unless every check passes."""
    now = now or datetime.now(timezone.utc)
    if not settings.pilot_public_key:
        raise Rejected("no pilot key is pinned on this device")
    digest = hashlib.sha256(data).hexdigest()
    if digest != ref.sha256:
        raise Rejected("the bundle does not match its hash")
    try:
        envelope = BundleSignature.model_validate_json(signature_text)
    except (ValidationError, ValueError):
        raise Rejected("the signature cannot be read") from None
    claims = envelope.claims
    try:
        key_bytes = base64.b64decode(settings.pilot_public_key, validate=True)
        if key_fingerprint(settings.pilot_public_key) != settings.pilot_key_fingerprint:
            raise Rejected("the pinned key does not match its fingerprint")
        if envelope.key_fingerprint != settings.pilot_key_fingerprint:
            raise Rejected("the bundle is signed with a key you have not pinned")
        Ed25519PublicKey.from_public_bytes(key_bytes).verify(
            base64.b64decode(envelope.signature, validate=True), signing_payload(claims)
        )
    except (InvalidSignature, ValueError):
        raise Rejected("the signature is not valid") from None
    if claims.sha256 != digest:
        raise Rejected("the signature is for different content")
    if settings.org_id and str(claims.org_id) != settings.org_id:
        raise Rejected("the bundle was signed for another organisation")
    if claims.expires_at <= now:
        raise Rejected("the signature has expired")
    if claims.version != ref.version or claims.manifest.entrypoint != ref.entrypoint:
        raise Rejected("the grant does not match what was signed")
    check_archive(data, claims.manifest.entrypoint)
    return Verified(claims.manifest, effective_limits(claims.manifest.limits, settings.policy))

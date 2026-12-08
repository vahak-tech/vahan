"""Builds and signs bundles, and finds a usable runtime image, for the sandbox tests."""

import base64
import io
import os
import subprocess
import zipfile
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vahak_protocol.sandbox import (
    BundleLimits,
    BundleManifest,
    BundleSignature,
    BundleSignatureClaims,
    SandboxState,
    SandboxStatus,
    key_fingerprint,
    signing_payload,
)
from vahan import __version__, config
from vahan.sandbox import podman
from vahan.sandbox.manager import RunReport
from vahan.sandbox.proxy import Stats

DEFAULT_TEST_IMAGE = "localhost/vahak-runtime:test"
INSTALLED_IMAGE = f"localhost/vahak-runtime:{__version__}"


def resolve_test_image() -> str:
    explicit = os.environ.get("VAHAN_TEST_IMAGE")
    if explicit:
        return explicit
    binary = podman.find_binary()
    if binary:
        for candidate in (DEFAULT_TEST_IMAGE, INSTALLED_IMAGE):
            try:
                done = subprocess.run(
                    [binary, "image", "inspect", candidate],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                break
            if done.returncode == 0:
                return candidate
    return DEFAULT_TEST_IMAGE


TEST_IMAGE = resolve_test_image()
ORG = uuid4()


class Pilot:
    def __init__(self) -> None:
        self.private = Ed25519PrivateKey.generate()
        raw = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.public = base64.b64encode(raw).decode()
        self.fingerprint = key_fingerprint(self.public)

    def sign(self, data: bytes, manifest: BundleManifest, *, org=ORG, version=1, expires=None):
        import hashlib

        claims = BundleSignatureClaims(
            sha256=hashlib.sha256(data).hexdigest(),
            manifest=manifest,
            version=version,
            org_id=org,
            expires_at=expires or datetime.now(timezone.utc) + timedelta(days=30),
        )
        signature = base64.b64encode(self.private.sign(signing_payload(claims))).decode()
        return BundleSignature(
            claims=claims, signature=signature, key_fingerprint=self.fingerprint
        ).model_dump_json()


def manifest(**changes) -> BundleManifest:
    base = dict(
        entrypoint="script.py",
        python_version="3.12",
        limits=BundleLimits(memory_mb=256, cpus=1, pids=64, timeout_s=60, output_bytes=1_000_000),
    )
    return BundleManifest(**{**base, **changes})


def bundle(files: dict[str, str | bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def settings(pilot: Pilot, **changes) -> config.Settings:
    base = dict(
        org_id=str(ORG),
        pilot_public_key=pilot.public,
        pilot_key_fingerprint=pilot.fingerprint,
        podman_path=podman.find_binary(),
        runtime_image=TEST_IMAGE,
        policy=config.Policy(refuse_private_network=False),
    )
    return config.Settings(**{**base, **changes})


def podman_ready() -> bool:
    binary = podman.find_binary()
    if not binary:
        return False
    try:
        done = subprocess.run(
            [binary, "image", "inspect", TEST_IMAGE],
            capture_output=True,
            check=False,
            timeout=5,
        )
    except subprocess.TimeoutExpired:
        return False
    return done.returncode == 0


needs_podman = pytest.mark.skipif(
    not podman_ready(), reason="Podman and the runtime image are needed (see CI)"
)


class FakeManager:
    """Stands in for the Podman sandbox. It fetches the endpoint the way a script would."""

    def __init__(self) -> None:
        self.status = SandboxStatus(status=SandboxState.ok)
        self.reason = "fake"
        self.calls: list[dict] = []
        self.behave = self.fetch

    async def start(self) -> None: ...
    async def stop(self) -> None: ...

    async def check(self, **_) -> SandboxStatus:
        return self.status

    async def run(self, **kwargs) -> RunReport:
        self.calls.append(kwargs)
        return await self.behave(**kwargs)

    async def fetch(self, *, endpoint, **_) -> RunReport:
        async with httpx.AsyncClient(follow_redirects=True) as client:
            reply = await client.get(endpoint)
        header = reply.headers.get("Retry-After", "")
        return RunReport(
            navigations=1,
            nav={
                "status": reply.status_code,
                "final_url": str(reply.url),
                "bytes": len(reply.content),
                "retry_after": int(header) if header.isdigit() else None,
                "challenge": False,
            },
            outputs={"result.json": reply.content},
            stats=Stats(bytes_in=len(reply.content)),
            exit_code=0,
        )


async def upload_bundle(pilot, server, script: str) -> str:
    """Sign a one-file bundle as the pilot and put it on the server, as the dashboard does."""

    data = bundle({"script.py": script})
    envelope = server.pilot.sign(data, manifest(), org=server.org_id)
    made = await pilot.post(
        "/api/bundles",
        content=data,
        headers={
            "X-Vahak-Signature": base64.b64encode(envelope.encode()).decode(),
            "X-Vahak-Bundle-Name": "test script",
            "Content-Type": "application/zip",
        },
    )
    assert made.status_code == 201, made.text
    return made.json()["id"]

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sandbox_helpers import ORG, Pilot, bundle, manifest, settings

from vahak_protocol.sandbox import BundleRef
from vahan.sandbox.verify import Rejected, verify

SCRIPT = {"script.py": "def handle(ctx, endpoint):\n    pass\n"}


def ref_for(data: bytes, version=1, entrypoint="script.py") -> BundleRef:
    import hashlib

    return BundleRef(
        bundle_id=uuid4(), sha256=hashlib.sha256(data).hexdigest(), version=version,
        entrypoint=entrypoint,
    )  # fmt: skip


def test_a_signed_bundle_passes():
    pilot, data = Pilot(), bundle(SCRIPT)
    signature = pilot.sign(data, manifest())
    result = verify(data, ref_for(data), signature, settings(pilot))
    assert result.manifest.entrypoint == "script.py"


def test_an_altered_bundle_is_refused():
    pilot, data = Pilot(), bundle(SCRIPT)
    signature = pilot.sign(data, manifest())
    altered = bundle({"script.py": "import os\ndef handle(ctx, endpoint):\n    pass\n"})
    with pytest.raises(Rejected, match="hash"):
        verify(altered, ref_for(data), signature, settings(pilot))
    # A server that also rewrites the hash in the grant still cannot forge the signature.
    with pytest.raises(Rejected, match="different content"):
        verify(altered, ref_for(altered), signature, settings(pilot))


def test_a_wrong_key_is_refused():
    pilot, other, data = Pilot(), Pilot(), bundle(SCRIPT)
    signature = other.sign(data, manifest())
    with pytest.raises(Rejected, match="not pinned"):
        verify(data, ref_for(data), signature, settings(pilot))


def test_a_key_swapped_but_fingerprint_claimed_is_refused():
    pilot, other, data = Pilot(), Pilot(), bundle(SCRIPT)
    forged = other.sign(data, manifest()).replace(other.fingerprint, pilot.fingerprint)
    with pytest.raises(Rejected, match="not valid"):
        verify(data, ref_for(data), forged, settings(pilot))


def test_an_expired_signature_is_refused():
    pilot, data = Pilot(), bundle(SCRIPT)
    old = datetime.now(timezone.utc) - timedelta(seconds=1)
    with pytest.raises(Rejected, match="expired"):
        verify(data, ref_for(data), pilot.sign(data, manifest(), expires=old), settings(pilot))


def test_another_organisation_is_refused():
    pilot, data = Pilot(), bundle(SCRIPT)
    signature = pilot.sign(data, manifest(), org=uuid4())
    with pytest.raises(Rejected, match="another organisation"):
        verify(data, ref_for(data), signature, settings(pilot))
    assert ORG


def test_nothing_runs_without_a_pinned_key():
    pilot, data = Pilot(), bundle(SCRIPT)
    unpinned = settings(pilot, pilot_public_key=None, pilot_key_fingerprint=None)
    with pytest.raises(Rejected, match="no pilot key"):
        verify(data, ref_for(data), pilot.sign(data, manifest()), unpinned)


def test_a_grant_that_disagrees_with_the_signature_is_refused():
    pilot, data = Pilot(), bundle(SCRIPT)
    signature = pilot.sign(data, manifest())
    with pytest.raises(Rejected, match="does not match"):
        verify(data, ref_for(data, version=2), signature, settings(pilot))


@pytest.mark.parametrize(
    "files",
    [{"../evil.py": "x", "script.py": "x"}, {"/abs.py": "x", "script.py": "x"}, {"a.py": "x"}],
)
def test_unsafe_archives_are_refused(files):
    pilot, data = Pilot(), bundle(files)
    with pytest.raises(Rejected):
        verify(data, ref_for(data), pilot.sign(data, manifest()), settings(pilot))


def test_a_symbolic_link_is_refused():
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("script.py", "x")
        link = zipfile.ZipInfo("link")
        link.external_attr = 0o120777 << 16
        archive.writestr(link, "/etc/passwd")
    data = buffer.getvalue()
    pilot = Pilot()
    with pytest.raises(Rejected, match="symbolic"):
        verify(data, ref_for(data), pilot.sign(data, manifest()), settings(pilot))


def test_the_owners_ceilings_lower_what_a_bundle_asks_for():
    from vahan import config

    pilot, data = Pilot(), bundle(SCRIPT)
    owner = settings(
        pilot,
        policy=config.Policy(max_memory_mb=128, max_cpus=0.5, max_pids=16, max_run_s=10),
    )
    limits = verify(data, ref_for(data), pilot.sign(data, manifest()), owner).limits
    assert (limits.memory_mb, limits.cpus, limits.pids, limits.timeout_s) == (128, 0.5, 16, 10)

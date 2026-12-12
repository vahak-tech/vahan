"""The grant loop against a scripted server."""

import base64
import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
from sandbox_helpers import ORG, FakeManager, Pilot, bundle, manifest
from site_helpers import Reply

from vahak_protocol.sandbox import SandboxState, SandboxStatus
from vahan import config
from vahan.client import Client, DeviceRevoked
from vahan.grant_loop import Worker
from vahan.outbox import Store
from vahan.sandbox.manager import RunReport
from vahan.sandbox.proxy import Stats

PILOT = Pilot()
ARCHIVE = bundle({"script.py": "def handle(ctx, endpoint): pass\n"})
SIGNATURE = PILOT.sign(ARCHIVE, manifest())
SHA = __import__("hashlib").sha256(ARCHIVE).hexdigest()


class ScriptedServer:
    def __init__(self):
        self.grants: list[dict] = []
        self.results: list[tuple[str, dict]] = []
        self.requests: list[dict] = []
        self.acks: list[tuple[str, dict]] = []
        self.log: list[str] = []
        self.result_status = 200
        self.down = False
        self.revoked = False
        self.bundle_requests = 0
        self.signature = SIGNATURE
        self.paused = False
        self.want_content = False
        self.heartbeats: list[dict] = []
        self.relays: list[tuple[str, str | None, bytes]] = []
        self.content_uploads: list[tuple[str, bytes]] = []
        self.purge_acks: list[tuple[str, dict]] = []
        self.purged_notices: list[list[str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down", request=request)
        if self.revoked:
            return httpx.Response(
                403, json={"error": {"code": "device_revoked", "message": "revoked"}}
            )
        path = request.url.path
        if path.startswith("/v1/bundles/"):
            self.bundle_requests += 1
            return httpx.Response(
                200,
                content=ARCHIVE,
                headers={"X-Vahak-Signature": base64.b64encode(self.signature.encode()).decode()},
            )
        if path.startswith("/v1/relay/"):
            req_id = path.split("/")[3]
            self.relays.append((req_id, request.headers.get("X-Vahak-Page-Uid"), request.content))
            digest = __import__("hashlib").sha256(request.content).hexdigest()
            return httpx.Response(
                200,
                json={"received_bytes": len(request.content), "content_hash": f"sha256:{digest}"},
            )
        if path.startswith("/v1/pages/") and path.endswith("/content"):
            page_id = path.split("/")[3]
            self.content_uploads.append((page_id, request.content))
            return httpx.Response(
                200,
                json={"page_id": page_id, "stored_locations": ["s3"], "deleted_local": False},
            )
        if path == "/v1/pages/purged":
            body = json.loads(request.content or b"{}")
            self.purged_notices.append(body["client_uids"])
            return httpx.Response(204)
        if path.startswith("/v1/purges/") and path.endswith("/ack"):
            purge_id = path.split("/")[3]
            body = json.loads(request.content or b"{}")
            self.purge_acks.append((purge_id, body))
            return httpx.Response(204)
        body = json.loads(request.content or b"{}")
        self.log.append(path)
        if path == "/v1/attempts/next":
            self.requests.append(body)
            if not self.grants:
                return httpx.Response(204, headers={"X-Vahak-Retry-After-Ms": "250"})
            return httpx.Response(200, json=self.grants.pop(0))
        if path.endswith("/result"):
            if self.result_status != 200:
                code = "conflict" if self.result_status == 409 else "unavailable"
                return httpx.Response(
                    self.result_status, json={"error": {"code": code, "message": "no"}}
                )
            self.results.append((path.split("/")[3], body))
            page_id = str(uuid4()) if self.want_content else None
            return httpx.Response(200, json={"page_id": page_id, "want_content": self.want_content})
        if path.endswith("/ack"):
            self.acks.append((path.split("/")[3], body))
            return httpx.Response(204)
        self.heartbeats.append(body)
        return httpx.Response(
            200, json={"server_time": "2026-11-29T10:00:00Z", "paused": self.paused}
        )


def grant(url, *, resumed=False, wait_ms=0, valid_for_ms=60_000, attempt_id=None, **extra):
    return {
        "attempt": {"id": attempt_id or str(uuid4()), "number": 1},
        "job": {"id": str(uuid4())},
        "endpoint": url,
        "source": {"id": str(uuid4()), "name": "s", "base_url": url},
        "instruction": {
            "bundle_id": str(uuid4()),
            "sha256": SHA,
            "version": 1,
            "entrypoint": "script.py",
            "params": {},
        },
        "wait_ms": wait_ms,
        "valid_for_ms": valid_for_ms,
        "resumed": resumed,
        **extra,
    }


@pytest.fixture
async def rig(tmp_path):
    config.update(
        tmp_path,
        server_url="https://v.test",
        token="vhn_t",
        org_id=str(ORG),
        pilot_public_key=PILOT.public,
        pilot_key_fingerprint=PILOT.fingerprint,
    )
    config.set_policy(tmp_path, refuse_private_network=False)
    server = ScriptedServer()
    client = Client("https://v.test", "vhn_t", transport=httpx.MockTransport(server))
    store = Store(tmp_path)
    worker = Worker(tmp_path, client, store, FakeManager())
    yield worker, server, tmp_path
    store.close()
    await client.close()


async def test_one_attempt_is_fetched_saved_reported_and_logged(rig, site):
    worker, server, home = rig
    site.routes["/robots.txt"] = Reply(body=b"User-agent: *\nCrawl-delay: 3\n")
    server.grants.append(grant(site.url("/a")))
    assert await worker.step() == 0
    attempt_id, result = server.results[0]
    assert result["status"] == "succeeded" and result["http_status"] == 200
    assert result["kind"] == "navigation" and result["page"]["content_hash"].startswith("sha256:")
    assert (home / "pages" / f"{result['page']['uid']}.gz").exists()
    assert worker.store.pending() == [] and not worker.store.was_started(attempt_id)
    assert worker.store.recent_requests()[0][4] == site.url("/a")
    # The page's content never goes to the server.
    assert "<html>" not in json.dumps(result)
    # The Crawl-delay goes with the next request, once.
    await worker.step()
    await worker.step()
    assert server.requests[1] == {"crawl_delay_s": 3.0} and server.requests[2] == {}


async def test_the_wait_is_respected(rig, site):
    import time

    worker, server, _ = rig
    server.grants.append(grant(site.url("/a"), wait_ms=400))
    began = time.monotonic()
    await worker.step()
    assert site.requests[0][1] - began >= 0.4


async def test_a_result_survives_a_lost_connection_and_goes_first(rig, site):
    worker, server, home = rig
    server.grants.append(grant(site.url("/a")))
    original = worker.client.report

    async def cut(*args):
        server.down = True
        return await original(*args)

    worker.client.report = cut
    await worker.step()
    assert len(worker.store.pending()) == 1 and server.results == []
    worker.client.report = original

    # While it cannot report, it makes no new requests.
    before = len(site.requests)
    assert await worker.step() > 0
    assert len(site.requests) == before

    server.down = False
    server.log.clear()
    await worker.step()
    assert server.log[0].endswith("/result") and server.log[1] == "/v1/attempts/next"
    assert worker.store.pending() == []


@pytest.mark.parametrize("status,kept", [(409, 0), (404, 0), (503, 1), (500, 1)])
async def test_which_refused_results_are_kept(rig, site, status, kept):
    worker, server, _ = rig
    server.result_status = status
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    assert len(worker.store.pending()) == kept


async def test_a_request_is_never_made_twice_after_a_restart(rig, site):
    worker, server, _ = rig
    attempt_id = str(uuid4())
    worker.store.mark_started(attempt_id)
    server.grants.append(grant(site.url("/a"), resumed=True, attempt_id=attempt_id))
    await worker.step()
    assert site.requests == []
    assert [i for i, _ in server.results] == [attempt_id]
    assert server.results[0][1]["error"] == "interrupted"


async def test_a_resumed_attempt_that_never_started_runs(rig, site):
    worker, server, _ = rig
    server.grants.append(grant(site.url("/a"), resumed=True))
    await worker.step()
    assert server.results[0][1]["status"] == "succeeded"


async def test_an_expired_slot_is_not_used(rig, site):
    worker, server, _ = rig
    server.grants.append(grant(site.url("/a"), wait_ms=10, valid_for_ms=500))
    await worker.step()
    assert site.requests == [] and server.results == []


async def test_a_refusal_by_the_owner_is_reported_without_a_request(rig, site):
    worker, server, home = rig
    config.set_policy(home, allowed_domains=["example.com"])  # edited while running
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["error"]) == ("blocked", "blocked_by_owner")
    assert site.requests == [] and "page" not in server.results[0][1]


async def test_execution_off_asks_for_nothing(rig):
    worker, server, home = rig
    config.set_policy(home, execution=False)
    assert await worker.step() == 5
    assert server.requests == []


async def test_429_is_reported_with_retry_after(rig, site):
    worker, server, _ = rig
    site.routes["/a"] = Reply(429, headers={"Retry-After": "30"})
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["retry_after_s"], result["signal"]) == (
        "failed",
        30,
        "rate_limited",
    )


async def test_five_refusals_in_a_row_report_a_block(rig, site):
    worker, server, _ = rig
    for i in range(12):
        site.routes[f"/{i}"] = Reply(403)
    site.routes["/ok"] = Reply(200)
    order = ["0", "1", "2", "3", "ok", "4", "5", "6", "7", "8", "9"]
    for name in order:
        server.grants.append(grant(site.url(f"/{name}")))
        await worker.step()
    signals = [r.get("signal") for _, r in server.results]
    # A success starts the count again, so only the fifth in a row says blocked.
    assert signals == [None] * 9 + ["blocked", None]
    assert server.results[0][1]["status"] == "failed"


async def test_a_page_that_loads_with_404_is_reported_as_loaded(rig, site):
    worker, server, _ = rig
    site.routes["/missing"] = Reply(404)
    server.grants.append(grant(site.url("/missing")))
    await worker.step()
    assert server.results[0][1]["status"] == "succeeded"
    assert server.results[0][1]["http_status"] == 404


def command(kind, payload=None, *, command_id=None, minutes=10):
    now = datetime.now(timezone.utc)
    return json.dumps(
        {
            "id": command_id or str(uuid4()),
            "type": kind,
            "issued_at": now.isoformat(),
            "expires_at": (now + timedelta(minutes=minutes)).isoformat(),
            "payload": payload or {},
        }
    )


async def test_pause_is_kept_across_a_restart(rig):
    worker, server, home = rig
    await worker.handle_event("command", command("pause"))
    assert await worker.step() == 5 and server.requests == []
    assert Worker(home, worker.client, worker.store).paused
    await worker.handle_event("command", command("resume"))
    await worker.step()
    assert len(server.requests) == 1


async def test_commands_are_deduplicated_and_unknown_ones_refused(rig):
    worker, server, _ = rig
    pause = command("pause", command_id=str(uuid4()))
    await worker.handle_event("command", pause)
    worker.paused = False
    await worker.handle_event("command", pause)  # resent: acked again, not run again
    assert not worker.paused
    await worker.handle_event("command", command("self_destruct"))
    await worker.handle_event("command", command("teleport", {"target": "mars"}))
    await worker.handle_event("command", command("pause", minutes=-1))
    assert [a[1] for a in server.acks] == [
        {"status": "completed"},
        {"status": "completed"},
        {"status": "failed", "detail": "unsupported"},
        {"status": "failed", "detail": "unsupported"},
        {"status": "failed", "detail": "expired"},
    ]


async def test_abort_stops_the_request_in_flight(rig, site):
    import asyncio
    import time

    worker, server, _ = rig
    site.routes["/slow"] = Reply(delay=3)
    attempt_id = str(uuid4())
    server.grants.append(grant(site.url("/slow"), attempt_id=attempt_id))
    began = time.monotonic()
    running = asyncio.create_task(worker.step())
    while "/slow" not in site.paths():
        await asyncio.sleep(0.02)
    await worker.handle_event(
        "command", command("abort", {"attempt_id": attempt_id, "reason": "admin"})
    )
    await asyncio.wait_for(running, 2)
    assert time.monotonic() - began < 2
    assert server.results[0][0] == attempt_id
    assert server.results[0][1]["status"] == "aborted"


async def test_a_revoked_device_stops(rig):
    worker, server, _ = rig
    server.revoked = True
    with pytest.raises(DeviceRevoked):
        await worker.step()


# --- scripts and bundles -------------------------------------------------------------


async def test_the_bundle_is_downloaded_once_and_checked_every_time(rig, site):
    worker, server, home = rig
    for name in ("a", "b"):
        server.grants.append(grant(site.url(f"/{name}")))
        await worker.step()
    assert server.bundle_requests == 1
    assert [r["status"] for _, r in server.results] == ["succeeded", "succeeded"]
    call = worker.manager.calls[0]
    assert call["entrypoint"] == "script.py" and call["bundle"] == ARCHIVE
    assert {"127.0.0.1"} <= call["hosts"]


async def test_a_bundle_the_pilot_did_not_sign_is_refused_and_never_run(rig, site):
    worker, server, home = rig
    other = Pilot()
    server.signature = other.sign(ARCHIVE, manifest())
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["error"]) == ("failed", "bundle_rejected")
    assert worker.manager.calls == [] and site.requests == []
    assert not (home / "bundles" / f"{SHA}.zip").exists()


async def test_nothing_runs_while_the_sandbox_is_not_ok(rig, site):
    worker, server, _ = rig
    worker.manager.status = SandboxStatus(status=SandboxState.unavailable)
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["error"]) == ("blocked", "sandbox_unsafe")
    assert worker.manager.calls == []


async def test_a_lock_that_fails_its_test_is_reported_and_stops_further_scripts(rig, site):
    worker, server, _ = rig

    async def unsafe(**_):
        return RunReport(unsafe="the firewall test failed")

    worker.manager.behave = unsafe
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["error"]) == ("blocked", "sandbox_unsafe")
    assert worker.manager.status.status == SandboxState.unsafe
    server.grants.append(grant(site.url("/b")))
    await worker.step()
    assert len(worker.manager.calls) == 1


async def test_a_second_navigation_is_reported_as_a_failure(rig, site):
    worker, server, _ = rig

    async def greedy(**_):
        return RunReport(
            navigations=2,
            extra_navigation=True,
            nav={"status": 200, "final_url": site.url("/a"), "bytes": 3, "challenge": False},
            stats=Stats(bytes_in=3, refused=2, refused_hosts=["evil.example"]),
        )

    worker.manager.behave = greedy
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    assert (result["status"], result["error"]) == ("failed", "extra_navigation")
    assert result["navigations_seen"] == 2
    assert result["sandbox"]["refused_connections"] == 2
    assert result["sandbox"]["refused_hosts"] == ["evil.example"]


async def test_endpoints_found_by_the_script_are_made_absolute(rig, site):
    worker, server, _ = rig

    async def finds(**_):
        return RunReport(
            navigations=1,
            nav={"status": 200, "final_url": site.url("/list/1"), "bytes": 2, "challenge": False},
            endpoints=["/page/2", "page/3", "https://other.example/x", "mailto:a@b.c"],
            outputs={"result.json": b"{}"},
            stats=Stats(bytes_in=2),
        )

    worker.manager.behave = finds
    server.grants.append(grant(site.url("/list/1")))
    await worker.step()
    assert server.results[0][1]["extracted_endpoints"] == [
        site.url("/page/2"),
        site.url("/list/page/3"),
        "https://other.example/x",
    ]


async def test_a_script_that_never_navigates_fails(rig, site):
    worker, server, _ = rig

    async def idle(**_):
        return RunReport(exit_code=0)

    worker.manager.behave = idle
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    assert server.results[0][1]["error"] == "no_navigation"
    assert server.results[0][1]["status"] == "failed"


async def test_a_redirect_hop_is_checked_against_the_gate_and_the_bundle_hosts(rig, site):
    worker, server, home = rig
    seen = {}

    async def hops(*, hop, **_):
        seen["same"] = await hop(site.url("/b"))
        seen["other"] = await hop("http://localhost:1/x")
        return RunReport(exit_code=0)

    worker.manager.behave = hops
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    assert seen == {"same": None, "other": "host_not_allowed"}


async def test_heartbeat_reconciles_paused_state_with_server(rig):
    worker, server, home = rig
    server.paused = True
    await worker._beat()
    assert worker.paused is True
    assert config.load(home).paused is True
    assert server.heartbeats[-1]["paused"] is False

    worker.wake.clear()
    server.paused = False
    await worker._beat()
    assert worker.paused is False
    assert config.load(home).paused is False
    assert worker.wake.is_set()


async def test_redirect_refusal_sends_final_url_without_page(rig, site):
    worker, server, _ = rig

    async def redirected_refusal(**_):
        return RunReport(
            navigations=1,
            nav={
                "status": 429,
                "final_url": "https://cdn.other.example/limit",
                "bytes": 0,
                "challenge": False,
            },
            stats=Stats(bytes_in=0),
        )

    worker.manager.behave = redirected_refusal
    server.grants.append(grant(site.url("/start")))
    await worker.step()
    result = server.results[0][1]
    assert result["status"] == "failed"
    assert result["http_status"] == 429
    assert result["final_url"] == "https://cdn.other.example/limit"
    assert "page" not in result


async def test_pause_while_waiting_releases_slot_immediately(rig, site):
    import asyncio
    import time

    worker, server, _ = rig
    attempt_id = str(uuid4())
    server.grants.append(
        grant(site.url("/wait"), attempt_id=attempt_id, wait_ms=5000, valid_for_ms=65_000)
    )
    began = time.monotonic()
    running = asyncio.create_task(worker.step())
    await asyncio.sleep(0.05)
    await worker.handle_event("command", command("pause"))
    await asyncio.wait_for(running, 1.5)
    assert time.monotonic() - began < 1.5
    assert server.results[0][0] == attempt_id
    assert server.results[0][1]["status"] == "aborted"
    assert site.requests == []


async def test_non_result_outputs_still_write_compressed_page_archive(rig, site):
    import gzip

    worker, server, home = rig

    async def custom_out(**_):
        return RunReport(
            navigations=1,
            nav={"status": 200, "final_url": site.url("/a"), "bytes": 9, "challenge": False},
            outputs={"other.json": b'{"ok":1}'},
            stats=Stats(bytes_in=9),
        )

    worker.manager.behave = custom_out
    server.grants.append(grant(site.url("/a")))
    await worker.step()
    result = server.results[0][1]
    uid = result["page"]["uid"]
    gz_path = home / "pages" / f"{uid}.gz"
    assert gz_path.exists()
    assert gzip.decompress(gz_path.read_bytes()) == b'{"ok":1}'
    assert (home / "pages" / f"{uid}.files" / "other.json").read_bytes() == b'{"ok":1}'


async def test_reactive_want_content_uploads_and_reactive_purge(rig, site):
    worker, server, home = rig
    server.want_content = True
    config.set_policy(home, purge_mode="reactive")
    server.grants.append(grant(site.url("/a")))
    await worker.step()

    assert len(server.content_uploads) == 1
    assert server.content_uploads[0][1] == b"<html><body>ok</body></html>"
    uid = server.results[0][1]["page"]["uid"]
    assert not (home / "pages" / f"{uid}.gz").exists()
    assert server.purged_notices == [[uid]]
    assert worker.store.pending_uploads() == []


async def test_fetch_page_push_pages_and_purge_pages_commands(rig):
    from vahan import pages

    worker, server, home = rig
    uid1 = "page_one_uid"
    uid2 = "page_two_uid"
    pages.save(home, uid1, b'{"n":1}')
    pages.save(home, uid2, b'{"n":2}')

    req_id = str(uuid4())
    p1 = str(uuid4())
    await worker.handle_event(
        "command",
        command("fetch_page", {"request_id": req_id, "page_id": p1, "client_uid": uid1}),
    )
    assert server.relays == [(req_id, uid1, b'{"n":1}')]
    assert server.acks[-1][1] == {"status": "completed"}

    push_req = str(uuid4())
    await worker.handle_event(
        "command",
        command(
            "push_pages",
            {
                "request_id": push_req,
                "pages": [{"page_id": p1, "client_uid": uid1}],
                "delete_after": True,
            },
        ),
    )
    assert server.content_uploads == [(p1, b'{"n":1}')]
    assert not (home / "pages" / f"{uid1}.gz").exists()
    assert server.purged_notices == [[uid1]]
    assert server.acks[-1][1] == {"status": "completed"}

    purge_id = str(uuid4())
    await worker.handle_event(
        "command",
        command(
            "purge_pages",
            {"purge_request_id": purge_id, "client_uids": [uid2, "missing_uid"]},
        ),
    )
    assert not (home / "pages" / f"{uid2}.gz").exists()
    assert server.purge_acks == [
        (purge_id, {"deleted_uids": [uid2], "missing_uids": ["missing_uid"]})
    ]
    assert server.acks[-1][1] == {"status": "completed"}


async def test_periodic_purge_deletes_stale_local_pages(rig):
    import os
    import time

    from vahan import pages

    worker, server, home = rig
    config.set_policy(home, purge_mode="periodic", purge_after_hours=1)
    old_path = pages.save(home, "old_uid", b"old")
    old_ts = time.time() - 7200
    os.utime(old_path, (old_ts, old_ts))
    fresh_path = pages.save(home, "fresh_uid", b"fresh")

    await worker._purge_stale()
    assert not old_path.exists()
    assert fresh_path.exists()
    assert server.purged_notices == [["old_uid"]]


async def test_rotate_pilot_key_command_verifies_updates_and_rejects_bad_signature(rig):
    from vahak_protocol.sandbox import pilot_key_rotation_payload

    worker, server, home = rig
    new_pilot = Pilot()
    issued_at = datetime.now(timezone.utc)
    bad_sig = base64.b64encode(
        new_pilot.private.sign(pilot_key_rotation_payload(ORG, new_pilot.public, issued_at))
    ).decode("ascii")
    await worker.handle_event(
        "command",
        command(
            "rotate_pilot_key",
            {
                "new_public_key": new_pilot.public,
                "signature": bad_sig,
                "issued_at": issued_at.isoformat(),
            },
        ),
    )
    assert server.acks[-1][1]["status"] == "failed"
    assert server.acks[-1][1]["detail"] == "invalid_signature"
    assert config.load(home).pilot_public_key == PILOT.public

    valid_sig = base64.b64encode(
        PILOT.private.sign(pilot_key_rotation_payload(ORG, new_pilot.public, issued_at))
    ).decode("ascii")
    await worker.handle_event(
        "command",
        command(
            "rotate_pilot_key",
            {
                "new_public_key": new_pilot.public,
                "signature": valid_sig,
                "issued_at": issued_at.isoformat(),
            },
        ),
    )
    assert server.acks[-1][1] == {"status": "completed"}
    updated = config.load(home)
    assert updated.pilot_public_key == new_pilot.public
    assert updated.pilot_key_fingerprint == new_pilot.fingerprint
    assert worker.manager.status.pinned_key_fingerprint == new_pilot.fingerprint
    assert server.heartbeats[-1]["sandbox"]["pinned_key_fingerprint"] == new_pilot.fingerprint


def test_result_for_packs_multi_artifact_zip_and_forwards_logs(rig):
    import io
    import zipfile

    worker, _server, home = rig
    from vahan import pages
    from vahan.sandbox.manager import RunReport, Stats

    report = RunReport(
        exit_code=0,
        outputs={
            "result.json": b'{"title":"Doc"}',
            "content.md": b"# Doc\n\nBody",
        },
        logs=["parsed 1 doc", "converted to md"],
        nav={"status": 200, "final_url": "https://example.com/doc"},
        navigations=1,
        stats=Stats(bytes_in=100, bytes_out=20),
    )
    req = worker.result_for("https://example.com/doc", report, 42)
    assert req.logs == ["parsed 1 doc", "converted to md"]
    assert req.page is not None
    saved = pages.load(home, req.page.uid)
    assert saved is not None
    with zipfile.ZipFile(io.BytesIO(saved), "r") as zf:
        assert zf.namelist() == ["content.md", "result.json"]
        assert zf.read("content.md") == b"# Doc\n\nBody"
        assert zf.read("result.json") == b'{"title":"Doc"}'
    assert (
        home / "pages" / f"{req.page.uid}.files" / "content.md"
    ).read_bytes() == b"# Doc\n\nBody"


async def test_preflight_failures_attach_diagnostic_logs(rig, site):
    worker, server, home = rig

    async def nowhere(host, port):
        raise OSError("temporary failure in name resolution")

    worker.gate._resolve = nowhere
    server.grants.append(grant("https://missing.example.test/docs"))
    await worker.step()
    dns_result = server.results[-1][1]
    assert dns_result["status"] == "failed"
    assert dns_result["error"] == "dns_error"
    assert dns_result["logs"]
    assert any(
        "[preflight]" in line and "missing.example.test" in line for line in dns_result["logs"]
    )

    # robots_unavailable includes HTTP/connection diagnostic detail
    worker.gate = type(worker.gate)()
    site.routes["/robots.txt"] = Reply(503)
    server.grants.append(grant(site.url("/page")))
    await worker.step()
    robots_result = server.results[-1][1]
    assert robots_result["status"] == "blocked"
    assert robots_result["error"] == "robots_unavailable"
    assert any("[robots]" in line and "HTTP 503" in line for line in robots_result["logs"])

    # owner block attaches [preflight] log
    config.set_policy(home, refuse_private_network=True)
    server.grants.append(grant(site.url("/private")))
    await worker.step()
    owner_result = server.results[-1][1]
    assert owner_result["status"] == "blocked"
    assert owner_result["error"] == "blocked_by_owner"
    assert any(
        "[preflight]" in line and "blocked_by_owner" in line for line in owner_result["logs"]
    )

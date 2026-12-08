"""A hostile website, or a server the owner has left, must not harm this machine."""

import gzip
import http.client
import tracemalloc
import zlib
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from site_helpers import Reply
from test_worker import grant, rig  # noqa: F401  (rig is a fixture)

from vahan import config, policy
from vahan.sandbox.harness.ctx import Stop, read_body


def packed(body: bytes, encoding: str) -> Reply:
    return Reply(body=body, headers={"Content-Encoding": encoding})


def fetched(site, path="/a"):
    """The response as the harness sees it: a plain http.client one."""
    connection = http.client.HTTPConnection("127.0.0.1", site.port, timeout=10)
    connection.request("GET", path, headers={"Accept-Encoding": "gzip, deflate"})
    return connection.getresponse()


def body_of(site, limit=1_000_000):
    return read_body(fetched(site), limit)


def error_of(site, limit=1_000_000):
    with pytest.raises(Stop) as caught:
        body_of(site, limit)
    return caught.value.kind


@pytest.mark.parametrize(
    "encoding,pack",
    [("gzip", gzip.compress), ("deflate", zlib.compress), ("identity", bytes)],
)
def test_ordinary_compressed_pages_still_arrive(site, encoding, pack):
    site.routes["/a"] = packed(pack(b"hello " * 100), encoding)
    assert body_of(site) == b"hello " * 100


def test_raw_deflate_is_read_too(site):
    squeeze = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    site.routes["/a"] = packed(squeeze.compress(b"hello") + squeeze.flush(), "deflate")
    assert body_of(site) == b"hello"


def test_a_compression_bomb_never_grows_past_the_limit_in_memory(site):
    bomb = gzip.compress(b"\0" * 200_000_000, compresslevel=9)
    site.routes["/a"] = packed(bomb, "gzip")
    tracemalloc.start()
    kind = error_of(site, 1_000_000)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert kind == "too_large" and peak < 20_000_000


@pytest.mark.parametrize("encoding", ["gzip, gzip", "br", "compress"])
def test_stacked_or_unknown_encodings_are_refused(site, encoding):
    site.routes["/a"] = packed(gzip.compress(gzip.compress(b"x")), encoding)
    assert error_of(site) == "unsupported_encoding"


def test_broken_compression_is_an_error(site):
    site.routes["/a"] = packed(b"not gzip at all", "gzip")
    assert error_of(site) == "bad_encoding"


async def test_a_token_for_another_server_is_never_sent_to_this_one(rig):  # noqa: F811
    worker, _, home = rig
    config.update(home, server_url="https://other.test", token="vhn_for_the_other_server")
    assert worker._reload_token() is False
    assert worker.client.token == "vhn_t"


async def test_a_rotated_token_from_the_same_pairing_is_picked_up(rig):  # noqa: F811
    worker, _, home = rig
    config.update(home, token="vhn_new")
    assert worker._reload_token() is True and worker.client.token == "vhn_new"


async def test_an_abort_that_arrives_before_its_grant_stops_the_request(rig, site):  # noqa: F811
    worker, server, _ = rig
    attempt_id = str(uuid4())
    later = datetime.now(timezone.utc) + timedelta(minutes=5)
    await worker.handle_event(
        "command",
        f'{{"id":"{uuid4()}","type":"abort","issued_at":"{later.isoformat()}",'
        f'"expires_at":"{later.isoformat()}",'
        f'"payload":{{"attempt_id":"{attempt_id}","reason":"admin"}}}}',
    )
    server.grants.append(grant(site.url("/a"), attempt_id=attempt_id))
    await worker.step()
    assert site.requests == []
    assert server.results[0][1]["status"] == "aborted"


async def test_refusals_are_counted_for_the_host_that_refused(rig, site):  # noqa: F811
    worker, server, _ = rig
    site.routes["/no"] = Reply(403)
    for number in range(5):
        site.routes[f"/hop{number}"] = Reply(
            302, headers={"Location": site.url("/no", "localhost")}
        )
        server.grants.append(grant(site.url(f"/hop{number}"), rate_rules=[]))
        await worker.step()
        if number == 3:
            assert worker._refusals == {"localhost": 4}
    assert server.results[-1][1]["signal"] == "blocked"
    assert "localhost" not in worker._refusals and "127.0.0.1" not in worker._refusals


@pytest.mark.parametrize(
    "address", ["168.63.129.16", "::127.0.0.1", "::10.0.0.1", "fec0::1", "64:ff9b:1::a00:1"]
)
def test_more_addresses_that_are_not_the_public_internet(address):
    assert not policy.is_public(address)


async def test_an_unforeseen_error_from_the_sandbox_does_not_stop_the_worker(rig, site):  # noqa: F811
    worker, server, _ = rig

    async def explode(**_):
        raise RuntimeError("something nobody thought of")

    worker.manager.behave = explode
    server.grants.append(grant(site.url("/a")))
    assert await worker.step() == 0
    assert server.results[0][1]["status"] == "failed"
    assert server.results[0][1]["error"] == "sandbox_error"

"""The Gate keeps the promises the sandbox proxy relies on: policy, address and robots.txt."""

import time
from email.utils import formatdate

import pytest
from site_helpers import Reply

from vahan.config import Policy
from vahan.gate import USER_AGENT, Failed, Gate, Refused, retry_after_seconds

# The test site is on this machine, so most tests switch the private-network rule off.
OPEN = Policy(refuse_private_network=False)


async def refusal(gate, rules, url):
    with pytest.raises(Refused) as caught:
        await gate.preflight(rules, url)
    return caught.value


async def test_robots_is_read_first_and_says_who_is_asking(site):
    assert await Gate().preflight(OPEN, site.url("/a?x=1")) is None
    assert site.paths() == ["/robots.txt"]
    assert site.requests[0][2]["User-Agent"] == USER_AGENT


async def test_robots_txt_is_honoured_and_cached(site):
    site.routes["/robots.txt"] = Reply(body=b"User-agent: *\nDisallow: /private\nCrawl-delay: 7\n")
    gate = Gate()
    blocked = await refusal(gate, OPEN, site.url("/private/page"))
    assert blocked.reason == "blocked_by_robots"
    assert await gate.preflight(OPEN, site.url("/public")) == 7
    assert site.paths() == ["/robots.txt"]  # read once, and no page was ever requested


async def test_rules_written_for_vahan_win(site):
    site.routes["/robots.txt"] = Reply(
        body=b"User-agent: Vahan\nDisallow: /\n\nUser-agent: *\nAllow: /\n"
    )
    assert (await refusal(Gate(), OPEN, site.url("/a"))).reason == "blocked_by_robots"


@pytest.mark.parametrize("status", [401, 403, 404, 410])
async def test_a_missing_robots_file_allows_everything(site, status):
    site.routes["/robots.txt"] = Reply(status)
    assert await Gate().preflight(OPEN, site.url("/a")) is None


@pytest.mark.parametrize("status", [429, 500, 503])
async def test_a_robots_file_that_cannot_be_read_allows_nothing(site, status):
    site.routes["/robots.txt"] = Reply(status)
    assert (await refusal(Gate(), OPEN, site.url("/a"))).reason == "robots_unavailable"


async def test_an_unreadable_robots_file_is_named_apart_from_a_disallow(site):
    site.routes["/robots.txt"] = Reply(503, headers={"Retry-After": "900"})
    now = [0.0]
    gate = Gate(clock=lambda: now[0])
    refused = await refusal(gate, OPEN, site.url("/a"))
    assert (refused.reason, refused.retry_after_s) == ("robots_unavailable", 900)
    site.routes["/robots.txt"] = Reply(404)
    now[0] = 600
    await refusal(gate, OPEN, site.url("/a"))  # the site asked for 900 s
    now[0] = 901
    assert await gate.preflight(OPEN, site.url("/a")) is None


async def test_a_failed_robots_read_is_tried_again_later(site):
    now = [0.0]
    gate = Gate(clock=lambda: now[0])
    site.routes["/robots.txt"] = Reply(500)
    await refusal(gate, OPEN, site.url("/a"))
    site.routes["/robots.txt"] = Reply(404)
    await refusal(gate, OPEN, site.url("/a"))  # still cached
    now[0] = 301
    assert await gate.preflight(OPEN, site.url("/a")) is None


async def test_private_addresses_are_refused_by_default_with_no_request_at_all(site):
    assert (await refusal(Gate(), Policy(), site.url("/a"))).reason == "blocked_by_owner"
    assert site.requests == []


async def test_a_public_name_that_resolves_to_a_private_address_is_refused(site):
    async def resolve(host, port):
        return ["93.184.215.14", "127.0.0.1"]  # one bad answer is enough

    gate = Gate(resolver=resolve)
    assert (await refusal(gate, Policy(), site.url("/a", "rebind.test"))).reason == (
        "blocked_by_owner"
    )
    assert site.requests == []


async def test_guard_returns_the_checked_addresses_for_the_proxy_to_pin(site):
    async def resolve(host, port):
        return ["127.0.0.1"]

    host, port, addresses = await Gate(resolver=resolve).guard(OPEN, site.url("/a", "site.test"))
    assert (host, port, addresses) == ("site.test", site.port, ["127.0.0.1"])


async def test_a_redirect_target_is_checked_like_any_other_url(site):
    # 127.0.0.1 plays the public site and 127.0.0.2 something on the owner's network.
    gate = Gate(is_public=lambda address: address == "127.0.0.1")
    await gate.preflight(Policy(), site.url("/hop"))
    assert (await refusal(gate, Policy(), site.url("/router", "127.0.0.2"))).reason == (
        "blocked_by_owner"
    )
    site.routes["/robots.txt"] = Reply(body=b"User-agent: *\nDisallow: /secret\n")
    other = Gate()
    assert (await refusal(other, OPEN, site.url("/secret"))).reason == "blocked_by_robots"


async def test_the_owners_domain_list_and_off_switch(site):
    for rules in (
        Policy(allowed_domains=("example.com",), refuse_private_network=False),
        Policy(execution=False, refuse_private_network=False),
    ):
        assert (await refusal(Gate(), rules, site.url("/a"))).reason == "blocked_by_owner"
    assert site.requests == []


async def test_network_failures_are_named(site):
    async def nowhere(host, port):
        raise OSError("no such name")

    with pytest.raises(Failed) as caught:
        await Gate(resolver=nowhere).preflight(OPEN, "http://nowhere.test/")
    assert caught.value.error == "dns_error"
    assert "nowhere.test" in caught.value.detail
    assert "no such name" in caught.value.detail

    # connect_error keeps canonical error and includes connection detail
    async def unreachable(host, port):
        return ["127.0.0.1"]

    with pytest.raises(Failed) as conn_caught:
        await Gate(resolver=unreachable, deadline_s=0.5)._send(
            "http://unreachable.test:1/", "unreachable.test", 1, ["127.0.0.1"], 1024
        )
    assert conn_caught.value.error == "connect_error"
    assert "unreachable.test:1" in conn_caught.value.detail

    # robots_unavailable preserves underlying cause in Refused.detail
    site.routes["/robots.txt"] = Reply(503)
    refused = await refusal(Gate(), OPEN, site.url("/a"))
    assert refused.reason == "robots_unavailable"
    assert "HTTP 503" in refused.detail


def test_retry_after_in_both_forms():
    assert retry_after_seconds("120") == 120
    assert 58 <= retry_after_seconds(formatdate(time.time() + 60, usegmt=True)) <= 61
    assert retry_after_seconds(formatdate(time.time() - 60, usegmt=True)) == 0
    for junk in (None, "", "soon", "-5", "9" * 5000, "Fri, 31 Dec 999999999999 23:59:59 GMT"):
        assert retry_after_seconds(junk) in (None, 0) or retry_after_seconds(junk) < 10**9, junk

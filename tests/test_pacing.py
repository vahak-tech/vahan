"""The Vahan's own floor between two requests to one site."""

from vahak_protocol.common import RateRule, Scope
from vahan.pacing import MAX_WAIT_S, Pacer, intervals


def rule(scope, name, ms):
    return RateRule(scope=scope, name=name, min_interval_ms=ms, max_concurrency=1)


class Time:
    def __init__(self):
        self.now, self.slept = 100.0, []

    async def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.now += seconds

    def pacer(self):
        return Pacer(clock=lambda: self.now, sleep=self.sleep)


def test_a_host_with_no_rule_gets_the_default():
    assert intervals("a.test", []) == {("host", "a.test"): 2.0}
    assert intervals("a.test", [rule(Scope.host, "b.test", 100)]) == {("host", "a.test"): 2.0}


def test_the_strictest_matching_rule_wins():
    rules = [
        rule(Scope.host, "shop.example.com", 500),
        rule(Scope.registrable_domain, "example.com", 3000),
    ]
    assert intervals("shop.example.com", rules) == {
        ("host", "shop.example.com"): 3.0,
        ("domain", "example.com"): 3.0,
    }
    assert ("domain", "example.com") not in intervals("badexample.com", rules)


async def test_only_the_missing_part_of_the_gap_is_waited():
    time = Time()
    pacer = time.pacer()
    rules = [rule(Scope.host, "a.test", 1000)]
    await pacer.wait("a.test", rules)
    time.now += 0.4
    await pacer.wait("a.test", rules)
    time.now += 5
    await pacer.wait("a.test", rules)
    assert time.slept == [0.6]


async def test_hosts_under_a_domain_rule_share_its_gap():
    time = Time()
    pacer = time.pacer()
    rules = [rule(Scope.registrable_domain, "example.com", 1000)]
    await pacer.wait("a.example.com", rules)
    await pacer.wait("b.example.com", rules)
    await pacer.wait("other.test", rules)
    assert time.slept == [1.0]


async def test_a_longer_crawl_delay_raises_the_gap_and_no_wait_is_endless():
    time = Time()
    pacer = time.pacer()
    await pacer.wait("a.test", [], 5)
    await pacer.wait("a.test", [], 5)
    await pacer.wait("a.test", [], 9999)
    assert time.slept == [5.0, MAX_WAIT_S]

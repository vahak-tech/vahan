"""A gap the Vahan keeps for itself, timed from when a request really leaves.

The server spaces the moments at which requests may start. Anything the Vahan does
after that moment and before sending, such as reading robots.txt for the first time,
makes one request late and so brings the next one too close behind it. This only ever
adds waiting. It never lets a request go earlier than the server allows.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterable

from vahak_protocol.common import RateRule, Scope

# The server's default for a host that a source has no rule for.
DEFAULT_MIN_INTERVAL_MS = 2000
# A normal wait here is a fraction of a second. This bounds the unusual one.
MAX_WAIT_S = 60.0


def intervals(host: str, rules: Iterable[RateRule]) -> dict[tuple[str, str], float]:
    """The gaps, in seconds, that a request to ``host`` must keep, by what they cover."""
    on_host: list[int] = []
    on_domain: dict[str, int] = {}
    for rule in rules:
        name = rule.name.lower()
        if rule.scope == Scope.host and host == name:
            on_host.append(rule.min_interval_ms)
        elif rule.scope == Scope.registrable_domain and (host == name or host.endswith(f".{name}")):
            on_domain[name] = rule.min_interval_ms
    strictest = max([*on_host, *on_domain.values()], default=DEFAULT_MIN_INTERVAL_MS)
    needed = {("host", host): strictest / 1000}
    for name, interval in on_domain.items():
        needed[("domain", name)] = interval / 1000
    return needed


class Pacer:
    def __init__(
        self,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._clock, self._sleep = clock, sleep
        self._last: dict[tuple[str, str], float] = {}

    async def wait(
        self, host: str, rules: Iterable[RateRule], crawl_delay_s: float | None = None
    ) -> None:
        """Return when a request to ``host`` may leave, and count it as leaving then."""
        needed = intervals(host, rules)
        if crawl_delay_s:
            key = ("host", host)
            needed[key] = max(needed[key], crawl_delay_s)
        now = self._clock()
        delay = max(
            (self._last[key] + gap - now for key, gap in needed.items() if key in self._last),
            default=0.0,
        )
        if delay > 0:
            await self._sleep(min(delay, MAX_WAIT_S))
        sent = self._clock()
        for key in needed:
            self._last[key] = sent

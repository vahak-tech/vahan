"""The one long-lived stream from the server, with reconnect and backoff."""

import asyncio
import logging
import random
from collections.abc import Awaitable, Callable

import httpx
from httpx_sse import aconnect_sse

from vahan.client import Client, DeviceRevoked, ServerError, parse_error

log = logging.getLogger("vahan.sse")
# The server pings about every 20 seconds, so a minute of silence means the link is dead.
READ_TIMEOUT_S = 60
MAX_DELAY_S = 60


def backoff(failures: int) -> float:
    """Doubling, with jitter so a restarted server is not hit by every Vahan at once."""
    return min(MAX_DELAY_S, 2 ** min(failures, 10)) * random.uniform(0.5, 1.0)


async def _once(client: Client, handle: Callable[[str, str], Awaitable[None]]) -> bool:
    """One connection. True if the server said hello."""
    connected = False
    timeout = httpx.Timeout(10, read=READ_TIMEOUT_S)
    async with aconnect_sse(client.http, "GET", "/v1/events", timeout=timeout) as source:
        if source.response.status_code != 200:
            await source.response.aread()
            raise parse_error(source.response)
        async for event in source.aiter_sse():
            connected = connected or event.event == "hello"
            await handle(event.event, event.data)
    return connected


async def listen(
    client: Client,
    handle: Callable[[str, str], Awaitable[None]],
    on_unauthorized: Callable[[], bool],
) -> None:
    """Runs until cancelled. Raises DeviceRevoked, or the 401 that cannot be fixed."""
    failures = 0
    while True:
        try:
            if await _once(client, handle):
                failures = 0
        except DeviceRevoked:
            raise
        except ServerError as problem:
            if problem.status == 401 and not on_unauthorized():
                raise
            log.warning("event stream refused: %s", problem)
        except (httpx.HTTPError, ValueError) as problem:
            log.info("event stream lost: %s", type(problem).__name__)
        failures += 1
        await asyncio.sleep(backoff(failures))

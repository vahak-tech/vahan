"""Ask for an attempt, wait, run it, report it. One at a time."""

import asyncio
import base64
import contextlib
import hashlib
import io
import json
import logging
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import ValidationError
from uuid6 import uuid7

from vahak_protocol.common import AttemptKind, CommandType, PurgeMode
from vahak_protocol.errors import ErrorCode
from vahak_protocol.events import (
    AbortPayload,
    AckStatus,
    Command,
    EventName,
    RotatePilotKeyPayload,
    SourceState,
)
from vahak_protocol.jobs import (
    ERROR_BLOCKED_BY_ROBOTS,
    ERROR_BUNDLE_REJECTED,
    ERROR_EXTRA_NAVIGATION,
    ERROR_ROBOTS_UNAVAILABLE,
    ERROR_SANDBOX_UNSAFE,
    MAX_LOG_LINE_CHARS,
    MAX_LOG_LINES,
    AttemptResultRequest,
    Grant,
    NextAttemptRequest,
    ResultStatus,
    Signal,
)
from vahak_protocol.purge import PurgeAckRequest, PurgePagesPayload
from vahak_protocol.relay import FetchPagePayload, PushPagesPayload
from vahak_protocol.sandbox import (
    SandboxState,
    SandboxStatus,
    SandboxSummary,
    key_fingerprint,
    pilot_key_rotation_payload,
)
from vahak_protocol.sync import PageRecord
from vahan import config, heartbeat, pages, sse
from vahan.client import Client, DeviceRevoked, NoGrant, ServerError, Unreachable
from vahan.gate import Failed, Gate, Refused
from vahan.outbox import Store
from vahan.pacing import Pacer
from vahan.sandbox.manager import RunReport, SandboxManager
from vahan.sandbox.verify import Rejected, Verified, verify

log = logging.getLogger("vahan")

REFUSALS_BEFORE_BLOCKED = 5
# An abort can overtake the grant it is about, so recent ones are remembered.
REMEMBERED_ABORTS = 100
REFUSAL_STATUSES = (403, 429)
FAILED_STATUSES = (403, 429, 503)
# The slow timer: job_available is only a nudge, so the Vahan also asks by itself.
MAX_IDLE_S = 30
# Not enough time left in a grant to start a request.
MIN_VALID_S = 1.0
# Results the server will never accept differently, so they are dropped.
FINAL_REJECTIONS = (400, 404, 409, 413, 422)
# How often the sandbox is tested again while the Vahan runs.
RECHECK_S = 600


def _host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _diag_line(prefix: str, message: str) -> str:
    """Format a single bounded diagnostic log line for an attempt."""
    text = f"[{prefix}] {message}".replace("\r", " ").replace("\n", " ").strip()
    return text[:MAX_LOG_LINE_CHARS]


def _refusal_log(refusal: Refused, target: str) -> str:
    prefix = (
        "robots"
        if refusal.reason in (ERROR_BLOCKED_BY_ROBOTS, ERROR_ROBOTS_UNAVAILABLE)
        else "preflight"
    )
    detail = refusal.detail
    if detail and detail != refusal.why:
        return _diag_line(prefix, f"{refusal.reason} for {target}: {refusal.why} ({detail})")
    return _diag_line(prefix, f"{refusal.reason} for {target}: {refusal.why}")


class Stop(Exception):
    """The Vahan cannot carry on. The message is for the owner."""


def _pack_outputs_zip(outputs: dict[str, bytes]) -> bytes:
    """Pack multiple script output files deterministically so hashes match across runs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(outputs):
            info = zipfile.ZipInfo(Path(name).name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, outputs[name])
    return buf.getvalue()


class Worker:
    def __init__(
        self,
        directory: Path,
        client: Client,
        store: Store,
        manager: SandboxManager | None = None,
        gate: Gate | None = None,
    ) -> None:
        self.directory, self.client, self.store = directory, client, store
        self.gate = gate or Gate()
        self.manager = manager or SandboxManager(self.gate, lambda: config.load(directory))
        paired = config.load(directory)
        self._pairing = (paired.server_url, paired.device_id)
        self._aborted: dict[str, None] = {}
        self.pacer = Pacer()
        self.paused = config.load(directory).paused
        self.active: str | None = None
        self.wake = asyncio.Event()
        self._abort = asyncio.Event()
        self._paused_event = asyncio.Event()
        if self.paused:
            self._paused_event.set()
        self._answered: dict[str, tuple[AckStatus, str | None]] = {}
        self._running_commands: set[str] = set()
        self._refusals: dict[str, int] = {}
        self._crawl_delay: float | None = None
        self._failures = 0

    # --- the three tasks ------------------------------------------------------

    async def run(self) -> None:
        """Runs until cancelled. Raises Stop when the owner has to act."""
        await self.manager.start()
        try:
            await self.manager.check()
            log.info("sandbox: %s (%s)", self.manager.status.status.value, self.manager.reason)
            await self._beat()  # the server looks at the sandbox state before granting
        except BaseException:
            await self.manager.stop()
            raise
        tasks = [
            asyncio.create_task(sse.listen(self.client, self.handle_event, self._reload_token)),
            asyncio.create_task(self._heartbeats()),
            asyncio.create_task(self._work()),
            asyncio.create_task(self._rechecks()),
        ]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        except DeviceRevoked:
            raise Stop(
                "The server's admin has revoked this device. It will make no more requests. "
                "Pair it again if that was a mistake."
            ) from None
        except ServerError as problem:
            if problem.status == 401:
                raise Stop(
                    "The server does not accept this device's token. Pair it again."
                ) from None
            if problem.code == ErrorCode.protocol_incompatible.value:
                raise Stop(
                    f"This Vahan and the server speak different versions: {problem.details}. "
                    "Upgrade the older one."
                ) from None
            raise
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self.manager.stop()

    async def _rechecks(self) -> None:
        """The lock is tested again now and then, but never while a script is running."""
        while True:
            await asyncio.sleep(RECHECK_S)
            while self.active is not None:
                await asyncio.sleep(5)
            before = self.manager.status.status
            await self.manager.check()
            if self.manager.status.status != before:
                log.warning(
                    "sandbox is now %s: %s", self.manager.status.status.value, self.manager.reason
                )
                await self._beat()
            await self._purge_stale()

    async def _purge_stale(self) -> None:
        policy = config.load(self.directory).policy
        if policy.purge_mode != PurgeMode.periodic.value:
            return
        stale = pages.list_stale(self.directory, policy.purge_after_hours * 3600)
        deleted = [uid for uid in stale if pages.delete(self.directory, uid)]
        if deleted:
            with contextlib.suppress(Unreachable, ServerError):
                await self.client.report_purged(deleted)

    def _reload_token(self) -> bool:
        """After a 401: another `vahan` command may have rotated the token."""
        settings = config.load(self.directory)
        if (settings.server_url, settings.device_id) != self._pairing:
            # Paired again while running. That token belongs to the new pairing only.
            return False
        token = settings.token
        if token and token != self.client.token:
            self.client.token = token
            return True
        return False

    async def _beat(self) -> None:
        request = heartbeat.build(
            config.load(self.directory),
            self.directory,
            self.active,
            self.manager.status,
            paused=self.paused,
        )
        try:
            answer = await self.client.heartbeat(request)
        except Unreachable as problem:
            log.info("heartbeat not delivered: %s", problem)
        except DeviceRevoked:
            raise
        except ServerError as problem:
            if problem.code == ErrorCode.protocol_incompatible.value:
                raise
            if problem.status == 401 and not self._reload_token():
                raise
            log.warning("heartbeat refused: %s", problem)
        else:
            if answer.paused is not None and answer.paused != self.paused:
                self.paused = answer.paused
                if self.paused:
                    self._paused_event.set()
                else:
                    self._paused_event.clear()
                config.update(self.directory, paused=self.paused)
                log.info("the pilot %sd this device", "pause" if self.paused else "resume")
                self.wake.set()

    async def _heartbeats(self) -> None:
        while True:
            await asyncio.sleep(config.load(self.directory).heartbeat_interval_s)
            await self._beat()

    async def _work(self) -> None:
        while True:
            delay = await self.step()
            if delay > 0:
                with contextlib.suppress(asyncio.TimeoutError):
                    await asyncio.wait_for(self.wake.wait(), delay)

    # --- one step -------------------------------------------------------------

    def _retry_later(self) -> float:
        self._failures += 1
        return sse.backoff(self._failures)

    async def step(self) -> float:
        """Do at most one attempt. Returns how long to wait before the next step."""
        # Cleared before asking, so a nudge that arrives meanwhile is not lost.
        self.wake.clear()
        # Results first: the server must know about the last attempt before the next one.
        if not await self.flush():
            return self._retry_later()
        if self.paused or not config.load(self.directory).policy.execution:
            return 5
        request = NextAttemptRequest(crawl_delay_s=self._crawl_delay)
        try:
            answer = await self.client.next_attempt(request)
        except DeviceRevoked:
            raise
        except Unreachable as problem:
            log.info("cannot reach the server: %s", problem)
            return self._retry_later()
        except ServerError as problem:
            if problem.code == ErrorCode.protocol_incompatible.value:
                raise
            if problem.status == 401:
                if self._reload_token():
                    return 0
                raise
            if problem.code == ErrorCode.sandbox_unavailable.value:
                log.warning("no work: the server needs a working sandbox on this device")
                return MAX_IDLE_S
            log.warning("no work: %s", problem)
            return problem.retry_after_s or self._retry_later()
        self._failures = 0
        self._crawl_delay = None
        if isinstance(answer, NoGrant):
            return min(MAX_IDLE_S, max(0.1, answer.retry_after_ms / 1000))
        await self.run_attempt(answer)
        return 0

    async def flush(self) -> bool:
        """Report everything in the outbox and upload requested page bodies."""
        for attempt_id, body in self.store.pending():
            try:
                answer = await self.client.report(attempt_id, body)
            except DeviceRevoked:
                raise
            except Unreachable as problem:
                log.info("result kept for later: %s", problem)
                return False
            except ServerError as problem:
                if problem.status == 401:
                    if self._reload_token():
                        return False
                    raise
                if problem.status not in FINAL_REJECTIONS:
                    log.info("result kept for later: %s", problem)
                    return False
                log.warning("the server did not take a result: %s", problem)
            else:
                if answer.want_content and answer.page_id is not None:
                    uid = (json.loads(body).get("page") or {}).get("uid")
                    if isinstance(uid, str) and uid:
                        self.store.add_upload(str(answer.page_id), uid)
            self.store.delivered(attempt_id)

        for page_id, uid in self.store.pending_uploads():
            raw = pages.load(self.directory, uid)
            if raw is None:
                self.store.uploaded(page_id)
                continue
            try:
                uploaded = await self.client.upload_page_content(page_id, raw)
            except DeviceRevoked:
                raise
            except Unreachable as problem:
                log.info("page upload kept for later: %s", problem)
                return False
            except ServerError as problem:
                if problem.status == 401:
                    if self._reload_token():
                        return False
                    raise
                if problem.status not in FINAL_REJECTIONS:
                    log.info("page upload kept for later: %s", problem)
                    return False
                log.warning("the server did not take a page upload: %s", problem)
            else:
                if (
                    config.load(self.directory).policy.purge_mode == PurgeMode.reactive.value
                    and uploaded.stored_locations
                    and pages.delete(self.directory, uid)
                    and not uploaded.deleted_local
                ):
                    with contextlib.suppress(Unreachable, ServerError):
                        await self.client.report_purged([uid])
            self.store.uploaded(page_id)
        return True

    # --- one attempt ------------------------------------------------------------

    async def _wait_or_abort(self, seconds: float) -> bool:
        """True if the attempt was aborted or the device was paused before start."""
        if self._abort.is_set() or self.paused:
            return True
        if seconds <= 0:
            return False
        abort_task = asyncio.create_task(self._abort.wait())
        pause_task = asyncio.create_task(self._paused_event.wait())
        try:
            await asyncio.wait(
                {abort_task, pause_task}, timeout=seconds, return_when=asyncio.FIRST_COMPLETED
            )
        finally:
            abort_task.cancel()
            pause_task.cancel()
            await asyncio.gather(abort_task, pause_task, return_exceptions=True)
        return self._abort.is_set() or self.paused

    def _keep(self, attempt_id: str, result: AttemptResultRequest) -> None:
        self.store.add_result(attempt_id, result.model_dump_json(exclude_none=True))

    async def run_attempt(self, grant: Grant) -> None:
        attempt_id = str(grant.attempt.id)
        self.active, self._abort = attempt_id, asyncio.Event()
        if attempt_id in self._aborted:
            self._abort.set()
        try:
            await self._run_attempt(attempt_id, grant)
        finally:
            self.active = None
        await self.flush()

    async def _run_attempt(self, attempt_id: str, grant: Grant) -> None:
        if grant.resumed and self.store.was_started(attempt_id):
            # The request went out before a restart. It is not made a second time.
            self._keep(
                attempt_id,
                AttemptResultRequest(status=ResultStatus.failed, error="interrupted"),
            )
            return
        if grant.instruction is None:
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.failed,
                    error="no_script",
                    logs=[
                        _diag_line("attempt", f"No script instruction granted for {grant.endpoint}")
                    ],
                ),
            )
            return
        try:
            verified = await self._bundle(grant)
        except Rejected as problem:
            log.warning("bundle refused: %s", problem)
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.failed,
                    error=ERROR_BUNDLE_REJECTED,
                    logs=[
                        _diag_line(
                            "bundle", f"Bundle rejected ({ERROR_BUNDLE_REJECTED}): {problem}"
                        )
                    ],
                ),
            )
            return
        except (Unreachable, ServerError) as problem:
            log.info("bundle not fetched: %s", problem)
            return  # the slot runs out and the server offers the endpoint again
        bundle = self._bundle_path(grant.instruction.sha256).read_bytes()

        deadline = time.monotonic() + grant.valid_for_ms / 1000
        if await self._wait_or_abort(grant.wait_ms / 1000):
            self._keep(attempt_id, AttemptResultRequest(status=ResultStatus.aborted))
            return
        if deadline - time.monotonic() < MIN_VALID_S:
            # The slot has run out. Asking again returns this attempt with a new one.
            return

        rules = config.load(self.directory).policy  # read now, so an edit applies at once
        if self.manager.status.status != SandboxState.ok:
            # Nothing ran; the endpoint stays pending for a device whose sandbox works.
            reason = self.manager.reason or "sandbox check has not passed"
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.blocked,
                    error=ERROR_SANDBOX_UNSAFE,
                    logs=[
                        _diag_line(
                            "sandbox",
                            f"Sandbox state is {self.manager.status.status.value}: {reason}",
                        )
                    ],
                ),
            )
            return
        try:
            self._crawl_delay = await self.gate.preflight(rules, grant.endpoint)
        except Refused as refusal:
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.blocked,
                    error=refusal.reason,
                    retry_after_s=refusal.retry_after_s,
                    logs=[_refusal_log(refusal, grant.endpoint)],
                ),
            )
            self.store.log_request(attempt_id, grant.endpoint, refusal.reason, None, 0)
            return
        except Failed as failure:
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.failed,
                    error=failure.error,
                    logs=[
                        _diag_line(
                            "preflight",
                            f"{failure.error} for {grant.endpoint}: {failure.detail}",
                        )
                    ],
                ),
            )
            self.store.log_request(attempt_id, grant.endpoint, failure.error, None, 0)
            return
        crawl_delay = self._crawl_delay
        await self.pacer.wait(_host(grant.endpoint), grant.rate_rules, crawl_delay)
        if self._abort.is_set():
            self._keep(attempt_id, AttemptResultRequest(status=ResultStatus.aborted))
            return
        remaining = deadline - time.monotonic()
        if remaining < MIN_VALID_S:
            return

        hosts = {_host(grant.endpoint), *(h.lower() for h in verified.manifest.allowed_hosts)}
        hosts.discard("")
        hop_logs: list[str] = []

        async def hop(url: str) -> str | None:
            host = _host(url)
            if host not in hosts:
                hop_logs.append(
                    _diag_line(
                        "hop", f"host_not_allowed for {url} (allowed: {', '.join(sorted(hosts))})"
                    )
                )
                return "host_not_allowed"  # decided before any request, even for robots.txt
            try:
                delay = await self.gate.preflight(rules, url)
            except Refused as refusal:
                hop_logs.append(_refusal_log(refusal, url))
                return refusal.reason
            except Failed as failure:
                hop_logs.append(_diag_line("hop", f"{failure.error} for {url}: {failure.detail}"))
                return failure.error
            if host != _host(grant.endpoint):
                await self.pacer.wait(host, grant.rate_rules, delay)
            return None

        self.store.mark_started(attempt_id)
        started = time.monotonic()
        run = asyncio.create_task(
            self.manager.run(
                bundle=bundle,
                entrypoint=verified.manifest.entrypoint,
                limits=verified.limits,
                endpoint=grant.endpoint,
                params=grant.instruction.params,
                hosts=hosts,
                window_s=remaining,
                hop=hop,
                needs_browser=verified.manifest.needs_browser,
            )
        )
        abort = asyncio.create_task(self._abort.wait())
        try:
            await asyncio.wait({run, abort}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            abort.cancel()
            if not run.done():
                run.cancel()
        if not run.done() or self._abort.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await run
            self._keep(attempt_id, AttemptResultRequest(status=ResultStatus.aborted))
            self.store.log_request(attempt_id, grant.endpoint, "aborted", None, 0)
            return
        try:
            report = run.result()
        except (
            Exception
        ) as error:  # whatever went wrong, this endpoint fails and the Vahan carries on
            log.exception("the sandbox failed on %s", grant.endpoint)
            self._keep(
                attempt_id,
                AttemptResultRequest(
                    status=ResultStatus.failed,
                    error="sandbox_error",
                    logs=[
                        _diag_line(
                            "sandbox",
                            f"Sandbox failed on {grant.endpoint} ({type(error).__name__}): {error}",
                        )
                    ],
                ),
            )
            self.store.log_request(attempt_id, grant.endpoint, "sandbox_error", None, 0)
            return
        duration = int((time.monotonic() - started) * 1000)
        result = self.result_for(grant.endpoint, report, duration, extra_logs=hop_logs)
        crawl = self._crawl_delay
        self._crawl_delay = min(crawl, 3600) if crawl else None
        if report.unsafe:
            # The lock failed its own test. No more scripts until a check passes again.
            self.manager.status = SandboxStatus(
                status=SandboxState.unsafe,
                pinned_key_fingerprint=self.manager.status.pinned_key_fingerprint,
            )
            self.manager.reason = report.unsafe
            log.error("sandbox unsafe: %s", report.unsafe)
        self._keep(attempt_id, result)
        self.store.log_request(
            attempt_id,
            grant.endpoint,
            result.error or result.status.value,
            result.http_status,
            report.stats.bytes_in,
        )
        log.info(
            "%s %s %s",
            result.http_status or "-",
            result.error or result.status.value,
            grant.endpoint,
        )

    # --- bundles ------------------------------------------------------------------

    def _bundle_path(self, sha256: str) -> Path:
        return self.directory / "bundles" / f"{sha256}.zip"

    async def _bundle(self, grant: Grant) -> Verified:
        """The archive for this grant, downloaded once, and checked every time."""
        ref = grant.instruction
        assert ref is not None
        path, signature = (
            self._bundle_path(ref.sha256),
            self._bundle_path(ref.sha256).with_suffix(".sig"),
        )
        settings = config.load(self.directory)
        if path.exists() and signature.exists():
            try:
                return verify(path.read_bytes(), ref, signature.read_text(), settings)
            except Rejected:
                pass  # a stale or damaged copy: fetch it again
        data, envelope = await self.client.bundle(ref.sha256)
        verified = verify(data, ref, envelope, settings)  # nothing is kept unless it passes
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_bytes(data)
        signature.write_text(envelope)
        return verified

    def _signal(
        self, url: str, status: int | None, final_url: str | None, challenge: bool
    ) -> Signal | None:
        """Count refusals in a row per host. Five of them and this Vahan stops."""
        # After a redirect, the answer came from the last host, not the first.
        host = _host(final_url or url)
        if status in REFUSAL_STATUSES or challenge:
            count = self._refusals.get(host, 0) + 1
            if count >= REFUSALS_BEFORE_BLOCKED:
                self._refusals.pop(host, None)
                return Signal.blocked
            self._refusals[host] = count
            return Signal.rate_limited if status == 429 else None
        if status and status < 400:
            self._refusals.pop(host, None)
        return None

    def result_for(
        self,
        url: str,
        report: RunReport,
        duration_ms: int,
        *,
        extra_logs: list[str] | None = None,
    ) -> AttemptResultRequest:
        if report.unsafe:
            return AttemptResultRequest(
                status=ResultStatus.blocked,
                error=ERROR_SANDBOX_UNSAFE,
                logs=[_diag_line("sandbox", f"{ERROR_SANDBOX_UNSAFE}: {report.unsafe}")],
            )
        summary = SandboxSummary(
            exit_code=report.exit_code,
            killed_by_limit=report.killed_by_limit,
            refused_connections=report.stats.refused,
            refused_hosts=sorted(report.stats.refused_hosts)[:50],
        )
        nav = report.nav or {}
        status_code = nav.get("status") if isinstance(nav.get("status"), int) else None
        final_url = nav.get("final_url") if isinstance(nav.get("final_url"), str) else None
        challenge = bool(nav.get("challenge"))
        retry = nav.get("retry_after")
        retry = retry if isinstance(retry, int) and retry >= 0 else None
        error = report.error
        if report.extra_navigation:
            error = ERROR_EXTRA_NAVIGATION
        elif error is None and report.nav is None:
            error = "no_navigation"
        elif error is None and challenge:
            error = "challenge_page"
        loaded = report.nav is not None and status_code is not None
        refused = status_code in FAILED_STATUSES or challenge
        status = (
            ResultStatus.succeeded
            if loaded and not refused and error is None
            else ResultStatus.failed
        )
        endpoints = []
        for found in report.endpoints:
            try:
                absolute = urljoin(final_url or url, found)
            except ValueError:
                continue
            if absolute.startswith(("http://", "https://")) and len(absolute) <= 2048:
                endpoints.append(absolute)
        final = final_url[:2048] if final_url and final_url != url else None
        page = None
        if loaded and error is None and report.outputs:
            uid = uuid7().hex
            if len(report.outputs) > 1:
                digest_source = _pack_outputs_zip(report.outputs)
            else:
                digest_source = next(iter(report.outputs.values()))
            total_size = len(digest_source)
            pages.save(self.directory, uid, digest_source)
            others = {k: v for k, v in report.outputs.items() if k != "result.json"}
            if others:
                folder = self.directory / "pages" / f"{uid}.files"
                folder.mkdir(parents=True, exist_ok=True, mode=0o700)
                for name, data in others.items():
                    (folder / Path(name).name).write_bytes(data)
            page = PageRecord(
                uid=uid,
                url=url,
                final_url=final,
                http_status=status_code,
                error=None,
                fetched_at=datetime.now(timezone.utc),
                content_hash="sha256:" + hashlib.sha256(digest_source).hexdigest(),
                size_bytes=total_size,
            )
        logs = [*(extra_logs or []), *report.logs]
        if status != ResultStatus.succeeded and not logs and error:
            logs.append(_diag_line("sandbox", f"{error} for {url}"))
        return AttemptResultRequest(
            status=status,
            http_status=status_code,
            error=error[:500] if error else None,
            final_url=final,
            retry_after_s=retry if status_code in (429, 503) else None,
            signal=self._signal(url, status_code, final_url, challenge) if loaded else None,
            duration_ms=duration_ms,
            kind=AttemptKind.navigation,
            navigations_seen=report.navigations,
            bytes_in=report.stats.bytes_in,
            bytes_out=report.stats.bytes_out,
            extracted_endpoints=endpoints[:5000],
            logs=logs[:MAX_LOG_LINES],
            page=page,
            sandbox=summary,
        )

    # --- what the server pushes -------------------------------------------------

    async def handle_event(self, name: str, data: str) -> None:
        if name in (EventName.hello.value, EventName.job_available.value):
            self.wake.set()
        elif name == EventName.source_state.value:
            try:
                state = SourceState.model_validate_json(data)
            except ValidationError:
                return
            for host in state.hosts:
                if host.state.value != "healthy":
                    log.info("%s is %s from this connection", host.name, host.state.value)
            self.wake.set()
        elif name == EventName.command.value:
            try:
                command = Command.model_validate(json.loads(data))
            except (ValueError, ValidationError):
                log.warning("a command was not understood")
                return
            await self._run_command(command)

    def _apply(self, command: Command) -> tuple[AckStatus, str | None]:
        if command.expires_at <= datetime.now(timezone.utc):
            return AckStatus.failed, "expired"
        if command.type in (CommandType.pause.value, CommandType.resume.value):
            self.paused = command.type == CommandType.pause.value
            if self.paused:
                self._paused_event.set()
            else:
                self._paused_event.clear()
            config.update(self.directory, paused=self.paused)
            log.info("the pilot %sd this device", command.type)
            self.wake.set()
        elif command.type == CommandType.abort.value:
            try:
                payload = AbortPayload.model_validate(command.payload)
            except ValidationError:
                return AckStatus.failed, "invalid_payload"
            attempt_id = str(payload.attempt_id)
            self._aborted[attempt_id] = None
            while len(self._aborted) > REMEMBERED_ABORTS:
                del self._aborted[next(iter(self._aborted))]
            if self.active == attempt_id:
                self._abort.set()
        elif command.type == CommandType.rotate_pilot_key.value:
            try:
                payload = RotatePilotKeyPayload.model_validate(command.payload)
            except ValidationError:
                return AckStatus.failed, "invalid_payload"
            settings = config.load(self.directory)
            if not settings.pilot_public_key or not settings.org_id:
                return AckStatus.failed, "no_pinned_key"
            try:
                new_fp = key_fingerprint(payload.new_public_key)
                current_raw = base64.b64decode(settings.pilot_public_key, validate=True)
                sig_raw = base64.b64decode(payload.signature, validate=True)
                signed = pilot_key_rotation_payload(
                    UUID(settings.org_id), payload.new_public_key, payload.issued_at
                )
                Ed25519PublicKey.from_public_bytes(current_raw).verify(sig_raw, signed)
            except (InvalidSignature, ValueError):
                return AckStatus.failed, "invalid_signature"
            config.update(
                self.directory,
                pilot_public_key=payload.new_public_key,
                pilot_key_fingerprint=new_fp,
            )
            self.manager.status = self.manager.status.model_copy(
                update={"pinned_key_fingerprint": new_fp}
            )
            log.info("rotated pinned pilot key to %s", new_fp)
            self.wake.set()
        else:
            # The set is closed. A proxy comes after this version.
            return AckStatus.failed, "unsupported"
        return AckStatus.completed, None

    async def _run_async_command(self, command: Command) -> tuple[AckStatus, str | None] | None:
        if command.expires_at <= datetime.now(timezone.utc):
            return AckStatus.failed, "expired"
        if command.type == CommandType.fetch_page.value:
            try:
                payload = FetchPagePayload.model_validate(command.payload)
            except ValidationError:
                return AckStatus.failed, "invalid_payload"
            raw = pages.load(self.directory, payload.client_uid)
            if raw is None:
                return AckStatus.failed, "page_not_found"
            try:
                await self.client.upload_relay(
                    payload.request_id, raw, client_uid=payload.client_uid
                )
            except DeviceRevoked:
                raise
            except Unreachable as problem:
                log.info("relay upload failed: %s", problem)
                return None
            except ServerError as problem:
                return AckStatus.failed, str(problem)[:200]
            return AckStatus.completed, None
        if command.type == CommandType.push_pages.value:
            try:
                payload = PushPagesPayload.model_validate(command.payload)
            except ValidationError:
                return AckStatus.failed, "invalid_payload"
            reactive = config.load(self.directory).policy.purge_mode == PurgeMode.reactive.value
            purged: list[str] = []
            for item in payload.pages:
                raw = pages.load(self.directory, item.client_uid)
                if raw is None:
                    continue
                try:
                    uploaded = await self.client.upload_page_content(
                        item.page_id, raw, relay_request_id=payload.request_id
                    )
                except DeviceRevoked:
                    raise
                except Unreachable as problem:
                    log.info("push upload interrupted: %s", problem)
                    return None
                except ServerError as problem:
                    if problem.status in FINAL_REJECTIONS:
                        continue
                    return AckStatus.failed, str(problem)[:200]
                if (
                    (payload.delete_after or reactive)
                    and uploaded.stored_locations
                    and pages.delete(self.directory, item.client_uid)
                    and not uploaded.deleted_local
                ):
                    purged.append(item.client_uid)
            if purged:
                with contextlib.suppress(Unreachable, ServerError):
                    await self.client.report_purged(purged)
            return AckStatus.completed, None
        if command.type == CommandType.purge_pages.value:
            try:
                payload = PurgePagesPayload.model_validate(command.payload)
            except ValidationError:
                return AckStatus.failed, "invalid_payload"
            deleted_uids: list[str] = []
            missing_uids: list[str] = []
            for uid in payload.client_uids:
                if pages.delete(self.directory, uid):
                    deleted_uids.append(uid)
                else:
                    missing_uids.append(uid)
            try:
                await self.client.ack_purge(
                    payload.purge_request_id,
                    PurgeAckRequest(deleted_uids=deleted_uids, missing_uids=missing_uids),
                )
            except DeviceRevoked:
                raise
            except (Unreachable, ServerError) as problem:
                log.info("purge ack failed: %s", problem)
                return None
            return AckStatus.completed, None
        return None

    async def _run_command(self, command: Command) -> None:
        # Resent until acked, so one that already ran is only acked again.
        key = str(command.id)
        if key in self._running_commands:
            return
        if key not in self._answered:
            if command.type in (
                CommandType.fetch_page.value,
                CommandType.push_pages.value,
                CommandType.purge_pages.value,
            ):
                self._running_commands.add(key)
                try:
                    outcome = await self._run_async_command(command)
                finally:
                    self._running_commands.discard(key)
                if outcome is None:
                    return
                self._answered[key] = outcome
            else:
                self._answered[key] = self._apply(command)
        try:
            await self.client.ack(command.id, *self._answered[key])
        except DeviceRevoked:
            raise
        except (Unreachable, ServerError) as problem:
            log.info("ack not delivered: %s", problem)
        else:
            if (
                command.type == CommandType.rotate_pilot_key.value
                and self._answered[key][0] == AckStatus.completed
            ):
                await self._beat()

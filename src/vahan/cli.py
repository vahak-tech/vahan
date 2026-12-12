"""The ``vahan`` command, run by the owner of the machine."""

import asyncio
import contextlib
import io
import json
import logging
import sys
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import typer
from pydantic import ValidationError

from vahak_protocol.errors import ErrorCode
from vahak_protocol.pairing import Owner
from vahak_protocol.sandbox import BundleManifest, SandboxState, SandboxStatus
from vahan import __version__, config, pairing, policy, sandbox
from vahan.client import Client, ServerError, Unreachable, check_server_url
from vahan.gate import Failed as GateFailed
from vahan.gate import Gate
from vahan.gate import Refused as GateRefused
from vahan.grant_loop import Stop, Worker
from vahan.outbox import Store
from vahan.sandbox import podman, verify
from vahan.sandbox.manager import SandboxManager

app = typer.Typer(
    no_args_is_help=True,
    add_completion=False,
    help="Vahan: lend this machine to a Vahak server you trust.",
)
policy_app = typer.Typer(
    no_args_is_help=True,
    help="Your rules for this machine. The server cannot change them.",
)
app.add_typer(policy_app, name="policy")


def _fail(message: str, code: int = 1):
    typer.secho(message, fg="red", err=True)
    raise typer.Exit(code)


def _load() -> config.Settings:
    try:
        return config.load(config.home())
    except config.ConfigError as problem:
        _fail(str(problem))


def _paired() -> config.Settings:
    settings = _load()
    if not settings.paired:
        _fail("This machine is not paired yet. Run `vahan pair <server address>`.")
    return settings


def _confirmer(expected: str | None):
    def confirm(fingerprint: str) -> bool:
        typer.echo(f"\nThe pilot signs scripts with the key\n\n    {fingerprint}\n")
        if expected is not None:
            return fingerprint == expected
        if not sys.stdin.isatty():
            return False
        return typer.confirm(
            "Compare it with the fingerprint your pilot gave you some other way. "
            "Do they match, and do you trust this pilot's scripts?",
            default=False,
        )

    return confirm


async def _pair(
    url: str, code: str | None, name: str, owner: Owner | None, expected: str | None
) -> None:
    client = Client(url)
    try:
        if code is None:
            answer = await pairing.request_code(client, name, owner)
            typer.echo(
                f"Request {answer.pairing_request_id} is waiting for the admin's approval.\n"
                "No code exists until then. When the admin gives you one, run:\n\n"
                f"    vahan pair {url} --code <code>\n"
            )
            return
        settings = await pairing.complete(
            client, config.home(), url, code, name, _confirmer(expected)
        )
    finally:
        await client.close()
    typer.secho(f"Paired as {settings.device_name}.", fg="green")
    if settings.pilot_key_fingerprint:
        typer.echo(f"Pinned the pilot key {settings.pilot_key_fingerprint}.")
    else:
        typer.echo("No pilot key is pinned, so this machine will run no scripts.")
    typer.echo("Start working with `vahan run`.")


@app.command()
def pair(
    server: str = typer.Argument(..., help="The server address, like https://vahak.example.org"),
    code: str = typer.Option(None, help="The pairing code the admin gave you."),
    request: bool = typer.Option(False, "--request", help="Ask the admin for a code."),
    name: str = typer.Option(None, help="What the dashboard calls this machine."),
    owner_name: str = typer.Option(None, help="With --request: who is asking."),
    owner_contact: str = typer.Option(None, help="With --request: how to send you the code."),
    expect_fingerprint: str = typer.Option(
        None, help="Pin the pilot key only if its fingerprint is exactly this."
    ),
) -> None:
    """Join a Vahak server. Only join one run by someone you trust."""
    settings = _load()
    try:
        url, warning = check_server_url(server)
    except ValueError as problem:
        _fail(str(problem))
    if warning:
        typer.secho(warning, fg="yellow", err=True)
    if settings.paired and not typer.confirm(
        f"This machine is already paired with {settings.server_url}. Replace that pairing?",
        default=False,
    ):
        raise typer.Exit(1)
    if not request and code is None:
        entered = typer.prompt(
            "Pairing code (leave empty to ask the admin for one)",
            default="",
            show_default=False,
        ).strip()
        code = entered or None
    if request:
        code = None
    owner = None
    if owner_name or owner_contact:
        owner = Owner(name=owner_name, contact=owner_contact)
    try:
        asyncio.run(_pair(url, code, name or pairing.default_name(), owner, expect_fingerprint))
    except Unreachable as problem:
        _fail(f"Cannot reach the server: {problem}")
    except ServerError as problem:
        if problem.code == ErrorCode.rate_limited.value:
            _fail(f"Too many tries. Wait {problem.retry_after_s or 60} seconds.")
        _fail(str(problem))


@contextlib.contextmanager
def _only_one_running(directory):
    """Two workers on one pairing would close each other's stream over and over."""
    directory.mkdir(parents=True, exist_ok=True)
    lock_path = directory / "run.lock"
    if sys.platform == "win32":
        import msvcrt

        with open(lock_path, "a+b") as handle:
            if handle.seek(0, 2) == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                _fail("`vahan run` is already running on this machine.")
            try:
                yield
            finally:
                handle.seek(0)
                with contextlib.suppress(OSError):
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        return
    import fcntl

    with open(lock_path, "w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            _fail("`vahan run` is already running on this machine.")
        yield


async def _run(settings: config.Settings) -> None:
    directory = config.home()
    client = Client(settings.server_url, settings.token)
    store = Store(directory)
    try:
        await Worker(directory, client, store).run()
    finally:
        store.close()
        await client.close()


@app.command()
def run() -> None:
    """Take work from the server until you stop it with Ctrl+C."""
    settings = _paired()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    if not settings.policy.execution:
        typer.secho("Execution is off, so this machine will take no work.", fg="yellow")
    typer.echo(f"Vahan {__version__} working for {settings.server_url}. Ctrl+C stops it.")
    with _only_one_running(config.home()):
        try:
            asyncio.run(_run(settings))
        except KeyboardInterrupt:
            typer.echo("\nStopped.")
        except Stop as stop:
            _fail(str(stop), 2)


def _describe_podman(probe: podman.PodmanProbe) -> str:
    if probe.info is None:
        return probe.status_summary()
    parts = [f"{probe.info.version_text} ({probe.info.path})"]
    if probe.info.machine_name:
        vm = probe.info.machine_name
        if probe.info.machine_vm_type:
            vm = f"{vm}, {probe.info.machine_vm_type}"
        parts.append(f"machine: {vm}")
    if probe.desktop_path:
        parts.append("Podman Desktop detected")
    return "; ".join(parts)


@app.command()
def status() -> None:
    """Show the pairing and your rules. The token is never printed."""
    settings = _load()
    probe = asyncio.run(podman.inspect_environment(settings.podman_path, timeout=5))
    typer.echo(f"Config folder:  {config.home()}")
    if not settings.paired:
        typer.echo("Paired:         no")
    else:
        typer.echo(f"Paired:         {settings.server_url} as {settings.device_name}")
        typer.echo(f"Pilot key:      {settings.pilot_key_fingerprint or 'not pinned'}")
        typer.echo(f"Paused:         {'yes, by the pilot' if settings.paused else 'no'}")
        store = Store(config.home())
        typer.echo(f"Unsent results: {len(store.pending())}")
        store.close()
    typer.echo(f"Podman:         {_describe_podman(probe)}")
    typer.echo(
        f"Runtime image:  {settings.runtime_image or 'not installed (vahan sandbox install)'}"
    )
    browser_msg = settings.browser_image or "not installed (vahan sandbox install --browser)"
    typer.echo(f"Browser image:  {browser_msg}")
    _show_policy(settings.policy)


sandbox_app = typer.Typer(no_args_is_help=True, help="The locked box scripts run in.")
app.add_typer(sandbox_app, name="sandbox")


@sandbox_app.command("install")
def sandbox_install(
    base: str = typer.Option(
        "docker.io/library/ubuntu:24.04", help="The base image the runtime is built on."
    ),
    browser: bool = typer.Option(
        False,
        "--browser",
        help="Also build a Chromium browser runtime image for scripts calling ctx.render().",
    ),
) -> None:
    """Build the runtime image with Podman. Scripts run only from this image, never installing."""
    settings = _load()

    async def build_image(binary_path: str, tag: str, *, with_browser: bool) -> str:
        context = Path(sandbox.__file__).parent
        code, out, err = await podman.run_podman(
            binary_path, "build",
            "--build-arg", f"BASE={base}",
            "--build-arg", f"WITH_BROWSER={1 if with_browser else 0}",
            "-t", tag, "-f", str(context / "Containerfile"), str(context),
            timeout=1800,
        )  # fmt: skip
        if code != 0:
            raise RuntimeError(f"The build failed:\n{(err or out)[-2000:]}")
        found = await podman.image_id(binary_path, tag)
        if found is None:
            raise RuntimeError("The image was built but cannot be found.")
        return found

    async def build() -> tuple[str, str | None, str]:
        probe = await podman.inspect_environment(settings.podman_path)
        if probe.path is None or probe.too_old:
            raise RuntimeError(probe.status_summary())
        if probe.info is None:
            if probe.uses_machine:
                ok, detail = await podman.ensure_machine(
                    probe.path,
                    init_if_missing=True,
                    start_stopped=True,
                    notify=typer.echo,
                )
                if not ok:
                    raise RuntimeError(detail)
                probe = await podman.inspect_environment(probe.path)
            if probe.info is None:
                raise RuntimeError(probe.status_summary())
        runtime_id = await build_image(
            probe.info.path,
            f"localhost/vahak-runtime:{__version__}",
            with_browser=False,
        )
        browser_id = (
            await build_image(
                probe.info.path,
                f"localhost/vahak-runtime-browser:{__version__}",
                with_browser=True,
            )
            if browser
            else None
        )
        return runtime_id, browser_id, probe.info.path

    try:
        image, browser_image, binary_path = asyncio.run(build())
    except RuntimeError as problem:
        _fail(str(problem))
    updates: dict = {"podman_path": binary_path, "runtime_image": image}
    if browser_image is not None:
        updates["browser_image"] = browser_image
    config.update(config.home(), **updates)
    typer.echo(f"Installed {image}. Now run `vahan sandbox check`.")
    if browser_image is not None:
        typer.echo(f"Installed browser runtime {browser_image}.")


async def _check() -> tuple[str, str, SandboxStatus, podman.PodmanInfo | None]:
    manager = SandboxManager(Gate(), _load)
    await manager.start()
    try:
        status = await manager.check()
    finally:
        await manager.stop()
    return status.status.value, manager.reason, status, manager.info


@sandbox_app.command("check")
def sandbox_check() -> None:
    """Start a test box and try to get out of it. Scripts only run if this passes."""
    state, reason, status, info = asyncio.run(_check())
    if info is not None and info.path:
        current = _load()
        if current.podman_path != info.path:
            config.update(config.home(), podman_path=info.path)
    typer.echo(f"Sandbox: {state}. {reason}.")
    if state == "ok":
        extra = [f"Podman {status.podman_version}"]
        if info is not None:
            extra.append(info.path)
            if info.machine_name:
                extra.append(f"machine {info.machine_name}")
            if info.desktop_path:
                extra.append("Podman Desktop")
        extra.append(f"image {status.image_digest}")
        typer.echo(", ".join(extra))
        typer.echo("Limits enforced: " + ", ".join(sorted(status.limits_enforced.model_dump())))
    raise typer.Exit(0 if state == "ok" else 1)


@sandbox_app.command("status")
def sandbox_status() -> None:
    """What `vahan run` will report to the server after its own check."""
    sandbox_check()


def _pack_folder_bundle(folder: Path) -> bytes:
    skip = {"__pycache__", ".git", ".pytest_cache"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(folder.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(folder)
            if any(part in skip or part.startswith(".DS_Store") for part in rel.parts):
                continue
            zf.write(path, rel.as_posix())
    return buf.getvalue()


async def _run_local_bundle(
    folder: Path,
    url: str,
    *,
    params: dict,
    settings: config.Settings,
    home_dir: Path,
) -> tuple[BundleManifest, object]:
    manifest_file = folder / "manifest.json"
    if not manifest_file.is_file():
        raise ValueError(f"missing manifest.json in {folder}")
    try:
        manifest = BundleManifest.model_validate_json(manifest_file.read_text(encoding="utf-8"))
    except (ValidationError, ValueError) as exc:
        raise ValueError(f"invalid manifest.json: {exc}") from None

    bundle_bytes = _pack_folder_bundle(folder)
    verify.check_archive(bundle_bytes, manifest.entrypoint)
    limits = verify.effective_limits(manifest.limits, settings.policy)
    if not settings.policy.execution:
        raise ValueError("local policy has execution=off")
    if why := policy.refusal(settings.policy, url):
        raise ValueError(f"blocked by local policy: {why}")

    parsed = urlsplit(url)
    target_host = (parsed.hostname or "").lower()
    hosts = {target_host, *(h.lower() for h in manifest.allowed_hosts)}
    hosts.discard("")

    local_gate = Gate()

    async def hop(hop_url: str) -> str | None:
        host = (urlsplit(hop_url).hostname or "").lower()
        if host not in hosts:
            return "host_not_allowed"
        try:
            await local_gate.preflight(settings.policy, hop_url)
        except GateRefused as refused:
            return refused.reason
        except GateFailed as failed:
            return failed.error
        return None

    manager = SandboxManager(local_gate, lambda: settings)
    await manager.start()
    try:
        await manager.check()
        if manager.status.status != SandboxState.ok:
            raise RuntimeError(f"sandbox is {manager.status.status.value}: {manager.reason}")
        needs_browser = manifest.needs_browser
        report = await manager.run(
            bundle=bundle_bytes,
            entrypoint=manifest.entrypoint,
            limits=limits,
            endpoint=url,
            params=params,
            hosts=hosts,
            window_s=float(limits.timeout_s),
            hop=hop,
            needs_browser=needs_browser,
        )
        return manifest, report
    finally:
        await manager.stop()


@sandbox_app.command("test")
def sandbox_test(
    folder: Path = typer.Argument(
        ..., help="Bundle directory containing manifest.json and entrypoint script."
    ),
    url: str = typer.Argument(..., help="Target endpoint URL to run against."),
    params: str = typer.Option("{}", "--params", help="JSON object of run parameters."),
) -> None:
    """Dry-run a local bundle folder against a URL inside this device's sandbox."""
    if not folder.is_dir():
        _fail(f"Not a directory: {folder}")
    try:
        parsed_params = json.loads(params)
    except ValueError as exc:
        _fail(f"--params must be valid JSON: {exc}")
    if not isinstance(parsed_params, dict):
        _fail("--params must be a JSON object")
    settings = _load()
    try:
        _manifest, report = asyncio.run(
            _run_local_bundle(
                folder,
                url,
                params=parsed_params,
                settings=settings,
                home_dir=config.home(),
            )
        )
    except (ValueError, verify.Rejected, RuntimeError) as exc:
        _fail(str(exc))

    for line in report.logs:
        typer.echo(f"[log] {line}")
    typer.echo(
        f"Navigations: {report.navigations}  "
        f"In: {report.stats.bytes_in}B  Out: {report.stats.bytes_out}B"
    )
    if report.endpoints:
        typer.echo(f"Extracted endpoints ({len(report.endpoints)}):")
        for ep in report.endpoints[:10]:
            typer.echo(f"  {ep}")
    for name in sorted(report.outputs):
        data = report.outputs[name]
        typer.echo(f"Output {name} ({len(data)} bytes):")
        preview = data.decode("utf-8", errors="replace")[:500]
        typer.echo(preview)
    if report.error:
        _fail(f"Script error ({report.error}): {report.message or ''}".strip())


def _show_policy(rules: config.Policy) -> None:
    typer.echo(f"Execution:      {'on' if rules.execution else 'off'}")
    typer.echo("Domains:        " + (", ".join(rules.allowed_domains) or "any public site"))
    typer.echo("Private network: " + ("refused" if rules.refuse_private_network else "ALLOWED"))
    typer.echo(f"Purge mode:     {rules.purge_mode} ({rules.purge_after_hours}h)")
    typer.echo("Tags:           " + (", ".join(rules.tags) or "none"))


@policy_app.command("show")
def policy_show() -> None:
    _show_policy(_load().policy)


@policy_app.command("set")
def policy_set(
    execution: str = typer.Option(None, help="on or off"),
    allow_domain: list[str] = typer.Option(
        None, help="Work only on these domains. Repeat it for more than one."
    ),
    any_domain: bool = typer.Option(False, "--any-domain", help="Clear the domain list."),
    private_network: str = typer.Option(
        None,
        help="refuse (the default) or allow requests to private and local addresses",
    ),
    purge_mode: str = typer.Option(
        None,
        help="off, reactive (delete after offload), or periodic (delete after hours)",
    ),
    purge_after_hours: int = typer.Option(
        None, min=1, help="With periodic purge: hours to keep local pages."
    ),
    tag: list[str] = typer.Option(
        None,
        "--tag",
        help="Node capability/region tag (e.g. us-east). Repeat for more.",
    ),
    clear_tags: bool = typer.Option(False, "--clear-tags", help="Clear node tags."),
) -> None:
    """Change your rules. A running Vahan applies them from its next request."""
    _load()
    changes: dict = {}
    if execution is not None:
        if execution not in ("on", "off"):
            _fail("--execution takes on or off")
        changes["execution"] = execution == "on"
    if private_network is not None:
        if private_network not in ("refuse", "allow"):
            _fail("--private-network takes refuse or allow")
        changes["refuse_private_network"] = private_network == "refuse"
        if private_network == "allow":
            typer.secho(
                "Your server's pilot can now make this machine request things on your "
                "own network, such as your router.",
                fg="yellow",
                err=True,
            )
    if any_domain:
        changes["allowed_domains"] = []
    elif allow_domain:
        changes["allowed_domains"] = list(allow_domain)
    if purge_mode is not None:
        if purge_mode not in ("off", "reactive", "periodic"):
            _fail("--purge-mode takes off, reactive, or periodic")
        changes["purge_mode"] = purge_mode
    if purge_after_hours is not None:
        changes["purge_after_hours"] = purge_after_hours
    if clear_tags:
        changes["tags"] = []
    elif tag:
        changes["tags"] = list(tag)
    try:
        _show_policy(config.set_policy(config.home(), **changes))
    except config.ConfigError as problem:
        _fail(str(problem))


@app.command("rotate-token")
def rotate_token() -> None:
    """Get a new device token. The old one stops working after 5 minutes."""
    settings = _paired()

    async def rotate() -> str:
        client = Client(settings.server_url, settings.token)
        try:
            return (await client.rotate_token()).token
        finally:
            await client.close()

    try:
        token = asyncio.run(rotate())
    except (Unreachable, ServerError) as problem:
        _fail(str(problem))
    config.update(config.home(), token=token)
    typer.echo("The token has been replaced.")


@app.command("log")
def show_log(lines: int = typer.Option(50, help="How many of the latest requests.")) -> None:
    """Every request this machine made, or refused, for the server."""
    store = Store(config.home())
    for at, outcome, http_status, size, url in store.recent_requests(lines):
        typer.echo(f"{at}  {outcome:<24} {http_status or '-':<4} {size or 0:>9}  {url}")
    store.close()


if __name__ == "__main__":
    app()

# Vahan (The Worker)

Open-source worker node for [Vahak](https://github.com/vahak-tech/vahak). Runs Ed25519-signed bundles inside locked, rootless Podman containers with `nftables` egress isolation, local owner policies (`vahan policy`), `robots.txt` compliance, and cgroup resource limits.

Contains no server code and depends only on [`vahak-protocol`](https://pypi.org/project/vahak-protocol/).

## Installation

Requires Python 3.10+ and Podman 4.4+ (CLI or Podman Desktop on Linux, macOS, and Windows).

```sh
pip install vahan
# or with uv:
uv tool install vahan
```

## Quick Start

```sh
vahan pair https://vahak.example.org --code <code from the dashboard>
vahan sandbox install          # add --browser for headless Chromium / ctx.render()
vahan sandbox check            # verifies egress lock & resource limits before running
vahan run
```

Local owner safety rules can be inspected or restricted at any time:

```sh
vahan policy show
vahan policy set --allow-domain example.com --execution on
vahan status
```

## Development

```sh
uv sync
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
uv run python tools/check_wheel.py
```

See [`CHANGELOG.md`](CHANGELOG.md) for release history.

## License

Licensed under the [Apache License 2.0](LICENSE).

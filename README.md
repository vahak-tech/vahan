# Vahan (The Worker)

Open-source worker node for [Vahak](https://vahak.tech). Runs signed bundles on your machine inside a locked, rootless Podman container with `nftables` egress isolation, local owner policies (`vahan policy`), `robots.txt` compliance, and cgroup resource limits.

Contains no server code.

## Setup & Usage

Requires Python 3.10+ and Podman 4.4+ (CLI or Podman Desktop).

```sh
uv sync
uv run vahan pair https://vahak.example.org --code <code from the dashboard>
uv run vahan sandbox install          # add --browser to include headless Chromium for ctx.render()
uv run vahan sandbox check            # must report "ok" before scripts run
uv run vahan run
```

## Development

```sh
uv run pytest -q
uv run ruff check . && uv run ruff format --check .
uv run python tools/check_wheel.py
```

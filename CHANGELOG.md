# Changelog

All notable changes to `vahan` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this package adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-10

### Added
- **Protocol v2.1 runtime support (`vahan.grant_loop`, `vahan.heartbeat`):** Upgraded `vahak-protocol` dependency to `>=0.2,<0.3`, forwarded sandbox script `logs` on attempt results, and emitted operator-configured `Policy.tags` in `HeartbeatRequest.tags`.
- **Node capability & region tags (`vahan.config`, `vahan.cli`):** Added validated `Policy.tags` configuration and `vahan policy set --tag <t>` / `--clear-tags` CLI flags.
- **Container HTML/Markdown/PDF utilities (`vahan.sandbox.Containerfile`, `harness.ctx`):** Added `beautifulsoup4`, `markdownify`, and `pypdf` to the container runtime image along with `ctx.markdown()` / `Response.markdown()`, `ctx.pdf_text()`, `ctx.save_text()`, and `ctx.save_bytes()`.
- **Multi-artifact deterministic ZIP packing (`vahan.grant_loop`):** When scripts produce multiple output files, packs them into a deterministic ZIP archive for canonical `content_hash` and relay/offload transport while keeping single-file raw bytes intact.
- **Local dry-run CLI (`vahan sandbox test <folder> <url>`):** Packs and executes a local bundle directory against a URL under owner policy & sandbox constraints without needing a server connection.

## [0.1.0] - 2026-12-10

Initial public release of the open-source (Apache-2.0) Vahan worker node targeting `vahak-protocol` `2.0`.

### Added
- **Worker CLI & lifecycle (`vahan.cli`, `vahan.grant_loop`):** Commands for `vahan pair`, `vahan run`, `vahan status`, `vahan policy`, and `vahan sandbox install|check|status` with single-instance locking, SSE command stream handling, token rotation recovery, and offline durable outbox retries (`vahan.outbox`).
- **Cross-platform Podman sandbox (`vahan.sandbox`):** Locked rootless container execution with `nftables` egress isolation, local HTTP CONNECT proxy enforcing single granted navigations and host allowlists, memory/CPU/PID/timeout/output cgroup limits, self-check (`vahan sandbox check`), and Podman Machine / Podman Desktop integration for Linux, macOS, and Windows.
- **Browser rendering support:** Optional `vahan sandbox install --browser` runtime image bundling Playwright + Chromium for scripts calling `ctx.render()` alongside `ctx.fetch()`.
- **Politeness & compliance (`vahan.gate`, `vahan.pacing`, `vahan.policy`):** Automatic `robots.txt` fetching and enforcement, per-host / registrable-domain pacing windows, anti-bot challenge detection without bypasses, and local owner domain/private-network policies.
- **Ed25519 verification (`vahan.sandbox.verify`):** Pinned pilot public-key signature checks for signed script bundles plus signed live `rotate_pilot_key` command handling.
- **Edge storage, offload & relay (`vahan.pages`):** Compressed gzip page storage (`~/.config/vahan/pages`), reactive and periodic S3/server uploads, on-demand Data Relay streaming, and server-coordinated or local purge execution.

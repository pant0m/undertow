# Changelog

All notable changes to Undertow are documented in this file.

## [0.4.0] - 2026-12-28

### Added
- **Multi-Protocol Transport Suite**: Added `grpc`/`grpcs` (HTTP/2 ALPN `h2`), `icmp` (IPv4 & IPv6 Echo SR-ARQ), `dns` (Base32 QNAME/TXT) & `doh` (RFC 8484 TLS 1.3), Covert `WireProfile` decoy fallback with bucketed padding, and enterprise upstream proxy chains (HTTP/SOCKS5/NTLMv2/system proxy auto-discovery).
- **Proxy Pools, Multi-Tenant Accounts & L3 TUN**:
  - Dual-protocol single-port SOCKS5 + HTTP CONNECT listeners with multi-node proxy pools (`lowest_rtt`, `round_robin`, `weighted`, `failover`) and domain/CIDR split-routing rules.
  - Multi-tenant proxy accounts (PBKDF2-HMAC-SHA256, expiry, concurrency/bandwidth/byte quotas, node & CIDR allowlists) plus OpenResty-compatible entry IP knock allowlist (`/api/v1/allowlist/knock`) and egress ACL SSRF protection.
  - Dynamic L3 TUN virtual interfaces with per-CIDR subnet routing to individual nodes or proxy pools.
- **Web Console V4 & Enterprise Operations**:
  - Strict-CSP (`0` inline styles/scripts), light/dark responsive Web Console (`--web-manage`, `--web-allow-exec`) with RBAC (`viewer` / `operator` / `admin`), Topology graph & compact tree, and live SSE state sync.
  - Server-hosted cross-platform one-line installer (`--node-bins-dir`, short-lived `_utb` tokens indistinguishable from decoy probes, dual SHA-256 verification) and one-click direct push of hosted `undertow-node` binaries to online nodes.
  - Multi-NIC LAN IP & OS/Arch reporting in `MyInfo` (backward-compatible optional wire trailer) with one-click LAN IP chips in Topology drawer and Cascade Guide.
  - Cross-platform native PTY interactive shell (`portable-pty`, `SHELL_RESIZE` ioctl sync, raw TTY keystrokes, strict-CSP ANSI SGR color rendering, automatic pipe fallback).
  - Admin-only Web Console management for `operators.toml` (`0600` atomic writes, one-time token & isolated API key rotation, instant targeted session invalidation).
  - Prometheus `/metrics`, 10-minute throughput trend charts, SSRF-hardened multi-channel alert webhooks (Feishu, DingTalk, Telegram, Slack, generic HTTPS), and Primary/Standby HA state synchronization with failover promotion.

### Changed
- Upgraded wire protocol bijection to 58 message types (`0..=57`, including `SHELL_RESIZE`) while preserving zero-decrypt multi-hop relay forwarding.
- Unified server & node zero-argument config autoloading (`server.toml` / `node.toml`) and multi-upstream failover (`connect_endpoints`) with server-side `desired_tunnels` and `desired_cascades` auto-restore.

### Fixed
- Prevented `downstream.tls_enable` from leaking from WSS/gRPCS upstream settings into `raw` cascade child listeners.
- Fixed live SSE and WebSocket terminal sessions to read live `auth_revision` on mutation so creating/rotating other operators never disconnects unaffected admins, and guarded self-rotation against premature `/login` redirects before copying one-time tokens.
- Eliminated Windows ConPTY shutdown deadlocks, Unix PTY grandchild FD/thread leaks (`killpg` teardown), and Windows `ipconfig` subnet-mask/default-gateway misreporting.

### Security
- Strictly validated `MyInfo.lan_ips` via `IpAddr::parse` and allowlisted `os`/`arch` characters to prevent shell command injection in cascade CLI helpers.
- Enforced strict credential separation (`token_sha256 != api_key_sha256`), `Cache-Control: no-store` on credential endpoints, `0600` private file permissions, mandatory HTTPS for non-loopback Web Console binds, and `#![forbid(unsafe_code)]` across the entire workspace.

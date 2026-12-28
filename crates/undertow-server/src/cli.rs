use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "undertow-server",
    about = "Undertow multi-hop tunnel server and controller console"
)]
pub struct CliArgs {
    /// Data-plane fleet secret passphrase (prefer --secret-file or UNDERTOW_SECRET)
    #[arg(short = 's', long = "secret", default_value = "")]
    pub secret: String,

    /// File containing the data-plane fleet secret (must be owner-only 0600/0400 on Unix)
    #[arg(long = "secret-file")]
    pub secret_file: Option<PathBuf>,

    /// Passive listen port or ip:port
    #[arg(short = 'l', long = "listen")]
    pub listen: Option<String>,

    /// Active target node address(es) (ip:port); repeat `-c` to connect multiple roots concurrently
    #[arg(short = 'c', long = "connect")]
    pub connect: Vec<String>,

    /// SOCKS5 proxy address for active connections (ip:port)
    #[arg(long = "socks5-proxy", default_value = "")]
    pub socks5_proxy: String,

    /// SOCKS5 proxy username
    #[arg(long = "socks5-proxyu", default_value = "")]
    pub socks5_proxyu: String,

    /// SOCKS5 proxy password
    #[arg(long = "socks5-proxyp", default_value = "")]
    pub socks5_proxyp: String,

    /// HTTP CONNECT proxy address for active connections (ip:port or URI)
    #[arg(long = "http-proxy", default_value = "")]
    pub http_proxy: String,

    /// Unified upstream egress proxy spec (`auto`, `http://`, `ntlm://`, `socks5://`, or `;`-separated chain)
    #[arg(long = "proxy", default_value = "")]
    pub proxy: String,

    /// Downstream wire mode: raw, ws, wss, grpc, grpcs, quic, icmp, dns, doh, or http (legacy)
    #[arg(long = "down", default_value = "raw")]
    pub down: String,

    /// SNI / WS domain name
    #[arg(long = "domain", default_value = "")]
    pub domain: String,

    /// Enable TLS transport
    #[arg(long = "tls-enable", default_value_t = false)]
    pub tls_enable: bool,

    /// Require standard WebPKI TLS certificate + hostname verification on active TLS connections
    #[arg(long = "tls-webpki", default_value_t = false)]
    pub tls_webpki: bool,

    /// Covert WireProfile (`preset` name or TOML file path, e.g. default-api or profile.toml)
    #[arg(long = "profile")]
    pub profile: Option<String>,

    /// TLS certificate chain PEM file for downstream listener
    #[arg(long = "tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// TLS private key PEM file for downstream listener (0600 recommended)
    #[arg(long = "tls-key")]
    pub tls_key: Option<PathBuf>,

    /// SHA-256 fingerprint pin for active outbound TLS peer certificate (hex)
    #[arg(long = "tls-pin-sha256")]
    pub tls_pin_sha256: Option<String>,

    /// Custom WebSocket upgrade path, gRPC service path, or DoH path (e.g. /dns-query)
    #[arg(long = "ws-path")]
    pub ws_path: Option<String>,

    /// DNS tunnel zone suffix for `dns` / `doh` transport modes
    #[arg(long = "dns-zone", default_value = "t.undertow.local")]
    pub dns_zone: String,

    /// Persistent server Ed25519 identity file (0600); generated if missing
    #[arg(long = "id-file", alias = "identity-file")]
    pub id_file: Option<PathBuf>,

    /// Persistent node revocation list JSON file (0600); defaults next to --id-file when set
    #[arg(long = "revocation-file")]
    pub revocation_file: Option<PathBuf>,

    /// Independent management-plane token for TCP --control-addr (never reuses -s)
    #[arg(long = "admin-token")]
    pub admin_token: Option<String>,

    /// File containing the TCP management --admin-token (0600-verified; or UNDERTOW_ADMIN_TOKEN env)
    #[arg(long = "admin-token-file")]
    pub admin_token_file: Option<PathBuf>,

    /// Structured JSONL security audit log path (0600 on Unix)
    #[arg(long = "audit-log")]
    pub audit_log: Option<PathBuf>,

    /// Operators TOML file (`version = 1`, 0600, hashed token_sha256 entries for RBAC)
    #[arg(long = "operators-file")]
    pub operators_file: Option<PathBuf>,

    /// Enable local read-only HTTP monitoring console (loopback by default)
    #[arg(long = "web-console", default_value_t = false)]
    pub web_console: bool,

    /// Enable read/write web management console (requires named operators.toml for write access)
    #[arg(long = "web-manage", default_value_t = false)]
    pub web_manage: bool,

    /// Enable Web interactive Shell/SSH terminal (requires --web-manage and named admin)
    #[arg(long = "web-allow-exec", default_value_t = false)]
    pub web_allow_exec: bool,

    /// Bind address for web console (enables monitor console when explicitly passed)
    #[arg(long = "web-bind", default_value = "127.0.0.1:7070")]
    pub web_bind: String,

    /// `0600` file for web console fallback viewer token (auto-generated if missing)
    #[arg(long = "web-token-file")]
    pub web_token_file: Option<PathBuf>,

    /// Legacy flag retained for compatibility; non-loopback binds now require HTTPS or trusted proxy
    #[arg(long = "web-allow-nonloopback", default_value_t = false)]
    pub web_allow_nonloopback: bool,

    /// PEM certificate chain for native HTTPS web console (required for direct non-loopback bind)
    #[arg(long = "web-tls-cert")]
    pub web_tls_cert: Option<PathBuf>,

    /// PEM private key for native HTTPS web console
    #[arg(long = "web-tls-key")]
    pub web_tls_key: Option<PathBuf>,

    /// Trust a co-located HTTPS reverse proxy (requires --web-public-origin https://...)
    #[arg(long = "web-trusted-proxy", default_value_t = false)]
    pub web_trusted_proxy: bool,

    /// Exact external HTTPS origin when behind a trusted reverse proxy (e.g. https://panel.example.com)
    #[arg(long = "web-public-origin")]
    pub web_public_origin: Option<String>,

    /// Optional allowlisted server directory for server-local file browser/transfer
    #[arg(long = "web-file-root")]
    pub web_file_root: Option<PathBuf>,

    /// Staging partial-file suffix override on downloads/uploads received by server
    #[arg(long = "staging-suffix")]
    pub staging_suffix: Option<String>,

    /// TOML configuration file (version = 1 or 2; owner-only permissions required on Unix)
    #[arg(long = "config", global = true)]
    pub config: Option<PathBuf>,

    /// Require per-node V3 certificates (disable legacy PSK handshakes; fail-closed)
    #[arg(long = "require-cert", default_value_t = false)]
    pub require_cert: bool,

    /// Enable fleet registry & certificate issuance (default true in CLI; kept for explicitness)
    #[arg(long = "enable-fleet", default_value_t = true, action = clap::ArgAction::Set)]
    pub enable_fleet: bool,

    /// Explicitly disallow legacy PSK nodes (same as --require-cert for handshakes)
    #[arg(long = "no-legacy-psk", default_value_t = false)]
    pub no_legacy_psk: bool,

    /// Fleet registry persistence file (`0600`); defaults next to --id-file
    #[arg(long = "fleet-state")]
    pub fleet_state: Option<PathBuf>,

    /// Import a signed fleet snapshot JSON/hex file at startup (cold standby)
    #[arg(long = "fleet-snapshot")]
    pub fleet_snapshot: Option<PathBuf>,

    /// Cold standby read-only mode: reject enroll/issue/revoke mutations
    #[arg(long = "fleet-read-only", default_value_t = false)]
    pub fleet_read_only: bool,

    /// Disable online token enrollment on listeners (offline issue-cert still works)
    #[arg(long = "disable-enroll", default_value_t = false)]
    pub disable_enroll: bool,

    /// Import a dual-signed rotation record at startup (repeatable)
    #[arg(long = "rotation-file")]
    pub rotation_file: Vec<PathBuf>,

    /// Send periodic heartbeat packet to root node
    #[arg(long = "heartbeat", default_value_t = false)]
    pub heartbeat: bool,

    /// Heartbeat send interval in seconds (default 10)
    #[arg(long = "heartbeat-interval")]
    pub heartbeat_interval: Option<u64>,

    /// Maximum idle seconds before severing an unresponsive root link (0 disables idle timeout)
    #[arg(long = "heartbeat-timeout")]
    pub heartbeat_timeout: Option<u64>,

    /// Disable native root link reconnect (exit session handling on root drop instead of reconnecting)
    #[arg(long = "no-root-reconnect", default_value_t = false)]
    pub no_root_reconnect: bool,

    /// Persistent desired tunnels state file (`0600`, defaults next to --id-file)
    #[arg(long = "tunnels-state")]
    pub tunnels_state: Option<PathBuf>,

    /// Disable automatic replay of persisted SOCKS5/Forward/Backward rules when nodes reconnect
    #[arg(long = "no-auto-restore-tunnels", default_value_t = false)]
    pub no_auto_restore_tunnels: bool,

    /// Require per-user API-Key dynamic IP allowlist (`curl /api/v1/allowlist/knock`) for SOCKS5/Forward (default off)
    #[arg(long = "proxy-require-allowlist", default_value_t = false)]
    pub proxy_require_allowlist: bool,

    /// Active root reconnect interval in seconds
    #[arg(long = "reconnect-interval", default_value_t = 2)]
    pub reconnect_interval: u64,

    /// Command(s) to execute sequentially once root link is online; exits when all finish
    #[arg(short = 'e', long = "exec")]
    pub exec: Vec<String>,

    /// Keep executing `--exec` commands even if one fails
    #[arg(long = "continue-on-error", default_value_t = false)]
    pub continue_on_error: bool,

    /// Exit with non-zero status code if a command fails (also applies to stdin batch mode)
    #[arg(long = "strict", default_value_t = false)]
    pub strict: bool,

    /// Enter REPL immediately without waiting for initial root node connection
    #[arg(long = "no-wait", default_value_t = false)]
    pub no_wait: bool,

    /// Timeout in seconds to wait for initial root connection before REPL/batch execution
    #[arg(long = "ready-timeout", default_value_t = 30)]
    pub ready_timeout: u64,

    /// Run continuously as a background/service daemon (never exits on stdin EOF; attach via `undertow-server attach`)
    #[arg(long = "daemon", default_value_t = false)]
    pub daemon: bool,

    /// Local Unix domain socket path for `undertow-server attach` (0600 permissions)
    #[arg(long = "control-socket")]
    pub control_socket: Option<PathBuf>,

    /// TCP control endpoint (ip:port) for `attach`; requires an independent non-empty --admin-token
    #[arg(long = "control-addr")]
    pub control_addr: Option<String>,

    /// High-availability controller role: standalone (default), primary, or standby
    #[arg(long = "ha-role", default_value = "standalone")]
    pub ha_role: String,

    /// Primary controller base URL (https://... or loopback http://...) pulled by Standby
    #[arg(long = "ha-primary-url")]
    pub ha_primary_url: Option<String>,

    /// `0600` admin bearer token file used by Standby to authenticate HA sync requests
    #[arg(long = "ha-sync-token-file")]
    pub ha_sync_token_file: Option<PathBuf>,

    /// Standby HA synchronization interval in seconds (1..=300, default 10)
    #[arg(long = "ha-sync-interval", default_value_t = 10)]
    pub ha_sync_interval: u64,

    /// Optional 64-hex SHA-256 TLS certificate fingerprint pin for Standby -> Primary HTTPS sync
    #[arg(long = "ha-tls-pin-sha256")]
    pub ha_tls_pin_sha256: Option<String>,

    /// Auto-promote Standby to Primary after N consecutive sync failures (0 = manual only)
    #[arg(long = "ha-auto-promote", default_value_t = 0)]
    pub ha_auto_promote: u32,

    #[command(subcommand)]
    pub command: Option<ServerSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum ServerSubcommand {
    /// One-command setup: create 0700 data dir, server.id, admin token, operators.toml, and server.toml
    Init(InitCliArgs),

    /// Attach an interactive or batch console to a running resident undertow-server daemon
    Attach(AttachCliArgs),

    /// Generate an operator token file (0600) and print TOML hashed entry for operators.toml
    OperatorToken(OperatorTokenCliArgs),

    /// Issue a server-signed TTL listener restore grant JSON for `restore_listeners = "auto"`
    RestoreGrant(RestoreGrantCliArgs),

    /// Mint a one-time enrollment token file (0600)
    EnrollToken(EnrollTokenCliArgs),

    /// Offline-issuance of a signed node credential bundle (0600)
    IssueCert(IssueCertCliArgs),

    /// Export a root-signed fleet state snapshot for cold standby
    FleetSnapshot(FleetSnapshotCliArgs),

    /// Import a root-signed fleet state snapshot into local registry
    FleetImport(FleetImportCliArgs),
}

#[derive(Debug, Args)]
pub struct InitCliArgs {
    /// Directory to store generated 0600 keys, operators.toml, and server.toml
    #[arg(long = "dir", default_value = "undertow-data")]
    pub dir: PathBuf,
    /// Node data-plane listen address (port or ip:port)
    #[arg(short = 'l', long = "listen", default_value = "0.0.0.0:9000")]
    pub listen: String,
    /// Node data-plane wire protocol: raw (TCP), ws, wss, or quic (UDP)
    #[arg(long = "down", default_value = "raw")]
    pub down: String,
    /// Enable outer TLS transport (auto-enabled for wss and quic)
    #[arg(long = "tls-enable", default_value_t = false)]
    pub tls_enable: bool,
    /// Web console bind address
    #[arg(long = "web-bind", default_value = "127.0.0.1:7070")]
    pub web_bind: String,
    /// Enable admin-only WebSocket interactive terminal in generated server.toml
    #[arg(long = "web-exec", default_value_t = false)]
    pub web_exec: bool,
    /// Native HTTPS cert chain for web console (pair with --web-tls-key)
    #[arg(long = "web-tls-cert")]
    pub web_tls_cert: Option<PathBuf>,
    /// Native HTTPS private key for web console (pair with --web-tls-cert)
    #[arg(long = "web-tls-key")]
    pub web_tls_key: Option<PathBuf>,
    /// Public HTTPS origin when behind a local reverse proxy (auto-enables web_trusted_proxy)
    #[arg(long = "web-public-origin")]
    pub web_public_origin: Option<String>,
    /// Enable opt-in per-user API-Key dynamic IP allowlist for SOCKS5/Forward entry
    #[arg(long = "allowlist", default_value_t = false)]
    pub allowlist: bool,
    /// Name of the initial admin operator in operators.toml
    #[arg(long = "admin-name", default_value = "admin")]
    pub admin_name: String,
    /// Overwrite existing server.toml / operators.toml (preserves existing server.id)
    #[arg(long = "force", default_value_t = false)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct EnrollTokenCliArgs {
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,
    #[arg(long = "out")]
    pub out: PathBuf,
    #[arg(long = "ttl-secs", default_value_t = 600)]
    pub ttl_secs: u64,
    #[arg(long = "scopes", default_value = "relay")]
    pub scopes: String,
}

#[derive(Debug, Args)]
pub struct IssueCertCliArgs {
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,
    #[arg(long = "node-pubkey")]
    pub node_pubkey: String,
    #[arg(long = "out")]
    pub out: PathBuf,
    #[arg(long = "uuid")]
    pub uuid: Option<String>,
    #[arg(long = "ttl-secs")]
    pub ttl_secs: Option<u64>,
    #[arg(long = "scopes", default_value = "relay")]
    pub scopes: String,
    #[arg(long = "fleet-state")]
    pub fleet_state: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct FleetSnapshotCliArgs {
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,
    #[arg(long = "out")]
    pub out: PathBuf,
    #[arg(long = "fleet-state")]
    pub fleet_state: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct FleetImportCliArgs {
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,
    #[arg(long = "snapshot")]
    pub snapshot: PathBuf,
    #[arg(long = "fleet-state")]
    pub fleet_state: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RestoreGrantCliArgs {
    #[arg(long = "id-file")]
    pub id_file: Option<PathBuf>,
    #[arg(long = "uuid")]
    pub uuid: String,
    #[arg(long = "listen")]
    pub listen: String,
    #[arg(long = "out")]
    pub out: PathBuf,
    #[arg(long = "ttl-secs", default_value_t = 3600)]
    pub ttl_secs: u64,
}

#[derive(Debug, Args)]
pub struct OperatorTokenCliArgs {
    #[arg(long = "name")]
    pub name: String,
    #[arg(long = "role", default_value = "viewer")]
    pub role: String,
    #[arg(long = "out")]
    pub out: PathBuf,
    /// Optional separate `0600` file for isolated proxy-allowlist knock API key (`api_key_sha256`)
    #[arg(long = "api-key-out")]
    pub api_key_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AttachCliArgs {
    /// `0600` file containing an operator token to log in before running `-e` commands
    #[arg(long = "operator-token-file")]
    pub operator_token_file: Option<PathBuf>,
    /// Unix domain control socket path of the resident daemon
    #[arg(long = "control-socket")]
    pub control_socket: Option<PathBuf>,

    /// TCP control address (ip:port) of the resident daemon (requires --admin-token)
    #[arg(long = "control-addr")]
    pub control_addr: Option<String>,

    /// Legacy shared secret flag (not accepted on TCP --control-addr; Unix sockets use 0600 ACL)
    #[arg(short = 's', long = "secret")]
    pub secret: Option<String>,

    /// Management-plane token for TCP --control-addr (or UNDERTOW_ADMIN_TOKEN env)
    #[arg(long = "admin-token")]
    pub admin_token: Option<String>,

    /// File containing the management token for TCP --control-addr (0600-verified)
    #[arg(long = "admin-token-file")]
    pub admin_token_file: Option<PathBuf>,

    /// Emit newline-delimited JSON events on stdout (no ANSI colors; credentials redacted)
    #[arg(long = "json", default_value_t = false)]
    pub json: bool,

    /// Command(s) to execute sequentially against the daemon before detaching
    #[arg(short = 'e', long = "exec")]
    pub exec: Vec<String>,

    /// Keep executing `--exec` commands even if one fails
    #[arg(long = "continue-on-error", default_value_t = false)]
    pub continue_on_error: bool,

    /// Exit with non-zero status code if a command fails
    #[arg(long = "strict", default_value_t = false)]
    pub strict: bool,
}

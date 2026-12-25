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

    /// HTTP CONNECT proxy address for active connections (ip:port)
    #[arg(long = "http-proxy", default_value = "")]
    pub http_proxy: String,

    /// Downstream wire mode: raw, ws, quic, or http (legacy)
    #[arg(long = "down", default_value = "raw")]
    pub down: String,

    /// SNI / WS domain name
    #[arg(long = "domain", default_value = "")]
    pub domain: String,

    /// Enable TLS transport
    #[arg(long = "tls-enable", default_value_t = false)]
    pub tls_enable: bool,

    /// TLS certificate chain PEM file for downstream listener
    #[arg(long = "tls-cert")]
    pub tls_cert: Option<PathBuf>,

    /// TLS private key PEM file for downstream listener (0600 recommended)
    #[arg(long = "tls-key")]
    pub tls_key: Option<PathBuf>,

    /// SHA-256 fingerprint pin for active outbound TLS peer certificate (hex)
    #[arg(long = "tls-pin-sha256")]
    pub tls_pin_sha256: Option<String>,

    /// Custom WebSocket upgrade path (standard RFC 6455)
    #[arg(long = "ws-path")]
    pub ws_path: Option<String>,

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

    /// TOML configuration file (version = 1; owner-only permissions required on Unix)
    #[arg(long = "config", global = true)]
    pub config: Option<PathBuf>,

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

    #[command(subcommand)]
    pub command: Option<ServerSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum ServerSubcommand {
    /// Attach an interactive or batch console to a running resident undertow-server daemon
    Attach(AttachCliArgs),
}

#[derive(Debug, Args)]
pub struct AttachCliArgs {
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

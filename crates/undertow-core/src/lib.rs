pub mod file_transfer;
pub mod flags;
pub mod mux;
pub mod topology;
pub mod utils;

pub use file_transfer::{
    set_staging_suffix_override, staging_part_path_with, validate_staging_suffix, FileProgress,
    ProgressCallback,
};
pub use flags::{collect_explicit_flags, normalize_cli_flags};
pub use mux::{wait_closed, MetricsSnapshot, StreamMux, TunnelMetrics};
pub use topology::{NodeRecord, Topology};
pub use utils::{
    compute_slice_count, expand_bind_spec, extract_host, format_bytes, generate_node_uuid,
    normalize_bind_addr, parse_listen_addr, port_key, resolve_tls_domain, system_host_and_user,
    utf8_to_gbk, validate_nonzero_port_spec, CoreError, GbkStreamDecoder, FILE_SLICE_SIZE,
};

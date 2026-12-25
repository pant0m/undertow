use anyhow::{bail, ensure, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_CONTROL_FRAME_LEN: usize = 4 * 1024 * 1024;

const TAG_CLIENT_HELLO: u8 = 1;
const TAG_CLIENT_EXEC: u8 = 2;
const TAG_CLIENT_PROMPT_REPLY: u8 = 3;
const TAG_CLIENT_INTERRUPT: u8 = 4;
const TAG_CLIENT_EOF: u8 = 5;

const TAG_SERVER_WELCOME: u8 = 101;
const TAG_SERVER_ASYNC_LINES: u8 = 102;
const TAG_SERVER_PROMPT_REQ: u8 = 103;
const TAG_SERVER_COMMAND_DONE: u8 = 104;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    Hello { color: bool },
    ExecuteLine { line: String },
    PromptReply { answer: Option<String> },
    Interrupt,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    Welcome {
        prompt: String,
        selected_node: Option<usize>,
        in_session: bool,
        node_ids: Vec<usize>,
    },
    AsyncLines {
        lines: Vec<String>,
    },
    PromptReq {
        pre_lines: Vec<String>,
        prompt: String,
    },
    CommandDone {
        lines: Vec<String>,
        ok: bool,
        exit: bool,
        server_shutdown: bool,
        prompt: String,
        selected_node: Option<usize>,
        in_session: bool,
        node_ids: Vec<usize>,
    },
}

impl ClientFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::Hello { color } => {
                out.push(TAG_CLIENT_HELLO);
                put_bool(&mut out, *color);
            }
            Self::ExecuteLine { line } => {
                out.push(TAG_CLIENT_EXEC);
                put_str(&mut out, line);
            }
            Self::PromptReply { answer } => {
                out.push(TAG_CLIENT_PROMPT_REPLY);
                match answer {
                    Some(s) => {
                        put_bool(&mut out, true);
                        put_str(&mut out, s);
                    }
                    None => put_bool(&mut out, false),
                }
            }
            Self::Interrupt => out.push(TAG_CLIENT_INTERRUPT),
            Self::Eof => out.push(TAG_CLIENT_EOF),
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(buf);
        match cur.get_u8()? {
            TAG_CLIENT_HELLO => Ok(Self::Hello {
                color: cur.get_bool()?,
            }),
            TAG_CLIENT_EXEC => Ok(Self::ExecuteLine {
                line: cur.get_str()?,
            }),
            TAG_CLIENT_PROMPT_REPLY => {
                let has = cur.get_bool()?;
                let answer = if has { Some(cur.get_str()?) } else { None };
                Ok(Self::PromptReply { answer })
            }
            TAG_CLIENT_INTERRUPT => Ok(Self::Interrupt),
            TAG_CLIENT_EOF => Ok(Self::Eof),
            other => bail!("unknown control client frame tag {other}"),
        }
    }
}

impl ServerFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        match self {
            Self::Welcome {
                prompt,
                selected_node,
                in_session,
                node_ids,
            } => {
                out.push(TAG_SERVER_WELCOME);
                put_str(&mut out, prompt);
                put_opt_usize(&mut out, *selected_node);
                put_bool(&mut out, *in_session);
                put_usize_vec(&mut out, node_ids);
            }
            Self::AsyncLines { lines } => {
                out.push(TAG_SERVER_ASYNC_LINES);
                put_str_vec(&mut out, lines);
            }
            Self::PromptReq { pre_lines, prompt } => {
                out.push(TAG_SERVER_PROMPT_REQ);
                put_str_vec(&mut out, pre_lines);
                put_str(&mut out, prompt);
            }
            Self::CommandDone {
                lines,
                ok,
                exit,
                server_shutdown,
                prompt,
                selected_node,
                in_session,
                node_ids,
            } => {
                out.push(TAG_SERVER_COMMAND_DONE);
                put_str_vec(&mut out, lines);
                put_bool(&mut out, *ok);
                put_bool(&mut out, *exit);
                put_bool(&mut out, *server_shutdown);
                put_str(&mut out, prompt);
                put_opt_usize(&mut out, *selected_node);
                put_bool(&mut out, *in_session);
                put_usize_vec(&mut out, node_ids);
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut cur = Cursor::new(buf);
        match cur.get_u8()? {
            TAG_SERVER_WELCOME => Ok(Self::Welcome {
                prompt: cur.get_str()?,
                selected_node: cur.get_opt_usize()?,
                in_session: cur.get_bool()?,
                node_ids: cur.get_usize_vec()?,
            }),
            TAG_SERVER_ASYNC_LINES => Ok(Self::AsyncLines {
                lines: cur.get_str_vec()?,
            }),
            TAG_SERVER_PROMPT_REQ => Ok(Self::PromptReq {
                pre_lines: cur.get_str_vec()?,
                prompt: cur.get_str()?,
            }),
            TAG_SERVER_COMMAND_DONE => Ok(Self::CommandDone {
                lines: cur.get_str_vec()?,
                ok: cur.get_bool()?,
                exit: cur.get_bool()?,
                server_shutdown: cur.get_bool()?,
                prompt: cur.get_str()?,
                selected_node: cur.get_opt_usize()?,
                in_session: cur.get_bool()?,
                node_ids: cur.get_usize_vec()?,
            }),
            other => bail!("unknown control server frame tag {other}"),
        }
    }
}

pub async fn write_client_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &ClientFrame,
) -> Result<()> {
    write_raw_frame(w, &frame.encode()).await
}

pub async fn write_server_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &ServerFrame,
) -> Result<()> {
    write_raw_frame(w, &frame.encode()).await
}

pub async fn read_client_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<ClientFrame>> {
    match read_raw_frame(r).await? {
        Some(buf) => Ok(Some(ClientFrame::decode(&buf)?)),
        None => Ok(None),
    }
}

pub async fn read_server_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<ServerFrame>> {
    match read_raw_frame(r).await? {
        Some(buf) => Ok(Some(ServerFrame::decode(&buf)?)),
        None => Ok(None),
    }
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> Result<()> {
    ensure!(
        payload.len() <= MAX_CONTROL_FRAME_LEN,
        "control frame exceeds maximum allowed size ({} bytes)",
        payload.len()
    );
    let len = payload.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

async fn read_raw_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    ensure!(
        len > 0 && len <= MAX_CONTROL_FRAME_LEN,
        "invalid control frame length {len}"
    );
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

fn put_bool(out: &mut Vec<u8>, v: bool) {
    out.push(u8::from(v));
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn put_str_vec(out: &mut Vec<u8>, items: &[String]) {
    put_u32(out, items.len() as u32);
    for s in items {
        put_str(out, s);
    }
}

fn put_opt_usize(out: &mut Vec<u8>, v: Option<usize>) {
    match v {
        Some(n) => {
            put_bool(out, true);
            put_u64(out, n as u64);
        }
        None => put_bool(out, false),
    }
}

fn put_usize_vec(out: &mut Vec<u8>, items: &[usize]) {
    put_u32(out, items.len() as u32);
    for &n in items {
        put_u64(out, n as u64);
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.pos + n <= self.buf.len(), "truncated control frame");
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn get_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn get_bool(&mut self) -> Result<bool> {
        Ok(self.get_u8()? != 0)
    }

    fn get_u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn get_u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn get_str(&mut self) -> Result<String> {
        let len = self.get_u32()? as usize;
        let bytes = self.take(len)?;
        Ok(std::str::from_utf8(bytes)?.to_string())
    }

    fn get_str_vec(&mut self) -> Result<Vec<String>> {
        let count = self.get_u32()? as usize;
        ensure!(count <= 262_144, "excessive control vector count {count}");
        let mut v = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            v.push(self.get_str()?);
        }
        Ok(v)
    }

    fn get_opt_usize(&mut self) -> Result<Option<usize>> {
        if self.get_bool()? {
            Ok(Some(self.get_u64()? as usize))
        } else {
            Ok(None)
        }
    }

    fn get_usize_vec(&mut self) -> Result<Vec<usize>> {
        let count = self.get_u32()? as usize;
        ensure!(count <= 262_144, "excessive control node id count {count}");
        let mut v = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            v.push(self.get_u64()? as usize);
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_server_frames_roundtrip() {
        let c_frames = vec![
            ClientFrame::Hello { color: true },
            ClientFrame::ExecuteLine {
                line: "use 0".to_string(),
            },
            ClientFrame::PromptReply {
                answer: Some("y".to_string()),
            },
            ClientFrame::PromptReply { answer: None },
            ClientFrame::Interrupt,
            ClientFrame::Eof,
        ];
        for f in c_frames {
            assert_eq!(ClientFrame::decode(&f.encode()).unwrap(), f);
        }

        let s_frames = vec![
            ServerFrame::Welcome {
                prompt: "(admin) >> ".to_string(),
                selected_node: None,
                in_session: false,
                node_ids: vec![0, 1, 42],
            },
            ServerFrame::AsyncLines {
                lines: vec!["[*] Node 2 online".to_string()],
            },
            ServerFrame::PromptReq {
                pre_lines: vec!["[0] All".to_string()],
                prompt: "Confirm?(y/n): ".to_string(),
            },
            ServerFrame::CommandDone {
                lines: vec!["ok".to_string()],
                ok: true,
                exit: false,
                server_shutdown: false,
                prompt: "(node 0) >> ".to_string(),
                selected_node: Some(0),
                in_session: false,
                node_ids: vec![0, 1],
            },
        ];
        for f in s_frames {
            assert_eq!(ServerFrame::decode(&f.encode()).unwrap(), f);
        }
    }
}

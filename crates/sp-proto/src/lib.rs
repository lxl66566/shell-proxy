//! Wire protocol shared by both hops of shell-proxy:
//!
//! - `sp` CLI / MCP client <-> local daemon (named pipe / unix socket)
//! - local daemon <-> remote `sp-serve` (SSH channel stdio)
//!
//! Framing: `[1-byte kind][u32 LE length][payload]`. Control payloads are JSON,
//! stream payloads are raw bytes. [`ExecFrame`] flows from the initiator,
//! [`EventFrame`] flows back.

pub mod session;

use bytes::Buf;
pub use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub use session::{DEFAULT_NAME, MAX_LEN, SessionId, SessionNameError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Protocol result.
pub type Result<T> = std::result::Result<T, Error>;

/// Exit code for daemon/serve-side failures before/around the command
/// (connect, auth, deploy, spawn). Shared by every hop.
pub const INTERNAL_ERROR_CODE: i32 = 254;

/// Exit code for timed-out commands, matching timeout(1).
pub const TIMEOUT_EXIT_CODE: i32 = 124;

/// Longest char-boundary-safe prefix of `s` within `max_bytes` bytes.
///
/// Plain slicing (`&s[..max]`) panics when the cut lands inside a multibyte
/// char; log truncation must never kill a process.
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `s` shortened to at most `max_bytes` bytes on a char boundary, with a
/// `...(total N bytes)` suffix when truncation happened.
#[must_use]
pub fn abbreviate(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    format!(
        "{}...(total {} bytes)",
        truncate_utf8(s, max_bytes),
        s.len()
    )
}

/// Signals the initiator can forward to the remote process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Signal {
    Int,
    Term,
    Kill,
    Hup,
}

impl Signal {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Int => "int",
            Signal::Term => "term",
            Signal::Kill => "kill",
            Signal::Hup => "hup",
        }
    }

    /// The libc signal number, unix only.
    #[cfg(unix)]
    #[must_use]
    pub fn as_raw(self) -> i32 {
        match self {
            Signal::Int => libc::SIGINT,
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
            Signal::Hup => libc::SIGHUP,
        }
    }
}

/// Request for one remote execution, client -> daemon hop (IPC). The daemon
/// resolves the session and assembles the [`ServeExec`] it forwards to
/// `sp-serve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Host alias, resolved via the system ssh config by the daemon.
    pub host: String,
    /// Command text, executed verbatim by bash.
    pub command: String,
    /// Positional arguments ($1..) for the command.
    #[serde(default)]
    pub args: Vec<String>,
    /// Starting cwd for this call; the daemon falls back to the session's
    /// persisted cwd.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Kill the command after this many milliseconds; 0/None = unlimited.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Session name: the daemon routes persisted cwd by (host, session).
    /// `None` means the default session.
    #[serde(default)]
    pub session: Option<String>,
}

/// Request for one remote execution, daemon -> `sp-serve` hop (SSH channel
/// stdio). Fields the daemon already resolved (session, persisted cwd).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServeExec {
    /// Session name, validated by the daemon; `sp-serve` re-validates it
    /// before use.
    pub session: String,
    /// Command text, executed verbatim by bash.
    pub command: String,
    /// Positional arguments ($1..) for the command.
    #[serde(default)]
    pub args: Vec<String>,
    /// Starting cwd for this call; `sp-serve` cds there before running.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Kill the command after this many milliseconds; 0/None = unlimited.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Final report of one execution. Shared by both hops: the daemon forwards
/// serve's report to the client unchanged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExitReport {
    pub code: i32,
    /// cwd after the command, when the wrapper reported it.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Daemon/serve-side failure before/while running (auth, connect, ...).
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub timed_out: bool,
}

/// Liveness reply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pong {
    pub pid: u32,
    /// Peer version; `None` from peers that predate version reporting.
    #[serde(default)]
    pub version: Option<String>,
}

/// Frame kinds, initiator to responder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExecKind {
    Exec = 1,
    StdinData = 2,
    StdinEof = 3,
    Signal = 4,
    Ping = 5,
    Shutdown = 6,
}

/// Frame kinds, responder to initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EventKind {
    Stdout = 0x81,
    Stderr = 0x82,
    Exit = 0x83,
    Pong = 0x84,
}

impl TryFrom<u8> for ExecKind {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        Ok(match v {
            1 => ExecKind::Exec,
            2 => ExecKind::StdinData,
            3 => ExecKind::StdinEof,
            4 => ExecKind::Signal,
            5 => ExecKind::Ping,
            6 => ExecKind::Shutdown,
            _ => return Err(Error::Protocol(format!("bad exec frame kind {v:#x}"))),
        })
    }
}

impl TryFrom<u8> for EventKind {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        Ok(match v {
            0x81 => EventKind::Stdout,
            0x82 => EventKind::Stderr,
            0x83 => EventKind::Exit,
            0x84 => EventKind::Pong,
            _ => return Err(Error::Protocol(format!("bad event frame kind {v:#x}"))),
        })
    }
}

/// One decoded initiator frame. `E` is the Exec payload type:
/// [`ExecFrame<ExecRequest>`] on the IPC hop, [`ExecFrame<ServeExec>`] on the
/// SSH hop.
#[derive(Debug, Clone)]
pub enum ExecFrame<E = ExecRequest> {
    Exec(E),
    StdinData(Vec<u8>),
    StdinEof,
    Signal(Signal),
    Ping,
    /// Ask the peer to shut down (IPC hop only). The peer answers with
    /// [`EventFrame::Pong`] and then exits.
    Shutdown,
}

/// One decoded responder frame.
#[derive(Debug, Clone)]
pub enum EventFrame {
    Stdout(Bytes),
    Stderr(Bytes),
    Exit(ExitReport),
    Pong(Pong),
}

/// Fixed frame header size: `[1-byte kind][u32 LE length]`.
const HEADER_LEN: usize = 5;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

/// Parse a frame header, rejecting payload lengths the decoder refuses.
///
/// Shared by the stream and incremental decoders so both enforce the same
/// limit and kind validation order.
fn parse_header(hdr: &[u8]) -> Result<(u8, usize)> {
    let len = u32::from_le_bytes(hdr[1..HEADER_LEN].try_into().expect("4 bytes")) as usize;
    if len > MAX_PAYLOAD {
        return Err(Error::Protocol(format!("frame too large: {len}")));
    }
    Ok((hdr[0], len))
}

/// Read one initiator frame from a stream; `None` on clean EOF.
///
/// EOF is clean only at a frame boundary; a connection closed inside a header
/// or payload surfaces as [`Error::Protocol`] instead of a bare io EOF, so a
/// peer dying mid-frame is not mistaken for a normal shutdown.
pub async fn read_exec_frame<R, E>(r: &mut R) -> Result<Option<ExecFrame<E>>>
where
    R: AsyncRead + Unpin,
    E: DeserializeOwned,
{
    read_frame_as(r, ExecKind::try_from, decode_exec::<E>).await
}

/// Read one responder frame from a stream; `None` on clean EOF.
///
/// See [`read_exec_frame`] for the mid-frame EOF semantics.
pub async fn read_event_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<EventFrame>> {
    read_frame_as(r, EventKind::try_from, decode_event).await
}

async fn read_frame_as<R, K, F, P, T>(
    r: &mut R,
    kind_of: F,
    decode: fn(K, P) -> Result<T>,
) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    F: Fn(u8) -> Result<K>,
    P: From<Vec<u8>>,
{
    // Byte-counted header read: only zero bytes at the frame start is a clean
    // EOF. read_exact would collapse a 4-of-5-byte header into the same
    // UnexpectedEof, silently losing a truncated frame.
    let mut hdr = [0u8; HEADER_LEN];
    let mut filled = 0;
    while filled < HEADER_LEN {
        let n = r.read(&mut hdr[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(Error::Protocol(format!(
                "connection closed mid-frame: partial header ({filled}/{HEADER_LEN} bytes)"
            )));
        }
        filled += n;
    }
    let (raw_kind, len) = parse_header(&hdr)?;
    let kind = kind_of(raw_kind)?;
    let mut payload = Vec::with_capacity(len);
    while payload.len() < len {
        // read_buf fills the reserved capacity directly: no zero-init pass.
        let n = r.read_buf(&mut payload).await?;
        if n == 0 {
            return Err(Error::Protocol(format!(
                "connection closed mid-frame: partial payload ({}/{len} bytes)",
                payload.len()
            )));
        }
    }
    decode(kind, P::from(payload)).map(Some)
}

/// Buffer capacity kept across pushes once fully consumed; anything larger
/// (a max-size frame passed through) is released. Comfortably above the
/// ~32 KiB chunks the SSH hop delivers, so steady-state decoding never
/// re-allocates.
const KEEP_CAPACITY: usize = 256 * 1024;

/// Incremental decoder for a responder frame stream arriving as byte chunks
/// (SSH channel data). Feed chunks with [`EventDecoder::push`].
#[derive(Default)]
pub struct EventDecoder {
    buf: BytesMut,
}

impl EventDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one chunk, appending every frame that became complete to `out`.
    ///
    /// A chunk holding whole frames is decoded in place, so payloads share
    /// the chunk's allocation; only an incomplete tail is copied into the
    /// carry buffer.
    pub fn push(&mut self, chunk: Bytes, out: &mut Vec<EventFrame>) -> Result<()> {
        let mut data = if self.buf.is_empty() {
            chunk
        } else {
            self.buf.extend_from_slice(&chunk);
            std::mem::take(&mut self.buf).freeze()
        };
        while let Some((kind, payload)) = split_event_frame(&mut data)? {
            out.push(decode_event(kind, payload)?);
        }
        if !data.is_empty() {
            self.buf.extend_from_slice(&data);
        }
        if self.buf.is_empty() && self.buf.capacity() > KEEP_CAPACITY {
            self.buf = BytesMut::new();
        }
        Ok(())
    }

    /// Bytes held for an incomplete frame; `0` when the decoder sits on a
    /// frame boundary.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Verify the stream ended on a frame boundary.
    ///
    /// Call at clean EOF: buffered bytes mean the peer died mid-frame, which
    /// [`EventDecoder::push`] alone cannot distinguish from a clean close.
    pub fn finish(&self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol(format!(
                "connection closed mid-frame: {} buffered bytes of an incomplete frame",
                self.buf.len()
            )))
        }
    }
}

/// Split one complete responder frame off the front of `data`; `None` while
/// the header or payload is incomplete. Advances `data` past the frame.
fn split_event_frame(data: &mut Bytes) -> Result<Option<(EventKind, Bytes)>> {
    if data.len() < HEADER_LEN {
        return Ok(None);
    }
    let (raw_kind, len) = parse_header(&data[..HEADER_LEN])?;
    let kind = EventKind::try_from(raw_kind)?;
    if data.len() < HEADER_LEN + len {
        return Ok(None);
    }
    data.advance(HEADER_LEN);
    Ok(Some((kind, data.split_to(len))))
}

fn decode_exec<E: DeserializeOwned>(kind: ExecKind, payload: Vec<u8>) -> Result<ExecFrame<E>> {
    Ok(match kind {
        ExecKind::Exec => ExecFrame::Exec(json(&payload)?),
        ExecKind::StdinData => ExecFrame::StdinData(payload),
        ExecKind::StdinEof => ExecFrame::StdinEof,
        ExecKind::Signal => ExecFrame::Signal(json(&payload)?),
        ExecKind::Ping => ExecFrame::Ping,
        ExecKind::Shutdown => ExecFrame::Shutdown,
    })
}

fn decode_event(kind: EventKind, payload: Bytes) -> Result<EventFrame> {
    Ok(match kind {
        EventKind::Stdout => EventFrame::Stdout(payload),
        EventKind::Stderr => EventFrame::Stderr(payload),
        EventKind::Exit => EventFrame::Exit(json(&payload)?),
        EventKind::Pong => EventFrame::Pong(json(&payload)?),
    })
}

fn json<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Result<T> {
    serde_json::from_slice(payload).map_err(|e| Error::Protocol(format!("bad frame payload: {e}")))
}

/// Append the encoding of one initiator frame to `buf`.
pub fn encode_exec_frame_into<E: Serialize>(buf: &mut Vec<u8>, frame: &ExecFrame<E>) -> Result<()> {
    match frame {
        ExecFrame::Exec(req) => encode_json_frame(buf, ExecKind::Exec as u8, req),
        ExecFrame::StdinData(d) => push_raw_frame(buf, ExecKind::StdinData as u8, d),
        ExecFrame::StdinEof => push_raw_frame(buf, ExecKind::StdinEof as u8, &[]),
        ExecFrame::Signal(s) => encode_json_frame(buf, ExecKind::Signal as u8, s),
        ExecFrame::Ping => push_raw_frame(buf, ExecKind::Ping as u8, &[]),
        ExecFrame::Shutdown => push_raw_frame(buf, ExecKind::Shutdown as u8, &[]),
    }
}

/// Append an initiator `Exec` frame serialized from a borrowed payload;
/// avoids cloning a large request just to build an owned [`ExecFrame`].
pub fn encode_exec_request_into<E: Serialize>(buf: &mut Vec<u8>, req: &E) -> Result<()> {
    encode_json_frame(buf, ExecKind::Exec as u8, req)
}

/// Append the encoding of one responder frame to `buf`.
pub fn encode_event_frame_into(buf: &mut Vec<u8>, frame: &EventFrame) -> Result<()> {
    match frame {
        EventFrame::Stdout(d) => push_raw_frame(buf, EventKind::Stdout as u8, d),
        EventFrame::Stderr(d) => push_raw_frame(buf, EventKind::Stderr as u8, d),
        EventFrame::Exit(r) => encode_json_frame(buf, EventKind::Exit as u8, r),
        EventFrame::Pong(p) => encode_json_frame(buf, EventKind::Pong as u8, p),
    }
}

/// Encode one initiator frame to wire bytes.
pub fn encode_exec_frame<E: Serialize>(frame: &ExecFrame<E>) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    encode_exec_frame_into(&mut buf, frame)?;
    Ok(buf)
}

/// Encode one responder frame to wire bytes.
pub fn encode_event_frame(frame: &EventFrame) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    encode_event_frame_into(&mut buf, frame)?;
    Ok(buf)
}

fn push_raw_frame(buf: &mut Vec<u8>, kind: u8, payload: &[u8]) -> Result<()> {
    let hdr = frame_header(kind, payload.len())?;
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(payload);
    Ok(())
}

/// Reserve the header, serialize the JSON payload straight into `buf`, then
/// patch the header: one buffer, no intermediate payload allocation.
fn encode_json_frame<E: Serialize>(buf: &mut Vec<u8>, kind: u8, payload: &E) -> Result<()> {
    let start = buf.len();
    buf.extend_from_slice(&[0u8; HEADER_LEN]);
    serde_json::to_writer(&mut *buf, payload)?;
    let len = buf.len() - start - HEADER_LEN;
    let hdr = frame_header(kind, len)?;
    buf[start..start + HEADER_LEN].copy_from_slice(&hdr);
    Ok(())
}

/// Header for one frame: `[kind][u32 LE len]`; rejects lengths the decoder
/// would refuse, so an encoder cannot produce a frame the peer rejects.
fn frame_header(kind: u8, len: usize) -> Result<[u8; HEADER_LEN]> {
    if len > MAX_PAYLOAD {
        return Err(Error::Protocol(format!("frame too large: {len}")));
    }
    let len = u32::try_from(len).map_err(|_| Error::Protocol(format!("frame too large: {len}")))?;
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0] = kind;
    hdr[1..HEADER_LEN].copy_from_slice(&len.to_le_bytes());
    Ok(hdr)
}

/// Write one initiator frame as a single `write_all`.
///
/// Encodes into one buffer instead of splitting large payloads across two
/// writes: one extra copy of a bounded payload is cheaper than a second write
/// round trip through the async writer, and the frame stays contiguous on the
/// wire. Requires an exclusive writer per stream (every write path of this
/// protocol is an exclusive task by design).
pub async fn write_exec_frame<W, E>(w: &mut W, frame: &ExecFrame<E>) -> Result<()>
where
    W: AsyncWrite + Unpin,
    E: Serialize,
{
    let mut buf = Vec::new();
    encode_exec_frame_into(&mut buf, frame)?;
    w.write_all(&buf).await?;
    Ok(())
}

/// Write one responder frame as a single `write_all`; see [`write_exec_frame`].
pub async fn write_event_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &EventFrame) -> Result<()> {
    let mut buf = Vec::new();
    encode_event_frame_into(&mut buf, frame)?;
    w.write_all(&buf).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_all_frames() {
        let frames = vec![
            ExecFrame::Exec(ExecRequest {
                host: "ls".into(),
                command: "echo 'a'".into(),
                args: vec!["x y".into()],
                cwd: Some("/tmp".into()),
                timeout_ms: Some(5000),
                session: Some("agent-a".into()),
            }),
            ExecFrame::StdinData(vec![0, 255, 10]),
            ExecFrame::StdinEof,
            ExecFrame::Signal(Signal::Int),
            ExecFrame::Ping,
            ExecFrame::Shutdown,
        ];
        let mut buf = Vec::new();
        for f in &frames {
            write_exec_frame(&mut buf, f).await.unwrap();
        }
        let mut cur = std::io::Cursor::new(&buf);
        for f in &frames {
            let got = read_exec_frame::<_, ExecRequest>(&mut cur)
                .await
                .unwrap()
                .unwrap();
            match (f, &got) {
                (ExecFrame::Exec(a), ExecFrame::Exec(b)) => {
                    assert_eq!(a.command, b.command);
                    assert_eq!(a.timeout_ms, b.timeout_ms);
                    assert_eq!(a.session, b.session);
                },
                (ExecFrame::StdinData(a), ExecFrame::StdinData(b)) => assert_eq!(a, b),
                (ExecFrame::Signal(a), ExecFrame::Signal(b)) => assert_eq!(a, b),
                (ExecFrame::StdinEof, ExecFrame::StdinEof)
                | (ExecFrame::Ping, ExecFrame::Ping)
                | (ExecFrame::Shutdown, ExecFrame::Shutdown) => {},
                (a, b) => panic!("frame kind mismatch: {a:?} vs {b:?}"),
            }
        }
        assert!(
            read_exec_frame::<_, ExecRequest>(&mut cur)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn serve_exec_roundtrip() {
        let frame = ExecFrame::Exec(ServeExec {
            session: "agent-a".into(),
            command: "echo 'a'".into(),
            args: vec!["x y".into()],
            cwd: Some("/tmp".into()),
            timeout_ms: Some(5000),
        });
        let mut buf = Vec::new();
        write_exec_frame(&mut buf, &frame).await.unwrap();
        let mut cur = std::io::Cursor::new(&buf);
        match read_exec_frame::<_, ServeExec>(&mut cur)
            .await
            .unwrap()
            .unwrap()
        {
            ExecFrame::Exec(req) => {
                assert_eq!(req.session, "agent-a");
                assert_eq!(req.command, "echo 'a'");
                assert_eq!(req.timeout_ms, Some(5000));
            },
            other => panic!("wrong frame: {other:?}"),
        }
    }

    #[tokio::test]
    async fn exit_report_roundtrip() {
        let f = EventFrame::Exit(ExitReport {
            code: 130,
            cwd: Some("/r".into()),
            error: None,
            timed_out: false,
        });
        let mut buf = Vec::new();
        write_event_frame(&mut buf, &f).await.unwrap();
        let mut cur = std::io::Cursor::new(&buf);
        match read_event_frame(&mut cur).await.unwrap().unwrap() {
            EventFrame::Exit(r) => {
                assert_eq!(r.code, 130);
                assert_eq!(r.cwd.as_deref(), Some("/r"));
            },
            _ => panic!("wrong frame"),
        }
    }

    #[test]
    fn decoder_handles_split_and_joined_frames() {
        let a = encode_event_frame(&EventFrame::Stdout(Bytes::from_static(b"hello"))).unwrap();
        let b = encode_event_frame(&EventFrame::Stderr(Bytes::from_static(b"world"))).unwrap();
        let mut wire = a.clone();
        wire.extend_from_slice(&b);

        let mut dec = EventDecoder::new();
        // byte-by-byte: every split point must work
        let mut frames = Vec::new();
        for byte in &wire {
            dec.push(Bytes::copy_from_slice(&[*byte]), &mut frames)
                .unwrap();
        }
        assert_eq!(frames.len(), 2);
        match (&frames[0], &frames[1]) {
            (EventFrame::Stdout(x), EventFrame::Stderr(y)) => {
                assert_eq!(x.as_ref(), b"hello");
                assert_eq!(y.as_ref(), b"world");
            },
            _ => panic!("wrong frames"),
        }

        // One chunk carrying both whole frames decodes in place into a reused
        // output vector and keeps payload order.
        frames.clear();
        let mut dec = EventDecoder::new();
        dec.push(Bytes::from(wire), &mut frames).unwrap();
        assert_eq!(frames.len(), 2);
        match (&frames[0], &frames[1]) {
            (EventFrame::Stdout(x), EventFrame::Stderr(y)) => {
                assert_eq!(x.as_ref(), b"hello");
                assert_eq!(y.as_ref(), b"world");
            },
            _ => panic!("wrong frames"),
        }
    }

    #[test]
    fn decoder_rejects_oversized_frames() {
        let mut dec = EventDecoder::new();
        let mut hdr = vec![0x81];
        let too_large = u32::try_from(MAX_PAYLOAD).unwrap() + 1;
        hdr.extend_from_slice(&too_large.to_le_bytes());
        let mut out = Vec::new();
        assert!(dec.push(Bytes::from(hdr), &mut out).is_err());
    }

    #[test]
    fn frame_header_rejects_payloads_the_decoder_refuses() {
        assert!(frame_header(EventKind::Stdout as u8, MAX_PAYLOAD).is_ok());
        assert!(frame_header(EventKind::Stdout as u8, MAX_PAYLOAD + 1).is_err());
    }

    #[tokio::test]
    async fn stream_decoder_rejects_oversized_header() {
        let mut wire = vec![EventKind::Stdout as u8];
        let too_large = u32::try_from(MAX_PAYLOAD).unwrap() + 1;
        wire.extend_from_slice(&too_large.to_le_bytes());
        let mut cur = std::io::Cursor::new(wire);
        match read_event_frame(&mut cur).await {
            Err(Error::Protocol(msg)) => assert!(msg.contains("frame too large"), "{msg}"),
            other => panic!("expected protocol error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn eof_mid_frame_is_a_protocol_error_not_clean_eof() {
        let wire = encode_event_frame(&EventFrame::Stdout(Bytes::from(vec![7; 10]))).unwrap();

        // EOF before any header byte: clean end of stream.
        let mut cur = std::io::Cursor::new(Vec::new());
        assert!(read_event_frame(&mut cur).await.unwrap().is_none());

        // Truncation at every point inside the frame must be a protocol error
        // naming the mid-frame close, never a clean EOF or a bare io error.
        for take in 1..wire.len() {
            let mut cur = std::io::Cursor::new(&wire[..take]);
            match read_event_frame(&mut cur).await {
                Err(Error::Protocol(msg)) => assert!(msg.contains("mid-frame"), "{msg}"),
                other => panic!("expected protocol error at {take} bytes, got {other:?}"),
            }
        }

        // Full frame then EOF stays clean.
        let mut cur = std::io::Cursor::new(&wire);
        assert!(read_event_frame(&mut cur).await.unwrap().is_some());
        assert!(read_event_frame(&mut cur).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn batched_encode_matches_single_frame_encoding() {
        // `encode_*_into` appends into a caller buffer; batching several
        // frames must produce exactly the concatenation of the single-frame
        // encodings, and stay decodable as one stream.
        let payload: Vec<u8> = (0..=32 * 1024)
            .map(|i| u8::try_from(i % 251).expect("fits in u8"))
            .collect();
        let ev = EventFrame::Stdout(Bytes::from(payload.clone()));
        let frames = [
            EventFrame::Stdout(Bytes::from_static(b"a")),
            ev.clone(),
            EventFrame::Exit(ExitReport {
                code: 0,
                cwd: None,
                error: None,
                timed_out: false,
            }),
        ];

        let mut batch = Vec::new();
        for f in &frames {
            encode_event_frame_into(&mut batch, f).unwrap();
        }
        let mut single = Vec::new();
        for f in &frames {
            single.extend_from_slice(&encode_event_frame(f).unwrap());
        }
        assert_eq!(batch, single);

        let mut dec = EventDecoder::new();
        let mut decoded = Vec::new();
        dec.push(Bytes::from(batch), &mut decoded).unwrap();
        assert_eq!(decoded.len(), 3);
        match &decoded[1] {
            EventFrame::Stdout(d) => assert_eq!(d.as_ref(), payload.as_slice()),
            _ => panic!("wrong frame"),
        }

        // Borrowed Exec payload encoding matches the owned frame encoding.
        let req = ServeExec {
            session: "agent-a".into(),
            command: "echo 'a'".into(),
            args: vec!["x y".into()],
            cwd: Some("/tmp".into()),
            timeout_ms: Some(5000),
        };
        let mut borrowed = Vec::new();
        encode_exec_request_into(&mut borrowed, &req).unwrap();
        assert_eq!(borrowed, encode_exec_frame(&ExecFrame::Exec(req)).unwrap());

        let ex = ExecFrame::<ExecRequest>::StdinData(payload.clone());
        let mut buf = Vec::new();
        write_exec_frame(&mut buf, &ex).await.unwrap();
        assert_eq!(buf, encode_exec_frame(&ex).unwrap());
        let mut cur = std::io::Cursor::new(&buf);
        match read_exec_frame::<_, ExecRequest>(&mut cur)
            .await
            .unwrap()
            .unwrap()
        {
            ExecFrame::StdinData(d) => assert_eq!(d, payload),
            _ => panic!("wrong frame"),
        }
    }

    #[test]
    fn pong_version_is_optional_on_the_wire() {
        // Wire compat: daemons older than the version handshake send only `pid`.
        let old: Pong = serde_json::from_str(r#"{"pid":7}"#).unwrap();
        assert_eq!(old.pid, 7);
        assert_eq!(old.version, None);
        let new: Pong = serde_json::from_str(r#"{"pid":7,"version":"0.3.2"}"#).unwrap();
        assert_eq!(new.version.as_deref(), Some("0.3.2"));
    }

    #[test]
    fn decoder_finish_flags_a_partial_frame_and_accepts_a_boundary() {
        let wire = encode_event_frame(&EventFrame::Stdout(Bytes::from_static(b"hello"))).unwrap();
        let mut dec = EventDecoder::new();
        let mut out = Vec::new();
        dec.push(Bytes::copy_from_slice(&wire[..wire.len() - 1]), &mut out)
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(dec.pending_bytes(), wire.len() - 1);
        let err = dec.finish().unwrap_err();
        assert!(err.to_string().contains("mid-frame"), "{err}");

        let mut dec = EventDecoder::new();
        dec.push(Bytes::copy_from_slice(&wire), &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(dec.pending_bytes(), 0);
        dec.finish().unwrap();
    }

    #[test]
    fn exec_request_without_session_field_is_none() {
        // Wire compat: old clients never send `session`.
        let req: ExecRequest = serde_json::from_str(r#"{"host":"ls","command":"true"}"#).unwrap();
        assert_eq!(req.session, None);
    }

    #[test]
    fn abbreviate_appends_the_total_length_only_when_truncated() {
        assert_eq!(abbreviate("abc", 3), "abc");
        let long = "ab你cd";
        assert_eq!(abbreviate(long, 4), "ab...(total 7 bytes)");
        assert_eq!(abbreviate(long, 5), "ab你...(total 7 bytes)");
    }

    #[test]
    fn truncate_utf8_cuts_on_char_boundaries() {
        // 2 ASCII + one 3-byte char; max lands inside the multibyte char.
        let s = "ab你cd";
        assert_eq!(truncate_utf8(s, 10), s);
        assert_eq!(truncate_utf8(s, 4), "ab"); // byte 4 is mid-char, falls back to 2
        assert_eq!(truncate_utf8(s, 5), "ab你");
        assert_eq!(truncate_utf8(s, 0), "");
        assert_eq!(truncate_utf8("abc", 3), "abc");
    }

    #[test]
    fn exit_codes_fit_u8() {
        assert!(u8::try_from(INTERNAL_ERROR_CODE).is_ok());
        assert!(u8::try_from(TIMEOUT_EXIT_CODE).is_ok());
    }
}

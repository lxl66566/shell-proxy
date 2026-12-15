//! Client side: connect to the daemon (spawning it when absent), run one
//! command and pump stdin/stdout/stderr/signals.

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use crate::{
    config,
    error::{Error, Result},
    proto::{
        Bytes, EventDecoder, EventFrame, ExecFrame, ExecRequest, ExitReport, Pong, Signal,
        read_event_frame, write_exec_frame,
    },
    transport::IpcStream,
};

/// Two Ctrl+C presses within this window force a local exit (130). The daemon
/// may be wedged and unable to relay the remote exit code; a healthy flow
/// reports it before a human can press twice.
const FORCE_EXIT_WINDOW: Duration = Duration::from_secs(1);

/// Exit code for a broken local output pipe (128 + SIGPIPE).
const BROKEN_PIPE_EXIT_CODE: i32 = 141;

/// Reply budget of a ping or shutdown request.
const PING_TIMEOUT: Duration = Duration::from_secs(3);
/// How long `stop` waits for the daemon endpoint to stop accepting after its
/// reply.
const STOP_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connect to the daemon, spawning it if it is not running yet.
///
/// Stale socket probing and removal belong to `transport::bind`; doing it
/// here would race with a daemon that just bound the same path.
pub async fn connect_or_spawn() -> Result<IpcStream> {
    let path = config::sock_path();
    if let Ok(s) = IpcStream::connect(&path).await {
        return Ok(s);
    }
    spawn_daemon()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match IpcStream::connect(&path).await {
            Ok(s) => return Ok(s),
            Err(e) if Instant::now() >= deadline => {
                return Err(Error::Daemon(format!(
                    "daemon did not come up at {path}: {e}; the cause is in the daemon log, run \
                     `sp daemon` in the foreground to diagnose"
                )));
            },
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Binary to run as the daemon: `SP_DAEMON_EXE` when set, else ourselves.
/// Tests must point it at the real binary: respawning a test binary would
/// hand "daemon" to libtest as a test-name filter.
fn daemon_exe() -> Result<PathBuf> {
    if let Some(exe) = std::env::var_os(config::ENV_DAEMON_EXE)
        && !exe.is_empty()
    {
        return Ok(PathBuf::from(exe));
    }
    std::env::current_exe().map_err(|e| Error::Daemon(format!("current_exe: {e}")))
}

/// Spawn the daemon detached; see the Windows notes on the `cfg(windows)`
/// twin. On unix the daemon gets its own process group so terminal Ctrl+C
/// does not hit it, and a reaper thread collects the child when it exits so a
/// long-lived parent (`sp mcp`) does not accumulate zombies.
#[cfg(unix)]
pub fn spawn_daemon() -> Result<()> {
    use std::os::unix::process::CommandExt;

    let exe = daemon_exe()?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("daemon")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // Own process group: terminal Ctrl+C must not hit the daemon.
    cmd.process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Daemon(format!("spawn daemon {}: {e}", exe.display())))?;
    // The daemon normally outlives the client; the reaper thread parks on
    // wait() for the daemon's lifetime.
    let _ = std::thread::Builder::new()
        .name("sp-daemon-reaper".into())
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Spawn the daemon detached; inherits the environment (SP_SOCK etc.) but no
/// handles and no console.
///
/// `std::process::Command` always inherits every inheritable handle on
/// Windows; the daemon would then pin the parent's console pipes open and any
/// parent reading them to EOF (terminals, editors, CI) hangs forever. With
/// DETACHED_PROCESS and no inherited handles the daemon gets no stdio at all,
/// which is fine: it only writes to its log file.
#[cfg(windows)]
pub fn spawn_daemon() -> Result<()> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, PROCESS_INFORMATION,
            STARTUPINFOW,
        },
    };

    let exe = daemon_exe()?;
    let mut cmdline: Vec<u16> = format!("\"{}\" daemon", exe.display())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = u32::try_from(size_of::<STARTUPINFOW>()).expect("size fits");
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: cmdline is a valid mutable nul-terminated UTF-16 buffer kept
    // alive for the call; si/pi are correctly sized out-params; the returned
    // process/thread handles are closed immediately.
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            std::ptr::null(),
            &raw const si,
            &raw mut pi,
        )
    };
    if ok == 0 {
        return Err(Error::Daemon(format!(
            "spawn daemon {}: {}",
            exe.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: both handles are valid after a successful CreateProcessW.
    unsafe {
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    Ok(())
}

/// Ping the daemon without spawning it; returns its pid and, when the daemon
/// reports one, its version.
pub async fn ping_info() -> Result<Pong> {
    let path = config::sock_path();
    let mut stream = IpcStream::connect(&path)
        .await
        .map_err(|e| Error::Daemon(format!("daemon not running at {path}: {e}")))?;
    write_exec_frame(&mut stream, &ExecFrame::<ExecRequest>::Ping).await?;
    match tokio::time::timeout(PING_TIMEOUT, read_event_frame(&mut stream)).await {
        Ok(Ok(Some(EventFrame::Pong(p)))) => Ok(p),
        Ok(Ok(other)) => Err(Error::Protocol(format!("unexpected reply: {other:?}"))),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(Error::Daemon(format!(
            "no ping reply from {path} within {}s",
            PING_TIMEOUT.as_secs()
        ))),
    }
}

/// Ping the daemon without spawning it; returns its pid.
pub async fn ping() -> Result<u32> {
    Ok(ping_info().await?.pid)
}

/// Outcome of [`stop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopOutcome {
    /// No daemon was listening.
    NotRunning,
    /// The daemon acknowledged the shutdown request.
    Stopped { pid: u32, version: Option<String> },
}

/// Ask a running daemon to exit; an absent daemon is not an error.
///
/// Returns after the daemon's reply and after the endpoint stops accepting
/// connections, so a following `sp` call starts a fresh daemon.
pub async fn stop() -> Result<StopOutcome> {
    let path = config::sock_path();
    let mut stream = match IpcStream::connect(&path).await {
        Ok(s) => s,
        Err(e) if daemon_absent(&e) => return Ok(StopOutcome::NotRunning),
        Err(e) => return Err(Error::Daemon(format!("connect {path}: {e}"))),
    };
    write_exec_frame(&mut stream, &ExecFrame::<ExecRequest>::Shutdown).await?;
    let pong = match tokio::time::timeout(PING_TIMEOUT, read_event_frame(&mut stream)).await {
        Ok(Ok(Some(EventFrame::Pong(p)))) => p,
        Ok(Ok(None)) => {
            return Err(Error::Daemon(format!(
                "daemon at {path} closed the connection without acknowledging the shutdown"
            )));
        },
        Ok(Ok(other)) => return Err(Error::Protocol(format!("unexpected reply: {other:?}"))),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            return Err(Error::Daemon(format!(
                "no shutdown reply from {path} within {}s",
                PING_TIMEOUT.as_secs()
            )));
        },
    };
    drop(stream);
    let deadline = Instant::now() + STOP_EXIT_TIMEOUT;
    loop {
        match IpcStream::connect(&path).await {
            // Any connect failure means the endpoint stopped serving.
            Err(_) => break,
            Ok(s) => {
                drop(s);
                if Instant::now() >= deadline {
                    return Err(Error::Daemon(format!(
                        "daemon at {path} did not exit within {}s",
                        STOP_EXIT_TIMEOUT.as_secs()
                    )));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            },
        }
    }
    Ok(StopOutcome::Stopped {
        pid: pong.pid,
        version: pong.version,
    })
}

/// Whether a connect error means no daemon owns the endpoint, as opposed to a
/// reachable endpoint that refused or failed the handshake.
fn daemon_absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

/// Inputs of a client-side run.
pub struct RunIo<'a> {
    pub stdin: Box<dyn AsyncRead + Send + Unpin + 'a>,
    pub stdout: Box<dyn AsyncWrite + Send + Unpin + 'a>,
    pub stderr: Box<dyn AsyncWrite + Send + Unpin + 'a>,
}

/// Result of a client-side run.
#[derive(Debug, Clone)]
pub struct RunReport {
    pub code: i32,
    pub cwd: Option<String>,
    pub timed_out: bool,
    /// Daemon/serve-side failure reason (connect, auth, deploy, ...), when the
    /// daemon reported one alongside a non-zero code.
    pub error: Option<String>,
}

impl From<ExitReport> for RunReport {
    fn from(r: ExitReport) -> Self {
        Self {
            code: r.code,
            cwd: r.cwd,
            timed_out: r.timed_out,
            error: r.error,
        }
    }
}

/// Pending bytes of one unbuffered stream write. `write` is cancel-safe when
/// used directly as a `select!` branch, so the loop applies each `Ok(n)`
/// progress step itself; no byte is ever written twice or left half-sent.
#[derive(Default)]
struct WriteBuffer {
    buf: Vec<u8>,
    off: usize,
}

impl WriteBuffer {
    fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn is_empty(&self) -> bool {
        self.off == self.buf.len()
    }

    fn pending(&self) -> &[u8] {
        &self.buf[self.off..]
    }

    fn advance(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len() - self.off);
        self.off += n;
        if self.off == self.buf.len() {
            self.buf.clear();
            self.off = 0;
        } else if self.off >= 64 * 1024 {
            // Drop the consumed prefix so a stalled stream does not retain
            // the already-written bytes.
            self.buf.drain(..self.off);
            self.off = 0;
        }
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.off = 0;
    }
}

/// Progress state of one local output stream (stdout or stderr).
#[derive(Default)]
struct SinkState {
    /// Bytes of the frame being written; keeps the decoder's shared buffer,
    /// so an output frame is not copied again.
    buf: Bytes,
    /// The stream must be flushed before the next frame is handed to it.
    flush_pending: bool,
    /// A BrokenPipe was observed; further output is discarded.
    broken: bool,
}

impl SinkState {
    fn idle(&self) -> bool {
        self.buf.is_empty() && !self.flush_pending
    }

    fn fail(&mut self) {
        self.broken = true;
        self.buf = Bytes::new();
        self.flush_pending = false;
    }

    fn start(&mut self, data: Bytes) {
        debug_assert!(self.buf.is_empty());
        self.buf = data;
    }

    /// Drop the `n` written bytes; the frame must be flushed once its last
    /// byte is out.
    fn advance(&mut self, n: usize) {
        debug_assert!(n <= self.buf.len());
        drop(self.buf.split_to(n));
        if self.buf.is_empty() {
            self.flush_pending = true;
        }
    }
}

/// One cancel-safe progress step of a local output stream.
enum SinkStep {
    Flushed,
    Wrote(usize),
}

/// Drive one sink step: the pending bytes if any, otherwise the flush that
/// must complete before the next frame is handed to the stream.
async fn step_sink(
    sink: &mut (dyn AsyncWrite + Send + Unpin),
    state: &mut SinkState,
) -> std::io::Result<SinkStep> {
    if state.buf.is_empty() {
        sink.flush().await?;
        Ok(SinkStep::Flushed)
    } else {
        Ok(SinkStep::Wrote(sink.write(&state.buf).await?))
    }
}

fn append_exec_frame<E: serde::Serialize>(
    out: &mut WriteBuffer,
    frame: &ExecFrame<E>,
) -> Result<()> {
    out.push(&sp_proto::encode_exec_frame(frame)?);
    Ok(())
}

/// Close the remote stdin lane: pending bytes stay ordered and a single
/// `StdinEof` frame is appended behind them.
fn queue_stdin_eof(out: &mut WriteBuffer, stdin_open: &mut bool) -> Result<()> {
    if *stdin_open {
        *stdin_open = false;
        append_exec_frame(out, &ExecFrame::<ExecRequest>::StdinEof)?;
    }
    Ok(())
}

/// The daemon's exit report adjusted for a local output pipe that broke while
/// the command was still being drained: standard tools die of SIGPIPE (141)
/// without printing an error.
fn finish_report(report: ExitReport, broken_pipe: bool) -> RunReport {
    if broken_pipe {
        RunReport {
            code: BROKEN_PIPE_EXIT_CODE,
            cwd: report.cwd,
            timed_out: false,
            error: None,
        }
    } else {
        RunReport::from(report)
    }
}

/// Execute one request against the daemon, forwarding streams and signals.
///
/// A dropped `signals` receiver disables forwarding. Returns after the
/// daemon's exit frame; the connection is closed afterwards (one exec per
/// connection, matching the daemon side).
///
/// The loop is a single `select!` of cancel-safe primitives: raw `read` /
/// `write` progress steps, signal reception and sink flushing. A partial
/// frame is never dropped (frames are decoded by [`EventDecoder`] outside
/// the `select!`) and local writes never block signal handling.
pub async fn run(
    req: ExecRequest,
    io: RunIo<'_>,
    mut signals: mpsc::Receiver<Signal>,
) -> Result<RunReport> {
    let mut stream = connect_or_spawn().await?;
    write_exec_frame(&mut stream, &ExecFrame::Exec(req)).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    let RunIo {
        stdin,
        stdout,
        stderr,
    } = io;
    let mut stdin = stdin;
    let mut stdout = stdout;
    let mut stderr = stderr;
    // Heap-allocated: a stack array here would make every caller's future
    // huge (clippy::large_futures).
    let mut read_buf = vec![0u8; 64 * 1024];
    let mut stdin_buf = vec![0u8; 64 * 1024];
    let mut decoder = EventDecoder::new();
    let mut incoming: Vec<EventFrame> = Vec::new();
    let mut pending: VecDeque<EventFrame> = VecDeque::new();

    let mut to_daemon = WriteBuffer::default();
    let mut stdin_open = true;
    let mut out_sink = SinkState::default();
    let mut err_sink = SinkState::default();
    let mut signals_open = true;
    let mut last_int: Option<Instant> = None;
    let mut report: Option<ExitReport> = None;
    // Write failure towards the daemon: stop sending, but keep reading so a
    // buffered exit frame can still be delivered.
    let mut daemon_write_err: Option<Error> = None;

    let outcome: Result<RunReport> = loop {
        // Dispatch decoded frames in arrival order. A data frame waits until
        // its sink is idle, which keeps backpressure end to end.
        while let Some(frame) = pending.front() {
            match frame {
                EventFrame::Pong(_) => {
                    pending.pop_front();
                },
                EventFrame::Exit(_) => {
                    let Some(EventFrame::Exit(rep)) = pending.pop_front() else {
                        unreachable!("front matches Exit")
                    };
                    report = Some(rep);
                    pending.clear();
                    break;
                },
                EventFrame::Stdout(_) => {
                    if out_sink.broken {
                        pending.pop_front();
                        continue;
                    }
                    if !out_sink.idle() {
                        break;
                    }
                    let Some(EventFrame::Stdout(data)) = pending.pop_front() else {
                        unreachable!("front matches Stdout")
                    };
                    out_sink.start(data);
                },
                EventFrame::Stderr(_) => {
                    if err_sink.broken {
                        pending.pop_front();
                        continue;
                    }
                    if !err_sink.idle() {
                        break;
                    }
                    let Some(EventFrame::Stderr(data)) = pending.pop_front() else {
                        unreachable!("front matches Stderr")
                    };
                    err_sink.start(data);
                },
            }
        }
        if report.is_some() && out_sink.idle() && err_sink.idle() {
            let rep = report.take().expect("checked above");
            let broken = out_sink.broken || err_sink.broken;
            break Ok(finish_report(rep, broken));
        }

        tokio::select! {
            n = writer.write(to_daemon.pending()), if !to_daemon.is_empty() && report.is_none() => {
                match n {
                    Ok(0) => {
                        daemon_write_err.get_or_insert_with(|| {
                            Error::Io(std::io::ErrorKind::WriteZero.into())
                        });
                        to_daemon.reset();
                        stdin_open = false;
                    }
                    Ok(n) => to_daemon.advance(n),
                    Err(e) => {
                        daemon_write_err.get_or_insert(Error::Io(e));
                        to_daemon.reset();
                        stdin_open = false;
                    }
                }
            }
            n = stdin.read(&mut stdin_buf), if stdin_open && to_daemon.is_empty() && report.is_none() => {
                match n {
                    Ok(0) => {
                        if let Err(e) = queue_stdin_eof(&mut to_daemon, &mut stdin_open) {
                            break Err(e);
                        }
                    }
                    Ok(n) => {
                        let frame = ExecFrame::<ExecRequest>::StdinData(stdin_buf[..n].to_vec());
                        if let Err(e) = append_exec_frame(&mut to_daemon, &frame) {
                            break Err(e);
                        }
                    }
                    Err(_) => {
                        // Unreadable stdin: tell the daemon it is done.
                        if let Err(e) = queue_stdin_eof(&mut to_daemon, &mut stdin_open) {
                            break Err(e);
                        }
                    }
                }
            }
            n = reader.read(&mut read_buf),
                if pending.is_empty()
                    && out_sink.idle()
                    && err_sink.idle()
                    && report.is_none() =>
            {
                match n {
                    Ok(0) => {
                        // The stream must end on a frame boundary: buffered
                        // bytes mean the daemon died mid-frame.
                        let err = match decoder.finish() {
                            Ok(()) => daemon_write_err.take().unwrap_or_else(|| {
                                Error::Daemon("daemon closed the connection before exit".into())
                            }),
                            Err(e) => e.into(),
                        };
                        break Err(err);
                    }
                    Ok(n) => {
                        incoming.clear();
                        let chunk = Bytes::copy_from_slice(&read_buf[..n]);
                        if let Err(e) = decoder.push(chunk, &mut incoming) {
                            break Err(e.into());
                        }
                        pending.extend(incoming.drain(..));
                    }
                    Err(e) => break Err(Error::Io(e)),
                }
            }
            res = step_sink(&mut *stdout, &mut out_sink), if !out_sink.idle() => {
                match res {
                    Ok(SinkStep::Flushed) => out_sink.flush_pending = false,
                    Ok(SinkStep::Wrote(0)) => {
                        break Err(Error::Io(std::io::ErrorKind::WriteZero.into()));
                    }
                    Ok(SinkStep::Wrote(n)) => out_sink.advance(n),
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                        out_sink.fail();
                        if let Err(e) = queue_stdin_eof(&mut to_daemon, &mut stdin_open) {
                            break Err(e);
                        }
                    }
                    Err(e) => break Err(Error::Io(e)),
                }
            }
            res = step_sink(&mut *stderr, &mut err_sink), if !err_sink.idle() => {
                match res {
                    Ok(SinkStep::Flushed) => err_sink.flush_pending = false,
                    Ok(SinkStep::Wrote(0)) => {
                        break Err(Error::Io(std::io::ErrorKind::WriteZero.into()));
                    }
                    Ok(SinkStep::Wrote(n)) => err_sink.advance(n),
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                        err_sink.fail();
                        if let Err(e) = queue_stdin_eof(&mut to_daemon, &mut stdin_open) {
                            break Err(e);
                        }
                    }
                    Err(e) => break Err(Error::Io(e)),
                }
            }
            sig = signals.recv(), if signals_open => {
                match sig {
                    Some(Signal::Int) => {
                        let now = Instant::now();
                        if last_int.is_some_and(|t| now.duration_since(t) < FORCE_EXIT_WINDOW) {
                            break Ok(RunReport {
                                code: 130,
                                cwd: None,
                                timed_out: false,
                                error: None,
                            });
                        }
                        last_int = Some(now);
                        if report.is_none()
                            && let Err(e) = append_exec_frame(
                                &mut to_daemon,
                                &ExecFrame::<ExecRequest>::Signal(Signal::Int),
                            )
                        {
                            break Err(e);
                        }
                    },
                    Some(sig) => {
                        if report.is_none()
                            && let Err(e) = append_exec_frame(
                                &mut to_daemon,
                                &ExecFrame::<ExecRequest>::Signal(sig),
                            )
                        {
                            break Err(e);
                        }
                    },
                    None => signals_open = false,
                }
            }
        }
    };

    let _ = writer.shutdown().await;
    outcome
}

/// Per-stream capture cap for the in-memory capture below: keep at most this
/// many bytes of a stream, drop the rest and count it. A firehose command
/// (`yes`, `cat /dev/zero`, ...) must not grow the client's memory without
/// bound inside the timeout window. 512 KiB per stream (1 MiB for stdout and
/// stderr combined) sits far above the 64 KiB an MCP tool result clips to,
/// so ordinary output is never touched while the worst case stays small.
const CAPTURE_CAP: usize = 512 * 1024;

/// Bytes of each output stream discarded by [`run_captured_capped`] after
/// [`CAPTURE_CAP`] was reached. Pure bookkeeping: the exit report is
/// unaffected.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DroppedBytes {
    pub stdout: u64,
    pub stderr: u64,
}

/// Convenience wrapper capturing output in memory (used by tests); the
/// per-stream cap applies, drop counts are discarded.
pub async fn run_captured(
    req: ExecRequest,
    stdin: Vec<u8>,
    signals: mpsc::Receiver<Signal>,
) -> Result<(RunReport, Vec<u8>, Vec<u8>)> {
    run_captured_capped(req, stdin, signals)
        .await
        .map(|(report, stdout, stderr, _)| (report, stdout, stderr))
}

/// Captured run with bounded memory: each stream keeps at most [`CAPTURE_CAP`]
/// bytes, the overflow is counted in [`DroppedBytes`] so callers can annotate
/// their output. Exit code and report semantics match [`run`].
pub async fn run_captured_capped(
    req: ExecRequest,
    stdin: Vec<u8>,
    signals: mpsc::Receiver<Signal>,
) -> Result<(RunReport, Vec<u8>, Vec<u8>, DroppedBytes)> {
    let mut stdout = CappedSink::default();
    let mut stderr = CappedSink::default();
    let io = RunIo {
        stdin: Box::new(std::io::Cursor::new(stdin)),
        stdout: Box::new(&mut stdout),
        stderr: Box::new(&mut stderr),
    };
    let report = run(req, io, signals).await?;
    let dropped = DroppedBytes {
        stdout: stdout.dropped,
        stderr: stderr.dropped,
    };
    Ok((report, stdout.buf, stderr.buf, dropped))
}

/// AsyncWrite sink behind the captured run: keeps at most [`CAPTURE_CAP`]
/// bytes, counts the rest as dropped.
#[derive(Default)]
struct CappedSink {
    buf: Vec<u8>,
    dropped: u64,
}

impl AsyncWrite for CappedSink {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.dropped += append_capped(&mut this.buf, CAPTURE_CAP, buf) as u64;
        // Report the whole chunk as consumed: dropped bytes are deliberate,
        // and a short write would make `write_all` spin retrying.
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Extend `buf` with the prefix of `chunk` that fits below `cap`; returns the
/// number of dropped bytes. Invariant: `buf.len() <= cap`.
fn append_capped(buf: &mut Vec<u8>, cap: usize, chunk: &[u8]) -> usize {
    debug_assert!(buf.len() <= cap);
    let room = cap - buf.len();
    if chunk.len() <= room {
        buf.extend_from_slice(chunk);
        0
    } else {
        buf.extend_from_slice(&chunk[..room]);
        chunk.len() - room
    }
}

/// Read a script file for `-f` execution.
pub fn read_script_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    String::from_utf8(bytes)
        .map_err(|e| Error::Config(format!("{} is not valid UTF-8: {e}", path.display())))
}

/// Quote `s` so bash parses it back as one word. Conservative safe set: only
/// unambiguous everyday characters stay bare, everything else is single-quoted
/// with the standard `'\''` escape.
#[must_use]
pub fn shell_quote(s: &str) -> String {
    if is_bare_word(s) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Whether `s` passes through [`shell_quote`] unquoted: a non-empty run of
/// characters that are unambiguous inside one bash word.
#[must_use]
pub fn is_bare_word(s: &str) -> bool {
    !s.is_empty() && s.chars().all(bare_char)
}

fn bare_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '-' | '.' | '/' | '=' | ':' | ',' | '%' | '@' | '+')
}

/// Shell-quote a remote path, rewriting a leading `~` or `~/` into an unquoted
/// `$HOME` prefix: once quoted, bash performs no tilde expansion, so `~/x`
/// would address a literal `~` directory. Other leading tildes (`~user/x`)
/// stay quoted literals.
#[must_use]
pub fn quote_remote_path(remote: &str) -> String {
    if let Some(tail) = remote
        .strip_prefix('~')
        .and_then(|rest| rest.strip_prefix('/'))
        && !tail.is_empty()
    {
        return format!("$HOME/{}", shell_quote(tail));
    }
    match remote {
        "~" | "~/" => "$HOME".to_owned(),
        _ => shell_quote(remote),
    }
}

/// Request that streams forwarded stdin into a remote file (`cat >`,
/// truncates) in the given session; a leading `~` in `remote` expands to the
/// remote home. The remote `cat` writes no stdout; its stderr and exit code
/// carry any failure (missing parent directory, permissions).
#[must_use]
pub fn upload_request(
    host: String,
    session: String,
    remote: &str,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
) -> ExecRequest {
    ExecRequest {
        host,
        command: format!("cat > {}", quote_remote_path(remote)),
        args: Vec::new(),
        cwd,
        timeout_ms,
        session: Some(session),
    }
}

/// Request that streams a remote file (relative paths resolve against the
/// session's persisted cwd, a leading `~` expands to the remote home) to
/// captured stdout (`cat`).
#[must_use]
pub fn download_request(
    host: String,
    session: String,
    remote: &str,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
) -> ExecRequest {
    ExecRequest {
        host,
        command: format!("cat {}", quote_remote_path(remote)),
        args: Vec::new(),
        cwd,
        timeout_ms,
        session: Some(session),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        WriteBuffer, append_capped, finish_report, is_bare_word, quote_remote_path, shell_quote,
    };
    use crate::proto::ExitReport;

    #[test]
    fn append_capped_keeps_prefix_and_counts_the_rest() {
        let mut buf = Vec::new();
        assert_eq!(append_capped(&mut buf, 8, b"abc"), 0);
        assert_eq!(append_capped(&mut buf, 8, b"defg"), 0);
        assert_eq!(buf, b"abcdefg");
        // Exceeds the cap by two, then everything is dropped once full.
        assert_eq!(append_capped(&mut buf, 8, b"hij"), 2);
        assert_eq!(append_capped(&mut buf, 8, b"more"), 4);
        assert_eq!(buf, b"abcdefgh");
    }

    #[test]
    fn quotes_only_what_needs_it() {
        assert_eq!(shell_quote("ls"), "ls");
        assert_eq!(shell_quote("-alF"), "-alF");
        assert_eq!(shell_quote("/root/x.yml"), "/root/x.yml");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn quotes_embedded_quotes() {
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("a\"b"), "'a\"b'");
        assert_eq!(shell_quote("$HOME"), "'$HOME'");
    }

    #[test]
    fn bare_word_detection_matches_quoter() {
        assert!(is_bare_word("ls"));
        assert!(!is_bare_word(""));
        assert!(!is_bare_word("echo 1"));
        assert!(!is_bare_word("a|b"));
        // A quoted command line always fails the bare test and is run verbatim.
        assert!(!is_bare_word("cd /tmp && pwd"));
    }

    #[test]
    fn remote_paths_expand_leading_tilde() {
        assert_eq!(quote_remote_path("~"), "$HOME");
        assert_eq!(quote_remote_path("~/"), "$HOME");
        assert_eq!(quote_remote_path("~/x"), "$HOME/x");
        assert_eq!(quote_remote_path("~/a/b.txt"), "$HOME/a/b.txt");
        // The tail is still quoted when it needs it; $HOME stays outside.
        assert_eq!(quote_remote_path("~/a b"), "$HOME/'a b'");
        assert_eq!(quote_remote_path("~/it's"), "$HOME/'it'\\''s'");
    }

    #[test]
    fn remote_paths_leave_other_tildes_quoted() {
        // ~user is another user's home, not sp's to resolve.
        assert_eq!(quote_remote_path("~user/x"), "'~user/x'");
        assert_eq!(quote_remote_path("~x"), "'~x'");
        // Inner tildes are literal path characters.
        assert_eq!(quote_remote_path("/root/~/x"), "'/root/~/x'");
        assert_eq!(quote_remote_path(""), "''");
    }

    #[test]
    fn write_buffer_tracks_partial_writes_and_keeps_appended_frames() {
        let mut buf = WriteBuffer::default();
        buf.push(b"first");
        buf.advance(2);
        assert_eq!(buf.pending(), b"rst");
        // Bytes appended while a frame is partially written stay behind its
        // remaining bytes.
        buf.push(b"second");
        assert_eq!(buf.pending(), b"rstsecond");
        buf.advance(9);
        assert!(buf.is_empty());
        assert_eq!(buf.pending(), b"");
    }

    #[test]
    fn broken_local_pipe_reports_sigpipe_code_without_error() {
        let report = ExitReport {
            code: 0,
            cwd: Some("/tmp".into()),
            error: Some("daemon side error".into()),
            timed_out: true,
        };
        let normal = finish_report(report.clone(), false);
        assert_eq!(normal.code, 0);
        assert_eq!(normal.error.as_deref(), Some("daemon side error"));
        assert!(normal.timed_out);

        let broken = finish_report(report, true);
        assert_eq!(broken.code, 141);
        assert_eq!(broken.cwd.as_deref(), Some("/tmp"));
        assert!(broken.error.is_none());
        assert!(!broken.timed_out);
    }
}

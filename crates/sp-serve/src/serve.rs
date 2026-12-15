//! Protocol loop of sp-serve: one `Exec` request in, run it, frames out.
//!
//! serve handles exactly one execution, then exits 0. Its own stderr
//! (diagnostics) travels as SSH extended data and lands in the daemon log;
//! only frames go to stdout. The persisted shell state crosses no wire: it
//! lives in a per-session file under `$HOME/.local/share/shell-proxy/sessions`
//! on the remote host - read before the command, written back afterwards.
//! Signals arrive two ways: in-band `Signal` frames on
//! stdin (the delivery path for Term, Hup and Kill - delayed while stdin
//! backpressure stalls) and, for interrupts, out of band as SSH channel
//! requests that sshd delivers to this process's group (see [`Signals`]).

use std::{
    io::{Read as _, Write as _},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use sp_proto::{
    Bytes, BytesMut, EventFrame, ExecFrame, ExitReport, INTERNAL_ERROR_CODE, ServeExec, SessionId,
    Signal, TIMEOUT_EXIT_CODE, abbreviate,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};

use crate::child::{self, Spawned};

/// Give the daemon this long to send the Exec frame before giving up.
const EXEC_WAIT: Duration = Duration::from_secs(30);

/// How long the drain phase may make no output progress before the pumps
/// are aborted. Progress is measured at the writer per accepted write chunk:
/// every `write` that accepts bytes resets the deadline, so a slow but
/// consuming chain (full SSH window, slow client pipe) is never cut; only
/// output that stays stalled for the whole grace - a job surviving the
/// command (`nohup ... &`) holding the pipes with nothing to send, or a
/// consumer accepting nothing - is dropped.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Grace between the timeout TERM and the escalating KILL, so remote cleanup
/// handlers (traps, make/gradle shutdown hooks) get a chance to run.
const TERM_GRACE: Duration = Duration::from_secs(5);

/// Cap for the cwd report; anything beyond a path is garbage.
const CWD_CAP: usize = 8 * 1024;
/// Read/write buffer size for the stdin reader and the output pumps.
const IO_CHUNK: usize = 64 * 1024;
/// Frames are batched into one stdout write up to this many bytes.
const WRITE_BATCH_CAP: usize = 256 * 1024;
/// Channel capacities: enough to absorb scheduling jitter without buffering
/// megabytes per execution in user space (the pipe and SSH window buffer too).
const OUT_CHANNEL_CAP: usize = 16;
const STDIN_CHANNEL_CAP: usize = 16;
/// Longest logged command/cwd field, in UTF-8 bytes.
const LOG_FIELD_MAX: usize = 300;
/// Temp state files older than this are leftovers of killed writers.
const STALE_TMP_AGE: Duration = Duration::from_secs(600);
/// Cap for the shell state dump; a user command can build huge variables, and
/// an unbounded dump would balloon the Exit frame and the state file. Overflow
/// yields no dump (logged), which keeps the previous state file, and the pipe
/// is drained, not cut, so the child's exit code is untouched.
const STATE_CAP: usize = 256 * 1024;

/// Entry point: returns the process exit code.
pub async fn run() -> i32 {
    match inner().await {
        Ok(()) => 0,
        Err(e) => {
            // A transport/protocol failure: no Exit frame can be trusted to
            // arrive anymore, so die loudly and let the exit status speak.
            log(&format!("fatal: {e:#}"));
            1
        },
    }
}

async fn inner() -> Result<()> {
    // Startup identity line, same exact `sp-serve <version>` format as
    // `--version`: it travels as SSH extended data into the daemon log,
    // making a stale binary deployed via SP_SERVE_* overrides visible there.
    eprintln!("sp-serve {}", env!("CARGO_PKG_VERSION"));
    // Intercept INT/TERM/HUP before anything runs. sshd delivers the daemon's
    // out-of-band signal requests (SSH channel requests) straight to this
    // process; under the default dispositions they would kill serve on the
    // spot and every report would be lost. Failure is fatal, not a silent
    // degradation: a serve that cannot be signaled cannot be interrupted or
    // timed out safely.
    let signals = Signals::install().context("install signal handlers")?;
    // Buffered: every unbuffered tokio stdin read is a blocking-pool round
    // trip, and the header/payload split would pay two per frame.
    let mut stdin = tokio::io::BufReader::with_capacity(IO_CHUNK, tokio::io::stdin());
    let req = match tokio::time::timeout(
        EXEC_WAIT,
        sp_proto::read_exec_frame::<_, ServeExec>(&mut stdin),
    )
    .await
    {
        Ok(Ok(Some(ExecFrame::Exec(req)))) => req,
        Ok(Ok(Some(other))) => bail!("first frame must be Exec, got {other:?}"),
        Ok(Ok(None)) => bail!("stdin closed before Exec frame"),
        Ok(Err(e)) => bail!("bad Exec frame: {e}"),
        Err(_) => bail!("timed out waiting for Exec frame"),
    };
    log(&format!(
        "exec cmd={:?} cwd={:?} session={:?}",
        abbreviate(&req.command, LOG_FIELD_MAX),
        req.cwd.as_deref().map(|cwd| abbreviate(cwd, LOG_FIELD_MAX)),
        req.session
    ));

    // Defense in depth: the daemon is trusted to send a validated session
    // name, but the name becomes a state file path component below and enters
    // this process's logs, so never take it on faith. A failure is reported
    // like a spawn failure below.
    let session = match SessionId::parse(&req.session) {
        Ok(session) => session,
        Err(e) => {
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(format!("invalid session name: {e}")),
                timed_out: false,
            };
            write_exit(&report).await?;
            return Ok(());
        },
    };

    // Failures around the spawn (missing bash, fd exhaustion, no $HOME for
    // the state file) are reported as a regular Exit frame so the client sees
    // a clean error instead of a dropped channel.
    let prev_state = match load_state(&session) {
        Ok(s) => s,
        Err(e) => {
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(format!("session state: {e:#}")),
                timed_out: false,
            };
            write_exit(&report).await?;
            return Ok(());
        },
    };
    let spawned = match child::spawn(&req, prev_state.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(format!("spawn bash: {e}")),
                timed_out: false,
            };
            write_exit(&report).await?;
            return Ok(());
        },
    };

    execute(
        &req,
        &session,
        prev_state.as_deref(),
        spawned,
        stdin,
        signals,
    )
    .await
}

/// Run the protocol loop until the child exits, then send the Exit frame.
async fn execute(
    req: &ServeExec,
    session: &SessionId,
    prev_state: Option<&str>,
    spawned: Spawned,
    stdin: tokio::io::BufReader<tokio::io::Stdin>,
    signals: Signals,
) -> Result<()> {
    let Spawned {
        mut child,
        stdin: child_stdin,
        stdout,
        stderr,
        cwd,
        state,
    } = spawned;
    let pgid = child
        .id()
        .context("child already reaped?")?
        .try_into()
        .context("pid does not fit i32")?;

    // Single stdout writer keeps frames ordered. It batches queued frames
    // into one reusable scratch buffer and writes accepted chunks, ticking
    // progress per accepted chunk: this backs the no-progress deadline of the
    // drain phase (see [`drain_pumps`]).
    let (out_tx, mut out_rx) = mpsc::channel::<EventFrame>(OUT_CHANNEL_CAP);
    let (progress_tx, mut progress_rx) = tokio::sync::watch::channel(0u64);
    let (dead_tx, dead_rx) = tokio::sync::oneshot::channel::<()>();
    let writer = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        let mut batch = Vec::with_capacity(WRITE_BATCH_CAP);
        'writer: loop {
            let Some(mut frame) = out_rx.recv().await else {
                break;
            };
            batch.clear();
            loop {
                if sp_proto::encode_event_frame_into(&mut batch, &frame).is_err() {
                    // Payload above MAX_PAYLOAD: the frame stream is unusable.
                    break 'writer;
                }
                if batch.len() >= WRITE_BATCH_CAP {
                    break;
                }
                match out_rx.try_recv() {
                    Ok(next) => frame = next,
                    Err(_) => break,
                }
            }
            // Write in accepted chunks so a slow consumer keeps the drain
            // deadline reset per chunk instead of once per batch.
            let mut written = 0;
            while written < batch.len() {
                match out.write(&batch[written..]).await {
                    Ok(0) | Err(_) => break 'writer,
                    Ok(n) => {
                        written += n;
                        progress_tx.send_modify(|ticks| *ticks += 1);
                    },
                }
            }
            if out.flush().await.is_err() {
                break;
            }
        }
        // Daemon gone: output can no longer be delivered.
        let _ = dead_tx.send(());
    });

    let mut out_pump = pump(stdout, EventFrame::Stdout, out_tx.clone());
    let mut err_pump = pump(stderr, EventFrame::Stderr, out_tx.clone());
    let cwd_collect = tokio::spawn(read_pipe(cwd, CWD_CAP, "cwd report"));
    let state_collect = tokio::spawn(read_pipe(state, STATE_CAP, "state dump"));

    // Child stdin pump: the only writer of the child's stdin pipe, always
    // awaiting its writes (backpressure without drops or busy-waiting). The
    // channel closing (Eof, or a broken child pipe) drops the write end,
    // which is what sends EOF to the child.
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<StdinMsg>(STDIN_CHANNEL_CAP);
    tokio::spawn(async move {
        let mut w = child_stdin;
        while let Some(m) = stdin_rx.recv().await {
            match m {
                StdinMsg::Data(d) => {
                    if w.write_all(&d).await.is_err() {
                        break;
                    }
                },
                StdinMsg::Eof => break,
            }
        }
    });

    // Transport reader. Stdin data is forwarded with a bounded await: when the
    // child stops reading, this send blocks, the SSH stdin window closes and
    // the producer on the client side blocks - backpressure end to end
    // instead of dropped data or unbounded buffering. A stalled stdin stream
    // therefore delays every in-band frame, Signal included, so interrupts
    // travel out of band instead: the daemon sends Int as an SSH channel
    // request, sshd delivers it to this process whatever the stdin window
    // state, and the handlers installed at startup feed it into the control
    // path below. Term, Hup and Kill stay on the in-band frame: out of band,
    // sshd killpgs the session child's whole group, which kills a forking
    // login shell (fish) on TERM/HUP and tears the channel down.
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Ctrl>(16);
    let ping_tx = out_tx.clone();
    let sig_tx = ctrl_tx.clone();
    let route = tokio::spawn(async move {
        let mut stdin = stdin;
        let ctrl_tx = ctrl_tx;
        let stdin_tx = stdin_tx;
        let ping_tx = ping_tx;
        loop {
            match sp_proto::read_exec_frame::<_, ServeExec>(&mut stdin).await {
                Ok(Some(ExecFrame::StdinData(d))) => {
                    if stdin_tx.send(StdinMsg::Data(d)).await.is_err() {
                        break; // stdin pump gone (child exited)
                    }
                },
                Ok(Some(ExecFrame::StdinEof)) => {
                    if stdin_tx.send(StdinMsg::Eof).await.is_err() {
                        break;
                    }
                },
                Ok(Some(ExecFrame::Signal(s))) => {
                    if ctrl_tx.send(Ctrl::Signal(s)).await.is_err() {
                        break;
                    }
                },
                Ok(Some(ExecFrame::Ping)) => {
                    // try_send: a blocking send would stall the router (and
                    // its signal forwarding) behind output backpressure. A
                    // dropped reply is tolerable - the link is full or gone;
                    // the daemon does not ping today.
                    let _ = ping_tx.try_send(EventFrame::Pong(sp_proto::Pong {
                        pid: std::process::id(),
                        version: None,
                    }));
                },
                // One exec per process; a second request is a protocol
                // violation. It is ignored, but not silently.
                Ok(Some(ExecFrame::Exec(_))) => log("ignoring a second Exec frame"),
                Ok(Some(ExecFrame::Shutdown)) => log("ignoring Shutdown frame"),
                Ok(None) => {
                    let _ = ctrl_tx.send(Ctrl::Closed).await;
                    break;
                },
                Err(e) => {
                    let _ = ctrl_tx.send(Ctrl::Bad(e.to_string())).await;
                    break;
                },
            }
        }
    });

    // Caught signals go through the same control path as in-band Signal
    // frames: kill_group is idempotent, so a signal that arrives through both
    // routes only fires once effectively.
    tokio::spawn(async move {
        let mut signals = signals;
        loop {
            let s = signals.recv().await;
            if sig_tx.send(Ctrl::Signal(s)).await.is_err() {
                break; // main loop gone
            }
        }
    });

    let timeout = req
        .timeout_ms
        .filter(|ms| *ms > 0)
        .map(Duration::from_millis);
    // `Instant + Duration` panics on clock overflow, which would abort serve
    // mid-run without an Exit frame; an unrepresentable timeout degrades to
    // running without one (logged). The daemon clamps timeouts before they
    // reach the wire, this is defense in depth.
    let mut term_deadline = timeout.and_then(|t| Instant::now().checked_add(t));
    if timeout.is_some() && term_deadline.is_none() {
        log(&format!(
            "timeout_ms={} overflows the clock, running without a timeout",
            req.timeout_ms.unwrap_or_default()
        ));
    }
    let mut kill_deadline: Option<Instant> = None;
    let mut dead_rx = std::pin::pin!(dead_rx);
    let mut wait = std::pin::pin!(child.wait());
    let mut timed_out = false;
    // A writer that dies without observing a send failure (panic, abort)
    // leaves the oneshot permanently Ready(Err); the flag keeps the select
    // from spinning on it for the rest of the run.
    let mut dead_done = false;

    let status = loop {
        let sel = tokio::select! {
            // The signal task holds a ctrl sender until execute returns, so
            // recv() never yields None; matching Some keeps the loop free of
            // a dead branch.
            Some(c) = ctrl_rx.recv() => Sel::Ctrl(c),
            s = &mut wait => Sel::Exit(s),
            // Pending forever when no deadline is armed, so no placeholder
            // "far" instant is needed.
            () = async {
                match kill_deadline.or(term_deadline) {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            }, if kill_deadline.is_some() || term_deadline.is_some() => Sel::Timeout,
            d = &mut dead_rx, if !dead_done => Sel::Dead(d.is_ok()),
        };
        match sel {
            Sel::Ctrl(Ctrl::Signal(s)) => {
                log(&format!("forwarding {} to pgid {pgid}", s.as_str()));
                kill_group(pgid, s);
            },
            // Transport gone: the daemon will not send anything anymore. Kill
            // the group like the writer-failure path does - the child runs in
            // its own session and would otherwise survive as an orphan.
            Sel::Ctrl(Ctrl::Closed) => {
                kill_group_raw(pgid, libc::SIGKILL);
                bail!("transport closed while the command was running");
            },
            Sel::Ctrl(Ctrl::Bad(e)) => {
                kill_group_raw(pgid, libc::SIGKILL);
                bail!("bad frame: {e}");
            },
            Sel::Exit(s) => break s.context("wait on child")?,
            Sel::Timeout => {
                timed_out = true;
                if kill_deadline.is_none() {
                    // TERM first so traps and cleanup handlers run; escalate to
                    // KILL after the grace period (like `timeout -k`).
                    log(&format!(
                        "timeout after {}ms, sending TERM to pgid {pgid}",
                        timeout.unwrap_or_default().as_millis()
                    ));
                    kill_group(pgid, Signal::Term);
                    term_deadline = None;
                    if let Some(at) = Instant::now().checked_add(TERM_GRACE) {
                        kill_deadline = Some(at);
                    } else {
                        // The clock cannot represent the grace (it is at its
                        // very end): escalate to KILL now instead of losing
                        // the escalation.
                        log("cannot schedule the KILL grace, escalating now");
                        kill_group_raw(pgid, libc::SIGKILL);
                        kill_deadline = None;
                    }
                } else {
                    log(&format!("grace elapsed, sending KILL to pgid {pgid}"));
                    kill_group_raw(pgid, libc::SIGKILL);
                    kill_deadline = None;
                }
            },
            Sel::Dead(d) => {
                dead_done = true;
                if d {
                    kill_group_raw(pgid, libc::SIGKILL);
                    bail!("daemon vanished while the command was running");
                }
            },
        }
    };

    // A leader that dies inside the TERM grace breaks the loop before the
    // escalation branch fires; TERM-immune group members (`trap '' TERM`)
    // would survive as orphans. Make up the skipped KILL (a no-op for a
    // dead group), like `timeout -k`. An armed kill_deadline here means the
    // escalation has not fired yet.
    if kill_deadline.is_some() {
        log(&format!(
            "leader exited within the kill grace, sending KILL to pgid {pgid}"
        ));
        kill_group_raw(pgid, libc::SIGKILL);
    }

    // The router holds an out_tx clone for Ping replies; it must be gone
    // before the writer task can observe channel closure.
    route.abort();

    let code = status_code(status);
    // Drain tail output. Orphaned jobs holding the pipes open must not block
    // us: once output stops making progress the pumps are aborted, not
    // merely detached - a detached pump keeps its writer sender alive, so
    // the writer (and the Exit frame behind it) would wait on a channel
    // that cannot close until the last orphan exits.
    if !drain_pumps(&mut out_pump, &mut err_pump, &mut progress_rx).await {
        log("output made no progress for the drain grace (orphan job?); dropping tail");
        out_pump.abort();
        err_pump.abort();
    }
    let new_cwd = match tokio::time::timeout(DRAIN_GRACE, cwd_collect).await {
        Ok(Ok(Some(cwd))) => Some(cwd),
        Ok(Ok(None)) => None,
        Ok(Err(e)) => {
            log(&format!("cwd report task failed: {e}; cwd unchanged"));
            None
        },
        Err(_) => {
            log("cwd report did not terminate in time; cwd unchanged");
            None
        },
    };
    let new_state = match tokio::time::timeout(DRAIN_GRACE, state_collect).await {
        Ok(Ok(state)) => state,
        Ok(Err(e)) => {
            log(&format!("state dump task failed: {e}; state unchanged"));
            None
        },
        Err(_) => {
            log("state dump did not terminate in time; state unchanged");
            None
        },
    };

    // A dump replaces the state file; a `None` dump (nothing reported, the
    // collect task failed, or the reasons read_pipe logs itself) keeps the
    // previous file - the same "keep previous state" semantics the daemon-side
    // bucket had. An unchanged dump skips the rewrite entirely. The file is
    // the next command's restore source (load_state).
    match &new_state {
        Some(s) if prev_state == Some(s.as_str()) => {
            log(&format!(
                "state unchanged ({} bytes), not rewritten",
                s.len()
            ));
        },
        Some(s) => save_state(session, s),
        None => log("no state dump; keeping the previous state"),
    }

    let report = ExitReport {
        code: if timed_out {
            TIMEOUT_EXIT_CODE
        } else {
            code
        },
        cwd: new_cwd,
        error: None,
        timed_out,
    };
    log(&format!("exit rc={} timed_out={timed_out}", report.code));
    // Every sender is gone now (route aborted, pumps finished or aborted), so
    // the writer flushes queued frames and exits; then the Exit frame goes out
    // in order behind them.
    drop(out_tx);
    let _ = writer.await;
    write_exit(&report).await?;
    Ok(())
}

enum Sel {
    Ctrl(Ctrl),
    Exit(std::io::Result<std::process::ExitStatus>),
    Timeout,
    Dead(bool),
}

/// Control event routed to the main loop: transport reader or caught signal.
enum Ctrl {
    Signal(Signal),
    /// Transport EOF while the command is running.
    Closed,
    /// Malformed frame on the transport.
    Bad(String),
}

enum StdinMsg {
    Data(Vec<u8>),
    Eof,
}

/// Caught INT/TERM/HUP, installed before any command runs.
///
/// The daemon sends interrupts out of band as SSH channel requests: sshd
/// delivers them to this process's group, independent of the stdin window
/// that end-to-end backpressure may have closed. Under the default
/// dispositions serve itself would die and drop every report; forwarding the
/// signal to the child's group instead keeps the bash-side trap -> epilogue ->
/// report chain intact. The TERM and HUP handlers guard against a direct
/// `kill <serve pid>` (an admin, the timeout tooling) with the same
/// forwarding. SIGKILL is not catchable and remains the daemon-side last
/// resort.
struct Signals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

impl Signals {
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
        })
    }

    /// Wait for the next signal. Tokio coalesces repeats while nobody awaits,
    /// which is fine: kill_group is idempotent.
    async fn recv(&mut self) -> Signal {
        tokio::select! {
            _ = self.int.recv() => Signal::Int,
            _ = self.term.recv() => Signal::Term,
            _ = self.hup.recv() => Signal::Hup,
        }
    }
}

/// Read an out-of-band report pipe to its NUL terminator.
///
/// The wrapper ends both reports with a NUL byte (bash data can never contain
/// one), so a surviving background job holding the write end open cannot stall
/// the read: the terminator, not EOF, is the completion signal. EOF without a
/// terminator (the wrapper `exec`ed away or was killed) still yields whatever
/// bytes arrived. `None` means "nothing to update": empty report, invalid
/// UTF-8, a read error, or `cap` exceeded (garbage guard; overflow is logged,
/// the caller keeps the previous value). Overflow still drains and scans for
/// the terminator, so neither a mid-write wrapper sees EPIPE nor a background
/// job holding the pipe stalls the drain; the child keeps its real exit code.
/// An EOF-truncated report is accepted by design (e.g. the wrapper `exec`ed
/// away mid-report); the `None` cases above are the only ones where the caller
/// keeps the previous value.
async fn read_pipe(
    mut r: tokio::net::unix::pipe::Receiver,
    cap: usize,
    what: &str,
) -> Option<String> {
    let mut buf = Vec::new();
    let mut overflow = false;
    let mut chunk = [0u8; 4096];
    loop {
        let n = match r.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                log(&format!("{what} read failed: {e}; keeping previous value"));
                return None;
            },
        };
        let (data, terminated) = match chunk[..n].iter().position(|&b| b == 0) {
            Some(pos) => (&chunk[..pos], true),
            None => (&chunk[..n], false),
        };
        if !overflow {
            buf.extend_from_slice(data);
            if buf.len() > cap {
                overflow = true;
                log(&format!(
                    "{what} exceeded {cap} bytes, keeping previous value"
                ));
            }
        }
        // On overflow the pipe is still drained and scanned for the
        // terminator so a writer holding it open cannot stall the drain.
        if terminated {
            break;
        }
    }
    if overflow {
        return None;
    }
    if buf.is_empty() {
        return None;
    }
    match String::from_utf8(buf) {
        Ok(s) if !s.is_empty() => Some(s),
        Ok(_) => None,
        Err(_) => {
            log(&format!(
                "{what} is not valid UTF-8, keeping previous value"
            ));
            None
        },
    }
}

/// Forward one child pipe to frame output until EOF.
///
/// Reads fill a [`BytesMut`] directly and the filled prefix is frozen, so the
/// frame payload shares that allocation instead of being copied through a
/// `Vec`.
fn pump<R>(
    mut r: R,
    mk: fn(Bytes) -> EventFrame,
    tx: mpsc::Sender<EventFrame>,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = BytesMut::with_capacity(IO_CHUNK);
        loop {
            buf.reserve(IO_CHUNK);
            match r.read_buf(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = buf.split_to(n).freeze();
                    if tx.send(mk(chunk)).await.is_err() {
                        break;
                    }
                },
            }
        }
    })
}

/// Wait for both output pumps to finish under a no-progress deadline.
///
/// Returns `true` when both finished. Every chunk accepted by the writer's
/// `write` resets the [`DRAIN_GRACE`] deadline, so a slow but consuming chain
/// never runs it out; only output that stays stalled for the whole grace - an
/// orphan job holding the pipes open with nothing to send, or a consumer
/// accepting nothing - is treated as undrainable. Losing the writer (its
/// progress sender dropped) also returns `false`: nothing can consume the
/// pumps anymore.
async fn drain_pumps(
    out_pump: &mut tokio::task::JoinHandle<()>,
    err_pump: &mut tokio::task::JoinHandle<()>,
    progress: &mut tokio::sync::watch::Receiver<u64>,
) -> bool {
    fn deadline() -> Option<Instant> {
        Instant::now().checked_add(DRAIN_GRACE)
    }
    let mut out_done = false;
    let mut err_done = false;
    // The clock cannot represent the grace only at the very end of its
    // range; treat that as stalled rather than waiting forever.
    let Some(mut stop_at) = deadline() else {
        return false;
    };
    loop {
        if out_done && err_done {
            return true;
        }
        tokio::select! {
            _ = &mut *out_pump, if !out_done => out_done = true,
            _ = &mut *err_pump, if !err_done => err_done = true,
            changed = progress.changed() => {
                if changed.is_err() {
                    return false;
                }
                match deadline() {
                    Some(d) => stop_at = d,
                    None => return false,
                }
            },
            () = tokio::time::sleep_until(stop_at) => return false,
        }
    }
}

// -- shell state on the remote filesystem -------------------------------------

/// Directory holding the per-session state files, relative to the remote
/// `$HOME` (same base directory the sp-serve binary itself is deployed to).
const STATE_DIR: &str = ".local/share/shell-proxy/sessions";

/// Directory of the session state files and the state file of `session`;
/// `None` when `$HOME` is unset.
fn state_paths(session: &SessionId) -> Option<(PathBuf, PathBuf)> {
    let home = std::env::var_os("HOME")?;
    let dir = Path::new(&home).join(STATE_DIR);
    Some((dir.clone(), dir.join(format!("{session}.state"))))
}

/// Load the persisted shell state of `session` from the remote filesystem.
///
/// A missing file is a fresh session (`None`). An oversized, unreadable or
/// non-UTF-8 file is logged and treated as `None`: state persistence is
/// best-effort and must never fail the command itself. `Err` is reserved for
/// a missing `$HOME`, where no state location exists at all - reported to the
/// daemon like a spawn failure instead of silently dropping persistence.
fn load_state(session: &SessionId) -> Result<Option<String>> {
    let Some((_, path)) = state_paths(session) else {
        bail!("$HOME is not set, cannot locate the session state file");
    };
    let file = match std::fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            log(&format!(
                "state file {} unreadable: {e}; starting without it",
                path.display()
            ));
            return Ok(None);
        },
    };
    // Bound the read before allocating: a corrupted or oversized file must
    // not be pulled into memory before the size check.
    let mut bytes = Vec::new();
    let mut limited = file.take(STATE_CAP as u64 + 1);
    if let Err(e) = limited.read_to_end(&mut bytes) {
        log(&format!(
            "state file {} unreadable: {e}; starting without it",
            path.display()
        ));
        return Ok(None);
    }
    if bytes.len() > STATE_CAP {
        log(&format!(
            "state file {} exceeds {STATE_CAP} bytes, starting without it",
            path.display()
        ));
        return Ok(None);
    }
    match String::from_utf8(bytes) {
        Ok(s) if !s.is_empty() => Ok(Some(s)),
        Ok(_) => Ok(None),
        Err(_) => {
            log(&format!(
                "state file {} is not valid UTF-8, starting without it",
                path.display()
            ));
            Ok(None)
        },
    }
}

/// Persist the post-command shell state to the remote filesystem.
///
/// The dump replaces the state file atomically: it is written to a temp file
/// in the target directory and renamed over the file, so a crash mid-write
/// can never leave a half-written state behind, and a concurrent reader (a
/// second daemon sharing this account) sees either the old or the new file,
/// never a partial one. File mode 0600, directory 0700: the dump carries the
/// user's whole environment, secrets included. Every failure is logged and
/// otherwise ignored - the previous file stays untouched and the command
/// result is unaffected.
fn save_state(session: &SessionId, state: &str) {
    if state.len() > STATE_CAP {
        // Unreachable today (read_pipe drops over-cap dumps); kept as a guard
        // so a future dump source cannot balloon the file.
        log(&format!(
            "state dump of {} bytes exceeds {STATE_CAP} bytes, keeping the previous state",
            state.len()
        ));
        return;
    }
    let Some((dir, path)) = state_paths(session) else {
        log("no $HOME, state not saved");
        return;
    };
    // Skipping the setup syscalls when the directory already has the pinned
    // mode keeps the steady-state save to one temp write plus rename.
    let dir_ready = std::fs::metadata(&dir)
        .is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o777 == 0o700);
    if !dir_ready {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            log(&format!("create {}: {e}; state not saved", dir.display()));
            return;
        }
        // create_dir_all applies the process umask; pin the mode afterwards.
        if let Err(e) = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)) {
            log(&format!("chmod 700 {}: {e}", dir.display()));
            return;
        }
    }
    // Pid plus wall-clock nanoseconds keep the temp name unique even when a
    // killed process's pid is reused.
    let tmp = dir.join(format!(
        ".{session}.{}.{}.tmp",
        std::process::id(),
        tmp_nonce()
    ));
    let saved = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(state.as_bytes())?;
        // rename(2) is atomic within one filesystem, which is why the temp
        // file lives in the target directory.
        std::fs::rename(&tmp, &path)
    })();
    match saved {
        Ok(()) => {
            log(&format!("state saved ({} bytes)", state.len()));
            cleanup_stale_tmps(&dir, session);
        },
        Err(e) => {
            log(&format!("state not saved: {e}"));
            let _ = std::fs::remove_file(&tmp);
        },
    }
}

/// Wall-clock nanoseconds since the Unix epoch.
fn tmp_nonce() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

/// Remove temp state files of `session` left behind by a killed writer. Only
/// files older than [`STALE_TMP_AGE`] are removed, so an in-flight save of a
/// concurrent process is never pulled out from under it.
fn cleanup_stale_tmps(dir: &Path, session: &SessionId) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_state_tmp(name, session) {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age >= STALE_TMP_AGE);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Whether `name` is a temp state file of `session`
/// (`.{session}.{pid}.{nonce}.tmp`).
fn is_state_tmp(name: &str, session: &SessionId) -> bool {
    name.strip_prefix(&format!(".{session}."))
        .and_then(|rest| rest.rsplit_once('.'))
        .is_some_and(|(_, ext)| ext == "tmp")
}

/// Signal the whole process group of the child.
fn kill_group(pgid: i32, sig: Signal) {
    kill_group_raw(pgid, sig.as_raw());
}

/// `kill(-pgid, sig)`, falling back to the leader alone when the group is gone.
fn kill_group_raw(pgid: i32, sig: i32) {
    // SAFETY: kill with a negative pid targets the process group.
    let r = unsafe { libc::kill(-pgid, sig) };
    if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        // SAFETY: plain signal delivery to the leader pid.
        unsafe { libc::kill(pgid, sig) };
    }
}

/// Exit code from a wait status: normal code, or 128+signum like a shell.
fn status_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(c) = status.code() {
        return c;
    }
    if let Some(s) = status.signal() {
        return 128 + s;
    }
    255
}

/// Send the terminal Exit frame directly (bypassing the pump channel).
async fn write_exit(report: &ExitReport) -> Result<()> {
    let mut out = tokio::io::stdout();
    sp_proto::write_event_frame(&mut out, &EventFrame::Exit(report.clone())).await?;
    out.flush().await?;
    Ok(())
}

fn log(msg: &str) {
    eprintln!("sp-serve: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_tmp_names_are_scoped_to_the_session() {
        let session = SessionId::parse("default").unwrap();
        assert!(is_state_tmp(".default.123.456.tmp", &session));
        assert!(!is_state_tmp(".default.state", &session));
        assert!(!is_state_tmp(".other.123.456.tmp", &session));
        assert!(!is_state_tmp(".default.123.tmp.bak", &session));
    }
}

//! The resident daemon: owns one SSH connection and one `sp-serve` deployment
//! per host (shared by every session there), keeps the persisted cwd of each
//! (host, session) pair (shell state lives on the remote host's filesystem;
//! commands within a session serialize on the session lock, sessions run in
//! parallel), streams output back over IPC and logs every execution.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use sp_proto::{
    EventFrame, ExecFrame, ExecRequest, ExitReport, INTERNAL_ERROR_CODE, Pong, ServeExec, Signal,
    TIMEOUT_EXIT_CODE,
};
use spdlog::{
    Level, LevelFilter, Logger,
    prelude::*,
    sink::{RotatingFileSink, RotationPolicy},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Mutex, Notify, mpsc},
    task::{JoinHandle, JoinSet},
};

use crate::{
    config,
    error::{Error, Result},
    remote::{self, ExecChannel, ExecOutcome, OutputEvent, StdinEvent},
    session::{self, SessionId},
    ssh::{self, SshConnection},
    ssh_config,
};

/// Per-file size cap of the daemon log rotation; together with
/// [`ROTATE_FILES`] it bounds a resident daemon's disk usage.
const ROTATE_BYTES: u64 = 10 * 1024 * 1024;
/// Total log files kept by the rotation: `daemon.log` plus suffixed older
/// ones.
const ROTATE_FILES: usize = 3;

/// Extra slack over the request timeout before the daemon stops waiting for an
/// exit report: covers serve's TERM-to-KILL escalation, its bounded pipe
/// drains and frame latency, so only a genuinely wedged serve (or transport)
/// trips the watchdog. Dropping the engine then aborts its channel tasks
/// (ExecChannel keeps them behind a drop guard) and closes the channel
/// best-effort, which makes the remote side kill the process group and frees
/// the host lock.
const WATCHDOG_GRACE: Duration = Duration::from_secs(15);

/// Upper bound for `ExecChannel::open` (channel open, exec request, initial
/// Exec frame). The three setup stages in `remote` each carry their own 30 s
/// timeout; this bound covers them together and keeps the open phase out of
/// the request watchdog, so a slow open is reported as a setup failure instead
/// of a command timeout.
const EXEC_OPEN_TIMEOUT: Duration = Duration::from_secs(120);

/// Idle time allowed before the first (or any pre-exec) IPC frame arrives. A
/// client that connects and stays silent must not pin the `active` counter and
/// keep the daemon from idling out.
const IPC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded queue depth of the daemon's per-exec output lanes.
const EXEC_CHANNEL_CAP: usize = 16;

/// Bound on one batched IPC write: queued responder frames are coalesced into
/// a reused scratch buffer until it reaches this size, then written with one
/// `write_all` so large outputs avoid a syscall per frame.
const WRITE_BATCH_MAX: usize = 256 * 1024;

/// Longest command text kept in the per-exec log fields.
const LOG_FIELD_MAX: usize = 300;

/// Depth of the ordered stdin lane to the engine (64 KiB reads).
const STDIN_LANE_CAP: usize = 64;

/// Up to this many hosts keep a cached connection; the least recently used
/// entry is evicted on insert.
const MAX_HOSTS: usize = 64;

/// Up to this many session buckets are retained; the least recently used idle
/// bucket is evicted on insert.
const MAX_SESSIONS: usize = 256;

/// Longest accepted host name; host strings become map keys and log fields.
const MAX_HOST_NAME_LEN: usize = 1024;

/// Waiting time on the session lock after which a queued command is reported
/// to the log: one wedged command would otherwise block every later command
/// of the session with no trace anywhere. The note goes only to the daemon
/// log; injecting a frame into the client's stderr would corrupt piped
/// output.
const SESSION_QUEUE_WARN: Duration = Duration::from_secs(2);

/// Overall budget for first contact with a host: the ssh connect (whose
/// transport, handshake and authentication stages each carry their own finer
/// timeouts in the ssh layer) plus the sp-serve deploy it triggers (arch
/// probe, checksum, upload - plain exec channels no ssh-layer timeout
/// covers). Bounds callers that cannot interrupt themselves (MCP) and CLI
/// requests without a timeout. Cancelling mid-deploy can leave an orphaned
/// `.upload-*` temp file; the stale cleanup removes it once it ages past its
/// threshold.
const CONNECT_DEPLOY_TIMEOUT: Duration = Duration::from_secs(60);

/// `Instant::now() + d`, checked. A bare `+` panics on clock overflow and
/// release builds abort, which one oversized request must never do to the
/// resident daemon; `None` degrades the caller to "no deadline". The entry
/// points already clamp timeouts, this is defense in depth.
fn deadline_after(d: Duration) -> Option<tokio::time::Instant> {
    tokio::time::Instant::now().checked_add(d)
}

/// Host-level state: connection and deploy artifact, shared by every session
/// on the host.
struct HostConn {
    conn: SshConnection,
    /// Remote path of the deployed sp-serve binary.
    serve_path: String,
}

/// Session-level state: the persisted cwd of one (host, session) pair, plus
/// the lock serializing its executions so cwd updates apply in order.
struct SessionState {
    cwd: std::sync::Mutex<Option<String>>,
    /// Serializes executions within this session; different sessions run in
    /// parallel over the shared host connection.
    lock: Mutex<()>,
}

/// Key of a session bucket.
#[derive(Hash, PartialEq, Eq, Clone)]
struct SessionKey {
    host: String,
    session: SessionId,
}

/// Cached host connection with its last access stamp for LRU eviction.
struct HostEntry {
    conn: Arc<HostConn>,
    last_used: u64,
}

/// Session bucket with its last access stamp for LRU eviction.
struct SessionEntry {
    state: Arc<SessionState>,
    last_used: u64,
}

#[derive(Default)]
struct Shared {
    hosts: Mutex<HashMap<String, HostEntry>>,
    /// Serializes first contact (connect + deploy) per host, eliminating the
    /// race of two concurrent cache misses each running a deploy whose stale
    /// cleanup interferes with the other's upload. Idle entries are pruned on
    /// lookup via `Arc::strong_count`, so the table only holds hosts with a
    /// connect in flight or waiting for one. Cached-connection lookups never
    /// take these locks, so ordinary commands on a connected host run in
    /// parallel.
    connecting: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    sessions: Mutex<HashMap<SessionKey, SessionEntry>>,
    /// Monotonic stamp used to order host/session LRU eviction.
    access_seq: AtomicU64,
    /// Wakes the accept loop to exit on `sp daemon stop`; `notify_one`
    /// stores a permit, so a request arriving between select iterations is
    /// not lost.
    shutdown: Notify,
}

impl Shared {
    fn touch(&self) -> u64 {
        self.access_seq.fetch_add(1, Ordering::Relaxed)
    }
}

/// Run the daemon until killed. Binds the IPC endpoint exclusively.
///
/// With `SP_IDLE_SECS` set, exits after that many idle seconds (test helper).
pub async fn run() -> Result<()> {
    init_logger().map_err(|e| Error::Daemon(format!("init logging: {e}")))?;
    let sock_path = config::sock_path();
    // Fatal startup errors must reach the log file: an auto-spawned daemon has
    // its stdio redirected to null, so the client only ever sees "did not
    // come up" and the real cause would be lost. (When init_logger itself
    // failed there is no log to write to; the error still reaches callers
    // that run the daemon in the foreground.)
    let listener = match crate::transport::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            let err = Error::Daemon(format!("bind {sock_path}: {e}"));
            error!("daemon failed to start: {err}");
            return Err(err);
        },
    };

    info!("daemon started pid={} sock={sock_path}", std::process::id());

    let shared = Arc::new(Shared::default());
    let mut listener = listener;
    let idle = std::env::var("SP_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs);
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let idle_now = Arc::new(Notify::new());
    let mut conn_tasks: JoinSet<()> = JoinSet::new();

    let outcome: Result<()> = loop {
        // Reap finished connections without blocking; `join_next` cannot live
        // in the select below because it borrows the set mutably.
        while let Some(res) = conn_tasks.try_join_next() {
            if let Err(e) = res {
                warn!("connection task failed: {e}");
            }
        }
        // None while connections are active, or when an absurd SP_IDLE_SECS
        // overflows the clock: without a representable deadline the daemon
        // simply never idles out.
        let deadline = if active.load(Ordering::SeqCst) == 0 {
            idle.and_then(deadline_after)
        } else {
            None
        };
        tokio::select! {
            // Biased so an explicit shutdown wins over a simultaneous accept
            // or idle expiry: every arm exits anyway, and a fixed order keeps
            // the shutdown path deterministic.
            biased;
            () = shared.shutdown.notified() => {
                info!("shutdown requested, exiting");
                break Ok(());
            },
            res = listener.accept() => {
                let stream = match res {
                    Ok(s) => s,
                    Err(e) => {
                        // Only bind-class fatal errors reach this arm (accept
                        // retries transient failures); same logging rationale
                        // as the bind failure above.
                        let err = Error::Daemon(format!("accept on {sock_path}: {e}"));
                        error!("daemon exiting: {err}");
                        break Err(err);
                    },
                };
                let shared = Arc::clone(&shared);
                let guard = ActiveGuard::acquire(&active, &idle_now);
                conn_tasks.spawn(async move {
                    let _guard = guard;
                    if let Err(e) = handle_conn(stream, shared).await {
                        info!("connection ended: {e}");
                    }
                });
            }
            // Pending forever when no deadline is armed, so no placeholder
            // "far" instant is needed.
            () = async {
                match deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            }, if deadline.is_some() => {
                info!("idle timeout reached, exiting");
                break Ok(());
            }
            () = idle_now.notified(), if deadline.is_none() => {
                // Last connection finished; loop again to re-arm the timer.
            }
        }
    };
    // Stop accepting first so clients see the endpoint go away promptly.
    drop(listener);
    // Abort in-flight connections and wait for them to unwind: dropping a
    // connection future closes its client socket and aborts its reader task,
    // so no task outlives the daemon. The runtime would drop them on process
    // exit anyway; draining keeps an in-process caller clean.
    conn_tasks.abort_all();
    while conn_tasks.join_next().await.is_some() {}
    // Drop host SSH connections so remote exec channels close. Session state
    // files live on the remote filesystem and stay untouched.
    shared.hosts.lock().await.clear();
    outcome
}

/// Counts one live connection; the last drop wakes the accept loop so the
/// idle timer can re-arm. Increment/decrement must stay paired, otherwise
/// the counter underflows and the daemon never idles out.
struct ActiveGuard {
    active: Arc<std::sync::atomic::AtomicUsize>,
    idle_now: Arc<Notify>,
}

impl ActiveGuard {
    fn acquire(active: &Arc<std::sync::atomic::AtomicUsize>, idle_now: &Arc<Notify>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self {
            active: Arc::clone(active),
            idle_now: Arc::clone(idle_now),
        }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.idle_now.notify_one();
        }
    }
}

async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    shared: Arc<Shared>,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Single writer task keeps frame writes ordered; already-queued frames are
    // coalesced into a reused scratch buffer, so large outputs do not pay one
    // write per frame.
    let (out_tx, mut out_rx) = mpsc::channel::<EventFrame>(EXEC_CHANNEL_CAP);
    let writer_task = tokio::spawn(async move {
        let mut scratch: Vec<u8> = Vec::new();
        while let Some(frame) = out_rx.recv().await {
            scratch.clear();
            if sp_proto::encode_event_frame_into(&mut scratch, &frame).is_err() {
                break;
            }
            while scratch.len() < WRITE_BATCH_MAX {
                let Ok(next) = out_rx.try_recv() else { break };
                if sp_proto::encode_event_frame_into(&mut scratch, &next).is_err() {
                    // Unreachable today (payloads are bounded by MAX_PAYLOAD
                    // and frame_header rejects oversize): a frame that will not
                    // encode makes the stream unusable, but the frames already
                    // in scratch are valid and must not be dropped with it —
                    // flush them, then stop.
                    let _ = writer.write_all(&scratch).await;
                    return;
                }
            }
            if writer.write_all(&scratch).await.is_err() {
                break;
            }
        }
    });

    loop {
        let frame = if let Ok(frame) = tokio::time::timeout(
            IPC_IDLE_TIMEOUT,
            sp_proto::read_exec_frame::<_, ExecRequest>(&mut reader),
        )
        .await
        {
            frame?
        } else {
            info!(
                "closing idle IPC connection: no frame within {}s",
                IPC_IDLE_TIMEOUT.as_secs()
            );
            return Ok(());
        };
        let Some(frame) = frame else { break };
        match frame {
            ExecFrame::Ping => {
                let _ = out_tx.send(pong()).await;
            },
            ExecFrame::Shutdown => {
                // Acknowledge the request and let the writer task flush the
                // reply before waking the accept loop, so the requester knows
                // the daemon accepted the stop.
                let _ = out_tx.send(pong()).await;
                drop(out_tx);
                let _ = writer_task.await;
                shared.shutdown.notify_one();
                return Ok(());
            },
            // One exec per connection: stdin forwarding interleaves with the
            // engine, so the connection is closed after it finishes.
            ExecFrame::Exec(req) => {
                handle_exec(&shared, req, reader, &out_tx).await;
                return Ok(());
            },
            // Stdin/signal frames outside an execution are meaningless.
            _ => {},
        }
    }
    drop(out_tx);
    Ok(())
}

/// Liveness reply: the daemon pid and the crate version, which clients
/// compare against their own to flag a stale daemon.
fn pong() -> EventFrame {
    EventFrame::Pong(Pong {
        pid: std::process::id(),
        version: Some(env!("CARGO_PKG_VERSION").to_owned()),
    })
}

/// Control frames extracted by the client-frame reader task. Stdin frames are
/// routed to the engine's stdin lane by the task itself; these are the ones
/// that must not queue behind a congested lane.
enum CtrlEvent {
    Signal(Signal),
    Ping,
    /// Client pipe ended cleanly; the reader task also queues StdinEof.
    ClientGone,
    /// Client stream is unusable (read error, protocol violation): fail.
    Fatal(String),
}

/// Execute one request: forwards subsequent stdin/signal frames to the engine
/// until it finishes, then reports the exit frame. Consumes the reader.
async fn handle_exec<S: AsyncRead + Unpin + Send + 'static>(
    shared: &Arc<Shared>,
    req: ExecRequest,
    reader: S,
    out_tx: &mpsc::Sender<EventFrame>,
) {
    let started = Instant::now();
    let cmd_log = format!("{:?}", sp_proto::abbreviate(&req.command, LOG_FIELD_MAX));
    // Bound the host string before it can enter logs or map keys.
    let host = req.host;
    if host.len() > MAX_HOST_NAME_LEN {
        let msg = format!(
            "host name too long: {} bytes (max {MAX_HOST_NAME_LEN})",
            host.len()
        );
        warn!("exec rejected: {msg}");
        let report = ExitReport {
            code: INTERNAL_ERROR_CODE,
            cwd: None,
            error: Some(msg),
            timed_out: false,
        };
        log_exec_summary(
            "<oversized>",
            "<unknown>",
            req.cwd.as_deref().unwrap_or("~"),
            &report,
            started,
            0,
            0,
            &cmd_log,
        );
        let _ = out_tx.send(EventFrame::Exit(report)).await;
        return;
    }
    // Defense in depth: clients validate session names too, but the daemon
    // must not trust its IPC peers (the name enters logs and map keys).
    let session = match SessionId::parse(req.session.as_deref().unwrap_or(session::DEFAULT_NAME)) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("invalid session name: {e}");
            warn!("exec host={host} invalid session name: {e}");
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(msg),
                timed_out: false,
            };
            log_exec_summary(
                &host,
                "<invalid>",
                req.cwd.as_deref().unwrap_or("~"),
                &report,
                started,
                0,
                0,
                &cmd_log,
            );
            let _ = out_tx.send(EventFrame::Exit(report)).await;
            return;
        },
    };
    let conn = match get_or_connect(shared, &host).await {
        Ok(c) => c,
        Err(e) => {
            warn!("connect host={host} session={session} failed: {e}");
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(e.brief()),
                timed_out: false,
            };
            log_exec_summary(
                &host,
                session.as_str(),
                req.cwd.as_deref().unwrap_or("~"),
                &report,
                started,
                0,
                0,
                &cmd_log,
            );
            let _ = out_tx.send(EventFrame::Exit(report)).await;
            return;
        },
    };
    let sess = match get_session(shared, &host, &session).await {
        Ok(s) => s,
        Err(msg) => {
            warn!("host={host} session={session} rejected: {msg}");
            let report = ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(msg),
                timed_out: false,
            };
            log_exec_summary(
                &host,
                session.as_str(),
                req.cwd.as_deref().unwrap_or("~"),
                &report,
                started,
                0,
                0,
                &cmd_log,
            );
            let _ = out_tx.send(EventFrame::Exit(report)).await;
            return;
        },
    };

    // Client lanes start before the session-lock wait: signals and client
    // disconnect must be visible while the request is queued.
    let (inputs, mut ctrl_rx, mut frame_reader) = spawn_client_lanes(reader);

    let guard = match wait_for_session_lock(&sess, &mut ctrl_rx, out_tx, &host, &session, &cmd_log)
        .await
    {
        Ok(guard) => guard,
        Err(end) => {
            frame_reader.cancel().await;
            match end {
                QueueEnd::Signalled(sig) => {
                    let code = signal_exit_code(sig);
                    let cwd = sess.cwd.lock().expect("cwd lock").clone();
                    let report = ExitReport {
                        code,
                        cwd: cwd.clone(),
                        error: None,
                        timed_out: false,
                    };
                    info!(
                        "exec host={host} session={session} cancelled while queued by signal={}",
                        sig.as_str()
                    );
                    log_exec_summary(
                        &host,
                        session.as_str(),
                        cwd.as_deref().unwrap_or("~"),
                        &report,
                        started,
                        0,
                        0,
                        &cmd_log,
                    );
                    let _ = out_tx.send(EventFrame::Exit(report)).await;
                },
                QueueEnd::Fatal(msg) => {
                    warn!(
                        "exec host={host} session={session} client stream error while queued: \
                         {msg}"
                    );
                    let report = ExitReport {
                        code: INTERNAL_ERROR_CODE,
                        cwd: None,
                        error: Some(msg),
                        timed_out: false,
                    };
                    log_exec_summary(
                        &host,
                        session.as_str(),
                        "~",
                        &report,
                        started,
                        0,
                        0,
                        &cmd_log,
                    );
                    let _ = out_tx.send(EventFrame::Exit(report)).await;
                },
                QueueEnd::ClientGone => {
                    info!(
                        "exec host={host} session={session} client disconnected while queued, \
                         skipping execution; dur={}ms cmd={cmd_log}",
                        started.elapsed().as_millis()
                    );
                },
            }
            return;
        },
    };

    // Assemble the serve request by moving fields out of the owned IPC
    // request instead of cloning: the command can be a large script file, a
    // copy would be dead weight. The exit log keeps its abbreviated command.
    let start_cwd = req
        .cwd
        .clone()
        .or_else(|| sess.cwd.lock().expect("cwd lock").clone());
    let serve_req = ServeExec {
        session: session.as_str().to_owned(),
        command: req.command,
        args: req.args,
        cwd: start_cwd.clone(),
        timeout_ms: req.timeout_ms,
    };

    let (event_tx, event_rx) = mpsc::channel::<OutputEvent>(EXEC_CHANNEL_CAP);
    let stdout_bytes = Arc::new(AtomicU64::new(0));
    let stderr_bytes = Arc::new(AtomicU64::new(0));
    let bridge = spawn_output_bridge(
        event_rx,
        out_tx.clone(),
        Arc::clone(&stdout_bytes),
        Arc::clone(&stderr_bytes),
    );

    let outcome = run_engine(
        EngineContext {
            conn: &conn,
            host: &host,
            session: &session,
            cmd_log: &cmd_log,
            serve_req: &serve_req,
            timeout_ms: req.timeout_ms,
            out_tx,
        },
        inputs,
        event_tx,
        &mut ctrl_rx,
    )
    .await;

    // Teardown order: stop the client-frame reader (it owns the stdin lane
    // send end and may be parked on a silent pipe), then join the output
    // bridge so its byte counters are final before logging.
    frame_reader.cancel().await;
    let _ = bridge.await;

    let evict = outcome.is_err() && conn.conn.is_closed();
    let report = match outcome {
        Ok(o) => {
            if let Some(cwd) = &o.new_cwd {
                *sess.cwd.lock().expect("cwd lock") = Some(cwd.clone());
            }
            ExitReport {
                code: o.exit_code,
                cwd: o.new_cwd,
                error: None,
                timed_out: o.timed_out,
            }
        },
        Err(failure) => failure.into_report(),
    };
    drop(guard);

    // A dead connection cannot be retried transparently (forwarded stdin is
    // gone), so drop the host entry; the next command reconnects on its own.
    // Session buckets survive the eviction: cwd is a string tied to the
    // session, not the connection, and shell state lives on the remote
    // filesystem; both resume after the reconnect.
    if evict {
        let mut hosts = shared.hosts.lock().await;
        // Evict only the exact instance that failed: a concurrent task may
        // already have reconnected and installed a healthy connection, which
        // an unconditional remove would discard for nothing.
        if hosts
            .get(&host)
            .is_some_and(|entry| Arc::ptr_eq(&entry.conn, &conn))
        {
            warn!(
                "host={host} session={session} connection lost, evicting connection (sessions \
                 keep their cwd and state)"
            );
            hosts.remove(&host);
        }
    }

    log_exec_summary(
        &host,
        session.as_str(),
        start_cwd.as_deref().unwrap_or("~"),
        &report,
        started,
        stdout_bytes.load(Ordering::Relaxed),
        stderr_bytes.load(Ordering::Relaxed),
        &cmd_log,
    );

    let _ = out_tx.send(EventFrame::Exit(report)).await;
}

/// Engine input lanes produced by the client-frame reader task.
struct EngineInputs {
    stdin_rx: mpsc::Receiver<StdinEvent>,
    sig_rx: mpsc::Receiver<Signal>,
    sig_tx: mpsc::Sender<Signal>,
}

/// Why a queued request ended before acquiring the session lock.
enum QueueEnd {
    Signalled(Signal),
    Fatal(String),
    ClientGone,
}

/// End of the engine phase that is not a normal execution result.
enum EngineFailure {
    Failed(String),
    Watchdog(String),
}

impl EngineFailure {
    fn into_report(self) -> ExitReport {
        match self {
            Self::Failed(msg) => ExitReport {
                code: INTERNAL_ERROR_CODE,
                cwd: None,
                error: Some(msg),
                timed_out: false,
            },
            Self::Watchdog(msg) => ExitReport {
                code: TIMEOUT_EXIT_CODE,
                cwd: None,
                error: Some(msg),
                timed_out: true,
            },
        }
    }
}

/// Shell-convention exit code (128 + n) for a signal that cancelled a queued
/// request.
fn signal_exit_code(signal: Signal) -> i32 {
    match signal {
        Signal::Int => 130,
        Signal::Term => 143,
        Signal::Kill => 137,
        Signal::Hup => 129,
    }
}

/// One line per execution attempt: host/session/cwd context, result, duration,
/// byte counts and the abbreviated command.
fn log_exec_summary(
    host: &str,
    session: &str,
    cwd: &str,
    report: &ExitReport,
    started: Instant,
    stdout_bytes: u64,
    stderr_bytes: u64,
    cmd_log: &str,
) {
    let error = report
        .error
        .as_deref()
        .map(|e| format!(" error={e:?}"))
        .unwrap_or_default();
    info!(
        "exec host={host} session={session} cwd={cwd} rc={} dur={}ms out={stdout_bytes}B \
         err={stderr_bytes}B cmd={cmd_log}{error}",
        report.code,
        started.elapsed().as_millis(),
    );
}

/// Join handle of the client-frame reader task.
///
/// Dropping the handle aborts the task, so an aborted execution never leaves
/// it parked on a live client connection.
struct FrameReaderTask(JoinHandle<()>);

impl FrameReaderTask {
    async fn cancel(&mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for FrameReaderTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Spawn the client-frame reader task and return the lanes it feeds.
///
/// Stdin frames go to a bounded ordered lane (backpressure reaches the client
/// pipe); signals and pings go to [`CtrlEvent`] so they are handled even while
/// the stdin lane is full. The reader starts before the session lock wait, so
/// a queued request can be cancelled by a signal or client disconnect.
fn spawn_client_lanes<S>(reader: S) -> (EngineInputs, mpsc::Receiver<CtrlEvent>, FrameReaderTask)
where
    S: AsyncRead + Unpin + Send + 'static,
{
    let (stdin_tx, stdin_rx) = mpsc::channel::<StdinEvent>(STDIN_LANE_CAP);
    let (sig_tx, sig_rx) = mpsc::channel::<Signal>(8);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<CtrlEvent>(16);
    let task = tokio::spawn(async move {
        let mut reader = reader;
        loop {
            match sp_proto::read_exec_frame::<_, ExecRequest>(&mut reader).await {
                Ok(Some(ExecFrame::StdinData(d))) => {
                    if stdin_tx.send(StdinEvent::Data(d)).await.is_err() {
                        return; // engine gone
                    }
                },
                Ok(Some(ExecFrame::StdinEof)) => {
                    if stdin_tx.send(StdinEvent::Eof).await.is_err() {
                        return;
                    }
                },
                Ok(Some(ExecFrame::Signal(s))) => {
                    if ctrl_tx.send(CtrlEvent::Signal(s)).await.is_err() {
                        return;
                    }
                },
                Ok(Some(ExecFrame::Ping)) => {
                    if ctrl_tx.send(CtrlEvent::Ping).await.is_err() {
                        return;
                    }
                },
                // One exec per connection; a second request is a protocol
                // violation.
                Ok(Some(ExecFrame::Exec(_))) => {
                    let _ = ctrl_tx
                        .send(CtrlEvent::Fatal(
                            "nested exec on one connection is not supported".into(),
                        ))
                        .await;
                    return;
                },
                // Shutdown is only valid on an idle connection.
                Ok(Some(ExecFrame::Shutdown)) => {
                    debug!("ignoring Shutdown frame during an execution");
                },
                Ok(None) => {
                    // Notify the control loop first: queuing EOF on a full
                    // stdin lane would otherwise delay disconnect handling.
                    let _ = ctrl_tx.send(CtrlEvent::ClientGone).await;
                    // Client vanished; give the remote side EOF, not a kill,
                    // and let it finish (cwd still updates). The lane keeps
                    // the EOF ordered behind all data already queued.
                    let _ = stdin_tx.send(StdinEvent::Eof).await;
                    return;
                },
                Err(e) => {
                    let _ = ctrl_tx.send(CtrlEvent::Fatal(e.to_string())).await;
                    return;
                },
            }
        }
    });
    (
        EngineInputs {
            stdin_rx,
            sig_rx,
            sig_tx,
        },
        ctrl_rx,
        FrameReaderTask(task),
    )
}

/// Forward engine output events into the IPC frame queue, counting bytes per
/// stream as they pass.
fn spawn_output_bridge(
    mut event_rx: mpsc::Receiver<OutputEvent>,
    out_tx: mpsc::Sender<EventFrame>,
    stdout_bytes: Arc<AtomicU64>,
    stderr_bytes: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            let frame = match ev {
                OutputEvent::Stdout(d) => {
                    stdout_bytes.fetch_add(d.len() as u64, Ordering::Relaxed);
                    EventFrame::Stdout(d)
                },
                OutputEvent::Stderr(d) => {
                    stderr_bytes.fetch_add(d.len() as u64, Ordering::Relaxed);
                    EventFrame::Stderr(d)
                },
            };
            if out_tx.send(frame).await.is_err() {
                break;
            }
        }
    })
}

/// Wait for the session lock while consuming client control frames.
///
/// A signal cancels the wait (the command never runs), a client disconnect or
/// client stream error ends it, and a ping is still answered while queued.
async fn wait_for_session_lock<'a>(
    sess: &'a SessionState,
    ctrl_rx: &mut mpsc::Receiver<CtrlEvent>,
    out_tx: &mpsc::Sender<EventFrame>,
    host: &str,
    session: &SessionId,
    cmd_log: &str,
) -> std::result::Result<tokio::sync::MutexGuard<'a, ()>, QueueEnd> {
    let queued_at = Instant::now();
    let warn_timer = tokio::time::sleep(SESSION_QUEUE_WARN);
    tokio::pin!(warn_timer);
    let mut warned = false;
    loop {
        tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => match ctrl {
                Some(CtrlEvent::Signal(sig)) => return Err(QueueEnd::Signalled(sig)),
                Some(CtrlEvent::Ping) => {
                    let _ = out_tx.send(pong()).await;
                },
                // Client disconnect or reader task ended without a verdict.
                Some(CtrlEvent::ClientGone) | None => return Err(QueueEnd::ClientGone),
                Some(CtrlEvent::Fatal(msg)) => return Err(QueueEnd::Fatal(msg)),
            },
            guard = sess.lock.lock() => return Ok(guard),
            () = &mut warn_timer, if !warned => {
                warned = true;
                warn!(
                    "host={host} session={session} still queued behind a running command after \
                     {}ms (commands within a session serialize; a long-running command without a \
                     timeout blocks the session); cmd={cmd_log}",
                    queued_at.elapsed().as_millis(),
                );
            }
        }
    }
}

/// Context of one engine run: routing plus the fields the run logs.
struct EngineContext<'a> {
    conn: &'a HostConn,
    host: &'a str,
    session: &'a SessionId,
    cmd_log: &'a str,
    serve_req: &'a ServeExec,
    timeout_ms: Option<u64>,
    out_tx: &'a mpsc::Sender<EventFrame>,
}

/// Open the exec channel under its own bound, then run the engine under the
/// request watchdog. Dropping the engine future tears the channel down via its
/// drop guard (aborting channel tasks and closing the channel best-effort).
async fn run_engine(
    ctx: EngineContext<'_>,
    inputs: EngineInputs,
    event_tx: mpsc::Sender<OutputEvent>,
    ctrl_rx: &mut mpsc::Receiver<CtrlEvent>,
) -> std::result::Result<ExecOutcome, EngineFailure> {
    let EngineContext {
        conn,
        host,
        session,
        cmd_log,
        serve_req,
        timeout_ms,
        out_tx,
    } = ctx;
    let EngineInputs {
        stdin_rx,
        sig_rx,
        sig_tx,
    } = inputs;
    let open = tokio::time::timeout(
        EXEC_OPEN_TIMEOUT,
        ExecChannel::open(
            conn.conn.handle(),
            &conn.serve_path,
            host,
            serve_req,
            stdin_rx,
            sig_rx,
            event_tx,
        ),
    )
    .await;
    let channel = match open {
        Ok(Ok(channel)) => channel,
        Ok(Err(e)) => return Err(EngineFailure::Failed(e.brief())),
        Err(_) => {
            return Err(EngineFailure::Failed(format!(
                "host {host}: opening the exec channel did not complete within {}s",
                EXEC_OPEN_TIMEOUT.as_secs()
            )));
        },
    };
    let mut engine = std::pin::pin!(channel.wait());

    // Watchdog: serve enforces timeout_ms itself (TERM then KILL) and its
    // drains are bounded, so a healthy execution always reports before this
    // fires; unlimited requests opt out. Without it one wedged execution would
    // queue every later command on the host lock forever.
    let watchdog = timeout_ms
        .filter(|ms| *ms > 0)
        .and_then(|ms| Duration::from_millis(ms).checked_add(WATCHDOG_GRACE))
        .and_then(deadline_after);
    if timeout_ms.is_some_and(|ms| ms > 0) && watchdog.is_none() {
        warn!(
            "host={host} session={session} timeout_ms={} overflows the clock, running without a \
             watchdog",
            timeout_ms.unwrap_or_default(),
        );
    }

    let mut ctrl_open = true;
    loop {
        tokio::select! {
            ctrl = ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(CtrlEvent::Signal(s)) => {
                        info!(
                            "host={host} session={session} forwarding signal {} to engine; cmd={cmd_log}",
                            s.as_str()
                        );
                        // Small lane, drained promptly by the engine's
                        // forwarder; beyond it a signal drops with a warn
                        // (Int also travels out of band). A closed lane
                        // means the engine is already finishing - nothing
                        // left to deliver to.
                        if let Err(mpsc::error::TrySendError::Full(_)) = sig_tx.try_send(s) {
                            warn!(
                                "host={host} session={session} signal lane full, dropping {} \
                                 signal; cmd={cmd_log}",
                                s.as_str()
                            );
                        }
                    },
                    Some(CtrlEvent::Ping) => {
                        let _ = out_tx.send(pong()).await;
                    },
                    Some(CtrlEvent::ClientGone) => {
                        warn!(
                            "host={host} session={session} client disconnected while the command \
                             was running; letting it finish; cmd={cmd_log}"
                        );
                    },
                    Some(CtrlEvent::Fatal(msg)) => return Err(EngineFailure::Failed(msg)),
                    None => {
                        // Frame reader ended without a verdict (the engine
                        // lanes are closing); polling a closed channel would
                        // busy-loop, and the engine branch settles the
                        // outcome.
                        ctrl_open = false;
                    },
                }
            }
            res = &mut engine => {
                return match res {
                    Ok(outcome) => Ok(outcome),
                    Err(e) => Err(EngineFailure::Failed(e.brief())),
                };
            }
            // Pending forever without a watchdog, so the branch needs no
            // placeholder deadline.
            () = async {
                match watchdog {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                return Err(EngineFailure::Watchdog(format!(
                    "host {host} session {session}: watchdog: no exit report within {}ms (+{}s \
                     grace); aborting the exec channel",
                    timeout_ms.unwrap_or_default(),
                    WATCHDOG_GRACE.as_secs(),
                )));
            }
        }
    }
}

/// Get a live connection for `host`, connecting (or reconnecting) as needed.
///
/// The map lock is never held across the connect: a slow or timing-out
/// connect to one host must not block commands to already-connected hosts.
/// Cache misses serialize on a per-host lock (see [`Shared::connecting`]) so
/// only one task deploys at a time; the map-level "another task connected
/// first" check stays as defense in depth.
///
/// A fresh connect, including the deploy inside it, runs under
/// [`CONNECT_DEPLOY_TIMEOUT`] - cached connections skip the bound entirely.
async fn get_or_connect(shared: &Arc<Shared>, host: &str) -> Result<Arc<HostConn>> {
    {
        let mut hosts = shared.hosts.lock().await;
        if let Some(entry) = hosts.get_mut(host)
            && !entry.conn.conn.is_closed()
        {
            entry.last_used = shared.touch();
            return Ok(Arc::clone(&entry.conn));
        }
    }
    let first_contact = {
        let mut connecting = shared.connecting.lock().await;
        // An entry is only needed while a task holds a clone of its lock.
        connecting.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(connecting.entry(host.to_owned()).or_default())
    };
    let _serialized = first_contact.lock().await;
    // The previous lock holder may have connected in the meantime.
    {
        let mut hosts = shared.hosts.lock().await;
        if let Some(entry) = hosts.get_mut(host)
            && !entry.conn.conn.is_closed()
        {
            entry.last_used = shared.touch();
            return Ok(Arc::clone(&entry.conn));
        }
    }
    let attempt = connect_host(host);
    let conn = match deadline_after(CONNECT_DEPLOY_TIMEOUT) {
        // Two `?`: the timeout's Elapsed, then the connect error itself.
        Some(at) => tokio::time::timeout_at(at, attempt).await.map_err(|_| {
            Error::Connect(format!(
                "host {host}: connect or deploy did not complete within {}s",
                CONNECT_DEPLOY_TIMEOUT.as_secs()
            ))
        })??,
        // Clock overflow: unreachable for this constant, degrade to unbounded.
        None => attempt.await?,
    };
    let mut hosts = shared.hosts.lock().await;
    if let Some(entry) = hosts.get_mut(host)
        && !entry.conn.conn.is_closed()
    {
        entry.last_used = shared.touch();
        return Ok(Arc::clone(&entry.conn)); // another task connected first; keep the winner
    }
    if !hosts.contains_key(host) && hosts.len() >= MAX_HOSTS {
        // Prefer evicting an idle connection; every entry is a candidate only
        // when all cached hosts have a command running.
        let victim = hosts
            .iter()
            .filter(|(_, entry)| Arc::strong_count(&entry.conn) == 1)
            .min_by_key(|(_, entry)| entry.last_used)
            .or_else(|| hosts.iter().min_by_key(|(_, entry)| entry.last_used))
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            warn!("host table full, evicting least recently used host {victim}");
            hosts.remove(&victim);
        }
    }
    hosts.insert(host.to_owned(), HostEntry {
        conn: Arc::clone(&conn),
        last_used: shared.touch(),
    });
    Ok(conn)
}

async fn connect_host(host: &str) -> Result<Arc<HostConn>> {
    let resolved = ssh_config::resolve(host).await?;
    let conn = ssh::connect(resolved).await?;
    let serve_path = remote::deploy(conn.handle()).await?;
    Ok(Arc::new(HostConn { conn, serve_path }))
}

/// Get the state bucket of one (host, session), creating it on first use.
/// The table is capped at [`MAX_SESSIONS`]: on insert the least recently used
/// idle bucket is evicted; when every bucket has a running command, the new
/// request is rejected instead of discarding a live session's cwd state.
async fn get_session(
    shared: &Arc<Shared>,
    host: &str,
    session: &SessionId,
) -> std::result::Result<Arc<SessionState>, String> {
    let key = SessionKey {
        host: host.to_owned(),
        session: session.clone(),
    };
    let mut sessions = shared.sessions.lock().await;
    let tick = shared.touch();
    if let Some(entry) = sessions.get_mut(&key) {
        entry.last_used = tick;
        return Ok(Arc::clone(&entry.state));
    }
    if sessions.len() >= MAX_SESSIONS {
        let victim = sessions
            .iter()
            .filter(|(_, entry)| Arc::strong_count(&entry.state) == 1)
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone());
        match victim {
            Some(victim) => {
                debug!(
                    "session table full, evicting least recently used session host={} session={}",
                    victim.host, victim.session
                );
                sessions.remove(&victim);
            },
            None => {
                return Err(format!(
                    "session table full: {MAX_SESSIONS} sessions have running commands"
                ));
            },
        }
    }
    debug!("session created host={host} session={session}");
    let state = Arc::new(SessionState {
        cwd: std::sync::Mutex::new(None),
        lock: Mutex::new(()),
    });
    sessions.insert(key, SessionEntry {
        state: Arc::clone(&state),
        last_used: tick,
    });
    Ok(state)
}

// -- logging -----------------------------------------------------------------

fn init_logger() -> std::io::Result<()> {
    let dir = config::app_dir().join("logs");
    std::fs::create_dir_all(&dir)?;
    // The sink rotates the moment a record pushes the file past the cap (an
    // already-oversized file rotates on the first write), so a resident
    // daemon's log stays bounded at any uptime.
    let sink = RotatingFileSink::builder()
        .base_path(dir.join("daemon.log"))
        .rotation_policy(RotationPolicy::FileSize(ROTATE_BYTES))
        .max_files(ROTATE_FILES)
        .build()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    // The CLI hard-fails on a broken config; the daemon must stay up, so it
    // falls back to Info - which also lets the warning below through.
    let (level, config_err) = match config::load_config() {
        Ok(c) => (c.log_level.into(), None),
        Err(e) => (LevelFilter::MoreSevere(Level::Info), Some(e)),
    };
    let logger = Logger::builder()
        .sink(Arc::new(sink))
        .level_filter(level)
        // Daemon logs must survive a hard kill; flush every line.
        .flush_level_filter(LevelFilter::All)
        .build()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    spdlog::set_default_logger(Arc::new(logger));
    if let Some(e) = config_err {
        warn!("config load failed, using the default log level: {e}");
    }
    Ok(())
}

impl From<config::LogLevel> for LevelFilter {
    fn from(level: config::LogLevel) -> Self {
        match level {
            config::LogLevel::Trace => LevelFilter::All,
            config::LogLevel::Debug => LevelFilter::MoreVerboseEqual(Level::Debug),
            config::LogLevel::Info => LevelFilter::MoreSevereEqual(Level::Info),
            config::LogLevel::Warn => LevelFilter::MoreSevereEqual(Level::Warn),
            config::LogLevel::Error => LevelFilter::MoreSevereEqual(Level::Error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ping_and_shutdown_reply_with_version_then_signal_exit() {
        let shared = Arc::new(Shared::default());
        let (client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let shared = Arc::clone(&shared);
            async move { handle_conn(server, shared).await }
        });
        let (mut reader, mut writer) = tokio::io::split(client);

        sp_proto::write_exec_frame(&mut writer, &ExecFrame::<ExecRequest>::Ping)
            .await
            .unwrap();
        let Some(EventFrame::Pong(pong)) = sp_proto::read_event_frame(&mut reader).await.unwrap()
        else {
            panic!("expected a pong reply");
        };
        assert_eq!(pong.pid, std::process::id());
        assert_eq!(pong.version.as_deref(), Some(env!("CARGO_PKG_VERSION")));

        sp_proto::write_exec_frame(&mut writer, &ExecFrame::<ExecRequest>::Shutdown)
            .await
            .unwrap();
        let Some(EventFrame::Pong(_)) = sp_proto::read_event_frame(&mut reader).await.unwrap()
        else {
            panic!("expected a shutdown acknowledgement");
        };
        task.await.unwrap().unwrap();
        // The permit is stored, so an accept loop that starts waiting after
        // the request still wakes immediately.
        tokio::time::timeout(Duration::from_secs(1), shared.shutdown.notified())
            .await
            .expect("shutdown must be notified");
    }
}

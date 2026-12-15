//! Terminal signal capture: forward Ctrl+C (and Unix SIGTERM) to the daemon
//! instead of dying, so the exit code of the interrupted remote command is
//! still reported.

use std::sync::atomic::{AtomicU8, Ordering};

use tokio::sync::mpsc;

use crate::proto::Signal;

/// Pending signal bits. A signal that is already pending is merged into the
/// existing bit instead of queueing another copy, so a burst neither blocks
/// the signal source nor fills the consumer channel.
const SIGNAL_INT: u8 = 1 << 0;
const SIGNAL_TERM: u8 = 1 << 1;

#[derive(Default)]
struct PendingSignals(AtomicU8);

impl PendingSignals {
    fn raise(&self, bits: u8) {
        self.0.fetch_or(bits, Ordering::SeqCst);
    }

    /// Consume the pending bits; the caller delivers them.
    fn take(&self) -> u8 {
        self.0.swap(0, Ordering::SeqCst)
    }
}

/// Deliver every set bit to the consumer; false once the receiver is gone.
fn forward_bits(tx: &mpsc::Sender<Signal>, bits: u8) -> bool {
    if bits & SIGNAL_INT != 0 && tx.blocking_send(Signal::Int).is_err() {
        return false;
    }
    if bits & SIGNAL_TERM != 0 && tx.blocking_send(Signal::Term).is_err() {
        return false;
    }
    true
}

/// Drain `pending`, delivering every accumulated signal bit. An empty drain
/// means "nothing left, wait for the next signal", not "exit": the forwarder
/// thread must survive across deliveries, since dropping the source would
/// restore the default dispositions and a later Ctrl+C would kill the process
/// instead of reaching the force-exit path. False only once the receiver is
/// gone.
fn drain_pending(tx: &mpsc::Sender<Signal>, pending: &PendingSignals) -> bool {
    loop {
        let ready = pending.take();
        if ready == 0 {
            return true;
        }
        if !forward_bits(tx, ready) {
            return false;
        }
    }
}

/// Install handlers that forward SIGINT/SIGTERM to `tx`.
///
/// Both platforms coalesce repeated signals into one pending delivery per
/// signal kind and apply backpressure through the channel instead of dropping
/// signals. Call at most once per process. Windows needs a static sink because
/// the console API takes a plain function pointer.
#[cfg(windows)]
pub fn install(tx: mpsc::Sender<Signal>) -> Result<(), String> {
    use std::{
        sync::{Arc, OnceLock},
        thread,
    };

    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
        System::{
            Console::SetConsoleCtrlHandler,
            Threading::{CreateEventW, INFINITE, SetEvent, WaitForSingleObject},
        },
    };

    struct Sink {
        pending: PendingSignals,
        /// Auto-reset event waking the forwarder thread.
        event: HANDLE,
    }

    // SAFETY: the event handle is an OS object valid for the process lifetime
    // and Win32 event operations are thread-safe.
    unsafe impl Send for Sink {}
    // SAFETY: see the Send impl.
    unsafe impl Sync for Sink {}

    static SINK: OnceLock<Arc<Sink>> = OnceLock::new();

    /// # Safety
    ///
    /// Must have the exact signature `SetConsoleCtrlHandler` expects; the OS
    /// invokes it on an arbitrary thread during console events, so it only
    /// sets an atomic bit and signals the event.
    unsafe extern "system" fn handler(ctrl_type: u32) -> i32 {
        const CTRL_C_EVENT: u32 = 0;
        const CTRL_BREAK_EVENT: u32 = 1;
        let bits = match ctrl_type {
            CTRL_C_EVENT | CTRL_BREAK_EVENT => SIGNAL_INT,
            _ => return 0, // close/logoff: default handling kills us anyway
        };
        if let Some(sink) = SINK.get() {
            sink.pending.raise(bits);
            // SAFETY: the event handle stays valid for the process lifetime.
            unsafe { SetEvent(sink.event) };
        }
        1 // handled: keep running until the remote exit code arrives
    }

    // SAFETY: a null SECURITY_ATTRIBUTES and name are valid; the handle is
    // checked for null below and closed only when the process exits.
    let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(format!("CreateEventW: {}", std::io::Error::last_os_error()));
    }
    let sink = Arc::new(Sink {
        pending: PendingSignals::default(),
        event,
    });
    if SINK.set(Arc::clone(&sink)).is_err() {
        // SAFETY: event was created above and is no longer referenced.
        unsafe { CloseHandle(event) };
        return Err("console signal handler already installed".into());
    }
    // SAFETY: `handler` is a valid extern function; registration is idempotent.
    if unsafe { SetConsoleCtrlHandler(Some(handler), 1) } == 0 {
        let e = std::io::Error::last_os_error();
        // SAFETY: event was created above and is no longer referenced.
        unsafe { CloseHandle(event) };
        return Err(format!("SetConsoleCtrlHandler: {e}"));
    }

    thread::spawn(move || {
        loop {
            // SAFETY: the event handle stays valid for the process lifetime.
            let wait = unsafe { WaitForSingleObject(sink.event, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                return;
            }
            if !drain_pending(&tx, &sink.pending) {
                return;
            }
        }
    });
    Ok(())
}

#[cfg(unix)]
pub fn install(tx: mpsc::Sender<Signal>) -> Result<(), String> {
    use signal_hook::{
        consts::{SIGINT, SIGTERM},
        iterator::Signals,
    };

    let mut signals = Signals::new([SIGINT, SIGTERM]).map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let pending = PendingSignals::default();
        for sig in signals.forever() {
            pending.raise(if sig == SIGTERM {
                SIGNAL_TERM
            } else {
                SIGNAL_INT
            });
            // Deliver everything accumulated so far; `blocking_send` applies
            // backpressure while new signals coalesce into `pending`. The
            // thread lives as long as the process: exiting after one delivery
            // would drop `signals`, and signal-hook then restores the default
            // dispositions, so the next Ctrl+C would kill `sp` with the
            // default behavior instead of the double-Ctrl+C force exit.
            if !drain_pending(&tx, &pending) {
                return;
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_stays_alive_on_empty_and_stops_only_on_receiver_loss() {
        // Capacity above the delivered bits so blocking_send never blocks.
        let (tx, mut rx) = mpsc::channel(16);
        let pending = PendingSignals::default();
        // An idle drain must report "keep waiting", not "thread done"; the
        // unix forwarder thread used to die exactly here after the first
        // delivery, uninstalling the handlers.
        assert!(drain_pending(&tx, &pending));
        // Repeated bits of one kind coalesce into a single delivery.
        pending.raise(SIGNAL_INT);
        pending.raise(SIGNAL_INT);
        pending.raise(SIGNAL_TERM);
        assert!(drain_pending(&tx, &pending));
        assert_eq!(rx.try_recv().unwrap(), Signal::Int);
        assert_eq!(rx.try_recv().unwrap(), Signal::Term);
        // Nothing left behind: still alive, still empty.
        assert!(drain_pending(&tx, &pending));
        assert!(rx.try_recv().is_err());
        // The one real exit condition is the receiver going away.
        drop(rx);
        pending.raise(SIGNAL_TERM);
        assert!(!drain_pending(&tx, &pending));
    }
}

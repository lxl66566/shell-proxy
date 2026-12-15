//! Platform IPC endpoint: named pipe on Windows, unix socket elsewhere.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use spdlog::prelude::*;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Pause between accept retries. Accept runs in the resident daemon, where
/// transient connection errors must not end the process and lose every host
/// connection and session; endpoint-level failures were already reported by
/// [`bind`].
const ACCEPT_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// Attempts at creating a replacement pipe instance before giving up: a
/// permanent failure must surface instead of spinning and flooding the log.
#[cfg(windows)]
const PIPE_CREATE_ATTEMPTS: u32 = 5;

/// Initial backoff between pipe instance creation attempts; doubles per try.
#[cfg(windows)]
const PIPE_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// A connected IPC stream, client or server side. Both platform transports
/// are static enum variants so every read and write is a direct call.
pub enum IpcStream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    #[cfg(windows)]
    Server(tokio::net::windows::named_pipe::NamedPipeServer),
    #[cfg(windows)]
    Client(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::Server(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::Client(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::Server(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::Client(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::Server(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::Client(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::Server(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::Client(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Windows named-pipe security: an explicit DACL granting full access only to
/// the current user, mirroring the unix socket's 0600 mode. The default pipe
/// DACL also grants read access to Everyone and Anonymous, letting any local
/// process hold connections open.
#[cfg(windows)]
mod security {
    use std::{io, mem::size_of};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_ALL, HANDLE},
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, GetLengthSid,
            GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor, SECURITY_ATTRIBUTES,
            SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorDacl, TOKEN_QUERY,
            TOKEN_USER, TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    /// `SECURITY_DESCRIPTOR_REVISION` from the Win32 headers; the windows-sys
    /// constant sits in a crate feature that is not enabled.
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    /// Buffer lengths here are bounded (one SID plus one ACE), far below
    /// `u32::MAX`; a saturating value makes any overflow fail the API call.
    fn as_u32(len: usize) -> u32 {
        u32::try_from(len).unwrap_or(u32::MAX)
    }

    /// SIDs are bounded by `SECURITY_MAX_SID_SIZE`, far below `usize::MAX`.
    fn as_usize(len: u32) -> usize {
        usize::try_from(len).unwrap_or(usize::MAX)
    }

    fn win_err(step: &str) -> io::Error {
        io::Error::other(format!("{step}: {}", io::Error::last_os_error()))
    }

    /// Raw SID bytes of the user owning this process.
    pub(crate) fn current_user_sid() -> io::Result<Vec<u8>> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: GetCurrentProcess returns a valid pseudo handle; the out
        // pointer targets an uninitialized HANDLE slot.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } == 0 {
            return Err(win_err("OpenProcessToken"));
        }
        // TokenUser writes TOKEN_USER followed by the SID itself. A u64 buffer
        // keeps the platform alignment TOKEN_USER requires.
        let cap = as_usize(SECURITY_MAX_SID_SIZE) + size_of::<TOKEN_USER>();
        let mut buf = vec![0u64; cap.div_ceil(size_of::<u64>())];
        let mut ret_len = 0u32;
        // SAFETY: token comes from OpenProcessToken; buf is larger than any
        // user SID; ret_len targets a u32.
        if unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                as_u32(buf.len() * size_of::<u64>()),
                &raw mut ret_len,
            )
        } == 0
        {
            let e = win_err("GetTokenInformation");
            // SAFETY: token is a valid token handle; closed exactly once.
            unsafe { CloseHandle(token) };
            return Err(e);
        }
        // SAFETY: the successful call wrote a TOKEN_USER whose Sid points
        // into buf.
        let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        // SAFETY: Sid points at a valid SID inside buf; GetLengthSid returns
        // its byte length.
        let sid_len = unsafe { GetLengthSid(sid) };
        // SAFETY: sid..sid+sid_len is readable and does not alias buf's store.
        let bytes = unsafe { std::slice::from_raw_parts(sid.cast(), as_usize(sid_len)) }.to_vec();
        // SAFETY: token is a valid token handle; closed exactly once.
        unsafe { CloseHandle(token) };
        Ok(bytes)
    }

    /// An absolute-format security descriptor granting pipe access to the
    /// current user only. The DACL references the internal ACL buffer, so the
    /// value must outlive every `SECURITY_ATTRIBUTES` derived from it.
    pub struct OwnerOnly {
        // The descriptor stores a pointer into this buffer; the OS dereferences
        // it during pipe creation, a read the compiler cannot see.
        #[allow(dead_code)]
        acl: Vec<u8>,
        sd: Vec<u8>,
    }

    impl OwnerOnly {
        /// Build the descriptor: one allowed ACE for the current user's SID.
        pub fn new() -> io::Result<Self> {
            let sid = current_user_sid()?;
            // ACL header plus one allowed ACE; the ACE's SidStart overlaps the
            // copied SID, so its trailing u32 is not counted twice.
            let acl_len =
                size_of::<ACL>() + size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + sid.len();
            let mut acl = vec![0u8; acl_len];
            // SAFETY: acl has the exact byte size InitializeAcl requires for
            // one ACE.
            if unsafe { InitializeAcl(acl.as_mut_ptr().cast(), as_u32(acl_len), ACL_REVISION) } == 0
            {
                return Err(win_err("InitializeAcl"));
            }
            // SAFETY: acl holds space for the SID, which AddAccessAllowedAce
            // copies into the new ACE.
            if unsafe {
                AddAccessAllowedAce(
                    acl.as_mut_ptr().cast(),
                    ACL_REVISION,
                    GENERIC_ALL,
                    sid.as_ptr().cast_mut().cast(),
                )
            } == 0
            {
                return Err(win_err("AddAccessAllowedAce"));
            }

            let mut sd = vec![0u8; size_of::<SECURITY_DESCRIPTOR>()];
            // SAFETY: sd is SECURITY_DESCRIPTOR-sized.
            if unsafe {
                InitializeSecurityDescriptor(sd.as_mut_ptr().cast(), SECURITY_DESCRIPTOR_REVISION)
            } == 0
            {
                return Err(win_err("InitializeSecurityDescriptor"));
            }
            // SAFETY: sd was initialized by InitializeSecurityDescriptor; acl
            // stays alive in the returned value, which the absolute-format
            // descriptor references by pointer.
            if unsafe {
                SetSecurityDescriptorDacl(
                    sd.as_mut_ptr().cast(),
                    1,
                    acl.as_ptr().cast_mut().cast(),
                    0,
                )
            } == 0
            {
                return Err(win_err("SetSecurityDescriptorDacl"));
            }
            Ok(Self { acl, sd })
        }

        /// `SECURITY_ATTRIBUTES` for pipe creation, referencing this value's
        /// buffers; CreateNamedPipeW copies the descriptor, so nothing needs
        /// to outlive the call.
        #[must_use]
        pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: as_u32(size_of::<SECURITY_ATTRIBUTES>()),
                lpSecurityDescriptor: self.sd.as_ptr().cast_mut().cast(),
                bInheritHandle: 0,
            }
        }
    }
}

/// Raw SID bytes of the current user, for caller-side user identity needs.
#[cfg(windows)]
pub(crate) use security::current_user_sid;

/// Platform listener.
pub enum IpcListener {
    #[cfg(windows)]
    NamedPipe {
        server: tokio::net::windows::named_pipe::NamedPipeServer,
        path: String,
        /// Owner-only DACL applied to every instance created for this pipe.
        security: security::OwnerOnly,
    },
    #[cfg(unix)]
    Unix {
        listener: tokio::net::UnixListener,
        path: String,
    },
}

/// Create a listening named pipe instance with the owner-only DACL.
#[cfg(windows)]
fn create_pipe_instance(
    path: &str,
    security: &security::OwnerOnly,
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options.first_pipe_instance(first);
    let mut attrs = security.attributes();
    // SAFETY: attrs points to a SECURITY_ATTRIBUTES whose referenced
    // descriptor lives in `security` across the call.
    unsafe {
        options.create_with_security_attributes_raw(path, std::ptr::from_mut(&mut attrs).cast())
    }
}

/// Bind the daemon endpoint. Fails if another daemon owns it.
pub fn bind(path: &str) -> std::io::Result<IpcListener> {
    #[cfg(unix)]
    {
        bind_unix(path)
    }
    #[cfg(windows)]
    {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_PIPE_BUSY: i32 = 231;
        let security = security::OwnerOnly::new()?;
        let server = create_pipe_instance(path, &security, true).map_err(|e| {
            if matches!(
                e.raw_os_error(),
                Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)
            ) {
                std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("another daemon is already listening on {path}"),
                )
            } else {
                e
            }
        })?;
        Ok(IpcListener::NamedPipe {
            server,
            path: path.to_owned(),
            security,
        })
    }
}

/// Unix endpoint: probe an existing socket, remove it only when no daemon
/// answers, then bind with owner-only permissions from the start.
#[cfg(unix)]
fn bind_unix(path: &str) -> std::io::Result<IpcListener> {
    use std::{
        os::unix::fs::{FileTypeExt, PermissionsExt},
        path::Path,
    };

    let path_ref = Path::new(path);
    // The endpoint's parent (the app dir for default paths) must exist
    // before bind; config::app_dir is a pure read.
    if let Some(parent) = path_ref.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::symlink_metadata(path_ref) {
        Ok(meta) if meta.file_type().is_socket() => {
            // Only a refused connection proves the socket is stale; a daemon
            // accepting the probe means the endpoint is live.
            match std::os::unix::net::UnixStream::connect(path_ref) {
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!("another daemon is already listening on {path}"),
                    ));
                },
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path_ref).map_err(|e| {
                        std::io::Error::new(e.kind(), format!("remove stale socket {path}: {e}"))
                    })?;
                },
                Err(e) => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("probe socket {path}: {e}"),
                    ));
                },
            }
        },
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("{path} exists and is not a socket"),
            ));
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e),
    }

    // Mask owner execute and all group/other bits during bind so the socket
    // is created as 0600 instead of 0777 & ~umask before chmod could run.
    let listener = {
        let _umask = UmaskGuard::new(0o177);
        tokio::net::UnixListener::bind(path)?
    };
    if let Err(e) = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600)) {
        // Drop the listener before unlinking so no live endpoint loses its
        // name, and leave no socket file behind for the next start to trip on.
        drop(listener);
        let _ = std::fs::remove_file(path_ref);
        return Err(e);
    }
    Ok(IpcListener::Unix {
        listener,
        path: path.to_owned(),
    })
}

/// Restores the process umask when dropped, including on early returns.
#[cfg(unix)]
struct UmaskGuard(libc::mode_t);

#[cfg(unix)]
impl UmaskGuard {
    fn new(mask: libc::mode_t) -> Self {
        // SAFETY: umask takes and returns plain integers and cannot fail.
        Self(unsafe { libc::umask(mask) })
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restores the value returned by the earlier umask call.
        unsafe { libc::umask(self.0) };
    }
}

impl IpcListener {
    /// Accept the next connection.
    ///
    /// Runs in the resident daemon: transient accept errors (a client that
    /// broke the pipe handshake, resource pressure) are logged and retried;
    /// endpoint-level failures such as an uncreatable pipe instance surface
    /// as errors.
    pub async fn accept(&mut self) -> std::io::Result<IpcStream> {
        match self {
            #[cfg(unix)]
            IpcListener::Unix { listener, path } => loop {
                match listener.accept().await {
                    Ok((stream, _)) => return Ok(IpcStream::Unix(stream)),
                    // The listener stays valid after a failed accept (aborted
                    // connection, transient resource pressure).
                    Err(e) => {
                        warn!("accept on {path}: {e}; retrying");
                        tokio::time::sleep(ACCEPT_RETRY_BACKOFF).await;
                    },
                }
            },
            #[cfg(windows)]
            IpcListener::NamedPipe {
                server,
                path,
                security,
            } => loop {
                if let Err(e) = server.connect().await {
                    // The instance is in an unknown state after a failed
                    // connect; replace it before waiting for another client.
                    warn!("accept on {path}: {e}; replacing the pipe instance");
                    tokio::time::sleep(ACCEPT_RETRY_BACKOFF).await;
                    *server = create_listen_instance(path, security).await?;
                    continue;
                }
                // Hand the connected instance out; listen on a fresh one. The
                // brief span without a listening instance is seen by clients
                // as ERROR_PIPE_BUSY, which they already retry. Pre-creating
                // the next instance before connect() instead would let a
                // client land on the instance nobody waits for, stalling it
                // until another client arrives.
                let next = create_listen_instance(path, security).await?;
                let connected = std::mem::replace(server, next);
                return Ok(IpcStream::Server(connected));
            },
        }
    }
}

/// Create a listening named pipe instance, retrying transient failures with
/// exponential backoff; a persistent failure is returned to the caller.
#[cfg(windows)]
async fn create_listen_instance(
    path: &str,
    security: &security::OwnerOnly,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let mut backoff = PIPE_RETRY_BACKOFF;
    for attempt in 1..=PIPE_CREATE_ATTEMPTS {
        match create_pipe_instance(path, security, false) {
            Ok(server) => return Ok(server),
            Err(e) if attempt == PIPE_CREATE_ATTEMPTS => {
                error!("create pipe instance on {path} failed after {attempt} attempts: {e}");
                return Err(e);
            },
            Err(e) => {
                warn!(
                    "create pipe instance on {path}: {e}; retrying in {}ms",
                    backoff.as_millis()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_RETRY_BACKOFF);
            },
        }
    }
    unreachable!("loop returns on success or the final attempt")
}

impl IpcStream {
    /// Connect to the daemon endpoint, with busy-retry for pipes.
    pub async fn connect(path: &str) -> std::io::Result<IpcStream> {
        #[cfg(unix)]
        {
            Ok(IpcStream::Unix(
                tokio::net::UnixStream::connect(path).await?,
            ))
        }
        #[cfg(windows)]
        {
            const ERROR_PIPE_BUSY: i32 = 231;
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
                    Ok(s) => return Ok(IpcStream::Client(s)),
                    // All instances busy: another client is mid-handshake.
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        if std::time::Instant::now() >= deadline {
                            return Err(e);
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    },
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn sock_path(dir: &tempfile::TempDir) -> String {
        dir.path()
            .join("daemon.sock")
            .to_string_lossy()
            .into_owned()
    }

    /// A stale socket (no listener) is replaced; a live daemon answering the
    /// probe makes bind fail with a clear error without unlinking its socket.
    #[tokio::test]
    async fn bind_replaces_stale_socket_and_rejects_live_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let path = sock_path(&dir);
        {
            // Bind once and drop the listener: the socket file stays behind.
            let _stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        }
        let mut listener = bind(&path).expect("bind must replace a stale socket");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let err = bind(&path).err().expect("second bind must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        assert!(err.to_string().contains("already listening"));

        // The live listener keeps working; the probe connection is queued
        // first and simply closes.
        let probe = listener.accept().await.unwrap();
        drop(probe);
        let mut client = IpcStream::connect(&path).await.unwrap();
        let mut server = listener.accept().await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"x");
    }

    #[test]
    fn bind_rejects_non_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = sock_path(&dir);
        std::fs::write(&path, "not a socket").unwrap();
        let err = bind(&path).err().expect("bind must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        // The unrelated file is left untouched.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a socket");
    }
}

#[cfg(all(test, windows))]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn unique_pipe(tag: &str) -> String {
        format!(
            r"\\.\pipe\sp-transport-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        )
    }

    /// Accept hands the connected instance to the caller and keeps serving
    /// later clients from a fresh instance.
    #[tokio::test]
    async fn accept_rotates_pipe_instances() {
        let path = unique_pipe("accept");
        let mut listener = bind(&path).expect("bind");

        for round in 0..2 {
            let mut client = IpcStream::connect(&path).await.expect("client connect");
            let mut server = listener.accept().await.expect("server accept");
            let payload = [b'0' + round; 4];
            client.write_all(&payload).await.expect("client write");
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.expect("server read");
            assert_eq!(buf, payload);
        }
    }

    /// A second daemon on the same pipe name gets a clear AddrInUse error.
    #[tokio::test]
    async fn bind_rejects_live_pipe() {
        let path = unique_pipe("live");
        let _listener = bind(&path).expect("bind");
        let err = bind(&path).err().expect("second bind must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        assert!(err.to_string().contains("already listening"));
    }
}

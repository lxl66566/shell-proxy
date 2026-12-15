//! Host resolution through the system `ssh -G` output.
//!
//! We reuse the OpenSSH client to parse `~/.ssh/config` (aliases, ProxyCommand,
//! ProxyJump, IdentityFile, UserKnownHostsFile) instead of reimplementing it.
//! Values from `ssh -G` are kept as raw templates; `%` tokens are expanded
//! exactly once, right before the transport is spawned.

use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use spdlog::prelude::*;
use tokio::{io::AsyncReadExt, process::Command};

use crate::error::{Error, Result};
#[cfg(windows)]
use crate::ssh::CREATE_NO_WINDOW;

/// Bound on `ssh -G`; a config on a hung filesystem or a blocking `Match exec`
/// must not stall the daemon.
const SSH_G_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport route to the target host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proxy {
    /// Plain TCP connection to `hostname:port`.
    Direct,
    /// Raw `proxyjump` value; [`proxy_jump_argv`] turns it into an `ssh` argv.
    Jump(String),
    /// Raw `proxycommand` string; it is a shell command by definition.
    Command(String),
}

/// How to reach ssh-agent, from `identityagent`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IdentityAgent {
    /// No explicit value: `SSH_AUTH_SOCK`, then the platform default.
    #[default]
    Default,
    /// `identityagent none`: ssh-agent is not used.
    Disabled,
    /// Explicit socket or named pipe path.
    Path(PathBuf),
}

/// Fully resolved connection parameters for one host alias.
#[derive(Debug, Clone)]
pub struct ResolvedHost {
    /// Real hostname or IP after alias expansion.
    pub hostname: String,
    pub port: u16,
    pub user: String,
    /// Identity files, in ssh config order (already includes ssh defaults).
    pub identity_files: Vec<PathBuf>,
    /// Existing known_hosts files to check against, per-user first.
    pub known_hosts_files: Vec<PathBuf>,
    /// Effective transport route.
    pub proxy: Proxy,
    /// `connecttimeout` seconds (0/unset = library default); bounds the TCP
    /// connect and the shared handshake + authentication budget.
    pub connect_timeout: Option<Duration>,
    /// `stricthostkeychecking` value: unknown keys are rejected unless it
    /// canonicalizes to `no`/`off`/`false`/`accept-new`.
    pub strict_host_keys: bool,
    /// `hostkeyalias`: known_hosts entries are recorded under this name
    /// instead of the hostname.
    pub host_key_alias: Option<String>,
    /// `identitiesonly yes`: ssh-agent keys are skipped.
    pub identities_only: bool,
    /// `identityagent`: where to reach ssh-agent.
    pub identity_agent: IdentityAgent,
}

/// Resolve `host` by running `ssh -G -- host` and parsing the key/value output.
///
/// Falls back to a direct connection only when the `ssh` executable itself
/// cannot be started; every other failure (non-zero exit, timeout, unusable
/// output) is propagated so the lost ssh config is visible.
pub async fn resolve(host: &str) -> Result<ResolvedHost> {
    if let Some(reason) = crate::config::invalid_host_reason(host) {
        return Err(Error::Resolve {
            host: host.to_owned(),
            reason: reason.to_owned(),
        });
    }
    match run_ssh_g(host).await {
        Ok(r) => Ok(r),
        Err(SshGError::Unavailable(e)) => {
            warn!("cannot run ssh ({e}); resolving {host:?} without ssh config");
            fallback(host)
        },
        Err(SshGError::Failed(e)) => Err(e),
    }
}

/// Why `ssh -G` produced no configuration.
enum SshGError {
    /// The ssh executable could not be started at all.
    Unavailable(std::io::Error),
    /// ssh ran but failed, timed out, or printed unusable output.
    Failed(Error),
}

/// Local username (ssh `%u`); None when the environment has neither USER nor
/// USERNAME.
fn local_user() -> Option<String> {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
}

/// Direct connection used when `ssh -G` cannot run at all.
fn fallback(host: &str) -> Result<ResolvedHost> {
    let user = local_user().ok_or_else(|| Error::Resolve {
        host: host.to_owned(),
        reason: "cannot determine the local user: neither USER nor USERNAME is set".into(),
    })?;
    Ok(ResolvedHost {
        hostname: host.to_owned(),
        port: 22,
        user,
        identity_files: default_identity_files(),
        known_hosts_files: default_known_hosts_files(),
        proxy: Proxy::Direct,
        connect_timeout: None,
        strict_host_keys: true,
        host_key_alias: None,
        identities_only: false,
        identity_agent: IdentityAgent::Default,
    })
}

fn default_identity_files() -> Vec<PathBuf> {
    [
        "id_ed25519",
        "id_ecdsa",
        "id_rsa",
        "id_ed25519_sk",
        "id_ecdsa_sk",
    ]
    .into_iter()
    .map(|n| home_ssh().join(n))
    .collect()
}

/// OpenSSH's default per-user known_hosts files.
fn default_user_known_hosts() -> Vec<PathBuf> {
    vec![
        home_ssh().join("known_hosts"),
        home_ssh().join("known_hosts2"),
    ]
}

/// OpenSSH's default system-wide known_hosts files.
fn default_global_known_hosts() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let dir = program_data_dir().join("ssh");
        vec![dir.join("ssh_known_hosts"), dir.join("ssh_known_hosts2")]
    }
    #[cfg(not(windows))]
    {
        vec![
            PathBuf::from("/etc/ssh/ssh_known_hosts"),
            PathBuf::from("/etc/ssh/ssh_known_hosts2"),
        ]
    }
}

fn default_known_hosts_files() -> Vec<PathBuf> {
    let mut files = default_user_known_hosts();
    files.extend(default_global_known_hosts());
    files
}

fn home_ssh() -> PathBuf {
    dirs::home_dir().unwrap_or_default().join(".ssh")
}

/// `%ProgramData%` of the ssh client that printed the config.
fn program_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from)
}

fn user_profile_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
}

async fn run_ssh_g(host: &str) -> std::result::Result<ResolvedHost, SshGError> {
    let failed = |reason: String| {
        SshGError::Failed(Error::Resolve {
            host: host.to_owned(),
            reason,
        })
    };
    let mut cmd = Command::new("ssh");
    // `--` keeps a host that starts with `-` from being parsed as an option;
    // resolve() rejects those already, this is defense in depth.
    cmd.arg("-G")
        .arg("--")
        .arg(host)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // The resident daemon runs console-less (DETACHED_PROCESS); without this
    // flag Windows allocates a visible console for the ssh child on every
    // resolve, flashing a window in the user's session.
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(SshGError::Unavailable)?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");

    let collected = tokio::time::timeout(SSH_G_TIMEOUT, async {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let (o, e, s) = tokio::join!(
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err),
            child.wait()
        );
        (o.map(|_| out), e.map(|_| err), s)
    })
    .await;
    let Ok((out, err, status)) = collected else {
        // Kill and reap explicitly: dropping the future alone would leak one
        // ssh process per timed-out resolve.
        let _ = child.kill().await;
        return Err(failed(format!(
            "ssh -G timed out after {}s",
            SSH_G_TIMEOUT.as_secs()
        )));
    };
    let out = out.map_err(|e| failed(format!("read ssh -G stdout: {e}")))?;
    let err = err.map_err(|e| failed(format!("read ssh -G stderr: {e}")))?;
    let status = status.map_err(|e| failed(format!("wait ssh -G: {e}")))?;
    if !status.success() {
        return Err(failed(format!(
            "ssh -G exited with {status}: {}",
            String::from_utf8_lossy(&err).trim()
        )));
    }

    let text = String::from_utf8_lossy(&out);
    parse_ssh_g_output(host, &text).map_err(SshGError::Failed)
}

/// Parse `ssh -G` output: one `key value` line per key.
///
/// `ssh -G` does not quote values that contain spaces (verified against
/// OpenSSH 9.5: `hostname a b`, `userknownhostsfile C:\a b\known_hosts`), so
/// the whole remainder of the line is the value; multi-path keys are split
/// and space-containing paths recovered separately.
fn parse_ssh_g_output(host: &str, text: &str) -> Result<ResolvedHost> {
    let mut hostname = None;
    let mut port = 22u16;
    let mut user = None;
    let mut identity_files = Vec::new();
    let mut proxy_command = None;
    let mut proxy_jump = None;
    let mut connect_timeout = None;
    let mut host_key_alias = None;
    let mut strict_host_keys = true;
    let mut identities_only = false;
    let mut identity_agent = IdentityAgent::Default;
    let mut user_known_hosts = None;
    let mut global_known_hosts = None;

    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let value = value.trim();
        match key {
            "hostname" => hostname = Some(value.to_owned()),
            "port" => port = value.parse().unwrap_or(22),
            "user" => user = Some(value.to_owned()),
            // 0 means "system default" in ssh, which we map to our own default
            "connecttimeout" => {
                connect_timeout = value
                    .parse()
                    .ok()
                    .filter(|secs: &u64| *secs > 0)
                    .map(Duration::from_secs);
            },
            "identityfile" => identity_files.push(PathBuf::from(expand_path(value))),
            "userknownhostsfile" => {
                user_known_hosts = Some(parse_known_hosts_list(value, default_user_known_hosts));
            },
            "globalknownhostsfile" => {
                global_known_hosts =
                    Some(parse_known_hosts_list(value, default_global_known_hosts));
            },
            // OpenSSH canonicalizes booleans in `ssh -G` output to
            // true/false; "yes"/"no" come from older releases.
            "stricthostkeychecking" => {
                strict_host_keys = !matches!(value, "no" | "off" | "false" | "accept-new");
            },
            "identitiesonly" => identities_only = matches!(value, "yes" | "true" | "on"),
            "identityagent" => identity_agent = parse_identity_agent(value),
            "proxycommand" => {
                if !value.eq_ignore_ascii_case("none") {
                    proxy_command = Some(value.to_owned());
                }
            },
            "proxyjump" => {
                if !value.eq_ignore_ascii_case("none") {
                    proxy_jump = Some(value.to_owned());
                }
            },
            // `none` when unset; ssh -G lowercases the sentinel
            "hostkeyalias" if !value.eq_ignore_ascii_case("none") => {
                host_key_alias = Some(value.to_owned());
            },
            _ => {},
        }
    }

    let hostname = hostname.ok_or_else(|| Error::Resolve {
        host: host.to_owned(),
        reason: "ssh -G output has no hostname".into(),
    })?;

    // ssh resolves the user itself when the config sets none; the local user
    // is the fallback, and a missing one is an error rather than a guess.
    let user = user.or_else(local_user).ok_or_else(|| Error::Resolve {
        host: host.to_owned(),
        reason: "ssh -G output has no user and neither USER nor USERNAME is set".into(),
    })?;

    // `ssh -G` prints only the effective route: either `proxycommand` or
    // `proxyjump` (or `none` for both). Templates stay unexpanded here.
    let proxy = match (proxy_command, proxy_jump) {
        (Some(cmd), _) => Proxy::Command(cmd),
        (None, Some(jump)) => Proxy::Jump(jump),
        (None, None) => Proxy::Direct,
    };

    if identity_files.is_empty() {
        identity_files = default_identity_files();
    }
    let mut known_hosts_files = user_known_hosts.unwrap_or_else(default_user_known_hosts);
    known_hosts_files.extend(global_known_hosts.unwrap_or_else(default_global_known_hosts));

    Ok(ResolvedHost {
        hostname,
        port,
        user,
        identity_files,
        known_hosts_files,
        proxy,
        connect_timeout,
        strict_host_keys,
        host_key_alias,
        identities_only,
        identity_agent,
    })
}

/// Parse `identityagent`: the sentinel `none` disables the agent, the literal
/// `SSH_AUTH_SOCK` selects the environment variable, anything else is a path.
fn parse_identity_agent(value: &str) -> IdentityAgent {
    if value.eq_ignore_ascii_case("none") {
        IdentityAgent::Disabled
    } else if value.eq_ignore_ascii_case("SSH_AUTH_SOCK")
        || value.eq_ignore_ascii_case("$SSH_AUTH_SOCK")
    {
        IdentityAgent::Default
    } else {
        IdentityAgent::Path(PathBuf::from(expand_path(value)))
    }
}

/// Split a known_hosts list from `ssh -G` into existing paths.
///
/// `ssh -G` prints a path containing spaces unquoted, so adjacent tokens are
/// re-joined into the longest existing path; when nothing exists the OpenSSH
/// default list is used. `none` disables the list explicitly and never falls
/// back.
fn parse_known_hosts_list(value: &str, defaults: fn() -> Vec<PathBuf>) -> Vec<PathBuf> {
    if value.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    let tokens: Vec<String> = value.split_whitespace().map(expand_path).collect();
    let mut paths = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        // Longest join first: a path with spaces must win over its prefix.
        let mut found = None;
        for j in (i..tokens.len()).rev() {
            let candidate = tokens[i..=j].join(" ");
            // `/dev/null` is an explicit "no known_hosts" sentinel on Unix even
            // though it is not a regular file; the scanner filters it out.
            if Path::new(&candidate).exists() || candidate == "/dev/null" {
                found = Some((candidate, j));
                break;
            }
        }
        match found {
            Some((path, end)) => {
                paths.push(PathBuf::from(path));
                i = end + 1;
            },
            None => i += 1,
        }
    }
    if paths.is_empty() {
        defaults()
    } else {
        paths
    }
}

/// Expand the OpenSSH Windows path placeholders (`__PROGRAMDATA__`,
/// `__PROFILE__`) and a leading `~` to real paths.
fn expand_path(raw: &str) -> String {
    expand_path_with(raw, &program_data_dir(), user_profile_dir().as_deref())
}

/// [`expand_path`] with explicit directories, so placeholder handling is
/// testable on every platform.
fn expand_path_with(raw: &str, program_data: &Path, profile: Option<&Path>) -> String {
    let expanded = if let Some(rest) = raw.strip_prefix("__PROGRAMDATA__") {
        format!(
            "{}{rest}",
            program_data.to_string_lossy().trim_end_matches('\\')
        )
    } else if let Some(rest) = raw.strip_prefix("__PROFILE__") {
        match profile {
            Some(dir) => format!("{}{rest}", dir.to_string_lossy().trim_end_matches('\\')),
            None => raw.to_owned(),
        }
    } else {
        raw.to_owned()
    };
    expand_tilde(&expanded)
}

/// Expand a leading `~` to the user's home directory (`ssh -G` emits `~/...`).
fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest).to_string_lossy().into_owned();
    }
    path.to_owned()
}

/// Quote a value inserted into an unquoted `sh -c` position: POSIX single
/// quotes make every character literal, including `$`, backticks and quotes.
fn posix_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for c in value.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Escape a value inserted inside a double-quoted shell word.
fn posix_escape_double(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(c, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Escape a value inserted inside a single-quoted shell word: `'` closes the
/// quote, contributes an escaped quote and reopens it.
fn posix_escape_single(value: &str) -> String {
    value.replace('\'', "'\\''")
}

/// Escape a value inserted into a `cmd /C` command: caret escaping makes the
/// next character literal and keeps the value out of cmd's operators and
/// `%VAR%` expansion.
fn cmd_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if matches!(
            c,
            '^' | '&'
                | '|'
                | '<'
                | '>'
                | '('
                | ')'
                | '"'
                | '%'
                | '!'
                | ' '
                | '\t'
                | ';'
                | ','
                | '='
        ) {
            out.push('^');
        }
        out.push(c);
    }
    out
}

/// How inserted token values are escaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenQuoting {
    /// No quoting: jump hops only, whose values are validated to stay inside
    /// one destination field.
    Verbatim,
    /// ProxyCommand for `sh -c`: quoted for the template's shell quoting
    /// context at the token position.
    PosixShell,
    /// ProxyCommand for `cmd /C`: caret-escaped.
    CmdShell,
}

/// Shell quoting context of the template at the current position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteState {
    None,
    Single,
    Double,
}

/// Expand `%` tokens in a single left-to-right pass: `%%`, `%h`, `%n`, `%p`,
/// `%r`, `%u`. Tokens sp cannot expand (`%C`, `%d`, `%f`, ...) are left
/// verbatim for the command to interpret.
///
/// In [`TokenQuoting::PosixShell`] mode the template's quotes are tracked so
/// an inserted value is escaped for its exact context: a hostname containing
/// `"` cannot terminate a double-quoted token, and none can add a shell word.
fn expand_tokens(
    text: &str,
    hostname: &str,
    port: u16,
    user: &str,
    local_user: Option<&str>,
    quoting: TokenQuoting,
) -> String {
    let mut quote = QuoteState::None;
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoting == TokenQuoting::PosixShell {
            match c {
                // Outside single quotes a backslash makes the next template
                // character literal, so it cannot toggle quote state.
                '\\' if quote != QuoteState::Single => {
                    out.push(c);
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                    continue;
                },
                '\'' => {
                    quote = match quote {
                        QuoteState::Single => QuoteState::None,
                        QuoteState::None => QuoteState::Single,
                        QuoteState::Double => QuoteState::Double,
                    };
                    out.push(c);
                    continue;
                },
                '"' => {
                    quote = match quote {
                        QuoteState::Double => QuoteState::None,
                        QuoteState::None => QuoteState::Double,
                        QuoteState::Single => QuoteState::Single,
                    };
                    out.push(c);
                    continue;
                },
                _ => {},
            }
        }
        if c != '%' {
            out.push(c);
            continue;
        }
        // %n is the pre-canonicalization hostname, which sp does not keep;
        // the resolved hostname is the closest equivalent.
        let raw = match chars.next() {
            // Trailing or doubled percent: a literal percent.
            Some('%') | None => {
                out.push('%');
                continue;
            },
            Some('h' | 'n') => hostname.to_owned(),
            Some('p') => port.to_string(),
            Some('r') => user.to_owned(),
            // %u is the local username; kept verbatim when it is unknown.
            Some('u') => {
                if let Some(u) = local_user {
                    u.to_owned()
                } else {
                    out.push_str("%u");
                    continue;
                }
            },
            // Unknown token: keep verbatim.
            Some(other) => {
                out.push('%');
                out.push(other);
                continue;
            },
        };
        match quoting {
            TokenQuoting::Verbatim => out.push_str(&raw),
            TokenQuoting::CmdShell => out.push_str(&cmd_escape(&raw)),
            TokenQuoting::PosixShell => out.push_str(&match quote {
                QuoteState::None => posix_quote(&raw),
                QuoteState::Double => posix_escape_double(&raw),
                QuoteState::Single => posix_escape_single(&raw),
            }),
        }
    }
    out
}

/// Expand `%h/%p/%n/%r/%u` in a ProxyCommand once, quoting each inserted value
/// for the platform command interpreter (`sh -c` on Unix, `cmd /C` on
/// Windows) and its position in the template.
#[must_use]
pub fn expand_proxy_command(cmd: &str, hostname: &str, port: u16, user: &str) -> String {
    let quoting = if cfg!(windows) {
        TokenQuoting::CmdShell
    } else {
        TokenQuoting::PosixShell
    };
    expand_tokens(cmd, hostname, port, user, local_user().as_deref(), quoting)
}

/// One hop of a `proxyjump` chain after token expansion.
#[derive(Debug, PartialEq, Eq)]
struct JumpHop {
    user: Option<String>,
    host: String,
    port: Option<u16>,
}

impl JumpHop {
    /// `[user@]host[:port]` form accepted by `ssh -J` and as a destination.
    fn spec(&self) -> String {
        let mut out = String::new();
        if let Some(user) = &self.user {
            out.push_str(user);
            out.push('@');
        }
        if self.host.contains(':') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(port) = self.port {
            out.push(':');
            out.push_str(&port.to_string());
        }
        out
    }
}

/// Validates a value that ends up as part of an ssh destination or `-J` hop.
fn validate_hop_field(value: &str, what: &str, raw: &str) -> std::result::Result<(), String> {
    let bad = value.is_empty()
        || value.starts_with('-')
        || value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',');
    if bad {
        Err(format!("invalid {what} {value:?} in proxyjump {raw:?}"))
    } else {
        Ok(())
    }
}

/// Parse one `[ssh://][user@]host[:port]` hop, expanding `%` tokens in each
/// component. Inserted values are not shell-quoted (no shell is involved),
/// but they must stay inside their single field, so commas, whitespace and a
/// leading `-` are rejected after expansion.
fn parse_jump_hop(
    raw: &str,
    hostname: &str,
    port: u16,
    user: &str,
    local_user: Option<&str>,
) -> std::result::Result<JumpHop, String> {
    let raw = raw.strip_prefix("ssh://").unwrap_or(raw);
    let expand =
        |s: &str| expand_tokens(s, hostname, port, user, local_user, TokenQuoting::Verbatim);
    let (user_part, authority) = raw
        .rsplit_once('@')
        .map_or((None, raw), |(u, h)| (Some(u), h));
    let colons = authority.matches(':').count();
    let (host_field, port_field) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("unterminated '[' in proxyjump {raw:?}"))?;
        match tail.strip_prefix(':') {
            Some(p) => (host, Some(p)),
            None if tail.is_empty() => (host, None),
            None => return Err(format!("unexpected text after ']' in proxyjump {raw:?}")),
        }
    } else if colons == 1 {
        let (host, p) = authority.split_once(':').unwrap_or((authority, ""));
        (host, Some(p))
    } else if colons >= 2 && authority.parse::<std::net::Ipv6Addr>().is_err() {
        // Bracketless with 2+ colons can only be a bare IPv6 literal
        // (`::1`, `fe80::1`, also full 8-group form). Anything else (`a:b:c`)
        // is a typo that ssh would only report when parsing the destination,
        // so reject it here with a clear error instead of passing it through
        // as a hostname. Zone-scoped literals (`fe80::1%eth0`) need brackets.
        return Err(format!(
            "hop {raw:?} has multiple ':' but is neither bracketed nor an IPv6 address"
        ));
    } else {
        // Bare IPv6 literal or plain host without a port.
        (authority, None)
    };

    let host = expand(host_field);
    validate_hop_field(&host, "host", raw)?;
    let expanded_user = match user_part {
        Some(u) => {
            let u = expand(u);
            validate_hop_field(&u, "user", raw)?;
            Some(u)
        },
        None => None,
    };
    let expanded_port = match port_field {
        Some(p) => {
            let text = expand(p);
            Some(
                text.parse::<u16>()
                    .map_err(|_| format!("invalid port {text:?} in proxyjump {raw:?}"))?,
            )
        },
        None => None,
    };
    Ok(JumpHop {
        user: expanded_user,
        host,
        port: expanded_port,
    })
}

/// Build the `ssh` argv that tunnels the target through a `proxyjump` chain.
///
/// Mirrors the command OpenSSH generates for `ssh -J a,b dest` (verified
/// against OpenSSH 9.5 `-v` output): the last hop is the ssh destination with
/// its own `-l`/`-p`, earlier hops go to `-J`, and `-W [target]:port`
/// forwards the target endpoint over stdio. sp spawns this argv directly, so
/// no hostname or user ever passes through a shell.
pub fn proxy_jump_argv(
    jump: &str,
    hostname: &str,
    port: u16,
    user: &str,
) -> std::result::Result<Vec<String>, String> {
    let local = local_user();
    let mut hops = Vec::new();
    for raw in jump.split(',') {
        if raw.trim().is_empty() {
            return Err(format!("empty hop in proxyjump {jump:?}"));
        }
        hops.push(parse_jump_hop(
            raw.trim(),
            hostname,
            port,
            user,
            local.as_deref(),
        )?);
    }
    let Some((last, rest)) = hops.split_last() else {
        return Err(format!("empty proxyjump {jump:?}"));
    };
    let mut argv = vec!["ssh".to_owned()];
    if let Some(u) = &last.user {
        argv.push("-l".to_owned());
        argv.push(u.clone());
    }
    if let Some(p) = last.port {
        argv.push("-p".to_owned());
        argv.push(p.to_string());
    }
    if !rest.is_empty() {
        let spec = rest.iter().map(JumpHop::spec).collect::<Vec<_>>().join(",");
        argv.push("-J".to_owned());
        argv.push(spec);
    }
    argv.push("-W".to_owned());
    argv.push(format!("[{hostname}]:{port}"));
    // `--` ends option parsing before the destination; user and port of the
    // last hop are already passed as -l/-p, matching OpenSSH's own command.
    argv.push("--".to_owned());
    argv.push(last.host.clone());
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Create an empty file below `dir` and return its path.
    fn touch(dir: &Path, rel: &str) -> PathBuf {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&path, "").unwrap();
        path
    }

    /// Real `ssh -G ls` output (OpenSSH 9.5) with the known_hosts paths
    /// replaced by existing temporary files.
    fn real_sample(user_kh: &Path, global_kh: &Path) -> String {
        format!(
            "\
host ls
user root
hostname 192.168.10.10
port 22
addressfamily any
batchmode no
identitiesonly no
stricthostkeychecking false
identityfile ~/.ssh/id_rsa
identityfile ~/.ssh/id_ed25519
identityfile ~/.ssh/id_xmss
globalknownhostsfile {global}
userknownhostsfile {user}
connecttimeout none
",
            global = global_kh.display(),
            user = user_kh.display(),
        )
    }

    #[test]
    fn parse_real_ssh_g_output() {
        let dir = tempfile::tempdir().unwrap();
        let user_kh = touch(dir.path(), "known_hosts");
        let global_kh = touch(dir.path(), "ssh_known_hosts");
        let r = parse_ssh_g_output("ls", &real_sample(&user_kh, &global_kh)).unwrap();
        assert_eq!(r.hostname, "192.168.10.10");
        assert_eq!(r.user, "root");
        assert_eq!(r.port, 22);
        assert_eq!(r.identity_files.len(), 3);
        assert!(r.identity_files[0].ends_with(".ssh/id_rsa"));
        assert!(r.identity_files[0].is_absolute());
        // Per-user file first, then the system-wide one.
        assert_eq!(r.known_hosts_files, vec![user_kh, global_kh]);
        assert_eq!(r.proxy, Proxy::Direct);
        assert!(!r.strict_host_keys);
        assert!(!r.identities_only);
        assert_eq!(r.identity_agent, IdentityAgent::Default);
        assert_eq!(r.connect_timeout, None);
    }

    #[test]
    fn parse_connecttimeout() {
        let mk = |text: &str| format!("host x\nhostname h\nconnecttimeout {text}\n");
        // Real `ssh -G -o ConnectTimeout=10` output: plain seconds.
        assert_eq!(
            parse_ssh_g_output("x", &mk("10")).unwrap().connect_timeout,
            Some(Duration::from_secs(10))
        );
        // `none` is what ssh prints when unset; 0 means system default.
        assert_eq!(
            parse_ssh_g_output("x", &mk("none"))
                .unwrap()
                .connect_timeout,
            None
        );
        assert_eq!(
            parse_ssh_g_output("x", &mk("0")).unwrap().connect_timeout,
            None
        );
        assert_eq!(
            parse_ssh_g_output("x", &mk("junk"))
                .unwrap()
                .connect_timeout,
            None
        );
    }

    #[test]
    fn parse_hostkeyalias() {
        let mk = |v: &str| format!("host x\nhostname h\nhostkeyalias {v}\n");
        // Unquoted real value; spaces are part of the alias.
        let r = parse_ssh_g_output("x", &mk("my alias")).unwrap();
        assert_eq!(r.host_key_alias.as_deref(), Some("my alias"));
        for none in ["NONE", "none"] {
            assert_eq!(
                parse_ssh_g_output("x", &mk(none)).unwrap().host_key_alias,
                None
            );
        }
    }

    #[test]
    fn parse_stricthostkeychecking() {
        let mk = |v: &str| format!("host x\nhostname h\nstricthostkeychecking {v}\n");
        let non_strict = ["no", "off", "false", "accept-new"];
        for v in non_strict {
            assert!(
                !parse_ssh_g_output("x", &mk(v)).unwrap().strict_host_keys,
                "{v} must not be strict"
            );
        }
        // true is OpenSSH's canonical form of yes; ask is the default; an
        // unrecognized value fails closed.
        for v in ["true", "yes", "ask", "other"] {
            assert!(
                parse_ssh_g_output("x", &mk(v)).unwrap().strict_host_keys,
                "{v} must be strict"
            );
        }
    }

    #[test]
    fn parse_identitiesonly_and_identityagent() {
        let mk = |extra: &str| format!("host x\nhostname h\n{extra}");
        let r = parse_ssh_g_output(
            "x",
            &mk("identitiesonly yes\nidentityagent C:\\agent dir\\s.sock\n"),
        )
        .unwrap();
        assert!(r.identities_only);
        assert_eq!(
            r.identity_agent,
            IdentityAgent::Path(PathBuf::from("C:\\agent dir\\s.sock"))
        );
        let r = parse_ssh_g_output("x", &mk("identityagent none\n")).unwrap();
        assert_eq!(r.identity_agent, IdentityAgent::Disabled);
        let r = parse_ssh_g_output("x", &mk("identityagent SSH_AUTH_SOCK\n")).unwrap();
        assert_eq!(r.identity_agent, IdentityAgent::Default);
        let r = parse_ssh_g_output("x", &mk("identitiesonly no\n")).unwrap();
        assert!(!r.identities_only);
    }

    #[test]
    fn parse_proxy_routes_stay_raw() {
        // Real `ssh -G -o ProxyJump=...` prints only `proxyjump`; the value is
        // kept as the raw template and expanded once at spawn time.
        let text = "host x\nhostname h\nproxyjump u2@jump%h:2222,other:22\n";
        let r = parse_ssh_g_output("x", text).unwrap();
        assert_eq!(r.proxy, Proxy::Jump("u2@jump%h:2222,other:22".into()));

        let text = "host x\nhostname h\nproxycommand \"ssh -W %h:%p jump\"\n";
        let r = parse_ssh_g_output("x", text).unwrap();
        assert_eq!(r.proxy, Proxy::Command("\"ssh -W %h:%p jump\"".into()));

        let text = "host x\nhostname h\nproxycommand none\nproxyjump none\n";
        assert_eq!(parse_ssh_g_output("x", text).unwrap().proxy, Proxy::Direct);
    }

    #[test]
    fn known_hosts_with_spaces_are_recovered() {
        let dir = tempfile::tempdir().unwrap();
        let a = touch(dir.path(), "a b/known_hosts");
        let b = touch(dir.path(), "c d/known_hosts2");
        // Paths joined by a single space; the paths themselves contain spaces.
        let r = parse_ssh_g_output(
            "x",
            &format!(
                "hostname h\nuserknownhostsfile {} {}\nglobalknownhostsfile none\n",
                a.display(),
                b.display()
            ),
        )
        .unwrap();
        assert_eq!(r.known_hosts_files, vec![a, b]);
    }

    #[test]
    fn known_hosts_missing_falls_back_to_defaults_and_none_stays_empty() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no such file/known_hosts");
        let defaults = default_user_known_hosts();
        assert_eq!(
            parse_known_hosts_list(&missing.to_string_lossy(), default_user_known_hosts),
            defaults
        );
        assert_eq!(
            parse_known_hosts_list("none", default_user_known_hosts),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn expand_path_placeholders_and_tilde() {
        let data = Path::new(r"C:\ProgramData");
        let profile = Path::new(r"C:\Users\John Doe");
        assert_eq!(
            expand_path_with(r"__PROGRAMDATA__\ssh/ssh_known_hosts", data, Some(profile)),
            r"C:\ProgramData\ssh/ssh_known_hosts"
        );
        assert_eq!(
            expand_path_with(r"__PROFILE__\.ssh/known_hosts", data, Some(profile)),
            r"C:\Users\John Doe\.ssh/known_hosts"
        );
        // Without a profile directory the placeholder is left as is.
        assert_eq!(
            expand_path_with(r"__PROFILE__\x", data, None),
            r"__PROFILE__\x"
        );
        if let Some(home) = dirs::home_dir() {
            assert_eq!(
                expand_path("~/x"),
                home.join("x").to_string_lossy().into_owned()
            );
        }
    }

    #[test]
    fn default_identities_include_security_keys() {
        let files = default_identity_files();
        assert!(files.iter().any(|p| p.ends_with("id_ed25519_sk")));
        assert!(files.iter().any(|p| p.ends_with("id_ecdsa_sk")));
    }

    #[test]
    fn default_known_hosts_include_user_and_global() {
        let files = default_known_hosts_files();
        assert!(!files[0].ends_with("known_hosts2"));
        #[cfg(windows)]
        assert!(files.iter().any(|p| p.ends_with(r"ssh\ssh_known_hosts")));
        #[cfg(unix)]
        assert!(
            files
                .iter()
                .any(|p| p == Path::new("/etc/ssh/ssh_known_hosts"))
        );
    }

    /// The argv shape OpenSSH itself generated for
    /// `ssh -J u1@a.example:1,b.example:2,c.example:3 dest.example`
    /// (`debug1: Executing proxy command: ... -p 3 -J u1@a.example:1,b.example:2 -v -W
    /// "[dest.example]:22" c.example`).
    #[test]
    fn proxy_jump_argv_matches_openssh_for_chain() {
        let argv = proxy_jump_argv(
            "u1@a.example:1,b.example:2,c.example:3",
            "dest.example",
            22,
            "root",
        )
        .unwrap();
        assert_eq!(argv, vec![
            "ssh",
            "-p",
            "3",
            "-J",
            "u1@a.example:1,b.example:2",
            "-W",
            "[dest.example]:22",
            "--",
            "c.example",
        ]);
    }

    #[test]
    fn proxy_jump_argv_matches_openssh_for_user_and_port_on_last_hop() {
        // OpenSSH: `ssh -l u2 -p 2 -J a.example:1 -W "[dest.example]:22" b.example`
        let argv =
            proxy_jump_argv("a.example:1,u2@b.example:2", "dest.example", 22, "root").unwrap();
        assert_eq!(argv, vec![
            "ssh",
            "-l",
            "u2",
            "-p",
            "2",
            "-J",
            "a.example:1",
            "-W",
            "[dest.example]:22",
            "--",
            "b.example",
        ]);
    }

    #[test]
    fn proxy_jump_argv_single_hop_and_tokens() {
        // Single hop without user or port: no -J, no -l/-p.
        let argv = proxy_jump_argv("bastion", "ex.org", 2200, "root").unwrap();
        assert_eq!(argv, vec!["ssh", "-W", "[ex.org]:2200", "--", "bastion"]);
        // OpenSSH expands %h inside the jump host as well; user and port of
        // the hop become -l/-p, the destination stays the bare host.
        // OpenSSH: `ssh -l u2 -p 2222 -W "[dest.example]:22" jump.example`.
        let argv = proxy_jump_argv("u2@jump%h:2222", "ex.org", 2200, "root").unwrap();
        assert_eq!(argv, vec![
            "ssh",
            "-l",
            "u2",
            "-p",
            "2222",
            "-W",
            "[ex.org]:2200",
            "--",
            "jumpex.org",
        ]);
        let argv = proxy_jump_argv("ssh://u@[::1]:22", "ex.org", 22, "root").unwrap();
        assert_eq!(argv, vec![
            "ssh",
            "-l",
            "u",
            "-p",
            "22",
            "-W",
            "[ex.org]:22",
            "--",
            "::1",
        ]);
    }

    #[test]
    fn proxy_jump_argv_keeps_bare_ipv6_and_rejects_colon_garbage() {
        // Bracketless IPv6 literals carry 2+ colons and must stay bare hosts,
        // not host:port (compressed, full 8-group, and v4-mapped forms).
        for hop in [
            "::1",
            "fe80::1",
            "2001:db8::2:1",
            "1:2:3:4:5:6:7:8",
            "::ffff:1.2.3.4",
        ] {
            let argv = proxy_jump_argv(hop, "ex.org", 22, "root").unwrap();
            assert_eq!(argv.last().map(String::as_str), Some(hop), "hop {hop:?}");
        }
        // `a:b:c` is neither host:port nor an address; ssh would only fail
        // later when parsing the destination, so it is rejected locally.
        for hop in ["a:b:c", "fe80:::1", "example.com:22:443"] {
            assert!(
                proxy_jump_argv(hop, "ex.org", 22, "root").is_err(),
                "hop {hop:?} must be rejected"
            );
        }
    }

    #[test]
    fn proxy_jump_argv_never_shell_interprets_target_host() {
        let hostile = "a;touch /tmp/x;#";
        let argv = proxy_jump_argv("bastion", hostile, 22, "root").unwrap();
        // The whole target endpoint stays one argument; the child is spawned
        // with an argv array, so no shell ever sees it.
        assert_eq!(argv, vec![
            "ssh",
            "-W",
            "[a;touch /tmp/x;#]:22",
            "--",
            "bastion"
        ]);
    }

    #[test]
    fn proxy_jump_argv_rejects_injection() {
        // A comma or whitespace smuggled in through a token must not create a
        // new hop or argument.
        for (jump, host) in [
            ("jumph%h", "a,evil"),
            ("jumph%h", "a b"),
            ("-oProxyCommand=x", "host"),
            ("-user@host", "host"),
            ("user@-host", "host"),
            ("u@host:notaport", "host"),
            ("a,,b", "host"),
        ] {
            let result = proxy_jump_argv(jump, host, 22, "root");
            assert!(result.is_err(), "{jump:?} / {host:?} must be rejected");
        }
        // `%h` inserting a space inside the hop's user is rejected too.
        assert!(proxy_jump_argv("%h@host", "a b", 22, "root").is_err());
    }

    #[test]
    fn posix_quote_makes_every_metacharacter_literal() {
        assert_eq!(posix_quote("host"), "'host'");
        assert_eq!(posix_quote("a;touch /tmp/x;#"), "'a;touch /tmp/x;#'");
        assert_eq!(posix_quote("it's"), "'it'\\''s'");
        assert_eq!(posix_quote("$(id)"), "'$(id)'");
    }

    #[test]
    fn cmd_escape_guards_metacharacters() {
        assert_eq!(cmd_escape("host"), "host");
        assert_eq!(cmd_escape("a&b"), "a^&b");
        assert_eq!(cmd_escape("a|b<c>d"), "a^|b^<c^>d");
        assert_eq!(cmd_escape("%PATH%"), "^%PATH^%");
        assert_eq!(cmd_escape("a^b"), "a^^b");
        assert_eq!(cmd_escape("a\"b"), "a^\"b");
        assert_eq!(cmd_escape("a b"), "a^ b");
    }

    #[test]
    fn expand_proxy_command_quotes_inserted_values_once() {
        // Every token is quoted for the platform shell and a `%` in the value
        // is never re-expanded.
        let expanded = expand_proxy_command("nc %h %p", "a;touch /tmp/x;#", 22, "u");
        if cfg!(windows) {
            assert_eq!(expanded, "nc a^;touch^ /tmp/x^;# 22");
        } else {
            assert_eq!(expanded, "nc 'a;touch /tmp/x;#' '22'");
        }
        let expanded = expand_proxy_command("nc %h", "h%h", 22, "r");
        if cfg!(windows) {
            assert_eq!(expanded, "nc h^%h");
        } else {
            assert_eq!(expanded, "nc 'h%h'");
        }
        // Unknown tokens and a doubled percent stay for the command itself.
        assert_eq!(
            expand_proxy_command("x %% %d %h", "h1", 22, "u"),
            if cfg!(windows) {
                "x % %d h1".to_owned()
            } else {
                "x % %d 'h1'".to_owned()
            }
        );
    }

    #[test]
    fn expand_proxy_command_handles_already_quoted_tokens() {
        // A hostname containing a quote must not break out of a template
        // that already quotes the token.
        let expanded = expand_proxy_command(r#"ssh -W "%h":%p jump"#, "a\";id;", 22, "u");
        if cfg!(windows) {
            assert_eq!(expanded, r#"ssh -W "a^"^;id^;":22 jump"#);
        } else {
            assert_eq!(expanded, r#"ssh -W "a\";id;":'22' jump"#);
        }
        if !cfg!(windows) {
            // Single-quoted token: the value is spliced with escapes only.
            assert_eq!(
                expand_proxy_command("nc '%h'", "it's", 22, "u"),
                "nc 'it'\\''s'"
            );
            // Double-quoted token: `$` and backticks stay literal.
            assert_eq!(
                expand_proxy_command(r#"nc "%h""#, "$(id)`id`", 22, "u"),
                r#"nc "\$(id)\`id\`""#
            );
        }
    }

    #[test]
    fn expand_tokens_unknown_local_user_kept_verbatim() {
        assert_eq!(
            expand_tokens("x %u %d %", "h", 22, "r", None, TokenQuoting::Verbatim),
            "x %u %d %"
        );
    }
}

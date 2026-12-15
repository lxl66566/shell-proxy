//! `sp` - run local commands on a remote Linux host with persistent shell state.

use std::{io::IsTerminal, path::PathBuf, process::ExitCode, sync::Arc};

use clap::{CommandFactory, Parser, Subcommand};
use shell_proxy::{
    Error,
    client::{self, RunIo, is_bare_word},
    config, console,
    proto::{self, ExecRequest, Signal},
    session::SessionId,
};
use tokio::sync::mpsc;

/// Exit code for daemon/internal errors. Fits u8; pinned by a sp-proto test.
#[allow(clippy::cast_possible_truncation)]
const EXIT_INTERNAL: u8 = proto::INTERNAL_ERROR_CODE as u8;
/// Exit code for timed-out commands, matching timeout(1).
#[allow(clippy::cast_possible_truncation)]
const EXIT_TIMEOUT: u8 = proto::TIMEOUT_EXIT_CODE as u8;

/// Timeout (ms) for the `doctor` remote probe.
const DOCTOR_TIMEOUT_MS: u64 = 30_000;

#[derive(Parser)]
#[command(
    name = "sp",
    version,
    about = "Run commands on a remote Linux host with persistent shell state",
    arg_required_else_help = false
)]
struct Cli {
    /// Remote host alias (ssh config), overrides config/env
    #[arg(long, global = true)]
    host: Option<String>,

    /// Session name: independent cwd/state per session on the same host
    #[arg(long, global = true, value_parser = parse_session)]
    session: Option<String>,

    /// Starting directory for this command (becomes the persisted cwd)
    #[arg(long, global = true)]
    cwd: Option<String>,

    /// Kill the command after SECONDS seconds (0 = unlimited)
    #[arg(long, global = true, value_parser = parse_timeout_secs)]
    timeout: Option<u64>,

    /// Execute the given script file instead of the command line
    #[arg(short, long)]
    file: Option<PathBuf>,

    #[command(subcommand)]
    sub: Option<Sub>,

    /// Command with arguments, passed to the remote bash
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    cmd: Vec<std::ffi::OsString>,
}

#[derive(Subcommand)]
enum Sub {
    /// Run the resident daemon in the foreground, or control a running one
    Daemon {
        #[command(subcommand)]
        sub: Option<DaemonSub>,
    },
    /// Run as an MCP server on stdio
    Mcp,
    /// Check whether the daemon is running
    Status,
    /// Copy a local file to the remote host
    Push {
        /// Local path, or "-" to read stdin
        local: PathBuf,
        /// Remote path (relative to the persisted cwd), truncated on write
        remote: String,
    },
    /// Copy a remote file to the local machine
    Pull {
        /// Remote path (relative to the persisted cwd)
        remote: String,
        /// Local path, or "-" to write stdout
        local: PathBuf,
    },
    /// Show local and remote environment diagnostics
    Doctor,
}

#[derive(Subcommand)]
enum DaemonSub {
    /// Stop the running daemon (a no-op when none is running)
    Stop,
}

fn main() -> ExitCode {
    install_cli_logger();
    let cli = Cli::parse();
    // The piped-stdin script is read before the runtime exists: a blocking
    // read inside async code would park a tokio worker thread until stdin
    // closes.
    let stdin_script = match read_stdin_script(&cli) {
        Ok(script) => script,
        Err(e) => {
            eprintln!("sp: read stdin: {e}");
            return ExitCode::from(EXIT_INTERNAL);
        },
    };
    // Manual runtime: `shutdown_background` below must not wait for parked
    // blocking tasks. `tokio::io::stdin()` reads are dispatched to the
    // blocking pool, and a console read only completes on Enter - with the
    // default `#[tokio::main]` teardown the process would hang on exit until
    // the user pressed a key.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let code = rt.block_on(async_main(cli, stdin_script));
    rt.shutdown_background();
    code
}

/// Install a stderr-only logger for the non-daemon CLI paths before anything
/// can log. spdlog's default logger writes Info+ to stdout, which would corrupt
/// the MCP stdio protocol; `daemon::run` replaces this logger with its rotating
/// file logger.
fn install_cli_logger() {
    use spdlog::{Level, LevelFilter, Logger, sink::StdStreamSink};

    let Ok(sink) = StdStreamSink::builder().stderr().build() else {
        return;
    };
    let Ok(logger) = Logger::builder()
        .sink(Arc::new(sink))
        .level_filter(LevelFilter::MoreSevereEqual(Level::Warn))
        .build()
    else {
        return;
    };
    spdlog::set_default_logger(Arc::new(logger));
}

/// Read the piped-stdin script candidate. Only the plain exec path (no
/// subcommand, `--file`, or positional args) treats stdin as a script; every
/// other invocation keeps its own stdin handling (notably `mcp`, which speaks
/// its protocol over stdio).
fn read_stdin_script(cli: &Cli) -> std::io::Result<Option<String>> {
    if cli.sub.is_some()
        || cli.file.is_some()
        || !cli.cmd.is_empty()
        || std::io::stdin().is_terminal()
    {
        return Ok(None);
    }
    let mut script = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut script)?;
    Ok((!script.is_empty()).then_some(script))
}

async fn async_main(cli: Cli, stdin_script: Option<String>) -> ExitCode {
    match &cli.sub {
        Some(Sub::Daemon { sub: None }) => match shell_proxy::daemon::run().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("sp: daemon error: {}", e.brief());
                ExitCode::from(EXIT_INTERNAL)
            },
        },
        Some(Sub::Daemon {
            sub: Some(DaemonSub::Stop),
        }) => run_daemon_stop().await,
        Some(Sub::Mcp) => match shell_proxy::mcp::run().await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("sp: mcp error: {e:#}");
                ExitCode::from(EXIT_INTERNAL)
            },
        },
        Some(Sub::Status) => match client::ping_info().await {
            Ok(pong) => {
                println!("daemon running (pid {})", pong.pid);
                print_daemon_version(pong.version.as_deref());
                ExitCode::SUCCESS
            },
            Err(e) => {
                eprintln!("sp: {e}");
                ExitCode::FAILURE
            },
        },
        Some(Sub::Push { local, remote }) => run_push(&cli, local, remote).await,
        Some(Sub::Pull { remote, local }) => run_pull(&cli, remote, local).await,
        Some(Sub::Doctor) => run_doctor(&cli).await,
        None => run_command(cli, stdin_script).await,
    }
}

/// `sp daemon stop`: zero when the daemon is stopped or was not running.
async fn run_daemon_stop() -> ExitCode {
    match client::stop().await {
        Ok(client::StopOutcome::NotRunning) => {
            println!("daemon not running");
            ExitCode::SUCCESS
        },
        Ok(client::StopOutcome::Stopped { pid, .. }) => {
            println!("daemon stopped (pid {pid})");
            ExitCode::SUCCESS
        },
        Err(e) => {
            eprintln!("sp: {e}");
            ExitCode::FAILURE
        },
    }
}

/// Print the daemon version and, when it differs from this binary (or the
/// daemon predates version reporting), a one-line restart hint.
fn print_daemon_version(version: Option<&str>) {
    const SELF_VERSION: &str = env!("CARGO_PKG_VERSION");
    match version {
        Some(v) if v == SELF_VERSION => println!("daemon version: {v}"),
        Some(v) => {
            println!("daemon version: {v}");
            println!(
                "hint: the running daemon is stale (version {v}, this binary is {SELF_VERSION}); \
                 restart it with `sp daemon stop`"
            );
        },
        None => {
            println!("daemon version: unknown (the daemon predates version reporting)");
            println!(
                "hint: the running daemon is stale (this binary is {SELF_VERSION}); restart it \
                 with `sp daemon stop`"
            );
        },
    }
}

/// Resolve host and session (CLI arg > env > config/default) from one loaded
/// config or print the error and bail with the internal exit code.
fn resolve_target(cli: &Cli, cfg: &config::Config) -> Option<(String, String)> {
    let fail = |e: Error| {
        eprintln!("sp: {e}");
        None
    };
    let host = match cfg.resolve_host(cli.host.as_deref()) {
        Ok(h) => h,
        Err(e) => return fail(e),
    };
    let session = match cfg.resolve_session(cli.session.as_deref()) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    Some((host, session.as_str().to_owned()))
}

/// Resolved target and timeout shared by the exec-like subcommands.
struct ExecTarget {
    host: String,
    session: String,
    timeout_ms: Option<u64>,
}

/// Resolve target and effective timeout, loading `config.toml` once per
/// invocation; prints the error and returns `None`.
fn resolve_exec_target(cli: &Cli) -> Option<ExecTarget> {
    let cfg = match config::load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sp: {e}");
            return None;
        },
    };
    let (host, session) = resolve_target(cli, &cfg)?;
    let timeout_ms = match effective_timeout_ms(cli, &cfg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sp: {e}");
            return None;
        },
    };
    Some(ExecTarget {
        host,
        session,
        timeout_ms,
    })
}

/// Run IO over the process' stderr with the given stdin and stdout.
fn stdio_io(
    stdin: Box<dyn tokio::io::AsyncRead + Send + Unpin>,
    stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
) -> RunIo<'static> {
    RunIo {
        stdin,
        stdout,
        stderr: Box::new(tokio::io::stderr()),
    }
}

/// clap value parser: reject invalid session names at argument-parsing time.
fn parse_session(s: &str) -> Result<String, String> {
    SessionId::parse(s)
        .map(|_| s.to_owned())
        .map_err(|e| e.to_string())
}

/// clap value parser: reject oversized timeouts at argument-parsing time, so
/// they never reach the daemon's deadline arithmetic.
fn parse_timeout_secs(s: &str) -> Result<u64, String> {
    let secs = s.parse::<u64>().map_err(|e| e.to_string())?;
    config::timeout_secs_to_ms(secs)?;
    Ok(secs)
}

/// Effective command timeout in ms: an explicit `--timeout` wins, otherwise
/// the config's `default_timeout_secs` applies (0 = no timeout). Config-sourced
/// values pass the same bound as `--timeout`.
fn effective_timeout_ms(cli: &Cli, cfg: &config::Config) -> shell_proxy::Result<Option<u64>> {
    let Some(secs) = cli.timeout else {
        return cfg.default_timeout_ms();
    };
    if secs == 0 {
        return Ok(None);
    }
    config::timeout_secs_to_ms(secs)
        .map(Some)
        .map_err(|e| Error::Config(format!("--timeout: {e}")))
}

async fn run_command(cli: Cli, stdin_script: Option<String>) -> ExitCode {
    // The command line travels to the remote host as UTF-8 text; a lossy
    // conversion would silently rewrite the command. Fail per argument
    // (exit 2, clap's usage-error code).
    let mut words = Vec::with_capacity(cli.cmd.len());
    for arg in &cli.cmd {
        let Some(word) = arg.to_str() else {
            eprintln!("sp: argument {} is not valid UTF-8", arg.to_string_lossy());
            return ExitCode::from(2);
        };
        words.push(word.to_owned());
    }
    let (command, args) = match build_command(&cli, &words, stdin_script) {
        Ok(Some(x)) => x,
        Ok(None) => {
            // A closed stdout (`sp | head -0`) must not panic.
            let _ = Cli::command().print_help();
            return ExitCode::from(2);
        },
        Err(e) => {
            eprintln!("sp: {e}");
            return ExitCode::from(EXIT_INTERNAL);
        },
    };

    let Some(target) = resolve_exec_target(&cli) else {
        return ExitCode::from(EXIT_INTERNAL);
    };

    let req = ExecRequest {
        host: target.host,
        command,
        args,
        cwd: cli.cwd,
        timeout_ms: target.timeout_ms,
        session: Some(target.session),
    };

    // A terminal stdin is not forwarded (no TUI support): typing would compete
    // with the console for input and keep a blocking read parked. Piped stdin
    // is forwarded as usual.
    let stdin: Box<dyn tokio::io::AsyncRead + Send + Unpin> = if std::io::stdin().is_terminal() {
        Box::new(tokio::io::empty())
    } else {
        Box::new(tokio::io::stdin())
    };
    exec_with_console(req, stdio_io(stdin, Box::new(tokio::io::stdout()))).await
}

/// `sp push`: stream a local file (or stdin) into a remote path.
async fn run_push(cli: &Cli, local: &std::path::Path, remote: &str) -> ExitCode {
    let Some(target) = resolve_exec_target(cli) else {
        return ExitCode::from(EXIT_INTERNAL);
    };
    let stdin: Box<dyn tokio::io::AsyncRead + Send + Unpin> = if local.as_os_str() == "-" {
        if std::io::stdin().is_terminal() {
            eprintln!("sp: `-` reads stdin, but stdin is a terminal; pipe data in or name a file");
            return ExitCode::from(EXIT_INTERNAL);
        }
        Box::new(tokio::io::stdin())
    } else {
        match tokio::fs::File::open(local).await {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("sp: open {}: {e}", local.display());
                return ExitCode::from(EXIT_INTERNAL);
            },
        }
    };
    let req = client::upload_request(
        target.host,
        target.session,
        remote,
        cli.cwd.clone(),
        target.timeout_ms,
    );
    exec_with_console(req, stdio_io(stdin, Box::new(tokio::io::stdout()))).await
}

/// `sp pull`: stream a remote file to a local path (or stdout).
async fn run_pull(cli: &Cli, remote: &str, local: &std::path::Path) -> ExitCode {
    let Some(target) = resolve_exec_target(cli) else {
        return ExitCode::from(EXIT_INTERNAL);
    };
    let stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin> = if local.as_os_str() == "-" {
        Box::new(tokio::io::stdout())
    } else {
        match tokio::fs::File::create(local).await {
            Ok(f) => Box::new(f),
            Err(e) => {
                eprintln!("sp: create {}: {e}", local.display());
                return ExitCode::from(EXIT_INTERNAL);
            },
        }
    };
    let req = client::download_request(
        target.host,
        target.session,
        remote,
        cli.cwd.clone(),
        target.timeout_ms,
    );
    let io = stdio_io(Box::new(tokio::io::empty()), stdout);
    exec_with_console(req, io).await
}

/// `sp doctor`: report local setup, daemon state and the remote environment.
///
/// The remote probe runs through the normal execution path, so a success
/// proves the whole chain (config -> daemon -> ssh -> serve -> bash).
async fn run_doctor(cli: &Cli) -> ExitCode {
    println!(
        "sp {} ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "config: {}",
        config::app_dir().join("config.toml").display()
    );

    let source = if cli.host.is_some() {
        "--host"
    } else if std::env::var_os(config::ENV_HOST).is_some_and(|v| !v.is_empty()) {
        config::ENV_HOST
    } else {
        "config.toml"
    };
    let cfg = match config::load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sp: {e}");
            return ExitCode::from(EXIT_INTERNAL);
        },
    };
    let Some((host, session)) = resolve_target(cli, &cfg) else {
        return ExitCode::from(EXIT_INTERNAL);
    };
    println!("host: {host} (from {source})");

    match client::ping_info().await {
        Ok(pong) => {
            println!("daemon: running (pid {})", pong.pid);
            print_daemon_version(pong.version.as_deref());
        },
        Err(_) => println!("daemon: not running (starts on first use)"),
    }

    let req = ExecRequest {
        host,
        command: r#"echo "os: $(uname -srm)"; echo "bash: $(bash --version | head -1)"; echo "home: $HOME"; echo "cwd: $PWD""#.into(),
        args: Vec::new(),
        cwd: cli.cwd.clone(),
        timeout_ms: Some(DOCTOR_TIMEOUT_MS),
        session: Some(session),
    };
    let io = stdio_io(Box::new(tokio::io::empty()), Box::new(tokio::io::stdout()));
    exec_with_console(req, io).await
}

/// Run one request with console signal forwarding and map the report to an
/// exit code, the shared tail of every exec-like subcommand.
async fn exec_with_console(req: ExecRequest, io: RunIo<'_>) -> ExitCode {
    let (sig_tx, sig_rx) = mpsc::channel::<Signal>(4);
    if let Err(e) = console::install(sig_tx) {
        eprintln!("sp: install signal handlers: {e}");
        return ExitCode::from(EXIT_INTERNAL);
    }

    match client::run(req, io, sig_rx).await {
        Ok(report) => {
            if let Some(e) = &report.error {
                eprintln!("sp: {e}");
            }
            if report.timed_out {
                eprintln!("sp: command timed out");
                return ExitCode::from(EXIT_TIMEOUT);
            }
            // Out-of-range codes never come from a shell; treat them as internal errors.
            ExitCode::from(u8::try_from(report.code).unwrap_or(EXIT_INTERNAL))
        },
        Err(e) => {
            eprintln!("sp: {e}");
            ExitCode::from(EXIT_INTERNAL)
        },
    }
}

/// Build the command text: file mode, positional args, or the piped stdin
/// script read before the runtime starts.
fn build_command(
    cli: &Cli,
    words: &[String],
    stdin_script: Option<String>,
) -> shell_proxy::Result<Option<(String, Vec<String>)>> {
    if let Some(file) = &cli.file {
        let text = client::read_script_file(file)?;
        // Trailing args after `--` become the script's positional parameters.
        return Ok(Some((text, words.to_vec())));
    }
    if !words.is_empty() {
        // A lone argument that is not a bare word carries shell syntax the
        // local shell made the user quote (`sp "a | b"`): run it verbatim as a
        // command line, like ssh. Several arguments are words whose boundaries
        // must survive (`sp grep "a b" f`): re-quote each before joining.
        if let [only] = words
            && !is_bare_word(only)
        {
            return Ok(Some((only.clone(), Vec::new())));
        }
        return Ok(Some((join_command(words), Vec::new())));
    }
    if let Some(script) = stdin_script {
        return Ok(Some((script, Vec::new())));
    }
    Ok(None)
}

/// A single arg is a whole command line and must reach the remote bash
/// verbatim (`sp "a | b"` would break if quoted). Multiple args arrive
/// shell-dequoted from the local shell; re-quote each one so the remote bash
/// parses the joined line back into the same words (`sp echo "a b"` stays one
/// remote argument).
fn join_command(args: &[String]) -> String {
    match args {
        [single] => single.clone(),
        many => many
            .iter()
            .map(|s| client::shell_quote(s))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::join_command;

    #[test]
    fn single_arg_is_verbatim() {
        // Quoting a lone arg would turn the whole line into one command name.
        assert_eq!(
            join_command(&["echo $X | grep 3".into()]),
            "echo $X | grep 3"
        );
        assert_eq!(join_command(&["ls".into()]), "ls");
    }

    #[test]
    fn joins_multiple_quoted_args() {
        assert_eq!(join_command(&["ls".into(), "-alF".into()]), "ls -alF");
        assert_eq!(join_command(&["echo".into(), "a b".into()]), "echo 'a b'");
    }

    #[test]
    fn quotes_embedded_quotes() {
        assert_eq!(
            join_command(&["echo".into(), "it's".into()]),
            "echo 'it'\\''s'"
        );
    }

    #[test]
    fn parse_rejects_oversized_timeout_with_the_user_value() {
        let err = super::parse_timeout_secs("99999999999999999").unwrap_err();
        assert!(err.contains("timeout of 99999999999999999s"), "{err}");
        assert!(err.contains("exceeds the maximum"), "{err}");
        assert!(super::parse_timeout_secs("0").is_ok());
        assert!(super::parse_timeout_secs("86400").is_ok());
        let over = (shell_proxy::MAX_TIMEOUT_MS / 1000 + 1).to_string();
        let err = super::parse_timeout_secs(&over).unwrap_err();
        assert!(err.contains(&format!("timeout of {over}s")), "{err}");
    }

    #[test]
    fn double_dash_escapes_subcommand_names() {
        // A remote command named like a subcommand must be runnable.
        let cli = super::Cli::try_parse_from(["sp", "--", "status"]).expect("parse");
        assert!(
            cli.sub.is_none(),
            "escaped name must not bind the subcommand"
        );
        assert_eq!(cli.cmd, vec![std::ffi::OsString::from("status")]);
    }
}

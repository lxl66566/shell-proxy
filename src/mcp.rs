//! MCP server exposing the remote shell as `exec`, `read_file`/`write_file`
//! and their base64 twins for binary content.

use std::sync::Arc;

use anyhow::Result;
use base64::{
    Engine as _,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use serde::Deserialize;
use tokio::sync::mpsc;

use crate::{
    check_timeout_ms,
    client::{self, DroppedBytes, RunReport},
    config,
    proto::{ExecRequest, Signal},
    session::SessionId,
};

/// Default per-call timeout for MCP-driven executions.
const DEFAULT_TIMEOUT_MS: u64 = 600_000;

/// Each captured stream is capped at this size in a tool result; the MCP
/// client is not the place to relay gigabytes.
const MAX_TOOL_OUTPUT: usize = 64 * 1024;

/// Largest raw payload whose base64 encoding still fits [`MAX_TOOL_OUTPUT`]
/// (48 KiB encodes to exactly 64 KiB).
const MAX_BINARY_RAW: usize = MAX_TOOL_OUTPUT / 4 * 3;

/// Standard base64 alphabet; decoding also accepts unpadded input, which
/// callers frequently emit.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecParams {
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    /// 0 disables the timeout; values above 24 h are rejected as invalid.
    #[serde(default)]
    timeout_ms: Option<u64>,
    /// Target host alias (resolved through the system ssh config); defaults to
    /// the configured host.
    #[serde(default)]
    host: Option<String>,
    /// Session name: independent cwd/state per session on the same host.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadFileParams {
    /// Remote path; relative paths resolve against the session's persisted cwd.
    path: String,
    /// Target host alias (resolved through the system ssh config); defaults to
    /// the configured host.
    #[serde(default)]
    host: Option<String>,
    /// Session name: independent cwd/state per session on the same host.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WriteFileParams {
    /// Remote path; relative paths resolve against the session's persisted cwd.
    path: String,
    /// UTF-8 file content, written verbatim (truncates).
    content: String,
    /// Target host alias (resolved through the system ssh config); defaults to
    /// the configured host.
    #[serde(default)]
    host: Option<String>,
    /// Session name: independent cwd/state per session on the same host.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadFileBinaryParams {
    /// Remote path; relative paths resolve against the session's persisted cwd.
    path: String,
    /// Target host alias (resolved through the system ssh config); defaults to
    /// the configured host.
    #[serde(default)]
    host: Option<String>,
    /// Session name: independent cwd/state per session on the same host.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WriteFileBinaryParams {
    /// Remote path; relative paths resolve against the session's persisted cwd.
    path: String,
    /// Base64-encoded file content, decoded before writing (truncates).
    content_b64: String,
    /// Target host alias (resolved through the system ssh config); defaults to
    /// the configured host.
    #[serde(default)]
    host: Option<String>,
    /// Session name: independent cwd/state per session on the same host.
    #[serde(default)]
    session: Option<String>,
}

#[derive(Clone)]
struct SpMcp {
    /// Loaded once at startup: `config.toml` is reused for every tool call.
    config: Arc<config::Config>,
}

#[tool_router]
impl SpMcp {
    #[tool(
        description = "Execute a bash command on the remote Linux host. cwd and shell state \
                       (exported vars, shell vars, functions, aliases, umask) persist across \
                       calls within one session; pass `session` to keep parallel agents \
                       independent."
    )]
    async fn exec(
        &self,
        params: Parameters<ExecParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let (host, session) = resolve_target(
            &self.config,
            params.0.host.as_deref(),
            params.0.session.as_deref(),
        )?;
        // Model-controlled input: an oversized value is a caller error, the
        // command must not run.
        let timeout_ms = params.0.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        check_timeout_ms(timeout_ms).map_err(|e| McpError::invalid_params(e, None))?;
        let req = ExecRequest {
            host,
            command: params.0.command,
            args: Vec::new(),
            cwd: params.0.cwd,
            timeout_ms: Some(timeout_ms),
            session: Some(session.as_str().to_owned()),
        };
        // Host cancellation: forward a termination signal to the remote command.
        let (signals_tx, signals_rx) = mpsc::channel::<Signal>(4);
        let cancel_token = ctx.ct.clone();
        let cancel_task = tokio::spawn(async move {
            cancel_token.cancelled().await;
            let _ = signals_tx.send(Signal::Term).await;
        });
        let result = call(req, Vec::new(), signals_rx).await;
        cancel_task.abort();
        let (report, stdout, stderr, dropped) = result?;
        let text = format_report(&report, &stdout, &stderr, &dropped);
        // MCP hosts key retry and correction off isError: a non-zero exit
        // (including 254 internal and 124 timeout) or a reported error is a
        // failed call, not a success carrying error text.
        if report.code != 0 || report.error.is_some() {
            Ok(CallToolResult::error(vec![ContentBlock::text(text)]))
        } else {
            Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
        }
    }

    #[tool(description = "Read a remote file (UTF-8 text).")]
    async fn read_file(
        &self,
        params: Parameters<ReadFileParams>,
    ) -> Result<CallToolResult, McpError> {
        let (host, session) = resolve_target(
            &self.config,
            params.0.host.as_deref(),
            params.0.session.as_deref(),
        )?;
        let req = client::download_request(
            host,
            session.as_str().to_owned(),
            &params.0.path,
            None,
            Some(DEFAULT_TIMEOUT_MS),
        );
        read_remote(req, OutputEncoding::Text).await
    }

    #[tool(description = "Read a remote file as base64 (binary-safe).")]
    async fn read_file_binary(
        &self,
        params: Parameters<ReadFileBinaryParams>,
    ) -> Result<CallToolResult, McpError> {
        let (host, session) = resolve_target(
            &self.config,
            params.0.host.as_deref(),
            params.0.session.as_deref(),
        )?;
        let req = client::download_request(
            host,
            session.as_str().to_owned(),
            &params.0.path,
            None,
            Some(DEFAULT_TIMEOUT_MS),
        );
        read_remote(req, OutputEncoding::Base64).await
    }

    #[tool(description = "Write UTF-8 text to a remote file (truncates).")]
    async fn write_file(
        &self,
        params: Parameters<WriteFileParams>,
    ) -> Result<CallToolResult, McpError> {
        let (host, session) = resolve_target(
            &self.config,
            params.0.host.as_deref(),
            params.0.session.as_deref(),
        )?;
        let req = client::upload_request(
            host,
            session.as_str().to_owned(),
            &params.0.path,
            None,
            Some(DEFAULT_TIMEOUT_MS),
        );
        write_remote(req, params.0.content.into_bytes(), &params.0.path).await
    }

    #[tool(description = "Write base64-decoded bytes to a remote file (truncates).")]
    async fn write_file_binary(
        &self,
        params: Parameters<WriteFileBinaryParams>,
    ) -> Result<CallToolResult, McpError> {
        let (host, session) = resolve_target(
            &self.config,
            params.0.host.as_deref(),
            params.0.session.as_deref(),
        )?;
        let content = BASE64
            .decode(params.0.content_b64.as_bytes())
            .map_err(|e| McpError::invalid_params(format!("content_b64: {e}"), None))?;
        let req = client::upload_request(
            host,
            session.as_str().to_owned(),
            &params.0.path,
            None,
            Some(DEFAULT_TIMEOUT_MS),
        );
        write_remote(req, content, &params.0.path).await
    }
}

/// Tool arg > `SP_HOST` env > the loaded config's `host`. An empty arg or a
/// missing default host is a caller error.
fn resolve_host(config: &config::Config, cli: Option<&str>) -> Result<String, McpError> {
    if cli.is_some_and(str::is_empty) {
        return Err(McpError::invalid_params("host must not be empty", None));
    }
    config
        .resolve_host(cli)
        .map_err(|e| McpError::invalid_params(e.brief(), None))
}

/// Tool arg > `SP_SESSION` env > default; an invalid name from either source
/// is a caller error.
fn resolve_session(config: &config::Config, cli: Option<&str>) -> Result<SessionId, McpError> {
    config
        .resolve_session(cli)
        .map_err(|e| McpError::invalid_params(e.brief(), None))
}

/// Resolve the target host and session shared by every tool.
fn resolve_target(
    config: &config::Config,
    host: Option<&str>,
    session: Option<&str>,
) -> Result<(String, SessionId), McpError> {
    Ok((
        resolve_host(config, host)?,
        resolve_session(config, session)?,
    ))
}

/// A signal receiver that stays closed: the file tools have no console to
/// interrupt from.
fn no_signals() -> mpsc::Receiver<Signal> {
    let (tx, rx) = mpsc::channel(1);
    drop(tx);
    rx
}

/// Run one request with capped captured streams and the given signal lane.
async fn call(
    req: ExecRequest,
    stdin: Vec<u8>,
    signals: mpsc::Receiver<Signal>,
) -> Result<(RunReport, Vec<u8>, Vec<u8>, DroppedBytes), McpError> {
    client::run_captured_capped(req, stdin, signals)
        .await
        .map_err(|e| McpError::internal_error(e.brief(), None))
}

/// How the captured file bytes appear in a read tool result.
enum OutputEncoding {
    Text,
    Base64,
}

/// Shared body of the read tools: failures render as an error result,
/// success returns the captured stdout (clipped text or base64-encoded
/// binary) with truncation/drop notices in separate trailing content blocks.
async fn read_remote(
    req: ExecRequest,
    encoding: OutputEncoding,
) -> Result<CallToolResult, McpError> {
    let (report, stdout, stderr, dropped) = call(req, Vec::new(), no_signals()).await?;
    if let Some(err) = file_result(&report, &stdout, &stderr, &dropped) {
        return Ok(CallToolResult::error(vec![ContentBlock::text(err)]));
    }
    match encoding {
        OutputEncoding::Text => Ok(CallToolResult::success(text_read_blocks(&stdout, &dropped))),
        OutputEncoding::Base64 => match binary_read_body(&stdout, &dropped) {
            Ok(body) => {
                let mut blocks = vec![ContentBlock::text(body)];
                push_dropped_blocks(&mut blocks, &dropped);
                Ok(CallToolResult::success(blocks))
            },
            Err(msg) => {
                let mut blocks = vec![ContentBlock::text(msg)];
                push_dropped_blocks(&mut blocks, &dropped);
                Ok(CallToolResult::error(blocks))
            },
        },
    }
}

/// Shared body of the write tools: upload `content`, failures render as an
/// error result, success returns a one-line confirmation.
async fn write_remote(
    req: ExecRequest,
    content: Vec<u8>,
    path: &str,
) -> Result<CallToolResult, McpError> {
    let len = content.len();
    let (report, _, stderr, dropped) = call(req, content, no_signals()).await?;
    if let Some(err) = file_result(&report, b"", &stderr, &dropped) {
        return Ok(CallToolResult::error(vec![ContentBlock::text(err)]));
    }
    let mut text = format!("wrote {path} ({len} bytes)");
    push_dropped(&mut text, &dropped);
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

/// Failure rendering shared by the file tools: `None` means success.
fn file_result(
    report: &RunReport,
    stdout: &[u8],
    stderr: &[u8],
    dropped: &DroppedBytes,
) -> Option<String> {
    if let Some(e) = &report.error {
        return Some(format!("error: {e}"));
    }
    (report.code != 0).then(|| {
        let mut s = format!(
            "exit_code: {}\n--- stdout ---\n{}--- stderr ---\n{}",
            report.code,
            clip(stdout),
            clip(stderr)
        );
        push_dropped(&mut s, dropped);
        s
    })
}

// The `tool_handler` macro generates an async `call` without awaits.
#[allow(clippy::unused_async_trait_impl)]
#[tool_handler]
impl ServerHandler for SpMcp {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        let mut imp = rmcp::model::Implementation::default();
        imp.name = env!("CARGO_PKG_NAME").into();
        imp.version = env!("CARGO_PKG_VERSION").into();
        info.server_info = imp;
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.instructions = Some("Run shell commands on the remote Linux host.".into());
        info
    }
}

/// The binary cap must encode to exactly the tool output cap.
const _: () = assert!(MAX_BINARY_RAW * 4 / 3 == MAX_TOOL_OUTPUT);

/// Longest UTF-8 prefix of `bytes` fitting [`MAX_TOOL_OUTPUT`], with the
/// number of source bytes kept. Cutting inside a UTF-8 sequence only costs one
/// replacement character at the boundary.
fn clip_prefix(bytes: &[u8]) -> (String, usize) {
    let keep = bytes.len().min(MAX_TOOL_OUTPUT);
    (String::from_utf8_lossy(&bytes[..keep]).into_owned(), keep)
}

/// Notice appended to a truncated section, naming the true byte total.
fn truncated_notice(total: u64) -> String {
    format!("...[truncated, {total} bytes total]")
}

/// Render one stream inline (exec reports and error results), truncating with
/// a notice beyond the cap.
fn clip(bytes: &[u8]) -> String {
    let (mut s, keep) = clip_prefix(bytes);
    if keep == bytes.len() {
        return s;
    }
    if !s.ends_with('\n') {
        s.push('\n');
    }
    s.push_str(&truncated_notice(bytes.len() as u64));
    s.push('\n');
    s
}

/// Content blocks of a text read: body, optional truncation notice, then any
/// capture-drop notices at the very end.
fn text_read_blocks(stdout: &[u8], dropped: &DroppedBytes) -> Vec<ContentBlock> {
    let (body, keep) = clip_prefix(stdout);
    let mut blocks = vec![ContentBlock::text(body)];
    if keep < stdout.len() {
        blocks.push(ContentBlock::text(truncated_notice(
            stdout.len() as u64 + dropped.stdout,
        )));
    }
    push_dropped_blocks(&mut blocks, dropped);
    blocks
}

/// Body of a binary read: base64 when it fits the encodable cap, an error
/// naming the actual size otherwise. Truncated binary data is never reported
/// as success.
fn binary_read_body(stdout: &[u8], dropped: &DroppedBytes) -> std::result::Result<String, String> {
    let total = stdout.len() as u64 + dropped.stdout;
    if total > MAX_BINARY_RAW as u64 {
        return Err(format!(
            "file too large: {total} bytes; binary reads are capped at {MAX_BINARY_RAW} bytes \
             ({MAX_TOOL_OUTPUT} bytes of base64)"
        ));
    }
    Ok(BASE64.encode(stdout))
}

/// Capture-drop notices, one line per affected stream.
fn dropped_lines(dropped: &DroppedBytes) -> Vec<String> {
    let mut lines = Vec::new();
    if dropped.stdout > 0 {
        lines.push(format!("[dropped {} bytes of stdout]", dropped.stdout));
    }
    if dropped.stderr > 0 {
        lines.push(format!("[dropped {} bytes of stderr]", dropped.stderr));
    }
    lines
}

/// Append capture-drop notices at the very end of a tool text, after every
/// clipped section, so [`clip`] can never cut them off: the caller must
/// always learn that output was dropped.
fn push_dropped(out: &mut String, dropped: &DroppedBytes) {
    for line in dropped_lines(dropped) {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line);
        out.push('\n');
    }
}

/// Append capture-drop notices as trailing content blocks.
fn push_dropped_blocks(blocks: &mut Vec<ContentBlock>, dropped: &DroppedBytes) {
    for line in dropped_lines(dropped) {
        blocks.push(ContentBlock::text(line));
    }
}

fn format_report(
    report: &RunReport,
    stdout: &[u8],
    stderr: &[u8],
    dropped: &DroppedBytes,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "exit_code: {}", report.code);
    if let Some(e) = &report.error {
        let _ = writeln!(out, "error: {e}");
    }
    if report.timed_out {
        let _ = writeln!(out, "timed_out: true");
    }
    let _ = writeln!(out, "--- stdout ---");
    out.push_str(&clip(stdout));
    if !stdout.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let _ = writeln!(out, "--- stderr ---");
    out.push_str(&clip(stderr));
    if !stderr.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    // The reported cwd saves the caller a follow-up `pwd` to track the session.
    if let Some(cwd) = &report.cwd {
        let _ = writeln!(out, "cwd: {cwd}");
    }
    push_dropped(&mut out, dropped);
    out
}

/// Serve MCP over stdio until the client disconnects.
pub async fn run() -> Result<()> {
    let config = config::load_config().map_err(|e| anyhow::anyhow!("{}", e.brief()))?;
    let server = SpMcp {
        config: Arc::new(config),
    }
    .serve(rmcp::transport::stdio())
    .await
    .map_err(|e| anyhow::anyhow!("serve stdio: {e}"))?;
    server
        .waiting()
        .await
        .map_err(|e| anyhow::anyhow!("mcp server ended: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use rmcp::model::ContentBlock;

    use super::{
        BASE64, DroppedBytes, MAX_BINARY_RAW, MAX_TOOL_OUTPUT, binary_read_body, clip, clip_prefix,
        format_report, push_dropped, text_read_blocks,
    };

    fn block_texts(blocks: &[ContentBlock]) -> Vec<String> {
        blocks
            .iter()
            .map(|b| match b {
                ContentBlock::Text(t) => t.text.clone(),
                other => panic!("expected a text block, got {other:?}"),
            })
            .collect()
    }

    #[test]
    fn clip_truncates_with_notice_and_counts_the_user_bytes() {
        assert_eq!(clip(b"short"), "short");
        let long = vec![b'x'; MAX_TOOL_OUTPUT + 5];
        let clipped = clip(&long);
        assert!(clipped.starts_with(&"x".repeat(MAX_TOOL_OUTPUT)));
        assert!(clipped.ends_with(&format!(
            "\n...[truncated, {} bytes total]\n",
            MAX_TOOL_OUTPUT + 5
        )));
        // A cut inside a multibyte character never panics.
        let mut s = vec![b'a'; MAX_TOOL_OUTPUT];
        s.extend_from_slice("你好".as_bytes());
        let (prefix, keep) = clip_prefix(&s);
        assert_eq!(keep, MAX_TOOL_OUTPUT);
        assert!(prefix.ends_with('a'));
    }

    #[test]
    fn text_read_blocks_keep_notices_out_of_the_body_and_dropped_last() {
        let mut data = vec![b'y'; MAX_TOOL_OUTPUT];
        data.extend_from_slice(b"tail");
        let dropped = DroppedBytes {
            stdout: 100,
            stderr: 7,
        };
        let blocks = text_read_blocks(&data, &dropped);
        let texts = block_texts(&blocks);
        assert_eq!(texts.len(), 4, "body, truncation notice, two drop notices");
        assert_eq!(texts[0].len(), MAX_TOOL_OUTPUT);
        assert!(!texts[0].contains("truncated"));
        assert_eq!(
            texts[1],
            format!("...[truncated, {} bytes total]", data.len() + 100)
        );
        assert_eq!(texts[2], "[dropped 100 bytes of stdout]");
        assert_eq!(texts[3], "[dropped 7 bytes of stderr]");

        // Under the cap there is no notice block at all.
        let plain = block_texts(&text_read_blocks(b"ok", &DroppedBytes::default()));
        assert_eq!(plain, vec!["ok"]);
    }

    #[test]
    fn binary_read_accepts_exactly_the_cap_and_rejects_larger() {
        let raw: Vec<u8> = (0..MAX_BINARY_RAW)
            .map(|i| u8::try_from(i % 256).expect("fits in u8"))
            .collect();
        let body = binary_read_body(&raw, &DroppedBytes::default()).expect("fits the cap");
        assert_eq!(body.len(), MAX_TOOL_OUTPUT);
        assert_eq!(BASE64.decode(&body).unwrap(), raw);

        let too_big = vec![1u8; MAX_BINARY_RAW + 1];
        let err = binary_read_body(&too_big, &DroppedBytes::default()).unwrap_err();
        assert!(err.contains("file too large"), "{err}");
        assert!(
            err.contains(&format!("{} bytes", MAX_BINARY_RAW + 1)),
            "{err}"
        );

        // Dropped capture bytes count towards the real size.
        let dropped = DroppedBytes {
            stdout: 4096,
            stderr: 0,
        };
        let err = binary_read_body(&vec![0u8; MAX_BINARY_RAW], &dropped).unwrap_err();
        assert!(err.contains("file too large"), "{err}");
    }

    #[test]
    fn dropped_notices_stay_at_the_very_end() {
        let mut out = String::from("wrote /tmp/x (1 bytes)");
        push_dropped(&mut out, &DroppedBytes {
            stdout: 5,
            stderr: 2,
        });
        assert_eq!(
            out,
            "wrote /tmp/x (1 bytes)\n[dropped 5 bytes of stdout]\n[dropped 2 bytes of stderr]\n"
        );
        let mut untouched = String::from("no drops");
        push_dropped(&mut untouched, &DroppedBytes::default());
        assert_eq!(untouched, "no drops");

        let report = super::RunReport {
            code: 0,
            cwd: Some("/tmp".into()),
            timed_out: false,
            error: None,
        };
        let text = format_report(&report, b"out", b"err", &DroppedBytes {
            stdout: 1,
            stderr: 0,
        });
        assert!(
            text.ends_with("cwd: /tmp\n[dropped 1 bytes of stdout]\n"),
            "{text}"
        );
    }
}

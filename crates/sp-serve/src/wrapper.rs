//! Static bash wrapper pieces.
//!
//! Everything dynamic (command text, cwd, shell state, args) reaches bash
//! through inherited fds, environment variables or argv - never through string
//! interpolation into shell syntax, so there is no escaping layer to get wrong.
//! The scripts are static files referenced by the fixed child fd numbers
//! documented in [`crate::child`]. They are embedded from `OUT_DIR`, where
//! `build.rs` copies them with `\r` dropped, so a CRLF checkout cannot leak
//! `\r` into the script bash parses.
//!
//! The report/dump pipe fds are inherited by everything the command spawns, so
//! a surviving background job (`nohup foo &`) holds their write ends open and
//! EOF never arrives; both reports therefore end with a NUL terminator, which
//! serve treats as the completion signal instead of EOF.

/// rcfile body read by `bash -i` at startup (`rcfile.sh`).
///
/// The child starts with stderr redirected to /dev/null so the job-control
/// warnings interactive bash prints on a non-tty (`cannot set terminal process
/// group`, `no job control in this shell`) are swallowed; the first rcfile
/// line restores stderr to the real pipe (fd 3) and closes the temporary fd,
/// then the system and user bashrc are sourced like a normal interactive shell
/// would. The last line closes the inherited rcfile fd: bash sources the
/// rcfile through its own descriptor opened from /dev/fd, so this cannot
/// truncate the rcfile itself, and the fd disappears before the command runs.
pub const RC_BODY: &str = include_str!(concat!(env!("OUT_DIR"), "/rcfile.sh"));

/// The `-c` body of the interactive bash running the user command
/// (`wrapper.sh`).
///
/// - Builtins are called through `builtin`, and the helper functions (`__sp_exec`, `__sp_epilogue`,
///   `__sp_filter_vars`, `__sp_prefix_builtin`) are defined before the persisted state is restored,
///   so user functions or aliases (`printf`, `cd`, `set`, `unset`, `exec`, `exit`) cannot hijack
///   the wrapper itself.
/// - `builtin exec` scopes its redirections to the builtin command instead of applying them to the
///   shell, so the redirection and fd-close operations run through `__sp_exec` on an unprefixed
///   `exec`. That helper temporarily removes a user function named `exec` (restoring it before
///   returning) and backslash-quotes `exec` so a restored alias cannot affect it; it disables alias
///   expansion while eval'ing the saved definition so a restored `alias exec=...` cannot corrupt
///   that eval. The closes persist, so the command children inherit neither the restore memfd nor
///   the command memfd; the stderr redirect persists, silencing interactive bash's exit message.
/// - `$1..` are the user's positional args (argv after the `-c` string);
/// - `SP_CWD` (env) selects the starting directory and is dropped from the environment right after
///   the cd, so the command cannot see it;
/// - the persisted shell state is read verbatim from the restore memfd (fd 9) with a bash builtin
///   read and `eval`ed after the cd: it must override bashrc settings, and a restored OLDPWD only
///   survives if no cd follows it. Empty content is a no-op eval. Restore errors (readonly vars
///   like BASH_VERSINFO refuse reassignment) are suppressed - the dump is best-effort state, not a
///   contract; the fd is closed as soon as its content is consumed;
/// - the command text is read verbatim from the command memfd (fd 8) with the `read` builtin (no
///   external `cat`, so a changed PATH or a shadowed `cat` cannot break it; `-d ''` keeps trailing
///   newlines) and `eval`ed in this shell, so `sp cd ...` mutates the working directory we report;
///   the fd is closed between the read and the eval, so no child of the command can read the
///   command text through /dev/fd;
/// - signal traps record `128+signum` and exit immediately, aborting shell loops and compound
///   commands; an `EXIT` trap runs the epilogue on every exit path - normal completion, `exit`,
///   signal exit, and `set -e` early exit - so the cwd report and state dump are never skipped. The
///   epilogue calls `$?`-preserving helpers and pins the exit status to `128+signum` when this bash
///   itself caught the signal;
/// - the epilogue forces `set +e`, reports `$PWD` on the cwd pipe (fd 10), silences stderr, and
///   writes the state dump to fd 11 (both out of band, stdout stays byte-clean; both
///   NUL-terminated). The dump excludes wrapper internals, `SP_CWD`, `PWD` (owned by the cd
///   mechanism; restoring a stale string would desync `$PWD`), connection-scoped `SSH_*` variables
///   (a reconnect would overwrite them with stale values), volatile bash internals (`BASHPID`,
///   `EPOCH*`, `RANDOM`, `SECONDS`, `LINENO`, `PIPESTATUS`, the call-stack arrays) so an unchanged
///   shell produces an identical dump, and the wrapper helper functions; `OLDPWD` stays so `cd -`
///   works across commands;
/// - the dump is all builtins reading in-memory tables (`declare`, `alias`, `shopt`, `set`,
///   `umask`); option lines are prefixed with `builtin` so a persisted alias or function named like
///   a builtin cannot hijack the restore. Interactive-only shell options (`history`, `histexpand`,
///   `monitor`) are filtered out: restoring them before the function definitions would re-enable
///   history expansion, mangling `!` in function bodies and aborting the restore eval. `declare -p`
///   output is one safely quoted line per variable, so it round-trips through eval as data, not
///   syntax. The dump runs in a subshell, so the unsets keeping wrapper internals out cannot clear
///   the exit status the final `exit` still has to read;
/// - errexit is captured at trap entry (`set +e` is needed so a failing command cannot abort the
///   cwd report and state dump) and restored as the last dump line when it was on. The flag travels
///   as a subshell positional, which `declare -p` never dumps, so the helper variable stays out of
///   the persisted state and the restored option engages only at the end of the restore eval;
/// - the only unrecoverable case is a SIGKILL aimed at this bash itself (or a user command that
///   `exec`s another program), which skips the EXIT trap and could never report anything anyway.
pub const WRAPPER_BODY: &str = include_str!(concat!(env!("OUT_DIR"), "/wrapper.sh"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_scripts_are_lf_only() {
        // CRLF reaches bash as part of the words and breaks the wrapper, so
        // the embedded bodies must carry no `\r` on any platform.
        for (name, body) in [("rcfile.sh", RC_BODY), ("wrapper.sh", WRAPPER_BODY)] {
            assert!(!body.contains('\r'), "{name} contains CR");
        }
    }

    #[test]
    fn rcfile_restores_stderr_then_closes_the_temporary_fds() {
        assert!(RC_BODY.starts_with("exec 2>&3 3>&-\n"));
        assert!(RC_BODY.contains(". /etc/bash.bashrc"));
        assert!(RC_BODY.contains(". ~/.bashrc"));
        assert!(RC_BODY.ends_with("exec 7>&-\n"));
    }

    #[test]
    fn wrapper_uses_bash_builtins_only() {
        // No external `cat` (PATH, alias or function could break it) and no
        // fork for reading the state or the command.
        assert!(!WRAPPER_BODY.contains("cat"));
        let w = WRAPPER_BODY;
        assert!(w.contains("builtin eval \"$(</dev/fd/9)\" 2>/dev/null"));
        assert!(w.contains("IFS= builtin read -r -d '' __sp_cmd < /dev/fd/8 || builtin :"));
        assert!(w.contains("builtin eval \"$__sp_cmd\""));
    }

    #[test]
    fn no_unprefixed_builtin_call_exists() {
        // Every command word in the wrapper must go through `builtin`, so a
        // user function or alias defined in bashrc or restored state cannot
        // shadow printf/cd/set/unset/exec/exit/eval/trap/read/declare/alias/
        // shopt/umask/test.
        const BUILTINS: [&str; 14] = [
            "printf ", "cd ", "set ", "unset ", "exec ", "exit ", "eval ", "trap ", "read ",
            "declare ", "alias ", "shopt ", "umask ", "test ",
        ];
        for line in WRAPPER_BODY.lines() {
            let trimmed = line.trim_start();
            for word in BUILTINS {
                assert!(
                    !trimmed.starts_with(word),
                    "unprefixed builtin call {word:?} in line: {line}"
                );
            }
        }
    }

    #[test]
    fn traps_record_the_signal_and_exit_immediately() {
        let w = WRAPPER_BODY;
        // The flag starts empty (so nothing restored from a dump can fake a
        // signal) and the traps arm before the state restore can run user code.
        assert!(w.contains("__sp_sig=\nbuiltin trap '\"__sp_epilogue\"' EXIT\n"));
        // A trap that only records the flag would let shell loops continue;
        // every signal trap must exit with 128+signum.
        for (sig, code) in [("INT", 130), ("TERM", 143), ("HUP", 129)] {
            let line = format!("builtin trap '__sp_sig={code}; builtin exit {code}' {sig}\n");
            assert!(w.contains(&line), "missing immediate-exit trap for {sig}");
        }
        let trap_int = w.find("builtin trap '__sp_sig=130").expect("int trap");
        let restore = w.find("builtin eval \"$(</dev/fd/9)\"").expect("restore");
        let cmd = w.find("/dev/fd/8").expect("command read");
        assert!(trap_int < restore && restore < cmd);
    }

    #[test]
    fn epilogue_is_defined_before_state_restore_and_wired_to_exit_trap() {
        let w = WRAPPER_BODY;
        let def = w.find("__sp_epilogue() {").expect("epilogue definition");
        let restore = w.find("builtin eval \"$(</dev/fd/9)\"").expect("restore");
        assert!(def < restore, "definition must precede the restore eval");
        // The EXIT trap calls the function quoted (no alias expansion) and the
        // normal path also calls it directly so a user `trap ... EXIT`
        // installed by the command cannot swallow the report.
        assert!(w.contains("builtin trap '\"__sp_epilogue\"' EXIT"));
        assert!(w.ends_with("\"__sp_epilogue\"\n"));
        let eval = w.find("builtin eval \"$__sp_cmd\"").expect("command eval");
        let rc = w.find("\n__sp_rc=$?\n").expect("exit code captured");
        let direct = w.rfind("\"__sp_epilogue\"").expect("direct call");
        assert!(eval < rc && rc < direct);
    }

    #[test]
    fn epilogue_reports_cwd_and_dumps_state_after_any_exit() {
        let w = WRAPPER_BODY;
        let rc = w.find("__sp_rc=${__sp_rc:-$?}").expect("exit code");
        let guard = w
            .find("if builtin test -n \"${__sp_done:-}\"; then")
            .expect("reentry guard");
        let capture = w.find("*e*) __sp_e=1").expect("errexit capture");
        let off = w.find("builtin set +e").expect("errexit off");
        let sig = w
            .find("__sp_rc=${__sp_sig:-$__sp_rc}")
            .expect("signal status override");
        let report = w
            .find("builtin printf '%s\\0' \"$PWD\" >&10")
            .expect("pwd report");
        let dump_start = w.find(") >&11").expect("dump redirect");
        let exit = w
            .rfind("builtin exit \"$__sp_rc\"")
            .expect("exit last in epilogue");
        assert!(rc < guard && guard < capture);
        assert!(capture < off && off < sig);
        assert!(sig < report && report < dump_start && dump_start < exit);
    }

    #[test]
    fn state_restores_after_cd_and_before_command() {
        let w = WRAPPER_BODY;
        let cd = w.find("builtin cd -- \"$SP_CWD\"").expect("cd present");
        let restore = w.find("/dev/fd/9").expect("restore present");
        let cmd = w.find("/dev/fd/8").expect("command present");
        assert!(cd < restore && restore < cmd);
    }

    #[test]
    fn sp_cwd_is_unset_after_use() {
        let w = WRAPPER_BODY;
        let unset = w.find("fi\nbuiltin unset SP_CWD\n").expect("SP_CWD unset");
        let trap = w
            .find("builtin trap '\"__sp_epilogue\"' EXIT")
            .expect("traps");
        assert!(unset < trap);
    }

    #[test]
    fn memfds_close_after_consumption() {
        // rcfile fd closes at the very end of the rcfile body, after the
        // stderr restore and bashrc sourcing.
        assert!(RC_BODY.ends_with("exec 7>&-\n"));

        let w = WRAPPER_BODY;
        let restore = w
            .find("builtin eval \"$(</dev/fd/9)\"")
            .expect("restore eval");
        let restore_close = w
            .find("\n\"__sp_exec\" close9\n")
            .expect("restore fd closed");
        let cmd_read = w
            .find("IFS= builtin read -r -d '' __sp_cmd < /dev/fd/8")
            .expect("command read");
        let cmd_close = w.find("\n\"__sp_exec\" close8\n").expect("cmd fd closed");
        let cmd_eval = w.find("builtin eval \"$__sp_cmd\"").expect("command eval");
        assert!(restore < restore_close && restore_close < cmd_read);
        assert!(cmd_read < cmd_close && cmd_close < cmd_eval);
    }

    #[test]
    fn reports_end_with_nul_terminator() {
        // A surviving background job holds the report pipes open, so serve
        // must rely on the terminator, not EOF, to know a report is complete.
        let w = WRAPPER_BODY;
        assert!(w.contains("builtin printf '%s\\0' \"$PWD\" >&10"));
        let dump_tail = w.find("builtin printf '\\0'").expect("dump terminator");
        let dump_redirect = w.find(") >&11").expect("dump redirect");
        let declare_f = w.find("builtin declare -f").expect("declare -f dump");
        assert!(declare_f < dump_tail && dump_tail < dump_redirect);
    }

    #[test]
    fn state_dump_excludes_wrapper_internals_pwd_and_ssh_env() {
        let w = WRAPPER_BODY;
        // The dump runs in a subshell: the unsets hide wrapper internals from
        // `declare -p` without clearing the exit status the final exit reads.
        let unset = w
            .find("builtin unset __sp_done __sp_cmd __sp_rc __sp_sig __sp_e SP_CWD\n")
            .expect("internal unsets");
        let pwd_unset = w.find("builtin unset PWD\n").expect("PWD unset");
        let declare_p = w.find("builtin declare -p |").expect("declare -p dump");
        assert!(unset < pwd_unset && pwd_unset < declare_p);
        // Connection-scoped SSH_* variables are dropped by name expansion.
        let ssh = w.find("for __sp_v in ${!SSH_@}").expect("SSH filter");
        assert!(ssh < declare_p);
        assert!(w.contains("builtin unset \"$__sp_v\""));
        // The epilogue helpers must not leak into `declare -f`.
        let unset_f = w
            .find("builtin unset -f __sp_exec __sp_epilogue __sp_filter_vars __sp_prefix_builtin\n")
            .expect("helper functions unset before declare -f");
        let declare_f = w.find("builtin declare -f\n").expect("declare -f dump");
        assert!(declare_p < unset_f && unset_f < declare_f);
        // OLDPWD is kept: cd - across commands depends on it.
        assert!(!w.contains("OLDPWD"));
    }

    #[test]
    fn dump_filters_volatile_bash_internals() {
        // Volatile internals would make every dump differ, defeating the
        // unchanged-state write skip and persisting meaningless process data.
        let w = WRAPPER_BODY;
        for pat in [
            "'declare -i BASHPID'*",
            "'declare -- EPOCHREALTIME'*",
            "'declare -- EPOCHSECONDS'*",
            "'declare -- SECONDS'*",
            "'declare -i RANDOM'*",
            "'declare -i SRANDOM'*",
            "'declare -- LINENO'*",
            "'declare -a PIPESTATUS='*",
            "'declare -a FUNCNAME'*",
            "'declare -a BASH_SOURCE='*",
            "'declare -- BASH_EXECUTION_STRING='*",
        ] {
            assert!(w.contains(pat), "missing volatile filter {pat}");
        }
        // Option lines are prefixed with `builtin` so persisted aliases or
        // functions named like builtins cannot hijack the restore eval.
        assert!(w.contains(
            "{ builtin shopt -p; builtin set +o; builtin umask -p; } | __sp_prefix_builtin"
        ));
        assert!(w.contains("builtin printf 'builtin %s\\n' \"$__sp_line\""));
    }

    #[test]
    fn exec_redirections_persist_and_survive_user_exec() {
        let w = WRAPPER_BODY;
        // `builtin exec` scopes redirections to the builtin command, so the
        // redirections must run on an unprefixed exec.
        assert!(
            !w.lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .any(|l| l.contains("builtin exec")),
            "scoped exec redirection remains"
        );
        for op in [
            "\\exec 2>/dev/null || __sp_erc=$?",
            "\\exec 9>&- || __sp_erc=$?",
            "\\exec 8>&- || __sp_erc=$?",
        ] {
            assert!(w.contains(op), "missing persistent exec redirection {op}");
        }
        // The helper is defined before the state restore, clears a restored
        // user function named exec, and puts the saved definition back with
        // alias expansion disabled so a restored alias cannot corrupt it.
        let helper = w.find("__sp_exec() {").expect("exec helper definition");
        let restore = w
            .find("builtin eval \"$(</dev/fd/9)\"")
            .expect("restore eval");
        assert!(helper < restore);
        let save = w
            .find("builtin declare -f exec")
            .expect("exec function saved");
        let unset = w
            .find("builtin unset -f exec\n")
            .expect("exec function unset");
        let off = w
            .find("builtin shopt -u expand_aliases")
            .expect("aliases disabled");
        let on = w
            .find("builtin shopt -s expand_aliases")
            .expect("aliases restored");
        assert!(helper < save && save < unset && unset < off && off < on);
        // Call sites are quoted so a restored alias cannot intercept them.
        let silence = w.find("\"__sp_exec\" silence").expect("stderr silenced");
        assert!(w.contains("\"__sp_exec\" close9\n"));
        assert!(w.contains("\"__sp_exec\" close8\n"));
        let report = w
            .find("builtin printf '%s\\0' \"$PWD\" >&10")
            .expect("pwd report");
        let dump = w.find(") >&11").expect("dump redirect");
        assert!(report < silence && silence < dump);
    }

    #[test]
    fn state_dump_filters_interactive_only_options() {
        let w = WRAPPER_BODY;
        for opt in ["histexpand", "history", "monitor"] {
            for sign in ["-o", "+o"] {
                let pat = format!("'set {sign} {opt}'");
                assert!(w.contains(&pat), "missing interactive option filter {pat}");
            }
        }
        let filter = w
            .find("'set -o histexpand'|'set +o histexpand'")
            .expect("interactive option filter");
        let fallback = w
            .find("*) builtin printf 'builtin %s\\n' \"$__sp_line\" ;;")
            .expect("option prefix fallback");
        assert!(filter < fallback);
        // User-facing options must keep their restore lines intact.
        for opt in ["errexit", "pipefail", "noglob", "nounset"] {
            assert!(
                !w.contains(&format!("'{opt}'")),
                "{opt} must not be filtered"
            );
        }
    }

    #[test]
    fn errexit_is_captured_and_restored_as_the_last_dump_line() {
        let w = WRAPPER_BODY;
        let capture = w.find("*e*) __sp_e=1").expect("errexit capture");
        let off = w.find("builtin set +e").expect("errexit disarmed");
        assert!(capture < off);
        let positional = w
            .find("builtin set -- \"$__sp_e\"")
            .expect("flag travels as positional");
        assert!(off < positional);
        // The conditional line is emitted after the `set +o` lines so it wins
        // over their `set +o errexit`, and before the NUL terminator.
        let set_o = w.find("builtin set +o").expect("set +o");
        let conditional = w
            .find("builtin printf 'builtin set -o errexit\\n'")
            .expect("conditional errexit line");
        let nul = w.find("builtin printf '\\0'").expect("nul terminator");
        assert!(set_o < conditional && conditional < nul);
    }
}

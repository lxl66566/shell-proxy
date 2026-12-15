__sp_exec() {
  # `builtin exec` scopes its redirections to the builtin command instead of
  # applying them to the shell, so the redirection must run on an unprefixed
  # `exec`. The temporary function unset bypasses a user function named
  # `exec` restored from persisted state; the saved definition is restored
  # before returning. Function definition output is eval'd with alias
  # expansion off so a restored `alias exec=...` cannot corrupt it.
  builtin local __sp_fn __sp_erc __sp_ea
  __sp_fn=$(builtin declare -f exec) || builtin :
  builtin unset -f exec
  __sp_erc=0
  case $1 in
    silence) \exec 2>/dev/null || __sp_erc=$? ;;
    close9) \exec 9>&- || __sp_erc=$? ;;
    close8) \exec 8>&- || __sp_erc=$? ;;
    *) __sp_erc=2 ;;
  esac
  if builtin test -n "$__sp_fn"; then
    __sp_ea=
    if builtin shopt -q expand_aliases; then
      __sp_ea=1
      builtin shopt -u expand_aliases
    fi
    builtin eval "$__sp_fn" || builtin :
    if builtin test -n "$__sp_ea"; then
      builtin shopt -s expand_aliases
    fi
  fi
  return "$__sp_erc"
}
__sp_filter_vars() {
  while IFS= builtin read -r __sp_line; do
    case $__sp_line in
      'declare -a BASH_ARGC='*|'declare -a BASH_ARGV='*|'declare -a BASH_LINENO='*|'declare -a BASH_SOURCE='*|'declare -a FUNCNAME'*) ;;
      'declare -i BASHPID'*|'declare -- BASH_ARGV0'*|'declare -- BASH_COMMAND'*|'declare -- BASH_EXECUTION_STRING='*|'declare -- BASH_MONOSECONDS'*|'declare -- BASH_SUBSHELL'*|'declare -- EPOCHREALTIME'*|'declare -- EPOCHSECONDS'*|'declare -- LINENO'*|'declare -i RANDOM'*|'declare -i SRANDOM'*|'declare -- SECONDS'*|'declare -i SECONDS'*|'declare -a PIPESTATUS='*) ;;
      *) builtin printf '%s\n' "$__sp_line" ;;
    esac
  done
}
__sp_prefix_builtin() {
  while IFS= builtin read -r __sp_line; do
    case $__sp_line in
      # Restoring interactive-only options before the function definitions
      # would re-enable history expansion, mangling `!` in function bodies and
      # aborting the restore eval.
      'set -o histexpand'|'set +o histexpand'|'set -o history'|'set +o history'|'set -o monitor'|'set +o monitor') ;;
      *) builtin printf 'builtin %s\n' "$__sp_line" ;;
    esac
  done
}
__sp_epilogue() {
  __sp_rc=${__sp_rc:-$?}
  if builtin test -n "${__sp_done:-}"; then
    builtin exit "$__sp_rc"
  fi
  __sp_done=1
  case $- in
    *e*) __sp_e=1 ;;
    *) __sp_e=0 ;;
  esac
  builtin set +e
  __sp_rc=${__sp_sig:-$__sp_rc}
  builtin printf '%s\0' "$PWD" >&10
  "__sp_exec" silence
  (
    builtin set -- "$__sp_e"
    builtin unset __sp_done __sp_cmd __sp_rc __sp_sig __sp_e SP_CWD
    for __sp_v in ${!SSH_@}; do
      builtin unset "$__sp_v"
    done
    builtin unset __sp_v
    builtin unset PWD
    builtin declare -p | __sp_filter_vars
    { builtin shopt -p; builtin set +o; builtin umask -p; } | __sp_prefix_builtin
    builtin unset -f __sp_exec __sp_epilogue __sp_filter_vars __sp_prefix_builtin
    builtin declare -f
    builtin alias
    if builtin test "$1" = 1; then
      builtin printf 'builtin set -o errexit\n'
    fi
    builtin printf '\0'
  ) >&11
  builtin exit "$__sp_rc"
}
if builtin test -n "${SP_CWD:-}"; then
  builtin cd -- "$SP_CWD" || { builtin printf 'sp: cannot cd to %s, using HOME\n' "$SP_CWD" >&2; builtin cd; }
fi
builtin unset SP_CWD
builtin unset __sp_rc __sp_e __sp_done __sp_cmd
__sp_sig=
builtin trap '"__sp_epilogue"' EXIT
builtin trap '__sp_sig=130; builtin exit 130' INT
builtin trap '__sp_sig=143; builtin exit 143' TERM
builtin trap '__sp_sig=129; builtin exit 129' HUP
builtin eval "$(</dev/fd/9)" 2>/dev/null
"__sp_exec" close9
IFS= builtin read -r -d '' __sp_cmd < /dev/fd/8 || builtin :
"__sp_exec" close8
builtin eval "$__sp_cmd"
__sp_rc=$?
builtin unset __sp_cmd
"__sp_epilogue"

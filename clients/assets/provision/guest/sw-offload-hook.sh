#!/usr/bin/env bash
# Opt-in < 20 ms pre-command advisory hook for heavy local builds/tests.
# Fast path: pure bash regex exits 0 in < 2 ms for non-heavy commands with zero daemon calls.
# Heavy path: queries forged /v1/views/compute-brief over its Unix socket and emits at most
# one advisory line to stderr when host.band != "quiet" or a bound sandbox / matching
# .somewhere/workloads.yaml exists. Never logs raw command arguments (Law 8).
set -euo pipefail

raw_cmd=""
if [[ $# -gt 0 ]]; then
  raw_cmd="$*"
elif [[ -n "${SOMEWHERE_HOOK_COMMAND:-}" ]]; then
  raw_cmd="$SOMEWHERE_HOOK_COMMAND"
elif [[ ! -t 0 ]]; then
  IFS= read -r -n 8192 -d '' payload || true
  if [[ -n "$payload" ]]; then
    if [[ "$payload" == *'"tool_name"'* ]]; then
      re_tool='"tool_name"[[:space:]]*:[[:space:]]*"([^"]+)"'
      if [[ "$payload" =~ $re_tool ]] && [[ "${BASH_REMATCH[1]}" != "Bash" ]] && [[ "${BASH_REMATCH[1]}" != "bash" ]]; then
        exit 0
      fi
    fi
    re_cmd='"command"[[:space:]]*:[[:space:]]*"(([^"\\]|\\.)*)"'
    if [[ "$payload" =~ $re_cmd ]]; then
      raw_cmd="${BASH_REMATCH[1]}"
      raw_cmd="${raw_cmd//\\n/$'\n'}"
      raw_cmd="${raw_cmd//\\t/$'\t'}"
      raw_cmd="${raw_cmd//\\\"/\"}"
      raw_cmd="${raw_cmd//\\\\/\\}"
    else
      raw_cmd="$payload"
    fi
  fi
fi

[[ -n "$raw_cmd" ]] || exit 0

# Strip leading whitespace, env assignments (KEY=VAL), and bare `env` wrapper in-memory.
trimmed="$raw_cmd"
re_lead_ws='^[[:space:]]+(.*)$'
re_env_assign='^[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+(.*)$'
re_env_cmd='^env([[:space:]]+-[A-Za-z0-9]+)*[[:space:]]+(.*)$'
for _ in 1 2 3 4 5; do
  if [[ "$trimmed" =~ $re_lead_ws ]]; then
    trimmed="${BASH_REMATCH[1]}"
  elif [[ "$trimmed" =~ $re_env_assign ]]; then
    trimmed="${BASH_REMATCH[1]}"
  elif [[ "$trimmed" =~ $re_env_cmd ]]; then
    trimmed="${BASH_REMATCH[2]}"
  else
    break
  fi
done

# Fast < 2 ms command-head match. Non-matching commands exit 0 immediately.
cmd_label=""
re_gradle='^(\./|.*/)?gradlew([[:space:]]|$)'
re_cargo='^cargo[[:space:]]+(build|test|nextest|clippy)([[:space:]]|$)'
re_maven='^(\./|.*/)?(mvn|mvnw)([[:space:]]|$)'
re_playwright='^(((npx|bunx|pnpx)[[:space:]]+|(pnpm|npm|yarn|bun)[[:space:]]+(exec[[:space:]]+|dlx[[:space:]]+)?))?playwright([[:space:]]|$)'
re_docker='^docker[[:space:]]+build([[:space:]]|$)'
re_make_cli='^make([[:space:]]+-C[[:space:]]+cli)?[[:space:]]+(targeted|smoke)([[:space:]]|$)'

if [[ "$trimmed" =~ $re_gradle ]]; then
  cmd_label="gradle"
elif [[ "$trimmed" =~ $re_cargo ]]; then
  cmd_label="cargo"
elif [[ "$trimmed" =~ $re_maven ]]; then
  cmd_label="maven"
elif [[ "$trimmed" =~ $re_playwright ]]; then
  cmd_label="playwright"
elif [[ "$trimmed" =~ $re_docker ]]; then
  cmd_label="docker"
elif [[ "$trimmed" =~ $re_make_cli ]]; then
  cmd_label="make-cli"
else
  exit 0
fi

# Walk upward to the nearest Git root/worktree in pure bash to check bound state or manifest.
has_bound=0
has_manifest=0
dir="$PWD"
re_gitdir='^gitdir:[[:space:]]*(.+)$'
while true; do
  if [[ -f "${dir}/.somewhere/workloads.yaml" ]]; then
    manifest_content=""
    IFS= read -r -n 8192 -d '' manifest_content < "${dir}/.somewhere/workloads.yaml" || true
    case "$cmd_label" in
      gradle)
        [[ "$manifest_content" == *gradlew* || "$manifest_content" == *gradle* || "$manifest_content" == *android* ]] && has_manifest=1
        ;;
      cargo)
        [[ "$manifest_content" == *cargo* || "$manifest_content" == *rust* ]] && has_manifest=1
        ;;
      maven)
        [[ "$manifest_content" == *mvn* || "$manifest_content" == *maven* ]] && has_manifest=1
        ;;
      playwright)
        [[ "$manifest_content" == *playwright* || "$manifest_content" == *e2e* ]] && has_manifest=1
        ;;
      docker)
        [[ "$manifest_content" == *docker* ]] && has_manifest=1
        ;;
      make-cli)
        [[ "$manifest_content" == *smoke* || "$manifest_content" == *targeted* || "$manifest_content" == *"make -C cli"* ]] && has_manifest=1
        ;;
    esac
  fi

  if [[ -d "${dir}/.git" ]]; then
    [[ -f "${dir}/.git/sw-remote-dev.env" ]] && has_bound=1
    break
  elif [[ -f "${dir}/.git" ]]; then
    git_ptr=""
    IFS= read -r git_ptr < "${dir}/.git" || true
    if [[ "$git_ptr" =~ $re_gitdir ]]; then
      gdir="${BASH_REMATCH[1]}"
      [[ "$gdir" == /* ]] || gdir="${dir}/${gdir}"
      [[ -f "${gdir}/sw-remote-dev.env" ]] && has_bound=1
    fi
    break
  fi

  parent="${dir%/*}"
  [[ -n "$parent" ]] || parent="/"
  [[ "$parent" != "$dir" ]] || break
  dir="$parent"
done

sock="${SOMEWHERE_SOCKET:-${HOME:-}/.local/state/somewhere/sw-api.sock}"
[[ -S "$sock" ]] || exit 0
command -v curl >/dev/null 2>&1 || exit 0

brief_json="$(curl --unix-socket "$sock" -sS --max-time 0.018 -H "X-Sw-API: 1" "http://forged/v1/views/compute-brief" 2>/dev/null || true)"
[[ -n "$brief_json" ]] || exit 0

re_band='"band"[[:space:]]*:[[:space:]]*"(quiet|moderate|saturated)"'
if [[ ! "$brief_json" =~ $re_band ]]; then
  exit 0
fi
band="${BASH_REMATCH[1]}"

if [[ "$band" == "quiet" && "$has_bound" -eq 0 && "$has_manifest" -eq 0 ]]; then
  exit 0
fi

load_str="n/a"
re_load='"cpu_load_ratio"[[:space:]]*:[[:space:]]*([0-9]+(\.[0-9]+)?)'
if [[ "$brief_json" =~ $re_load ]]; then
  load_str="${BASH_REMATCH[1]}"
fi

pool_note="included_pool"
re_pool='"pool"[[:space:]]*:[[:space:]]*"([^"]+)"[^}{]*"billing_model"[[:space:]]*:[[:space:]]*"included_pool"[^}{]*'
re_rem='"allowance_remaining_usd"[[:space:]]*:[[:space:]]*([0-9]+(\.[0-9]+)?)'
if [[ "$brief_json" =~ $re_pool ]]; then
  pool_name="${BASH_REMATCH[1]}"
  pool_snippet="${BASH_REMATCH[0]}"
  if [[ "$pool_snippet" =~ $re_rem ]]; then
    pool_note="pool=${pool_name} (\$${BASH_REMATCH[1]} left)"
  else
    pool_note="pool=${pool_name}"
  fi
fi

context_note=""
if [[ "$has_bound" -eq 1 ]]; then
  context_note=" · bound sandbox available"
elif [[ "$has_manifest" -eq 1 ]]; then
  context_note=" · .somewhere/workloads.yaml matched"
fi

printf '[sw offload] host=%s (load=%s) · %s%s · consider: sw offload run --mode auto\n' \
  "$band" "$load_str" "$pool_note" "$context_note" >&2
exit 0

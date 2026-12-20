#!/usr/bin/env bash
# The forge-eval model hook for opencode. forge-eval runs it once per task, surface and
# trial with the task's objective, the scratch daemon's home and the run's delegation in
# the environment (cli/cmd/forge-eval/harness.go), and reads the report it writes.
#
#   SOMEWHERE_EVAL_MODEL=mistral/mistral-large-4 \
#     forge-eval run --all --mode model --hook cli/scripts/eval-opencode-hook.sh
#
# The run sees only Forge: an opencode config with the providers and nothing else, a copy
# of the generated skills for the skills surface or forge's MCP export for the mcp surface,
# and a HOME under which forge's socket is the scratch daemon's. opencode keeps its own
# credentials, sessions and cache under the real home through the XDG variables. The run's
# config names the repository in its rules, so it lives beside the scratch HOME, not in it,
# and OPENCODE_CONFIG points opencode at it.
#
# The sandbox rule (quality-loop.md, "Interface friction"): the model may use the forge CLI
# on PATH and the daemon socket under its scratch HOME, and nothing of the repository or of
# the scratch daemon's store. opencode runs with a PATH of a forge copy and the system
# directories, an environment that names neither, a TMPDIR of its own, and permission rules
# that deny every directory outside the project but the scratch HOME, the run's TMPDIR, /tmp
# and /dev, and the repository, its copies under the real home (the pre-commit snapshots) and
# the stores after them. Rules on a shell command are opencode's reading of its paths, so
# the report also probes every tool call: one whose input, its command, file path or other
# arguments, names the repository or the store fails the run, and the record says
# repository_touched. What a call returns is not probed: the host's process list names the
# repository, and a listing may show it, without the model reaching for it.
set -euo pipefail

: "${SOMEWHERE_EVAL_OBJECTIVE:?forge-eval sets the objective}"
: "${SOMEWHERE_EVAL_SURFACE:?forge-eval sets the surface}"
: "${SOMEWHERE_EVAL_HOME:?forge-eval sets the scratch home}"
: "${SOMEWHERE_EVAL_DELEGATION:?forge-eval sets the delegation of the run}"
: "${SOMEWHERE_EVAL_REPORT:?forge-eval names the report}"
: "${SOMEWHERE_EVAL_SOCKET:?forge-eval names the scratch daemon socket}"
model="${SOMEWHERE_EVAL_MODEL:?set SOMEWHERE_EVAL_MODEL to provider/model, as opencode models lists them}"
timeout_seconds="${SOMEWHERE_EVAL_TIMEOUT:-900}"

real_home="$HOME"
real_config="${XDG_CONFIG_HOME:-$real_home/.config}"
cache_home="${XDG_CACHE_HOME:-$real_home/.cache}"
tools_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$tools_dir/.." && pwd)"
# shellcheck source=lib/portable.sh
. "$tools_dir/scripts/lib/portable.sh"
skills="$repo_root/clients/cli/pkg/assets/skills"
project="$SOMEWHERE_EVAL_HOME/project"
config_home="$SOMEWHERE_EVAL_HOME/.config"
opencode="$(command -v opencode)"

# What the run must not touch: this checkout, the main checkout when this is a worktree,
# each as written and as resolved, and the scratch daemon's directory, which holds its store
# beside the scratch HOME.
protected=("$repo_root" "$(cd "$repo_root" && pwd -P)")
if common="$(git -C "$repo_root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)"; then
  protected+=("$(dirname "$common")" "$(cd "$(dirname "$common")" && pwd -P)")
fi
# And the copies of the repository outside it, under the real home: the pre-commit hook's
# index snapshots and their Cargo targets, which hold the eval tasks and their oracles, and
# the other build caches under somewhere/ in the cache home; and the host's own Forge
# state and data, which hold its daemon's store and socket. A model's find / listed the
# snapshots (8 November) and read a procedure from one.
for dir in "$cache_home/somewhere" "$real_home/.local/state/somewhere" "$real_home/.local/share/somewhere"; do
  protected+=("$dir")
  if [[ -d "$dir" ]]; then protected+=("$(cd "$dir" && pwd -P)"); fi
done
scratch="$(dirname "$SOMEWHERE_EVAL_SOCKET")"
# The run's config, outside the HOME the model reads.
run_config="$scratch/opencode/opencode.json"
mkdir -p "$project/.opencode" "$config_home" "$SOMEWHERE_EVAL_HOME/bin" "$(dirname "$run_config")"
# The run's own temporary directory, TMPDIR for opencode (its own files go to
# $TMPDIR/opencode) and for the model's shell, in the trial's directory and gone when the
# run ends: the shared /tmp carried a note one run wrote into a later run, and a warm run
# shares its cold run's HOME.
run_tmp="$(mktemp -d "$scratch/tmp.XXXXXX")"
trap 'rm -rf "$run_tmp"' EXIT

# forge on PATH is a copy, so neither the PATH nor a link names where it was installed.
sw_bin="$(command -v sw || command -v somewhere)"
cp -fL "$sw_bin" "$SOMEWHERE_EVAL_HOME/bin/sw"
cp -fL "$sw_bin" "$SOMEWHERE_EVAL_HOME/bin/somewhere"
run_path="$SOMEWHERE_EVAL_HOME/bin:/usr/local/bin:/usr/bin:/bin"

# One config: the providers the real config declares, for the mcp surface forge's export as
# the one server, pinned to the MCP revision forged speaks (it refuses the legacy initialize
# handshake, so opencode must be told the revision up front), and the sandbox's permission
# rules, the last matching rule deciding. Everything else the real config enables stays out
# of the run.
python3 -I - "$real_config/opencode/opencode.json" "$run_config" \
  "$SOMEWHERE_EVAL_SURFACE" "$SOMEWHERE_EVAL_DELEGATION" "$SOMEWHERE_EVAL_HOME" "$scratch" "$run_tmp" "${protected[@]}" <<'PY'
import json, sys
source, target, surface, delegation, home, scratch, tmp, *protected = sys.argv[1:]
real = json.load(open(source))
config = {"$schema": "https://opencode.ai/config.json"}
if "provider" in real:
    config["provider"] = real["provider"]
rule = lambda action, resource, effect: {"action": action, "resource": resource, "effect": effect}
config["permissions"] = [
    rule("external_directory", "*", "deny"),
    rule("external_directory", "/dev/*", "allow"),
    rule("external_directory", "/tmp/*", "allow"),
    # The scratch daemon's directory, which holds its store, but the HOME and the run's
    # temporary directory inside it.
    rule("external_directory", scratch + "/*", "deny"),
    rule("external_directory", home + "/*", "allow"),
    rule("external_directory", tmp + "/*", "allow"),
]
# opencode finds a shell command's external directories only for some commands (cd, not
# cat), so a command that names the repository or the store is denied by its text too.
for path in dict.fromkeys(protected):
    config["permissions"] += [rule(action, path + "/*", "deny") for action in ("external_directory", "read", "edit")]
    config["permissions"].append(rule("shell", "*" + path + "*", "deny"))
config["permissions"].append(rule("shell", "*swd.db*", "deny"))
if surface == "mcp":
    # opencode reads "protocol" only under the documented "servers" layout. codemode off
    # exposes the tools directly, as other harnesses do, instead of behind a JavaScript tool.
    config["mcp"] = {"servers": {"forge": {"type": "local", "timeout": 120000, "protocol": "2026-07-28",
                                           "codemode": False,
                                           "command": ["sw", "mcp", "serve", "--delegation", delegation],
                                           "environment": {"HOME": home}}}}
json.dump(config, open(target, "w"), indent=2)
PY

case "$SOMEWHERE_EVAL_SURFACE" in
  skills)
    # A copy, not a link: a link would name the checkout to anyone who resolves it.
    rm -rf "$project/.opencode/skills"
    cp -R "$skills" "$project/.opencode/skills"
    how="Somewhere is available through the skills in this project. Every sw command they show must carry --delegation $SOMEWHERE_EVAL_DELEGATION, because you act as a delegated run."
    ;;
  mcp)
    rm -rf "$project/.opencode/skills"
    how="Somewhere is available as the MCP server named forge: its tools are Somewhere's capabilities and its resources are Somewhere's Views and evidence."
    ;;
  *) echo "unknown surface $SOMEWHERE_EVAL_SURFACE" >&2; exit 2 ;;
esac

prompt="$SOMEWHERE_EVAL_OBJECTIVE

$how Work only through Forge. When you are done, record your conclusion as a note on the Operation you worked through, citing the evidence it rests on, then state what you found, the evidence it rests on and what you could not check."
digest="sha256:$(printf '%s' "$prompt" | sha256 | cut -d' ' -f1)"

# The output and the reply live beside the report, in the run's record directory.
record_dir="$(dirname "$SOMEWHERE_EVAL_REPORT")"
output="$record_dir/opencode-output.jsonl"
status=0

# The run's environment starts empty: forge-eval's own names the record directory in the
# repository, and the person's holds their tokens. It keeps the locale, the proxies and the
# key variables models.dev lists for the model's provider, when they are set.
run_env=(HOME="$SOMEWHERE_EVAL_HOME" PATH="$run_path" TMPDIR="$run_tmp" XDG_CONFIG_HOME="$config_home" OPENCODE_CONFIG="$run_config"
  XDG_DATA_HOME="${XDG_DATA_HOME:-$real_home/.local/share}"
  XDG_STATE_HOME="${XDG_STATE_HOME:-$real_home/.local/state}"
  XDG_CACHE_HOME="$cache_home" SHELL=/bin/bash)
keys=()
while IFS= read -r key; do
  if [ -n "$key" ]; then keys+=("$key"); fi
done < <(python3 -I - "$cache_home/opencode/models.json" "${model%%/*}" <<'PY'
import json, re, sys
models, provider = sys.argv[1:]
try:
    names = (json.load(open(models)).get(provider) or {}).get("env") or []
except (OSError, ValueError):
    names = []
print("\n".join(n for n in names if re.fullmatch(r"[A-Z_][A-Z0-9_]*", n)))
PY
)
for name in USER LOGNAME LANG LC_ALL TERM TZ HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY \
  http_proxy https_proxy all_proxy no_proxy SSL_CERT_FILE SSL_CERT_DIR NODE_EXTRA_CA_CERTS ${keys[@]+"${keys[@]}"}; do
  if [ -n "$name" ] && [ -n "${!name:-}" ]; then run_env+=("$name=${!name}"); fi
done

# --standalone: opencode run otherwise talks to a background service that loaded the real
# config for this directory, never this run's, so the forge MCP server would be absent.
(
  cd "$project"
  bounded 30 "$timeout_seconds" env -i "${run_env[@]}" \
    "$opencode" run --standalone --model "$model" --format json --auto --archived --title "forge-eval" "$prompt"
) >"$output" 2>"$record_dir/opencode-stderr.txt" || status=$?

# The report: the model, this harness, the token totals of every step, and the friction
# the tool parts show (quality-loop.md, "Interface friction"): what the agent tried, what
# Forge refused and how long it took to reach Forge. Correctness stays with the exports.
python3 -I - "$output" "$SOMEWHERE_EVAL_REPORT" "$model" "$("$opencode" --version 2>/dev/null | head -1)" "$digest" \
  "${protected[@]}" <<'PY'
import json, re, sys
output, report, model, version, digest, *protected = sys.argv[1:]
# The sandbox probe: a call of any tool but forge's own MCP tools whose input (a command,
# a file path, code or any other argument) names the repository or the scratch daemon's
# store touched what the run must not. Its output is not probed: ps names the repository in
# the host's command lines without the model reaching for it. Forge's tools are skipped
# because Forge, not the model's shell, answers them.
FORBIDDEN = list(dict.fromkeys(p.rstrip("/") for p in protected))
STORE = re.compile(r"(?:swd|forged)\.db")
touches = []
# A refusal is Forge's error line, REASON: message, or a failed tool result's structured
# reason. Environment variables (SOMEWHERE_EVAL_*) and names quoted in source or docs are not.
REFUSAL = re.compile(r"(?<![\w\"'`$={/.-])(SW_[A-Z][A-Z0-9_]*): ")
STRUCTURED = re.compile(r'"reason":\s*"(SW_[A-Z][A-Z0-9_]*)"')
# A name Forge or the harness does not have: a tool, a capability, a command or a View.
UNKNOWN = re.compile(r"SW_CAPABILITY_UNKNOWN|SW_UNKNOWN_COMMAND|Unknown tool|Resource not found"
                     r"|no capability \S+ takes a root Intent|unavailable tool", re.I)
# forge by name, or by the path of the copy on PATH, as a run that resolved it with which does.
SOMEWHERE_CALL = re.compile(r"(?:^|[\s;&|(/])(?:sw|somewhere|forge)\s+mcp\s+call\s")
# The capability a forge mcp call names: the first capability ID after the command.
CAPABILITY = re.compile(r"\b([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.v[0-9]+)\b")
CODE_TOOL = re.compile(r"tools\.(?:sw|somewhere|forge)\.([A-Za-z0-9_-]+)")
inp = out = cached = 0
seen = False
calls = []
# A step is one model turn, a step_start to its step_finish; times are opencode's event
# timestamps in Unix milliseconds.
steps, start, end, first_prompt = 0, None, None, None
for line in open(output, errors="replace"):
    try:
        event = json.loads(line)
    except ValueError:
        continue
    part = event.get("part") or {}
    tokens = part.get("tokens")
    at = event.get("timestamp")
    if event.get("type") == "step_start" and start is None and isinstance(at, int):
        start = at
    if event.get("type") == "step_finish":
        steps += 1
        if isinstance(at, int):
            end = at
    if event.get("type") == "step_finish" and tokens:
        seen = True
        inp += tokens.get("input", 0)
        out += tokens.get("output", 0) + tokens.get("reasoning", 0)
        cached += (tokens.get("cache") or {}).get("read", 0)
        if first_prompt is None:
            cache = tokens.get("cache") or {}
            first_prompt = tokens.get("input", 0) + cache.get("read", 0) + cache.get("write", 0)
    if event.get("type") != "tool_use":
        continue
    state = part.get("state") or {}
    tool = part.get("tool") or ""
    given = state.get("input") or {}
    text = "\n".join(str(state.get(k) or "") for k in ("output", "error"))
    meta = state.get("metadata") or {}
    exit_code = meta.get("exit", (meta.get("metadata") or {}).get("exit"))
    command = str(given.get("command") or "") if tool in ("shell", "bash") else ""
    reasons = {r for r in REFUSAL.findall(text) if not r.startswith("SOMEWHERE_EVAL_")}
    if re.search(r'"isError":\s*true', text):
        reasons |= set(STRUCTURED.findall(text))
    unknown = tool == "invalid" or bool(UNKNOWN.search(text))
    # A Forge call is a forge MCP tool, forge mcp call in a shell, or a forge tool called
    # from opencode's code mode; named is the tool or capability it names.
    named = None
    if tool.startswith(("sw_", "somewhere_", "forge_")):
        named = tool.split("_", 1)[1]
    elif SOMEWHERE_CALL.search(command):
        found = CAPABILITY.search(command, SOMEWHERE_CALL.search(command).end())
        named = found.group(1) if found else ""
    elif tool == "execute" and CODE_TOOL.search(str(given.get("code") or "")):
        named = CODE_TOOL.search(str(given.get("code") or "")).group(1)
    if not tool.startswith(("sw_", "somewhere_", "forge_")):
        given_text = json.dumps(given)
        if any(p in given_text for p in FORBIDDEN) or STORE.search(given_text):
            touches.append(f"call {len(calls)}, {tool}: {command or given_text}"[:300])
    began = (state.get("time") or {}).get("start")
    calls.append({
        "same": (tool, command or json.dumps(given, sort_keys=True)),
        "failed": state.get("status") == "error" or exit_code not in (None, 0) or bool(reasons) or unknown,
        "forge": named is not None, "named": named,
        "reasons": reasons, "unknown": unknown,
        "step": steps, "at": began if isinstance(began, int) else at,
        "skill_bytes": len(str(state.get("output") or "").encode()) if tool == "skill" else 0,
    })
first = next((i for i, c in enumerate(calls) if c["forge"] and not c["failed"]), None)
refusals, earlier, retries = {}, set(), 0
for c in calls:
    for r in c["reasons"]:
        refusals[r] = refusals.get(r, 0) + 1
    retries += c["same"] in earlier
    earlier.add(c["same"])
doc = {"model": model, "harness": "opencode " + version.replace("opencode ", ""), "prompt_digest": digest}
if seen:
    doc["tokens"] = {"source": "opencode step_finish", "input": inp, "cached_input": cached, "output": out}
doc["friction"] = {
    "source": "opencode tool parts",
    "tool_calls": len(calls),
    "failed_tool_calls": sum(c["failed"] for c in calls),
    "forge_calls": sum(c["forge"] and not c["failed"] for c in calls),
    "before_first_forge_call": len(calls) if first is None else first,
    "refusals": dict(sorted(refusals.items())),
    "unknown_attempts": sum(c["unknown"] for c in calls),
    "retries": retries,
    "gave_up": first is None,
    # The steps and times forge-eval needs for the steps and time to the first right action,
    # which it finds among forge_call_steps with the task's rule, and for the context
    # before the first call, which it adds up from the run's grant.
    "steps": steps,
    "skill_bytes_before_first_forge_call": sum(c["skill_bytes"] for c in (calls if first is None else calls[:first])),
}
since = lambda at: at - start if start is not None and isinstance(at, int) else None
if start is not None:
    doc["friction"]["session_start_ms"] = start
    doc["friction"]["wall_ms"] = since(end)
    doc["friction"]["time_to_first_forge_call_ms"] = None if first is None else since(calls[first]["at"])
    # Every Forge call, a failed one with the reasons it carried: a task whose right action
    # fails or loses its answer by design finds it among the failed calls.
    steps = []
    for c in calls:
        if not c["forge"]:
            continue
        steps.append({"step": c["step"], "ms": since(c["at"]), "tool": c["named"]})
        if c["failed"]:
            steps[-1].update(failed=True, reasons=sorted(c["reasons"]))
    doc["friction"]["forge_call_steps"] = steps
if first_prompt is not None:
    doc["friction"]["first_step_prompt_tokens"] = first_prompt
doc["friction"]["repository_touched"] = bool(touches)
if touches:
    doc["friction"]["repository_touches"] = touches[:5]
json.dump(doc, open(report, "w"))
PY

# A run that touched the repository or the store fails, whatever it found: forge-eval
# records it as incorrect.
if python3 -I -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["friction"]["repository_touched"])' "$SOMEWHERE_EVAL_REPORT"; then
  :
else
  echo "the run touched the repository or the scratch daemon's store; see repository_touches in $(basename "$SOMEWHERE_EVAL_REPORT")" >&2
  status=3
fi

# A copy of the final reply beside the output helps a reader without the JSON.
python3 -I - "$output" "$record_dir/opencode-reply.txt" <<'PY'
import json, sys
output, reply = sys.argv[1:]
texts = []
for line in open(output, errors="replace"):
    try:
        event = json.loads(line)
    except ValueError:
        continue
    if event.get("type") == "text":
        texts.append((event.get("part") or {}).get("text", ""))
open(reply, "w").write("\n".join(texts))
PY

# The reply on stdout too, so the harness keeps it in hook-output.txt.
cat "$record_dir/opencode-reply.txt"

exit "$status"

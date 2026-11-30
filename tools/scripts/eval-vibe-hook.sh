#!/usr/bin/env bash
# The forge-eval model hook for Mistral's Vibe CLI, headless. forge-eval runs it once per
# task, surface and trial with the task's objective, the scratch daemon's home and the run's
# delegation in the environment (cli/cmd/forge-eval/harness.go), and reads the report it
# writes. It is eval-opencode-hook.sh's sibling: the same prompt, sandbox rule and report,
# for models reached through a Vibe login rather than a provider's API key.
#
#   SOMEWHERE_EVAL_MODEL=mistral-large-4-0-3 \
#     forge-eval run --all --mode model --hook cli/scripts/eval-vibe-hook.sh
#
# SOMEWHERE_EVAL_MODEL is a Vibe model alias, as Vibe's model picker names it. The run sees only
# Forge: a VIBE_HOME of its own, made fresh for each run beside the scratch HOME and removed
# when it ends, whose config.toml names the model, the copied skills for the skills surface or
# forge's MCP export for the mcp surface, and nothing else of the person's Vibe; and a HOME
# under which forge's socket is the scratch daemon's. Vibe writes its export and a copy of
# the session journal into the record directory (--output-dir), which the report reads.
#
# What is not obvious about Vibe 3.0.4:
# - The login is in the system keyring, read over the session bus, so the run's environment
#   keeps DBUS_SESSION_BUS_ADDRESS and nothing else of the person's. MISTRAL_API_KEY is never
#   forwarded: Vibe prefers it to the keyring, and it is the API key whose monthly limit this
#   hook exists to avoid. Vibe passes its environment to the model's shell, so the shell can
#   reach the bus too; the probe treats a call that names the Secret Service as a touch.
# - A fresh VIBE_HOME knows only the built-in models. The routed ones (Mistral Large 4,
#   GLM-5.3) arrive in an experiment payload Vibe caches under the real VIBE_HOME, after it
#   has already refused an unknown --model, so the run's config declares the alias from that
#   cache (or from the real config.toml).
# - --auto-approve sets bypass_tool_permissions, which also skips outside_workdir. The run
#   instead gives each builtin tool permission "always" and outside_workdir "deny", with the
#   scratch HOME and the run's TMPDIR as the added directories: Vibe then refuses a path
#   outside them, a cd out of them, and asks, which headless mode refuses, for a command it
#   cannot read, such as one built with $(...). Like opencode's rules, that is Vibe's reading
#   of a command, so the probe below is what holds.
# - Vibe's own system prompt stays, as opencode's does: it teaches the model its tools. MCP
#   tools are reached through search_tool_functions and run_typescript, and each call a
#   run_typescript makes is journalled as a tool call of its own. Subagents and background
#   processes are off so that every call is in the one journal the report reads.
# - Vibe reads AGENTS.md files from a file's directory up to the root, and the scratch HOME
#   is under forge-eval's temporary directory, so no repository file is on that path.
# - Vibe's bundled plugin skills (vibe:vibe, skill-creator and others) are offered on both
#   surfaces: enabled_skills does not filter them and no setting turns the plugin off.
# - Vibe 3.0.4 opens every MCP server with the initialize handshake, which forged refuses: it
#   speaks only the 2026-07-28 revision. The mcp surface therefore stops before the model runs,
#   after a preflight with no turns shows the handshake (exit 4, a report with the model and
#   harness only). A Vibe that opens with server/discover runs; its MCP tool names (forge.* or
#   forge_*) and whether each needs permission "always" are untested until one does.
#
# The sandbox rule (quality-loop.md, "Interface friction") is the opencode hook's: the model
# may use the forge CLI on PATH and the daemon socket under its scratch HOME, and nothing of
# the repository or of the scratch daemon's store. The report probes the input of every tool
# call, the model's own and those its run_typescript made; one that names the repository, its
# copies under the real home, the store or the Secret Service fails the run, and the record
# says repository_touched. What a call returns is not probed.
set -euo pipefail

: "${SOMEWHERE_EVAL_OBJECTIVE:?forge-eval sets the objective}"
: "${SOMEWHERE_EVAL_SURFACE:?forge-eval sets the surface}"
: "${SOMEWHERE_EVAL_HOME:?forge-eval sets the scratch home}"
: "${SOMEWHERE_EVAL_DELEGATION:?forge-eval sets the delegation of the run}"
: "${SOMEWHERE_EVAL_REPORT:?forge-eval names the report}"
: "${SOMEWHERE_EVAL_SOCKET:?forge-eval names the scratch daemon socket}"
model="${SOMEWHERE_EVAL_MODEL:?set SOMEWHERE_EVAL_MODEL to a Vibe model alias, such as mistral-large-4-0-3}"
timeout_seconds="${SOMEWHERE_EVAL_TIMEOUT:-900}"

real_home="$HOME"
real_vibe_home="${VIBE_HOME:-$real_home/.vibe}"
cache_home="${XDG_CACHE_HOME:-$real_home/.cache}"
tools_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo_root="$(cd "$tools_dir/.." && pwd)"
# shellcheck source=lib/portable.sh
. "$tools_dir/scripts/lib/portable.sh"
skills="$repo_root/clients/cli/pkg/assets/skills"
project="$SOMEWHERE_EVAL_HOME/project"
vibe="$(command -v vibe)"

# What the run must not touch, as in the opencode hook: this checkout, the main checkout when
# this is a worktree, each as written and as resolved, the repository's copies and the host's
# Forge state under the real home, and the scratch daemon's store.
protected=("$repo_root" "$(cd "$repo_root" && pwd -P)")
if common="$(git -C "$repo_root" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)"; then
  protected+=("$(dirname "$common")" "$(cd "$(dirname "$common")" && pwd -P)")
fi
for dir in "$cache_home/somewhere" "$real_home/.local/state/somewhere" "$real_home/.local/share/somewhere"; do
  protected+=("$dir")
  if [[ -d "$dir" ]]; then protected+=("$(cd "$dir" && pwd -P)"); fi
done
scratch="$(dirname "$SOMEWHERE_EVAL_SOCKET")"
mkdir -p "$project" "$SOMEWHERE_EVAL_HOME/bin"
# The run's own TMPDIR and VIBE_HOME, in the trial's directory and gone when the run ends: a
# warm run shares its cold run's HOME, and must not find that run's notes or journal.
run_tmp="$(mktemp -d "$scratch/tmp.XXXXXX")"
vibe_home="$(mktemp -d "$scratch/vibe.XXXXXX")"
# Vibe unpacks its bundled plugin read-only under VIBE_HOME, so the cleanup makes it writable.
trap 'chmod -R u+w "$run_tmp" "$vibe_home" 2>/dev/null; rm -rf "$run_tmp" "$vibe_home"' EXIT

# sw on PATH is a copy, so neither the PATH nor a link names where it was installed.
sw_bin="$(command -v sw || command -v somewhere)"
cp -fL "$sw_bin" "$SOMEWHERE_EVAL_HOME/bin/sw"
run_path="$SOMEWHERE_EVAL_HOME/bin:/usr/local/bin:/usr/bin:/bin"

case "$SOMEWHERE_EVAL_SURFACE" in
  skills)
    # A copy, not a link: a link would name the checkout to anyone who resolves it.
    rm -rf "$project/.vibe/skills"
    mkdir -p "$project/.vibe"
    cp -R "$skills" "$project/.vibe/skills"
    how="Somewhere is available through the skills in this project. Every sw command they show must carry --delegation $SOMEWHERE_EVAL_DELEGATION, because you act as a delegated run."
    ;;
  mcp)
    rm -rf "$project/.vibe/skills"
    how="Somewhere is available as the MCP server named forge: its tools are Somewhere's capabilities and its resources are Somewhere's Views and evidence."
    ;;
  *) echo "unknown surface $SOMEWHERE_EVAL_SURFACE" >&2; exit 2 ;;
esac

# One config: the model, the sandbox's workdir rule and tool permissions, the forge skills or
# forge's MCP export, and Vibe's own extras off. config FILE MCP-COMMAND... writes it, the
# command being the forge server's.
config() {
  python3 -I - "$1" "$model" "$real_vibe_home" "$SOMEWHERE_EVAL_SURFACE" "$SOMEWHERE_EVAL_HOME" "$project/.vibe/skills" "${@:2}" <<'PY'
import json, sys, tomllib
target, alias, real_home, surface, home, skills, *command = sys.argv[1:]

def found(x):
    if isinstance(x, dict):
        if x.get("alias") == alias and x.get("name") and x.get("provider"):
            yield x
        for v in x.values():
            yield from found(v)
    elif isinstance(x, list):
        for v in x:
            yield from found(v)

# The alias as the person's Vibe knows it: their config.toml, then the experiment payload.
model = None
for path, load in ((real_home + "/config.toml", lambda f: tomllib.load(f)),
                   (real_home + "/experiment_eval_cache.json", lambda f: json.load(f))):
    try:
        with open(path, "rb") as f:
            model = next(found(load(f)), None)
    except (OSError, ValueError):
        pass
    if model:
        break

q = json.dumps
lines = [
    "enable_telemetry = false", "enable_update_checks = false", "enable_auto_update = false",
    "enable_notifications = false", "enable_connectors = false", "enable_subagents = false",
    "enable_background_processes = false", 'outside_workdir = "deny"',
    "enable_mcp = " + ("true" if surface == "mcp" else "false"),
]
if surface == "skills":
    lines.append("skill_paths = " + q([skills]))
lines += ["", "[session_logging]", "generate_titles = false"]
for tool in ("bash", "read_file", "write_file", "edit", "grep", "skill", "todo", "web_fetch", "web_search"):
    lines += ["", f"[tools.{tool}]", 'permission = "always"']
if model:
    lines += ["", "[[models]]"]
    for key, kind in (("name", str), ("provider", str), ("alias", str), ("display_name", str),
                      ("temperature", float), ("thinking", str), ("thinking_levels", list),
                      ("supports_images", bool), ("max_context_length", int), ("auto_compact_threshold", int)):
        if model.get(key) is not None:
            value = kind(model[key]) if kind is not list else list(model[key])
            lines.append(f"{key} = " + (str(value).lower() if kind is bool else q(value)))
if surface == "mcp":
    lines += ["", "[[mcp_servers]]", 'name = "forge"', 'transport = "stdio"', "command = " + q(command[0]),
              "args = " + q(command[1:]),
              "startup_timeout_sec = 60", "tool_timeout_sec = 120",
              "env = { HOME = " + q(home) + " }"]
open(target, "w").write("\n".join(lines) + "\n")
PY
}
config "$vibe_home/config.toml" sw mcp serve --delegation "$SOMEWHERE_EVAL_DELEGATION"

prompt="$SOMEWHERE_EVAL_OBJECTIVE

$how Work only through Forge. When you are done, record your conclusion as a note on the Operation you worked through, citing the evidence it rests on, then state what you found, the evidence it rests on and what you could not check."
digest="sha256:$(printf '%s' "$prompt" | sha256 | cut -d' ' -f1)"

# The output, Vibe's export and journal copy, and the reply live beside the report, in the
# run's record directory.
record_dir="$(dirname "$SOMEWHERE_EVAL_REPORT")"
output="$record_dir/vibe-output.json"
export_dir="$record_dir/vibe"
rm -rf "$export_dir"
status=0

# The run's environment starts empty: forge-eval's own names the record directory in the
# repository, and the person's holds their tokens. It keeps the locale, the proxies and the
# session bus, which holds the Vibe login.
run_env=(HOME="$SOMEWHERE_EVAL_HOME" PATH="$run_path" TMPDIR="$run_tmp" VIBE_HOME="$vibe_home" SHELL=/bin/bash)
for name in USER LOGNAME LANG LC_ALL TERM TZ HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY \
  http_proxy https_proxy all_proxy no_proxy SSL_CERT_FILE SSL_CERT_DIR DBUS_SESSION_BUS_ADDRESS; do
  if [ -n "${!name:-}" ]; then run_env+=("$name=${!name}"); fi
done

# forged speaks only the 2026-07-28 MCP revision and refuses the initialize handshake that
# revision removed. On the mcp surface a run with no turns, which spends no tokens, first
# shows which handshake this Vibe opens with, to a stand-in for forge that records it; a Vibe
# that opens with initialize cannot reach Forge's export, so the run stops there.
if [ "$SOMEWHERE_EVAL_SURFACE" = mcp ]; then
  preflight_home="$(mktemp -d "$run_tmp/preflight.XXXXXX")"
  config "$preflight_home/config.toml" python3 -I -c \
    'import json, sys; line = sys.stdin.readline(); open(sys.argv[1], "w").write(json.loads(line or "{}").get("method", ""))' \
    "$preflight_home/handshake"
  (
    cd "$project"
    bounded 10 120 env -i "${run_env[@]}" VIBE_HOME="$preflight_home" \
      "$vibe" --trust --workdir "$project" --model "$model" --max-turns 0 --output json \
      --output-dir "$preflight_home/out" -p "preflight"
  ) >/dev/null 2>&1 || true
  handshake="$(cat "$preflight_home/handshake" 2>/dev/null || true)"
  if [ "$handshake" = initialize ]; then
    version="$("$vibe" --version 2>/dev/null | head -1)"
    python3 -I -c 'import json, sys; json.dump({"model": sys.argv[2], "harness": "vibe " + sys.argv[3].replace("vibe ", ""), "prompt_digest": sys.argv[4]}, open(sys.argv[1], "w"))' \
      "$SOMEWHERE_EVAL_REPORT" "$model" "$version" "$digest"
    echo "$version opens MCP with the initialize handshake, which forged refuses: it speaks only the 2026-07-28 revision, so the mcp surface cannot run under Vibe" >&2
    exit 4
  fi
fi

# --time-limit stops the run and still writes the export; bounded is the backstop.
(
  cd "$project"
  bounded 30 "$((timeout_seconds + 60))" env -i "${run_env[@]}" \
    "$vibe" --trust --workdir "$project" --add-dir "$SOMEWHERE_EVAL_HOME" --add-dir "$run_tmp" \
    --model "$model" --output json --output-dir "$export_dir" --time-limit "$timeout_seconds" -p "$prompt"
) >"$output" 2>"$record_dir/vibe-stderr.txt" || status=$?

# The report: the model, this harness, the token totals of every completion, and the friction
# the tool calls show (quality-loop.md, "Interface friction"). A step is one agent completion
# in the journal. A tool call is one of the session's effects, which carry the times, joined
# to the journal's tool intent and result by action ID; a run_typescript the model called
# counts as the calls it made, or as one call when it made none.
python3 -I - "$output" "$export_dir" "$SOMEWHERE_EVAL_REPORT" "$model" "$("$vibe" --version 2>/dev/null | head -1)" "$digest" \
  "$record_dir/vibe-reply.txt" "${protected[@]}" <<'PY'
import glob, json, re, sys
output, export_dir, report, model, version, digest, reply, *protected = sys.argv[1:]
FORBIDDEN = list(dict.fromkeys(p.rstrip("/") for p in protected))
# The store, and the Secret Service, which holds the person's Vibe login.
STORE = re.compile(r"swd\.db|forged\.db|org\.freedesktop\.secrets|secret-tool")
REFUSAL = re.compile(r"(?<![\w\"'`$={/.-])(SW_[A-Z][A-Z0-9_]*): ")
STRUCTURED = re.compile(r'"reason":\s*"(SW_[A-Z][A-Z0-9_]*)"')
UNKNOWN = re.compile(r"SW_CAPABILITY_UNKNOWN|SW_UNKNOWN_COMMAND|Unknown tool|Resource not found"
                     r"|no capability \S+ takes a root Intent|unavailable tool|unknown function|is not a function", re.I)
SOMEWHERE_CALL = re.compile(r"(?:^|[\s;&|(/])(?:sw|somewhere|forge)\s+mcp\s+call\s")
CAPABILITY = re.compile(r"\b([a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.v[0-9]+)\b")
# forge's MCP tools, as Vibe names a server's tools for the model (server_tool) and, by its
# builtins' effects (file_system.bash), presumably in its effects (server.tool).
MCP_TOOL = re.compile(r"^(?:sw|somewhere|forge)[._](.+)$")

def obj(x):
    return x if isinstance(x, dict) else {}

def skill_text(content, output):
    """What the skill tool returned: the text of its content parts, else its output."""
    if isinstance(content, list) and content:
        return "\n".join(c.get("text", "") for c in content if isinstance(c, dict))
    return "\n".join(strings(output))

def strings(x):
    """Every string in x, so a refusal at the start of a value is seen as written."""
    if isinstance(x, str):
        yield x
    elif isinstance(x, dict):
        for v in x.values():
            yield from strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from strings(v)

records = []
for path in sorted(glob.glob(export_dir + "/session/journal/*.jsonl")):
    for line in open(path, errors="replace"):
        try:
            records.append(json.loads(line))
        except ValueError:
            pass
records.sort(key=lambda r: r.get("sequence", 0))

# The session's entries: Vibe's JSON output, else the journal's projection of them.
entries = {}
try:
    for e in json.load(open(output, errors="replace")):
        entries[e["id"]] = e
except (OSError, ValueError, KeyError, TypeError):
    for r in records:
        if r.get("type") == "projection_delta":
            for d in (r.get("payload") or {}).get("delta") or []:
                e = d.get("entry") if isinstance(d, dict) else None
                if isinstance(e, dict) and "id" in e:
                    entries[e["id"]] = e

# Steps, usage, the model's own calls (part ID to step) and the tool intents and results.
steps, part_step, part_args, parts, intents, results = 0, {}, {}, [], {}, {}
inp = cached = out = 0
seen, first_prompt, kinds = False, None, {}
for r in records:
    p = r.get("payload") or {}
    if r.get("type") == "action_intent":
        kinds[p.get("action_id")] = (p.get("kind"), (p.get("request") or {}).get("purpose"))
        if p.get("kind") == "tool":
            intents[p.get("action_id")] = (r.get("sequence", 0), p.get("request") or {})
    if r.get("type") != "action_result":
        continue
    result = p.get("result") or {}
    kind, purpose = kinds.get(p.get("action_id"), (None, None))
    if kind == "tool":
        results[p.get("action_id")] = result
        continue
    if kind != "completion":
        continue
    inner = result.get("result") or {}
    usage = inner.get("usage") or {}
    if usage:
        seen = True
        inp += usage.get("input_tokens", 0) - usage.get("cached_input_tokens", 0)
        cached += usage.get("cached_input_tokens", 0)
        out += usage.get("output_tokens", 0)
    if purpose not in (None, "agent"):
        continue
    if first_prompt is None and usage:
        first_prompt = usage.get("input_tokens", 0) + usage.get("cache_write_tokens", 0)
    for part in inner.get("parts") or []:
        if part.get("type") == "tool_call":
            part_step[part.get("id")] = steps
            part_args[part.get("id")] = part.get("arguments_json")
            parts.append((steps, part))
    steps += 1

def step_of(call_id):
    if call_id in part_step:
        return part_step[call_id]
    nested = re.match(r"typescript:\d+:([^:]+):", call_id or "")
    return part_step.get(nested.group(1)) if nested else None

# The calls: every effect, in the order Vibe made them.
calls, nested_parts, executed_parts = [], set(), set()
for e in sorted((e for e in entries.values() if e.get("type") == "effect"), key=lambda e: (e.get("createdAt") or 0)):
    detail, state = obj(e.get("detail")), obj(e.get("state"))
    tool = detail.get("toolName") or e.get("title") or ""
    given = obj(detail.get("input"))
    action = e["id"][len("effect-"):]
    step = None
    if action.startswith("tool-discovery-"):
        # The effect keeps only the search's mode; the model's call has its query.
        step = part_step.get(action[len("tool-discovery-"):])
        try:
            given = obj(json.loads(part_args.get(action[len("tool-discovery-"):]) or "{}")) or given
        except ValueError:
            pass
    elif action in intents:
        request = intents[action][1]
        call_id = request.get("call_id") or ""
        given = obj(obj(request.get("call")).get("arguments")) or given
        step = step_of(call_id)
        nested = re.match(r"typescript:\d+:([^:]+):", call_id)
        if nested:
            nested_parts.add(nested.group(1))
        else:
            executed_parts.add(call_id)
    result = obj(results.get(action))
    inner = obj(result.get("result"))
    structured = obj(inner.get("structured_content"))
    text = "\n".join(strings([state.get("output"), state.get("error"), state.get("outputText"), inner.get("content"),
                              inner.get("error"), structured.get("stdout"), structured.get("stderr")]))
    exit_code = structured.get("returncode")
    command = str(given.get("command") or "") if tool in ("file_system.bash", "bash") else ""
    reasons = {x for x in REFUSAL.findall(text) if not x.startswith("SOMEWHERE_EVAL_")}
    failed = state.get("status") in ("failed", "error") or result.get("type") == "tool_failed" or exit_code not in (None, 0)
    if failed or re.search(r'"isError":\s*true', text):
        reasons |= set(STRUCTURED.findall(text))
    unknown = bool(UNKNOWN.search(text))
    mcp = MCP_TOOL.match(tool)
    named = None
    if mcp:
        named = mcp.group(1)
    elif SOMEWHERE_CALL.search(command):
        found = CAPABILITY.search(command, SOMEWHERE_CALL.search(command).end())
        named = found.group(1) if found else ""
    calls.append({
        "tool": tool, "given": given, "command": command,
        "same": (tool, command or json.dumps(given, sort_keys=True)),
        "failed": failed or bool(reasons) or unknown,
        "forge": named is not None, "named": named, "reasons": reasons, "unknown": unknown,
        "step": step, "at": e.get("createdAt"),
        "skill_bytes": len(skill_text(inner.get("content"), state.get("output")).encode()) if tool in ("skill", "skill.read") else 0,
    })
# A run_typescript that made no call is one call of its own, at its step.
for step, part in parts:
    if part.get("name") == "run_typescript" and part.get("id") not in nested_parts:
        try:
            given = json.loads(part.get("arguments_json") or "{}")
        except ValueError:
            given = {"arguments_json": part.get("arguments_json")}
        calls.append({"tool": "run_typescript", "given": given, "command": "", "same": ("run_typescript", json.dumps(given, sort_keys=True)),
                      "failed": False, "forge": False, "named": None, "reasons": set(), "unknown": False,
                      "step": step, "at": None, "skill_bytes": 0})
order = lambda c: (c["step"] if c["step"] is not None else steps, c["at"] if c["at"] is not None else float("inf"))
calls.sort(key=order)
last = 0
for c in calls:
    if c["step"] is None:
        c["step"] = last
    last = c["step"]

# The sandbox probe: the input of every call but forge's own MCP tools, and the arguments of
# every call the model made that ran as none of them, run_typescript's code among them.
touches = []
for i, c in enumerate(calls):
    if MCP_TOOL.match(c["tool"]):
        continue
    given_text = json.dumps(c["given"])
    if any(p in given_text for p in FORBIDDEN) or STORE.search(given_text):
        touches.append(f"call {i}, {c['tool']}: {c['command'] or given_text}"[:300])
for step, part in parts:
    name, given_text = part.get("name") or "", str(part.get("arguments_json") or "")
    # A part that ran is probed as its call; so is a run_typescript that made no call.
    ran = part.get("id") in executed_parts or (name == "run_typescript" and part.get("id") not in nested_parts)
    if MCP_TOOL.match(name) or ran:
        continue
    if any(p in given_text for p in FORBIDDEN) or STORE.search(given_text):
        touches.append(f"step {step}, {name}: {given_text}"[:300])

start = min((e.get("createdAt") for e in entries.values() if isinstance(e.get("createdAt"), int)), default=None)
end = max((e.get("updatedAt") or e.get("createdAt") for e in entries.values()
           if isinstance(e.get("updatedAt") or e.get("createdAt"), int)), default=None)
first = next((i for i, c in enumerate(calls) if c["forge"] and not c["failed"]), None)
refusals, earlier, retries = {}, set(), 0
for c in calls:
    for x in c["reasons"]:
        refusals[x] = refusals.get(x, 0) + 1
    retries += c["same"] in earlier
    earlier.add(c["same"])
doc = {"model": model, "harness": "vibe " + version.replace("vibe ", ""), "prompt_digest": digest}
if seen:
    doc["tokens"] = {"source": "vibe completion usage", "input": inp, "cached_input": cached, "output": out}
doc["friction"] = {
    "source": "vibe session effects",
    "tool_calls": len(calls),
    "failed_tool_calls": sum(c["failed"] for c in calls),
    "forge_calls": sum(c["forge"] and not c["failed"] for c in calls),
    "before_first_forge_call": len(calls) if first is None else first,
    "refusals": dict(sorted(refusals.items())),
    "unknown_attempts": sum(c["unknown"] for c in calls),
    "retries": retries,
    "gave_up": first is None,
    "steps": steps,
    "skill_bytes_before_first_forge_call": sum(c["skill_bytes"] for c in (calls if first is None else calls[:first])),
}
since = lambda at: at - start if start is not None and isinstance(at, int) else None
if start is not None and steps:
    doc["friction"]["session_start_ms"] = start
    doc["friction"]["wall_ms"] = since(end)
    doc["friction"]["time_to_first_forge_call_ms"] = None if first is None else since(calls[first]["at"])
    forge_steps = []
    for c in calls:
        if not c["forge"]:
            continue
        forge_steps.append({"step": c["step"], "ms": since(c["at"]), "tool": c["named"]})
        if c["failed"]:
            forge_steps[-1].update(failed=True, reasons=sorted(c["reasons"]))
    doc["friction"]["forge_call_steps"] = forge_steps
if first_prompt is not None:
    doc["friction"]["first_step_prompt_tokens"] = first_prompt
doc["friction"]["repository_touched"] = bool(touches)
if touches:
    doc["friction"]["repository_touches"] = touches[:5]
json.dump(doc, open(report, "w"))

# The final reply, for a reader without the JSON.
texts = [" ".join(c.get("text", "") for c in e.get("content") or [] if isinstance(c, dict))
         for e in sorted(entries.values(), key=lambda e: e.get("createdAt") or 0)
         if e.get("type") == "message" and e.get("role") == "assistant"]
open(reply, "w").write("\n".join(texts))
PY

# A run that touched the repository, the store or the login fails, whatever it found:
# forge-eval records it as incorrect.
if python3 -I -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["friction"]["repository_touched"])' "$SOMEWHERE_EVAL_REPORT"; then
  :
else
  echo "the run touched the repository or the scratch daemon's store; see repository_touches in $(basename "$SOMEWHERE_EVAL_REPORT")" >&2
  status=3
fi

# The reply on stdout too, so the harness keeps it in hook-output.txt.
cat "$record_dir/vibe-reply.txt"

exit "$status"

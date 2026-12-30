#!/usr/bin/env bash
# Run the free tiers of the evaluation pyramid (evals/README.md): Tier 0, the workspace
# micro-bench against one machine, and Tier 1, forge-eval's scripted tasks against a scratch
# daemon. Tiers 2 and 3 cost model money and run per task with run-task.sh.
#
#   evals/scripts/run-suite.sh [--tier 0|1|all] [--machine <machine>] [--root <dir under ~>]
#       [--repo <repo>] [--out <dir>] [--trials <n>] [--leak-check] [--skip-leak-check]
#       [--dry-run]
#
# Tier 0 needs --machine (default: $SOMEWHERE_EVAL_MACHINE). Tier 1 needs the forged-harness
# binary in $SOMEWHERE_SWD_HARNESS (make eval-quick builds it, at
# target/debug/swd-harness) and builds forge-eval from cli/ unless $SOMEWHERE_EVAL names one.
# Scorecards go to <out>/tier0.jsonl and <out>/tier1.jsonl (default evals/results/<stamp>).
#
# Before and after (and on EXIT/INT/TERM), when leak checking is enabled, it snapshots the
# exact set of non-local cloud sandbox resource IDs (running OR stopped/paused/suspended)
# across `forge provider list --refresh` and `forge machine list`, plus any
# `run_owned_resources` manifest written under <out> or <run_dir>, and fails if any new
# cloud sandbox or un-destroyed run-owned resource remains.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
repo_root=$(cd "$evals_dir/.." && pwd)
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}

tier=all machine=${SOMEWHERE_EVAL_MACHINE:-} root="" repo="" out="" trials=1 leak_check=1 dry_run=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier) tier=$2; shift 2 ;;
    --machine) machine=$2; shift 2 ;;
    --root) root=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --trials) trials=$2; shift 2 ;;
    --leak-check) leak_check=1; shift ;;
    --skip-leak-check) leak_check=0; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
case "$tier" in 0|1|all) ;; *) echo "--tier is 0, 1 or all" >&2; exit 2 ;; esac
out=${out:-$evals_dir/results/$(date -u +%Y%m%dT%H%M%SZ)}
mkdir -p "$out"

# parse_cloud_sandboxes reads provider list text (file $1) and machine list output (file $2,
# JSON array/object or plain text table) and prints sorted unique "<provider>/<name>\t<state>"
# lines for every non-local, non-deleted cloud sandbox.
parse_cloud_sandboxes() {
  local provider_file=$1
  local machine_file=$2
  node - "$provider_file" "$machine_file" <<'NODE'
const fs = require("node:fs");

const providerText = fs.existsSync(process.argv[2]) ? fs.readFileSync(process.argv[2], "utf8") : "";
const machineText = fs.existsSync(process.argv[3]) ? fs.readFileSync(process.argv[3], "utf8") : "";

const LOCAL_PROVIDERS = new Set(["", "local", "firecracker", "apple", "docker", "direct-host", "host"]);
const DELETED_STATES = new Set(["deleted", "destroyed", "terminated", "gone"]);

// Detect any instance explicitly marked local or local_free in `forge provider list`.
const localInstances = new Set(LOCAL_PROVIDERS);
for (const rawLine of providerText.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line || /^INSTANCE\s/i.test(line)) continue;
  const cols = line.split(/\s+/);
  const inst = (cols[0] || "").replace(/\*$/, "");
  const kind = cols[1] || "";
  if (LOCAL_PROVIDERS.has(kind.toLowerCase()) || /\blocal_free\b/i.test(line)) {
    if (inst) localInstances.add(inst.toLowerCase());
  }
}

const isLocalProvider = (p) => localInstances.has(String(p || "").trim().toLowerCase());
const isDeletedState = (s) => DELETED_STATES.has(String(s || "").trim().toLowerCase());

const results = new Map();

const record = (provider, name, state) => {
  const rawName = String(name || "").trim();
  let prov = String(provider || "").trim();
  let id = rawName;
  if (rawName.includes("/")) {
    const slash = rawName.indexOf("/");
    const prefix = rawName.slice(0, slash);
    if (!prov || prov === "local") prov = prefix;
    id = rawName;
  } else if (prov) {
    id = `${prov}/${rawName}`;
  }
  if (!id || !prov || isLocalProvider(prov)) return;
  const normState = String(state || "unknown").trim().toLowerCase() || "unknown";
  if (isDeletedState(normState)) return;
  results.set(id, normState);
};

const trimmed = machineText.trim();
let parsedJson = false;
if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
  try {
    const data = JSON.parse(trimmed);
    const items = Array.isArray(data)
      ? data
      : Array.isArray(data?.machines)
        ? data.machines
        : Array.isArray(data?.rows)
          ? data.rows.map((r) => r?.current ?? r)
          : [];
    parsedJson = true;
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      const provider =
        item.provider_instance ||
        item.providerInstance ||
        item.provider ||
        item.instance ||
        item.fleet?.provider ||
        "";
      const name = item.machine || item.name || item.fleet?.name || item.id || "";
      const state = item.state || item.observed || item.status || "unknown";
      record(provider, name, state);
    }
  } catch {
    parsedJson = false;
  }
}

if (!parsedJson && trimmed) {
  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^MACHINE\s/i.test(line) || /^no machines/i.test(line)) continue;
    const cols = line.split(/\s+/);
    if (cols.length < 2) continue;
    const machineCol = cols[0];
    const stateCol = cols[1];
    if (!machineCol.includes("/")) continue;
    const prefix = machineCol.slice(0, machineCol.indexOf("/"));
    record(prefix, machineCol, stateCol);
  }
}

for (const id of [...results.keys()].sort()) {
  process.stdout.write(`${id}\t${results.get(id)}\n`);
}
NODE
}

# read_run_owned_resources collects any resource IDs declared by run_owned_resources
# manifest files written under the provided directories.
read_run_owned_resources() {
  node - "$@" <<'NODE'
const fs = require("node:fs");
const path = require("node:path");

const ids = new Set();
const candidates = [
  "run_owned_resources",
  "run_owned_resources.txt",
  "run_owned_resources.json",
  "run_owned_resources.jsonl",
];

const addEntry = (entry) => {
  if (!entry) return;
  if (typeof entry === "string") {
    const s = entry.trim();
    if (s) ids.add(s);
    return;
  }
  if (typeof entry === "object") {
    const id = entry.resource_id || entry.resourceId || entry.machine || entry.id || "";
    const prov = entry.provider_instance || entry.provider || "";
    if (id && String(id).includes("/")) {
      ids.add(String(id).trim());
    } else if (id && prov) {
      ids.add(`${String(prov).trim()}/${String(id).trim()}`);
    } else if (id) {
      ids.add(String(id).trim());
    }
  }
};

for (const dir of process.argv.slice(2)) {
  if (!dir || !fs.existsSync(dir)) continue;
  for (const filename of candidates) {
    const full = path.join(dir, filename);
    if (!fs.existsSync(full)) continue;
    const content = fs.readFileSync(full, "utf8").trim();
    if (!content) continue;
    if (filename.endsWith(".json")) {
      try {
        const parsed = JSON.parse(content);
        const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.resources) ? parsed.resources : [parsed];
        for (const item of list) addEntry(item);
        continue;
      } catch {
        // fall through to line-by-line parsing
      }
    }
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("{")) {
        try {
          addEntry(JSON.parse(line));
          continue;
        } catch {
          // treat as plain id
        }
      }
      addEntry(line);
    }
  }
}

for (const id of [...ids].sort()) {
  process.stdout.write(`${id}\n`);
}
NODE
}

# snapshot_cloud_state writes:
#   <prefix>.providers  - raw output of `forge provider list --refresh`
#   <prefix>.machines   - raw output of `forge machine list` (JSON preferred, table fallback)
#   <prefix>.sandboxes  - sorted "<id>\t<state>" lines for all non-local cloud sandboxes
#   <prefix>.running    - integer sum of "<n>/<cap> running" reported by provider list
snapshot_cloud_state() {
  local prefix=$1
  "$SOMEWHERE_BIN" provider list --refresh >"${prefix}.providers" 2>/dev/null || : >"${prefix}.providers"
  if ! "$SOMEWHERE_BIN" machine list -o json >"${prefix}.machines" 2>/dev/null || [[ ! -s "${prefix}.machines" ]]; then
    "$SOMEWHERE_BIN" machine list >"${prefix}.machines" 2>/dev/null || : >"${prefix}.machines"
  fi
  parse_cloud_sandboxes "${prefix}.providers" "${prefix}.machines" >"${prefix}.sandboxes"
  grep -oE '[0-9]+/[0-9]+ running' "${prefix}.providers" \
    | cut -d/ -f1 | awk '{s += $1} END {print s + 0}' >"${prefix}.running"
}

leak_tmp=""
leak_check_done=0
run_dir=""

run_leak_check() {
  if [[ $leak_check_done -eq 1 ]]; then
    return 0
  fi
  leak_check_done=1

  snapshot_cloud_state "$leak_tmp/after"
  local before_count after_count before_running after_running
  before_count=$(wc -l <"$leak_tmp/before.sandboxes" | tr -d ' ')
  after_count=$(wc -l <"$leak_tmp/after.sandboxes" | tr -d ' ')
  before_running=$(cat "$leak_tmp/before.running")
  after_running=$(cat "$leak_tmp/after.running")

  local owned_dirs=("$out")
  [[ -n "${run_dir:-}" && -d "${run_dir:-}" ]] && owned_dirs+=("$run_dir")
  read_run_owned_resources "${owned_dirs[@]}" >"$leak_tmp/owned.ids"

  local leaks
  leaks=$(node - "$leak_tmp/before.sandboxes" "$leak_tmp/after.sandboxes" "$leak_tmp/owned.ids" <<'NODE'
const fs = require("node:fs");

const readMap = (file) => {
  const m = new Map();
  if (!fs.existsSync(file)) return m;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [id, state = "unknown"] = line.split("\t");
    if (id) m.set(id, state);
  }
  return m;
};

const before = readMap(process.argv[2]);
const after = readMap(process.argv[3]);
const owned = new Set(
  fs.existsSync(process.argv[4])
    ? fs.readFileSync(process.argv[4], "utf8").split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    : [],
);

const leaked = [];
const seen = new Set();

for (const [id, state] of after.entries()) {
  if (!before.has(id)) {
    leaked.push(`${id} (${state})`);
    seen.add(id);
  }
}
for (const id of owned) {
  if (after.has(id) && !seen.has(id)) {
    leaked.push(`${id} (${after.get(id)}, run-owned)`);
    seen.add(id);
  }
}

leaked.sort();
if (leaked.length > 0) {
  process.stdout.write(`${leaked.join("\n")}\n`);
}
NODE
)

  if [[ -n "$leaks" ]]; then
    local leak_count leak_line
    leak_count=$(printf '%s\n' "$leaks" | wc -l | tr -d ' ')
    echo "run-suite: $leak_count leaked cloud sandbox(es) detected ($before_count before, $after_count after):" >&2
    while IFS= read -r leak_line; do
      [[ -n "$leak_line" ]] && printf '  - %s\n' "$leak_line" >&2
    done <<<"$leaks"
    echo "run-suite: stop and destroy them with forge fleet sleep and forge machine destroy --yes --force" >&2
    return 1
  fi

  local running_delta=$((after_running - before_running))
  if [[ $running_delta -gt 0 ]]; then
    echo "run-suite: $running_delta leaked running cloud sandbox(es) reported by provider list ($before_running before, $after_running after); stop them with forge fleet sleep and forge machine destroy --yes --force" >&2
    return 1
  fi

  echo "run-suite: 0 leaked cloud sandboxes ($before_count tracked before, $after_count tracked after; $before_running running before, $after_running running after)"
  return 0
}

on_signal() {
  local sig=$1
  local code=1
  case "$sig" in
    INT) code=130 ;;
    TERM) code=143 ;;
  esac
  exit "$code"
}

on_exit() {
  local status=$?
  if [[ $leak_check -eq 1 && $dry_run -eq 0 && $leak_check_done -eq 0 && -n "${leak_tmp:-}" ]]; then
    if ! run_leak_check; then
      [[ $status -eq 0 ]] && status=1
    fi
  fi
  if [[ -n "${leak_tmp:-}" ]]; then
    rm -rf "$leak_tmp"
  fi
  exit "$status"
}

if [[ $leak_check -eq 1 && $dry_run -eq 0 ]]; then
  leak_tmp=$(mktemp -d "${TMPDIR:-/tmp}/forge-run-suite-leak.XXXXXX")
  trap 'on_exit' EXIT
  trap 'on_signal INT' INT
  trap 'on_signal TERM' TERM
  snapshot_cloud_state "$leak_tmp/before"
  before_count=$(wc -l <"$leak_tmp/before.sandboxes" | tr -d ' ')
  before_running=$(cat "$leak_tmp/before.running")
  echo "run-suite: $before_count cloud sandboxes tracked ($before_running running) before the suite"
fi

failed=()

if [[ $tier == 0 || $tier == all ]]; then
  if [[ -z "$machine" ]]; then
    echo "run-suite: Tier 0 needs --machine or \$SOMEWHERE_EVAL_MACHINE" >&2
    failed+=(tier0)
  else
    args=(--machine "$machine" --out "$out/tier0.jsonl")
    [[ -n "$root" ]] && args+=(--root "$root")
    [[ -n "$repo" ]] && args+=(--repo "$repo")
    [[ $dry_run -eq 1 ]] && args+=(--dry-run)
    echo "== Tier 0: workspace micro-bench on $machine"
    "$script_dir/tier0-workspace-bench.sh" "${args[@]}" || failed+=(tier0)
  fi
fi

if [[ $tier == 1 || $tier == all ]]; then
  echo "== Tier 1: forge-eval scripted tasks"
  harness=${SOMEWHERE_SWD_HARNESS:-}
  [[ -n "$harness" || ! -x "$repo_root/target/debug/swd-harness" ]] || harness="$repo_root/target/debug/swd-harness"
  forge_eval=${SOMEWHERE_EVAL:-}
  if [[ $dry_run -eq 1 ]]; then
    echo "[dry-run] forge-eval run --all --mode scripted --trials $trials --harness ${harness:-<SOMEWHERE_SWD_HARNESS>} --state $out/tier1-state --print-dir"
    echo "[dry-run] forge-eval scorecard --out $out/tier1.jsonl <run dir>"
  elif [[ -z "$harness" ]]; then
    echo "run-suite: Tier 1 needs \$SOMEWHERE_SWD_HARNESS; make eval-quick builds target/debug/swd-harness" >&2
    failed+=(tier1)
  else
    if [[ -z "$forge_eval" ]]; then
      target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
      [[ "$target_dir" = /* ]] || target_dir="$repo_root/$target_dir"
      (cd "$repo_root" && cargo build --locked --quiet -p sw-eval --bin sw-eval)
      forge_eval="$target_dir/debug/sw-eval"
    fi
    # forged-harness rejects Unix socket paths over 103 bytes, so clamp a long TMPDIR.
    tier1_tmpdir=${TMPDIR:-/tmp}
    [[ ${#tier1_tmpdir} -le 40 ]] || tier1_tmpdir=/tmp
    run_dir=$(TMPDIR="$tier1_tmpdir" "$forge_eval" run --all --mode scripted --trials "$trials" --harness "$harness" \
      --state "$out/tier1-state" --print-dir) || failed+=(tier1)
    if [[ -n "${run_dir:-}" ]]; then
      "$forge_eval" report "$run_dir" || failed+=(tier1-report)
      "$forge_eval" scorecard --out "$out/tier1.jsonl" "$run_dir" || failed+=(tier1-scorecard)
    fi
  fi
fi

if [[ $leak_check -eq 1 && $dry_run -eq 0 ]]; then
  if ! run_leak_check; then
    failed+=(leak-check)
  fi
fi

echo "run-suite: scorecards in $out"
if [[ ${#failed[@]} -gt 0 ]]; then
  echo "run-suite: failed: ${failed[*]}" >&2
  exit 1
fi
echo "run-suite: all requested tiers passed"

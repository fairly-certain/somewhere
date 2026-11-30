#!/usr/bin/env bash
# Live 3-workload cloud proof for intelligent compute offloading (Wave C M6 / WS5).
#
# Guarded by SOMEWHERE_OFFLOAD_LIVE=1 (exits 0 with a clear skip notice otherwise, or supports --dry-run):
#   1. boat-dev + EU exe-dev: `forge offload run check --mode remote` and `residency=eu`
#   2. boat-android: Android workload + SHA-256-verified artifact pull-back
#   3. boat-app-core: warm overlay boot (`:30000` readiness), marker overlay, and teardown
#   4. Strict zero-leak & quota-safety verification:
#      `forge dev gc --dry-run` (orphans=0) and `forge provider list --refresh` (`0/100`, `0/25`),
#      skipping remaining live steps with zero PAYG spend if included_pool quota is exhausted.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../.." && pwd)"
# shellcheck source=lib/portable.sh
source "$script_dir/lib/portable.sh"

SOMEWHERE_BIN="${SOMEWHERE_BIN:-sw}"
DRY_RUN=0
LIVE="${SOMEWHERE_OFFLOAD_LIVE:-0}"

usage() {
  cat <<'EOF'
Usage:
  offload-live-proof.sh [--dry-run] [-h|--help]

Environment:
  SOMEWHERE_OFFLOAD_LIVE=1   Execute the 3 live cloud workloads (skips cleanly with exit 0 when unset/0)
  SOMEWHERE_BIN              Override sw binary path (default: sw)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "offload-live-proof: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$DRY_RUN" -eq 1 ]; then
  cat <<EOF
offload-live-proof: dry-run mode (SOMEWHERE_OFFLOAD_LIVE=${LIVE})
  1. boat-dev + exe-dev (EU): ${SOMEWHERE_BIN} offload run check --mode remote --non-interactive && ${SOMEWHERE_BIN} offload run check --mode remote --residency eu --non-interactive
  2. boat-android + SHA-256 artifact pull-back: ${SOMEWHERE_BIN} offload run android-apk --mode remote --instance boat-android --non-interactive -o json
  3. boat-app-core overlay (:30000 wait, marker overlay, readiness check, teardown): ${SOMEWHERE_BIN} offload run app-overlay-proof --mode remote --instance boat-app-core --strategy overlay --non-interactive
  4. Zero-leak & quota verification: ${SOMEWHERE_BIN} dev gc --dry-run && ${SOMEWHERE_BIN} provider list --refresh
EOF
  exit 0
fi

if [ "$LIVE" != "1" ]; then
  echo "offload-live-proof: skipped (set SOMEWHERE_OFFLOAD_LIVE=1 to run the 3 live cloud workloads)"
  exit 0
fi

command -v "$SOMEWHERE_BIN" >/dev/null 2>&1 || {
  echo "offload-live-proof: sw binary not found: $SOMEWHERE_BIN" >&2
  exit 1
}
command -v python3 >/dev/null 2>&1 || {
  echo "offload-live-proof: python3 is required for JSON brief and quota parsing" >&2
  exit 1
}

work_tmp="$(mktemp -d)"
cleanup() {
  rm -rf "$work_tmp"
}
trap cleanup EXIT

# Query compute-brief to check included_pool headroom and alerts before launching any cloud VM.
brief_json="$("$SOMEWHERE_BIN" compute brief --refresh -o json 2>/dev/null || "$SOMEWHERE_BIN" view compute-brief -o json)"

pool_status() {
  local pool_name="$1"
  python3 - "$pool_name" "$brief_json" <<'PY'
import json, sys

pool_name = sys.argv[1]
raw = sys.argv[2]
data = json.loads(raw)
if isinstance(data, dict) and "rows" in data and data["rows"]:
    row = data["rows"][0]
    data = row.get("current", row)

alerts = data.get("alerts") or []
for a in alerts:
    if isinstance(a, str) and "SW_BILLING_UNMANAGEABLE" in a and pool_name in a:
        print("alert")
        sys.exit(0)

for p in data.get("active_pools") or []:
    if p.get("pool") == pool_name or p.get("kind") == pool_name:
        starts = p.get("starts_24h") or ""
        if "/" in starts:
            used, limit = starts.split("/", 1)
            if int(used) >= int(limit):
                print("quota_exhausted")
                sys.exit(0)
        running = p.get("running") or ""
        if "/" in running:
            used, limit = running.split("/", 1)
            if int(used) >= int(limit):
                print("running_exhausted")
                sys.exit(0)
        rem = p.get("allowance_remaining_usd")
        if rem is not None and float(rem) <= 0.0:
            print("allowance_exhausted")
            sys.exit(0)
        print("ok")
        sys.exit(0)

print("missing")
PY
}

boat_state="$(pool_status boat)"
exe_state="$(pool_status exe)"
echo "offload-live-proof: pool states boat=${boat_state} exe=${exe_state}"

# --- Workload 1: boat-dev + EU exe-dev ----------------------------
if [ "$boat_state" = "ok" ]; then
  echo "offload-live-proof: [1a] boat-dev remote check..."
  (cd "$repo_root" && "$SOMEWHERE_BIN" offload run check --mode remote --instance boat-dev --non-interactive)
else
  echo "offload-live-proof: [1a] skipping boat-dev (state=${boat_state}, zero PAYG spend)"
fi

if [ "$exe_state" = "ok" ]; then
  echo "offload-live-proof: [1b] EU exe-dev residency=eu check..."
  advise_eu_json="$(cd "$repo_root" && "$SOMEWHERE_BIN" offload advise check --mode remote --residency eu -o json)"
  python3 - "$advise_eu_json" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
adv = res.get("advice", res)
inst = adv.get("instance", "")
if inst != "exe-dev" and not inst.startswith("exe"):
    raise SystemExit(f"expected EU exe instance under residency=eu, got {inst!r}: {adv}")
PY
  (cd "$repo_root" && "$SOMEWHERE_BIN" offload run check --mode remote --residency eu --non-interactive)
else
  echo "offload-live-proof: [1b] skipping exe-dev (state=${exe_state}, zero PAYG spend)"
fi

# Refresh quota state after Workload 1 before proceeding to Workload 2.
brief_json="$("$SOMEWHERE_BIN" compute brief --refresh -o json 2>/dev/null || "$SOMEWHERE_BIN" view compute-brief -o json)"
boat_state="$(pool_status boat)"

# --- Workload 2: boat-android + SHA-256 artifact pull-back -------------------
if [ "$boat_state" = "ok" ]; then
  echo "offload-live-proof: [2] boat-android workload + SHA-256 artifact pull-back..."
  android_repo="${work_tmp}/android-proof"
  mkdir -p "${android_repo}/.somewhere"
  cat >"${android_repo}/.somewhere/workloads.yaml" <<'YAML'
version: 1
repo_dir: /workspace/android-proof
preserve_paths:
  - .gradle
workloads:
  android-apk:
    description: Live proof Android APK build and SHA-256 artifact pull-back
    command: mkdir -p app/build/outputs/apk/release && printf 'forge-android-proof-%s\n' "$(uname -m)" > app/build/outputs/apk/release/app-release.apk
    memory_mib: 16384
    tags:
      - android
    shape: long_build
    estimated_duration_secs: 60
    artifacts:
      - app/build/outputs/apk/release/*.apk
    pull_dest: ./dist/
    prefer_remote: true
YAML
  git -C "$android_repo" init -q
  git -C "$android_repo" config user.email "forge@local"
  git -C "$android_repo" config user.name "forge"
  git -C "$android_repo" add -A
  git -C "$android_repo" commit -qm "android live proof fixture"

  android_out="$(cd "$android_repo" && "$SOMEWHERE_BIN" offload run android-apk --mode remote --instance boat-android --non-interactive -o json)"
  pulled_apk="${android_repo}/dist/app/build/outputs/apk/release/app-release.apk"
  if [ ! -f "$pulled_apk" ]; then
    echo "offload-live-proof: expected pulled APK at ${pulled_apk}" >&2
    exit 1
  fi
  local_sha="$(sha256 "$pulled_apk" | awk '{print $1}')"
  python3 - "$android_out" "$local_sha" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
local_sha = sys.argv[2].lower()
artifacts = res.get("artifacts") or []
if not artifacts:
    raise SystemExit(f"missing artifacts in offload result: {res}")
got = (artifacts[0].get("sha256") or "").lower()
if got != local_sha:
    raise SystemExit(f"SHA-256 mismatch: result={got} local={local_sha}")
if res.get("leaked", 0) != 0 or not res.get("destroyed", False):
    raise SystemExit(f"expected clean teardown in result: {res}")
PY
  echo "offload-live-proof: [2] verified SHA-256=${local_sha} on pulled artifact"
else
  echo "offload-live-proof: [2] skipping boat-android (boat state=${boat_state}, zero PAYG spend)"
fi

brief_json="$("$SOMEWHERE_BIN" compute brief --refresh -o json 2>/dev/null || "$SOMEWHERE_BIN" view compute-brief -o json)"
boat_state="$(pool_status boat)"

# --- Workload 3: boat-app-core overlay boot (:30000), marker, teardown ----
if [ "$boat_state" = "ok" ]; then
  echo "offload-live-proof: [3] boat-app-core overlay (:30000 wait, marker overlay, teardown)..."
  app_repo="${work_tmp}/app-overlay-proof"
  mkdir -p "${app_repo}/.somewhere"
  cat >"${app_repo}/.somewhere/workloads.yaml" <<'YAML'
version: 1
repo_dir: /tmp/app-overlay-proof
workloads:
  app-overlay-proof:
    description: Live proof overlay onto warm boat-app-core snapshot
    strategy: overlay
    tags:
      - app-core
    memory_mib: 8192
    shape: long_build
    estimated_duration_secs: 90
    wait_ports:
      - port: 30000
        paths:
          - /
        timeout_secs: 90
    overlays:
      - local: .
        guest: /tmp/app-overlay-proof
    command: test -f /tmp/app-overlay-proof/forge-overlay-marker.txt && grep -qx 'forge-overlay-marker' /tmp/app-overlay-proof/forge-overlay-marker.txt
    prefer_remote: true
YAML
  git -C "$app_repo" init -q
  git -C "$app_repo" config user.email "forge@local"
  git -C "$app_repo" config user.name "forge"
  git -C "$app_repo" add .somewhere/workloads.yaml
  git -C "$app_repo" commit -qm "app overlay live proof fixture"
  # Create marker after commit so ApplyOverlays sees it via `git ls-files --others --exclude-standard`.
  printf 'forge-overlay-marker\n' >"${app_repo}/forge-overlay-marker.txt"

  (cd "$app_repo" && "$SOMEWHERE_BIN" offload run app-overlay-proof --mode remote --instance boat-app-core --strategy overlay --non-interactive)
else
  echo "offload-live-proof: [3] skipping boat-app-core (boat state=${boat_state}, zero PAYG spend)"
fi

# --- Step 4: Strict zero-leak verification -----------------------------------
echo "offload-live-proof: [4] verifying zero leaked cloud sandboxes..."
gc_out="$("$SOMEWHERE_BIN" dev gc --dry-run)"
printf '%s\n' "$gc_out"
if ! printf '%s\n' "$gc_out" | grep -Eq 'orphans=0|no orphan'; then
  echo "offload-live-proof: unexpected orphan sandboxes in sw dev gc --dry-run" >&2
  exit 1
fi

prov_out=""
prov_ok=0
for attempt in 1 2 3 4 5 6 7 8; do
  prov_out="$("$SOMEWHERE_BIN" provider list --refresh)"
  if ! printf '%s\n' "$prov_out" | grep -Ev '^(INSTANCE|local\*?|docker)[[:space:]]' | grep -Eq '(^|[[:space:]])[1-9][0-9]*/[0-9]+ running'; then
    prov_ok=1
    break
  fi
  if [ "$attempt" -lt 8 ]; then
    echo "offload-live-proof: [4] waiting for cloud provider running count to settle (attempt ${attempt}/8)..."
    sleep 2
  fi
done
printf '%s\n' "$prov_out"
if [ "$prov_ok" -ne 1 ]; then
  echo "offload-live-proof: non-zero running cloud sandboxes remain after proof" >&2
  exit 1
fi

echo "offload-live-proof: PASS (0 leaked sandboxes)"

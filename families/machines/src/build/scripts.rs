//! Self-contained POSIX `sh` guest build execution script used by `build.run.v1`.

/// Self-contained POSIX `sh` guest build executor run as
/// `sh -c BUILD_RUN_SCRIPT sw-build-run <component> [--offline] [--only]`.
/// Runs the detected project build tool in the component's checkout and records a JSONL
/// entry in `$HOME/.local/state/somewhere/builds.jsonl`.
pub(super) const BUILD_RUN_SCRIPT: &str = r#"set -u
comp="${1:-}"
shift || true
offline=false
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) offline=true; shift ;;
    *) shift ;;
  esac
done
json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr '\n\r' '  '
}
find_dir() {
  for root in "$HOME/workspace" "$HOME/projects" "$HOME/stack"; do
    [ -d "$root" ] || continue
    for cand in "$root/$comp" "$root/services/$comp" "$root/backends/$comp" "$root/frontends/$comp" "$root/apps/$comp" "$root/packages/$comp" "$root/libs/$comp"; do
      if [ -d "$cand" ]; then
        printf '%s' "$cand"
        return 0
      fi
    done
  done
  return 1
}
dir=$(find_dir || true)
if [ -z "$dir" ]; then
  printf 'SW_STACK_COMPONENT_INVALID: component %s was not found under $HOME/workspace, $HOME/projects, or $HOME/stack\n' "$comp" >&2
  exit 1
fi
state_dir="$HOME/.local/state/somewhere"
log_dir="$state_dir/build-logs"
mkdir -p "$log_dir"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "")
log_file="$log_dir/${comp}.log"
kind="generic"
rc=0
cd "$dir" || exit 1
if [ -f Cargo.toml ]; then
  kind="rust"
  if [ "$offline" = "true" ]; then cargo build --offline >"$log_file" 2>&1; rc=$?; else cargo build >"$log_file" 2>&1; rc=$?; fi
elif [ -f go.mod ]; then
  kind="go"
  go build ./... >"$log_file" 2>&1; rc=$?
elif [ -f package.json ]; then
  kind="node"
  if [ -f pnpm-lock.yaml ]; then pm=pnpm; elif [ -f yarn.lock ]; then pm=yarn; else pm=npm; fi
  "$pm" run build >"$log_file" 2>&1; rc=$?
elif [ -x ./gradlew ]; then
  kind="gradle"
  if [ "$offline" = "true" ]; then ./gradlew --no-daemon build --offline >"$log_file" 2>&1; rc=$?; else ./gradlew --no-daemon build >"$log_file" 2>&1; rc=$?; fi
elif [ -f pom.xml ]; then
  kind="maven"
  if [ "$offline" = "true" ]; then mvn -o compile >"$log_file" 2>&1; rc=$?; else mvn compile >"$log_file" 2>&1; rc=$?; fi
elif [ -f Makefile ] || [ -f GNUmakefile ]; then
  kind="make"
  make build >"$log_file" 2>&1; rc=$?
elif [ -f pyproject.toml ]; then
  kind="python"
  python3 -m build >"$log_file" 2>&1; rc=$?
else
  printf 'SW_STACK_COMPONENT_INVALID: no supported build file found in %s\n' "$dir" >&2
  exit 1
fi
cat "$log_file"
failure=""
reason="${comp} built"
if [ "$rc" -ne 0 ]; then
  failure="build_failed"
  reason="${comp} build exited ${rc}"
fi
printf '{"name":"%s","class":"%s","dir":"%s","exit_code":%d,"started":"%s","failure":"%s","reason":"%s","log":"%s"}\n' \
  "$(json_escape "$comp")" "$(json_escape "$kind")" "$(json_escape "$dir")" "$rc" \
  "$(json_escape "$started")" "$(json_escape "$failure")" "$(json_escape "$reason")" "$(json_escape "$log_file")" \
  >> "$state_dir/builds.jsonl"
exit "$rc"
"#;

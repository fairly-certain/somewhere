//! Self-contained POSIX `sh` guest build execution script used by `build.run.v1`.

/// The POSIX `sh` preamble `build.plan.v1` and `build.run.v1` share: `json_escape`, the
/// component's checkout as `$dir`, and the build-system table, which sets `$kind`, `$tool`,
/// `$reason` and the build command as the space-separated words of `$cmd`. It reads `$comp`
/// and `$offline`.
macro_rules! detect_build_system_sh {
    () => {
        r#"json_escape() {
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
kind="generic"
tool=""
cmd=""
reason=""
off=""
if [ "$offline" = "true" ]; then off=" --offline"; fi
if [ -f "$dir/Cargo.toml" ]; then
  kind="rust"; tool="cargo"; reason="detected Cargo.toml"; cmd="cargo build$off"
elif [ -f "$dir/go.mod" ]; then
  kind="go"; tool="go"; reason="detected go.mod"; cmd="go build ./..."
elif [ -f "$dir/package.json" ]; then
  kind="node"; reason="detected package.json"
  if [ -f "$dir/pnpm-lock.yaml" ]; then tool="pnpm"; elif [ -f "$dir/yarn.lock" ]; then tool="yarn"; else tool="npm"; fi
  cmd="$tool run build"
elif [ -x "$dir/gradlew" ]; then
  kind="gradle"; tool="java"; reason="detected gradlew"; cmd="./gradlew --no-daemon build$off"
elif [ -f "$dir/pom.xml" ]; then
  kind="maven"; tool="mvn"; reason="detected pom.xml"
  if [ "$offline" = "true" ]; then cmd="mvn -o compile"; else cmd="mvn compile"; fi
elif [ -f "$dir/Makefile" ] || [ -f "$dir/GNUmakefile" ]; then
  kind="make"; tool="make"; reason="detected Makefile"; cmd="make build"
elif [ -f "$dir/pyproject.toml" ]; then
  kind="python"; tool="python3"; reason="detected pyproject.toml"; cmd="python3 -m build"
else
  printf 'SW_STACK_COMPONENT_INVALID: no supported build file found in %s\n' "$dir" >&2
  exit 1
fi
"#
    };
}
pub(super) use detect_build_system_sh;

/// Self-contained POSIX `sh` guest build executor run as
/// `sh -c BUILD_RUN_SCRIPT sw-build-run <component> [--offline] [--only]`.
/// Runs the detected project build tool in the component's checkout and records a JSONL
/// entry in `$HOME/.local/state/somewhere/builds.jsonl`.
pub(super) const BUILD_RUN_SCRIPT: &str = concat!(
    r#"set -u
comp="${1:-}"
shift || true
offline=false
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) offline=true; shift ;;
    *) shift ;;
  esac
done
"#,
    detect_build_system_sh!(),
    r#"state_dir="$HOME/.local/state/somewhere"
log_dir="$state_dir/build-logs"
mkdir -p "$log_dir"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "")
log_file="$log_dir/${comp}.log"
cd "$dir" || exit 1
$cmd >"$log_file" 2>&1
rc=$?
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
"#
);

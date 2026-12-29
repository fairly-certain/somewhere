#!/usr/bin/env bash
set -uo pipefail

# Audit the requested checkout, not the checkout containing this skill.
source "$(dirname "${BASH_SOURCE[0]}")/resolve-checkout.sh" || exit $?

failures=0
notes=0

pass() { printf 'ok: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
note() { printf 'note: %s\n' "$*"; notes=$((notes + 1)); }

shell_files=()
while IFS= read -r file; do shell_files+=("$file"); done \
  < <(find tools/scripts clients/assets/host clients/assets/provision -type f -name '*.sh' | LC_ALL=C sort)
syntax_files=("${shell_files[@]}")
syntax_failed=0
for file in "${syntax_files[@]}"; do
  if ! bash -n "$file"; then syntax_failed=1; fi
done
if [ "$syntax_failed" -eq 0 ]; then pass "bash syntax (${#syntax_files[@]} scripts)"; else fail "bash syntax"; fi

if ./tools/scripts/codesign_contract_test.sh >/dev/null; then
  pass "macOS codesign and seat.sock identifier contract"
else
  fail "macOS codesign and seat.sock identifier contract"
fi

if command -v shellcheck >/dev/null 2>&1 && shellcheck --version 2>/dev/null | grep -Eq 'version: 0\.(1[1-9]|[2-9][0-9])\.'; then
  if shellcheck -x -e SC1090,SC1091 "${shell_files[@]}"; then pass "ShellCheck (Somewhere and embedded scripts)"; else fail "ShellCheck findings"; fi
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  if docker run --rm -v "$(pwd):/src:ro" -w /src koalaman/shellcheck-alpine:v0.11.0 shellcheck -x -e SC1090,SC1091 "${shell_files[@]}"; then pass "ShellCheck (Somewhere and embedded scripts)"; else fail "ShellCheck findings"; fi
elif command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -x -e SC1090,SC1091 "${shell_files[@]}"; then pass "ShellCheck (Somewhere and embedded scripts)"; else fail "ShellCheck findings"; fi
else
  note "ShellCheck is unavailable; skipped"
fi

if [ ! -e clients/assets/provision/guest/repos.txt ] && [ ! -e clients/assets/repos.txt ]; then
  pass "no hardcoded repository manifest embedded in assets"
else
  fail "unexpected repository manifest embedded in clients/assets"
fi

if grep -Enqi '\bfnm\b' README.md clients/assets/provision/guest/guest-AGENTS.md && grep -q '# .*node (mise)' clients/assets/provision/guest/provision.sh; then
  fail "documentation mentions fnm but provisioning uses mise"
else
  pass "documented Node version manager agrees with provisioning"
fi

if grep -Fq 'Run builds and coding agents inside the machine' README.md; then
  fail "README contradicts the canonical host-agent/guest-command workflow"
else
  pass "README agrees with canonical agent placement"
fi

if grep -Rqi '\bfangagent\b' README.md AGENTS.md docs clients/assets/provision/guest; then
  fail "repository guidance mentions fangagent; agent-browser is canonical"
else
  pass "agent-browser is the only documented browser CLI"
fi

if grep -q 'fd-find' clients/assets/provision/guest/provision.sh \
  && grep -q 'command -v fdfind' clients/assets/provision/guest/provision.sh \
  && grep -q 'local/bin/fd' clients/assets/provision/guest/provision.sh; then
  pass "Ubuntu fd-find package exposes the required fd command"
else
  fail "provisioning does not provide an fd command for agents"
fi

agent_browser_version="$(awk '$1 == "agent_browser:" { gsub(/"/, "", $2); print $2 }' clients/assets/default-config.yaml)"
if [ -n "$agent_browser_version" ] \
  && grep -Fq "AGENT_BROWSER_VERSION=\"\${SOMEWHERE_AGENT_BROWSER_VERSION:-$agent_browser_version}\"" clients/assets/provision/guest/provision.sh \
  && grep -Fq "pin_npm_global agent-browser \"\$AGENT_BROWSER_VERSION\"" clients/assets/provision/guest/provision.sh; then
  pass "agent-browser provisioning uses the configured version ($agent_browser_version)"
else
  fail "agent-browser version drifted between configuration and provisioning"
fi

run_somewhere() {
  if [ -x clients/bin/somewhere ]; then
    clients/bin/somewhere "$@"
  elif command -v cargo >/dev/null 2>&1; then
    cargo run --quiet --locked -p sw-client-cli --bin somewhere -- "$@"
  else
    return 127
  fi
}

if [ "${SOMEWHERE_AUDIT_SKIP_GO_CHECKS:-0}" = 1 ] && [ ! -x clients/bin/somewhere ]; then
  note "clients/bin/somewhere not built; skipped machine help check"
elif run_somewhere machine --help | grep -q 'OrbStack machine'; then
  fail "provider-neutral machine help still claims OrbStack-only support"
else
  pass "Somewhere machine help is provider-neutral"
fi

# Agent skills: one embedded source, reachable through the standard discovery paths.
skills_ok=1
for link in .agents/skills .claude/skills skills; do
  if [ ! -L "$link" ]; then
    fail "$link is not a symlink to clients/assets/skills; skills would drift"
    skills_ok=0
  elif [ ! -f "$link/sw-machines/SKILL.md" ]; then
    fail "$link does not resolve to the embedded skills"
    skills_ok=0
  fi
done
[ "$skills_ok" = 1 ] && pass "skills are exposed at .agents/skills, .claude/skills, and skills from one source"
if [ "${SOMEWHERE_AUDIT_SKIP_GO_CHECKS:-0}" = 1 ] && [ ! -x clients/bin/somewhere ]; then
  note "clients/bin/somewhere not built; skipped somewhere skills lint"
elif [ -x clients/bin/somewhere ] || command -v cargo >/dev/null 2>&1; then
  if run_somewhere skills lint >/dev/null; then pass "somewhere skills lint"; else fail "somewhere skills lint (a skill mentions a command or flag this build does not have)"; fi
fi

if [ "${SOMEWHERE_AUDIT_SKIP_GO_CHECKS:-0}" = 1 ]; then
  note "Go formatting, tests and vet are owned by the CI test job"
elif command -v go >/dev/null 2>&1; then
  fmt_bad=0
  test_bad=0
  for mod in runtime tools; do
    if [ -n "$(cd "$mod" && gofmt -l .)" ]; then fmt_bad=1; fi
    if ! (cd "$mod" && go test ./... && go vet ./...); then test_bad=1; fi
  done
  if [ "$fmt_bad" -eq 0 ]; then pass "Somewhere Go formatting"; else fail "Somewhere Go formatting"; fi
  if [ "$test_bad" -eq 0 ]; then pass "Somewhere unit tests and vet"; else fail "Somewhere unit tests or vet"; fi
else
  note "Go is unavailable; skipped Somewhere formatting, tests, and vet"
fi

printf '\nstatic audit: %d failure(s), %d note(s)\n' "$failures" "$notes"
[ "$failures" -eq 0 ]

#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
matrix="${script_dir}/provider-matrix.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/fake-forge" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_FORGE_LOG"
case "$1:$2" in
  provider:list)
    cat <<'OUT'
INSTANCE           OWNER  KIND         HEALTH  LOCALITY  MEMORY  BILLING  ECONOMICS
local*             local  firecracker  ok      local     57344   local    $0
boat               local  boat         ok      us        8192    pool     $0.036/h
boat-app-small  local  boat         ok      us        16384   pool     $0.018/h
exe                local  exe          ok      eu        65536   pool     $0.000/h
daytona            local  daytona      ok      eu        8192    payg     $0.067/h
OUT
    exit 0
    ;;
  provider:bench|provider:conform)
    if [ "$3" = "broken" ]; then
      echo "provider error" >&2
      exit 1
    fi
    echo "ok $3"
    exit 0
    ;;
esac
exit 0
SH
chmod +x "$tmp/fake-forge"

# 1. Auto-discovery picks one instance per healthy remote kind (boat, exe, daytona).
export FAKE_FORGE_LOG="$tmp/auto.log"
: >"$FAKE_FORGE_LOG"
out="$(SOMEWHERE_BIN="$tmp/fake-forge" "$matrix" --dry-run)"
printf '%s\n' "$out" | grep -q 'providers=3'
printf '%s\n' "$out" | grep -q 'boat: .* provider bench boat --mode generic'
printf '%s\n' "$out" | grep -q 'exe: .* provider bench exe --mode generic'
printf '%s\n' "$out" | grep -q 'daytona: .* provider bench daytona --mode generic'

# 2. Parallel bench execution succeeds when all providers pass.
export FAKE_FORGE_LOG="$tmp/pass.log"
: >"$FAKE_FORGE_LOG"
SOMEWHERE_BIN="$tmp/fake-forge" "$matrix" --providers boat,exe >/dev/null
[ "$(grep -c '^provider bench ' "$FAKE_FORGE_LOG")" -eq 2 ]

# 3. Failure in one provider propagates non-zero exit while still finishing others.
export FAKE_FORGE_LOG="$tmp/fail.log"
: >"$FAKE_FORGE_LOG"
set +e
SOMEWHERE_BIN="$tmp/fake-forge" "$matrix" --mode conform --providers boat,broken >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ]
[ "$(grep -c '^provider conform ' "$FAKE_FORGE_LOG")" -eq 2 ]

echo "provider-matrix.sh: ok"

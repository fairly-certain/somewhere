#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fanout="${script_dir}/remote-fanout.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# 1. Dry-run with explicit shards.
out="$("$fanout" --dry-run --provider boat -- 'echo one' 'echo two')"
printf '%s\n' "$out" | grep -q 'mode=ephemeral provider=boat'
printf '%s\n' "$out" | grep -q 'shards=2'
printf '%s\n' "$out" | grep -q 'shard\[1\]: echo one'
printf '%s\n' "$out" | grep -q 'shard\[2\]: echo two'

# 2. Dry-run with stress preset splits 200 runs across 10 shards (20 each).
stress_out="$("$fanout" --dry-run --pool forge-dev --preset stress --runs 200 --shards 10 --cmd 'echo ok')"
printf '%s\n' "$stress_out" | grep -q 'mode=pool pool=forge-dev shards=10'
[ "$(printf '%s\n' "$stress_out" | grep -c 'seq 1 20')" -eq 10 ]

# 3. End-to-end ephemeral fanout with fake forge CLI: creates, syncs, execs, destroys.
cat >"$tmp/fake-forge" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$FAKE_FORGE_LOG"
case "$1" in
  machine)
    case "$2" in
      create|cp|destroy) exit 0 ;;
    esac
    ;;
  pool)
    case "$2" in
      borrow)
        # Emit a unique machine name per invocation.
        n="$(wc -l <"$FAKE_FORGE_LOG")"
        printf '{"machine":"boat/pool-m%s"}\n' "$n"
        exit 0
        ;;
      return)
        exit 0
        ;;
    esac
    ;;
  exec)
    if printf '%s' "$*" | grep -q 'FAIL_ME'; then
      echo "simulated failure" >&2
      exit 7
    fi
    echo "ok"
    exit 0
    ;;
esac
exit 0
SH
chmod +x "$tmp/fake-forge"

export FAKE_FORGE_LOG="$tmp/ephemeral.log"
: >"$FAKE_FORGE_LOG"
SOMEWHERE_BIN="$tmp/fake-forge" "$fanout" --provider boat --prefix test --no-sync -- 'echo a' 'echo b' 'echo c' >/dev/null
[ "$(grep -c '^machine create ' "$FAKE_FORGE_LOG")" -eq 3 ]
[ "$(grep -c '^exec ' "$FAKE_FORGE_LOG")" -eq 3 ]
[ "$(grep -c '^machine destroy ' "$FAKE_FORGE_LOG")" -eq 3 ]

# 4. Failure in one shard propagates non-zero exit AND still destroys every sandbox.
export FAKE_FORGE_LOG="$tmp/fail.log"
: >"$FAKE_FORGE_LOG"
set +e
SOMEWHERE_BIN="$tmp/fake-forge" "$fanout" --provider boat --prefix failtest --no-sync -- 'echo ok' 'echo FAIL_ME' >/dev/null 2>&1
rc=$?
set -e
[ "$rc" -ne 0 ]
[ "$(grep -c '^machine create ' "$FAKE_FORGE_LOG")" -eq 2 ]
[ "$(grep -c '^machine destroy ' "$FAKE_FORGE_LOG")" -eq 2 ]

# 5. Pool mode borrows and returns every sandbox.
export FAKE_FORGE_LOG="$tmp/pool.log"
: >"$FAKE_FORGE_LOG"
SOMEWHERE_BIN="$tmp/fake-forge" "$fanout" --pool forge-dev --no-sync -- 'echo p1' 'echo p2' >/dev/null
[ "$(grep -c '^pool borrow forge-dev' "$FAKE_FORGE_LOG")" -eq 2 ]
[ "$(grep -c '^pool return forge-dev ' "$FAKE_FORGE_LOG")" -eq 2 ]

echo "remote-fanout.sh: ok"

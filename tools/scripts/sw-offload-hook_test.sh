#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hook="${script_dir}/../../clients/assets/provision/guest/sw-offload-hook.sh"
tmp="$(mktemp -d)"
server_pid=""
trap 'if [[ -n "$server_pid" ]]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi; rm -rf "$tmp"' EXIT

# 1. Fast path: non-matching commands exit 0 with zero output even if socket points to an unreachable path.
for cmd in "git status" "ls -la" "cargo fmt --check" "echo hello" "go version"; do
  out="$("$hook" "$cmd" 2>&1)"
  if [[ -n "$out" ]]; then
    echo "expected empty output for fast-path command '$cmd', got: $out" >&2
    exit 1
  fi
done

# Non-Bash Claude PreToolUse payload exits 0 with zero output.
out="$(printf '{"tool_name":"Read","tool_input":{"file_path":"README.md"}}' | "$hook" 2>&1)"
if [[ -n "$out" ]]; then
  echo "expected empty output for non-Bash tool payload, got: $out" >&2
  exit 1
fi

# 2. Unreachable/absent socket exits 0 gracefully with zero output even on heavy commands.
repo_plain="${tmp}/repo-plain"
mkdir -p "${repo_plain}/.git"
out="$(cd "$repo_plain" && SOMEWHERE_SOCKET="${tmp}/missing.sock" "$hook" "cargo test --workspace" 2>&1)"
if [[ -n "$out" ]]; then
  echo "expected empty output when socket is absent, got: $out" >&2
  exit 1
fi

# Spin up a tiny mock Unix-socket HTTP server for /v1/views/compute-brief.
sock="${tmp}/forge.sock"
mode_file="${tmp}/brief-mode"
printf 'quiet' >"$mode_file"
python3 - "$sock" "$mode_file" <<'PY' &
import http.server
import json
import os
import socket
import sys

sock_path, mode_path = sys.argv[1], sys.argv[2]
if os.path.exists(sock_path):
    os.unlink(sock_path)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("X-Sw-API") != "1":
            self.send_response(403)
            self.end_headers()
            return
        with open(mode_path, "r", encoding="utf-8") as fh:
            mode = fh.read().strip()
        band, load, jobs = ("quiet", 0.14, 0) if mode == "quiet" else ("saturated", 0.89, 2)
        if mode == "multi_pool_exe_first":
            band, load, jobs = ("saturated", 0.91, 2)
            pools = [
                {
                    "pool": "exe",
                    "kind": "exe",
                    "billing_model": "included_pool",
                    "profiles": [{"id": "exe-dev", "mem_mib": 8192}],
                },
                {
                    "pool": "boat",
                    "kind": "boat",
                    "billing_model": "included_pool",
                    "allowance_remaining_usd": 18.87,
                    "allowance_limit_usd": 20.0,
                    "profiles": [{"id": "boat-dev", "mem_mib": 16384}],
                },
            ]
        else:
            pools = [{
                "pool": "boat",
                "kind": "boat",
                "billing_model": "included_pool",
                "allowance_remaining_usd": 19.12,
                "allowance_limit_usd": 20.0
            }]
        payload = {
            "view": "compute-brief",
            "cursor": "dmn_1:1:1",
            "rows": [{
                "host": {"band": band, "cpu_load_ratio": load, "mem_available_mib": 9200, "active_heavy_jobs": jobs},
                "policy": {"auto_offload_tiers": ["included_pool"], "payg_requires_approval": True},
                "active_pools": pools
            }]
        }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return

class UnixHTTPServer(http.server.HTTPServer):
    address_family = socket.AF_UNIX
    def server_bind(self):
        self.socket.bind(self.server_address)
        self.server_name = "forged"
        self.server_port = 0

srv = UnixHTTPServer(sock_path, Handler)
srv.serve_forever()
PY
server_pid=$!

for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [[ -S "$sock" ]] && break
  python3 -c 'import time; time.sleep(0.02)'
done
[[ -S "$sock" ]] || { echo "mock unix socket did not appear" >&2; exit 1; }

# 3. Heavy command when host is quiet and no bound/manifest exists -> zero output.
out="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" "cargo test --workspace" 2>&1)"
if [[ -n "$out" ]]; then
  echo "expected quiet host with no bound/manifest to emit nothing, got: $out" >&2
  exit 1
fi

# 4. Heavy command when host is quiet AND matching .somewhere/workloads.yaml exists -> 1 advisory line.
repo_manifest="${tmp}/repo-manifest"
mkdir -p "${repo_manifest}/.git" "${repo_manifest}/.somewhere"
cat >"${repo_manifest}/.somewhere/workloads.yaml" <<'YAML'
version: 1
workloads:
  android-apk:
    command: ./gradlew assembleRelease
YAML
out_manifest="$(cd "$repo_manifest" && SOMEWHERE_SOCKET="$sock" "$hook" "./gradlew assembleRelease --secret-flag=super_secret_token_999" 2>&1)"
printf '%s\n' "$out_manifest" | grep -q '\[sw offload\] host=quiet'
printf '%s\n' "$out_manifest" | grep -q 'workloads.yaml matched'
printf '%s\n' "$out_manifest" | grep -q 'sw offload run --mode auto'

# Law 8: raw arguments or secret flags must NEVER appear in hook output.
if printf '%s' "$out_manifest" | grep -q 'super_secret_token_999'; then
  echo "Law 8 violation: secret argument leaked into hook output" >&2
  exit 1
fi
if printf '%s' "$out_manifest" | grep -q 'assembleRelease'; then
  echo "Law 8 violation: raw command arguments leaked into hook output" >&2
  exit 1
fi

# 5. Heavy command when host is quiet AND bound sandbox exists -> 1 advisory line.
repo_bound="${tmp}/repo-bound"
mkdir -p "${repo_bound}/.git"
printf 'target: boat-dev/rdev-feat\n' >"${repo_bound}/.git/sw-remote-dev.env"
out_bound="$(cd "$repo_bound" && SOMEWHERE_SOCKET="$sock" "$hook" "make -C cli targeted" 2>&1)"
printf '%s\n' "$out_bound" | grep -q 'bound sandbox available'

# 6. Heavy command when host is saturated (even in plain repo) + JSON stdin PreToolUse payload -> 1 advisory line, zero secret leakage.
printf 'saturated' >"$mode_file"
out_sat="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" <<<"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"TOKEN=dummy_token_abc docker build --build-arg KEY=secret_val .\"}}" 2>&1)"
printf '%s\n' "$out_sat" | grep -q '\[sw offload\] host=saturated'
printf '%s\n' "$out_sat" | grep -qF "pool=boat (\$19.12 left)"
if printf '%s' "$out_sat" | grep -qE 'dummy_token_abc|secret_val|build-arg'; then
  echo "Law 8 violation: env/args leaked from JSON stdin payload" >&2
  exit 1
fi

# Check all heavy command signatures trigger on saturated host.
for heavy in "./gradlew test" "cargo clippy" "mvn test" "npx playwright test" "make -C cli smoke"; do
  out_h="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" "$heavy" 2>&1)"
  printf '%s\n' "$out_h" | grep -q '\[sw offload\] host=saturated'
done

# 7. Pretty-printed multiline JSON PreToolUse stdin payload triggers advisory on Bash heavy command.
out_pretty="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" 2>&1 <<'JSON'
{
  "tool_name": "Bash",
  "tool_input": {
    "command": "cargo test --workspace"
  }
}
JSON
)"
printf '%s\n' "$out_pretty" | grep -q '\[sw offload\] host=saturated'

# Pretty-printed multiline non-Bash payload exits silently.
out_pretty_read="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" 2>&1 <<'JSON'
{
  "tool_name": "Read",
  "tool_input": {
    "file_path": "README.md"
  }
}
JSON
)"
if [[ -n "$out_pretty_read" ]]; then
  echo "expected empty output for multiline non-Bash payload, got: $out_pretty_read" >&2
  exit 1
fi

# 8. JSON stdin with escaped \n and \t separating leading env assignments still matches and never leaks secrets.
out_nl_env="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" <<<"{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"TOKEN=dummy_multiline_secret_999\\n\\tcargo test --workspace\"}}" 2>&1)"
printf '%s\n' "$out_nl_env" | grep -q '\[sw offload\] host=saturated'
if printf '%s' "$out_nl_env" | grep -q 'dummy_multiline_secret_999'; then
  echo "Law 8 violation: env secret leaked from newline-separated JSON command" >&2
  exit 1
fi

# 9. Multi-pool compute-brief where exe (no allowance) precedes boat ($18.87 left) does not attribute boat's balance to exe.
printf 'multi_pool_exe_first' >"$mode_file"
out_multi="$(cd "$repo_plain" && SOMEWHERE_SOCKET="$sock" "$hook" "cargo test --workspace" 2>&1)"
printf '%s\n' "$out_multi" | grep -q 'pool=exe ·'
if printf '%s' "$out_multi" | grep -q '18\.87'; then
  echo "multi-pool regression: boat allowance leaked onto pool=exe: $out_multi" >&2
  exit 1
fi

echo "sw-offload-hook.sh: ok"

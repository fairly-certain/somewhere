#!/usr/bin/env bash
# Probe internet-facing / edge TLS endpoints for TLS 1.3 hybrid post-quantum key exchange
# (X25519MLKEM768) using OpenSSL 3.5+.
#
# Designed for post-quantum readiness audits ("test each external service from outside and from
# inside your network" to detect TLS-inspecting appliances that silently disable hybrid PQ).
#
# Usage:
#   tools/scripts/check-pqc-endpoints.sh [--table|--markdown|--json] [--strict] [--timeout SEC] [host[:port] ...]
#
# Examples:
#   tools/scripts/check-pqc-endpoints.sh --markdown
#   tools/scripts/check-pqc-endpoints.sh --strict api.tailscale.com github.com
set -euo pipefail

# shellcheck source=lib/portable.sh
. "$(dirname "$0")/lib/portable.sh"

FORMAT="table"
STRICT=0
TIMEOUT=8
TLS_GROUPS="X25519MLKEM768:X25519:secp256r1"
TARGETS=()

DEFAULT_TARGETS=(
  "api.tailscale.com:443"
  "login.tailscale.com:443"
  "github.com:443"
  "api.github.com:443"
  "objects.githubusercontent.com:443"
  "cloudflare.com:443"
)

usage() {
  cat <<'EOF'
Usage: check-pqc-endpoints.sh [--table|--markdown|--json] [--strict] [--timeout SEC] [--groups LIST] [host[:port] ...]

Options:
  --table        Human-readable aligned table (default)
  --markdown     GitHub-flavored Markdown Yes/No table (for PQC readiness audits)
  --json         JSON array output
  --strict       Exit non-zero if any endpoint fails to negotiate a hybrid PQ group or fails cert verification
  --timeout SEC  Per-endpoint connect timeout in positive seconds (default: 8)
  --groups LIST  TLS groups to offer (default: X25519MLKEM768:X25519:secp256r1)
  -h, --help     Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --table) FORMAT="table"; shift ;;
    --markdown) FORMAT="markdown"; shift ;;
    --json) FORMAT="json"; shift ;;
    --strict) STRICT=1; shift ;;
    --timeout)
      [[ $# -ge 2 ]] || { echo "error: --timeout requires a value" >&2; exit 2; }
      TIMEOUT="$2"
      shift 2
      ;;
    --groups)
      [[ $# -ge 2 ]] || { echo "error: --groups requires a value" >&2; exit 2; }
      TLS_GROUPS="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      TARGETS+=("$1")
      shift
      ;;
  esac
done

if ! [[ "$TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  echo "error: --timeout must be a positive integer (got: $TIMEOUT)" >&2
  exit 2
fi

if [[ ${#TARGETS[@]} -eq 0 ]]; then
  TARGETS=("${DEFAULT_TARGETS[@]}")
fi

is_openssl_35_plus() {
  local bin="$1"
  local line product ver major minor
  line="$("$bin" version 2>/dev/null)" || return 1
  product="$(printf '%s' "$line" | awk '{print $1}')"
  ver="$(printf '%s' "$line" | awk '{print $2}')"
  # Require genuine OpenSSL (not LibreSSL, which lacks OpenSSL 3.5+ ML-KEM / -brief flags).
  [[ "$product" == "OpenSSL" ]] || return 1
  major="$(printf '%s' "$ver" | cut -d. -f1)"
  minor="$(printf '%s' "$ver" | cut -d. -f2)"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  if (( major > 3 )) || (( major == 3 && minor >= 5 )); then
    return 0
  fi
  return 1
}

find_openssl() {
  if [[ -n "${OPENSSL_BIN:-}" ]]; then
    if command -v "$OPENSSL_BIN" >/dev/null 2>&1 && is_openssl_35_plus "$OPENSSL_BIN"; then
      command -v "$OPENSSL_BIN"
      return 0
    fi
    echo "error: OPENSSL_BIN=${OPENSSL_BIN} is not a valid OpenSSL 3.5+ executable" >&2
    return 1
  fi
  local candidates=(
    "openssl"
    "/opt/homebrew/opt/openssl@3.5/bin/openssl"
    "/opt/homebrew/opt/openssl@3/bin/openssl"
    "/usr/local/opt/openssl@3.5/bin/openssl"
    "/usr/local/opt/openssl@3/bin/openssl"
  )
  for cand in "${candidates[@]}"; do
    if command -v "$cand" >/dev/null 2>&1 && is_openssl_35_plus "$cand"; then
      command -v "$cand"
      return 0
    fi
  done
  echo "error: OpenSSL 3.5+ is required to probe X25519MLKEM768 (install via 'brew install openssl@3.5' or set OPENSSL_BIN)" >&2
  return 1
}

OPENSSL="$(find_openssl)" || exit 2
OPENSSL_VER="$("$OPENSSL" version)"

run_with_timeout() {
  local sec="$1"
  shift
  bounded 2 "$sec" "$@" </dev/null 2>&1 || true
}

parse_target() {
  python3 - "$1" <<'PY'
import ipaddress, sys
from urllib.parse import urlsplit

raw = sys.argv[1].strip()
if not raw or any(ord(c) < 32 for c in raw):
    sys.exit("invalid target (empty or control characters)")

if "://" in raw:
    parsed = urlsplit(raw)
    host = parsed.hostname
    port = parsed.port or 443
else:
    # Handle [ipv6]:port, bare ipv6, host:port, or bare host.
    if raw.startswith("["):
        parsed = urlsplit("https://" + raw)
        host = parsed.hostname
        port = parsed.port or 443
    else:
        try:
            ipaddress.ip_address(raw)
            host, port = raw, 443
        except ValueError:
            parsed = urlsplit("https://" + raw)
            host = parsed.hostname
            port = parsed.port or 443

if not host or not (1 <= int(port) <= 65535):
    sys.exit(f"invalid target host/port: {raw}")

try:
    ip = ipaddress.ip_address(host)
    kind = "ip6" if ip.version == 6 else "ip4"
    connect = f"[{host}]:{port}" if ip.version == 6 else f"{host}:{port}"
except ValueError:
    kind = "dns"
    connect = f"{host}:{port}"

print(f"{host}\t{port}\t{kind}\t{connect}")
PY
}

is_hybrid_pq_group() {
  local g="$1"
  case "$g" in
    X25519MLKEM*|SecP*MLKEM*|*MLKEM*X25519*|*MLKEM*P256*|*MLKEM*P384*|X25519Kyber*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

probe_endpoint() {
  local raw="$1"
  local parsed host _port kind connect
  parsed="$(parse_target "$raw")" || {
    echo "error: ${parsed:-invalid target: $raw}" >&2
    exit 2
  }
  IFS=$'\t' read -r host _port kind connect <<<"$parsed"

  local s_args=(-tls1_3 -groups "$TLS_GROUPS" -connect "$connect" -brief)
  if [[ "$kind" == "dns" ]]; then
    # Enforce both SNI and X.509 hostname SAN verification (prevents CA-signed wrong-host MITM).
    s_args+=(-servername "$host" -verify_hostname "$host")
  else
    # RFC 6066 forbids IP literals in TLS SNI; verify against IP SAN instead.
    s_args+=(-verify_ip "$host")
  fi

  local out
  out="$(run_with_timeout "$TIMEOUT" "$OPENSSL" s_client "${s_args[@]}")"

  local proto kex verify_ok verify_err verify hybrid status
  proto="$(printf '%s\n' "$out" | awk -F': ' '/^Protocol version:/{print $2; exit}')"
  kex="$(printf '%s\n' "$out" | awk -F': ' '/^Peer Temp Key:/{print $2; exit} /^Server Temp Key:/{print $2; exit} /^Negotiated TLS1\.3 group:/{print $2; exit}')"
  verify_ok="$(printf '%s\n' "$out" | awk -F': ' '/^Verification:/{print $2; exit}')"
  verify_err="$(printf '%s\n' "$out" | awk -F': ' '/^Verification error:/{print $2; exit}')"

  if [[ -n "$verify_err" ]]; then
    verify="ERR:${verify_err}"
  elif [[ -n "$verify_ok" ]]; then
    verify="$verify_ok"
  else
    verify="FAILED"
  fi

  if [[ -z "$proto" ]]; then
    proto="CONNECT_FAILED"
    kex="none"
    hybrid="NO"
    status="action_needed"
  elif [[ "$verify" != "OK" ]]; then
    [[ -z "$kex" ]] && kex="unknown"
    hybrid="NO"
    status="cert_verify_failed"
  elif is_hybrid_pq_group "$kex"; then
    hybrid="YES"
    status="hybrid_on"
  else
    [[ -z "$kex" ]] && kex="unknown"
    hybrid="NO"
    status="action_needed"
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$connect" "$proto" "$kex" "$verify" "$hybrid" "$status"
}

RESULTS=()
FAILURES=0
for t in "${TARGETS[@]}"; do
  row="$(probe_endpoint "$t")"
  RESULTS+=("$row")
  IFS=$'\t' read -r _e _p _k _v _h _s <<<"$row"
  if [[ "$_h" != "YES" ]]; then
    FAILURES=$((FAILURES + 1))
  fi
done

case "$FORMAT" in
  table)
    echo "# OpenSSL: ${OPENSSL_VER} | Offered groups: ${TLS_GROUPS}"
    printf "%-38s %-14s %-24s %-16s %-8s %s\n" "ENDPOINT" "PROTOCOL" "NEGOTIATED_GROUP" "VERIFY" "HYBRID" "STATUS"
    for row in "${RESULTS[@]}"; do
      IFS=$'\t' read -r e p k v h s <<<"$row"
      printf "%-38s %-14s %-24s %-16s %-8s %s\n" "$e" "$p" "$k" "$v" "$h" "$s"
    done
    ;;
  markdown)
    echo "<!-- Probed with ${OPENSSL_VER}; groups=${TLS_GROUPS} -->"
    echo "| Endpoint | Protocol | Negotiated Group | Cert Verify | Hybrid PQ | Status |"
    echo "| --- | --- | --- | :---: | :---: | --- |"
    for row in "${RESULTS[@]}"; do
      IFS=$'\t' read -r e p k v h s <<<"$row"
      echo "| \`${e}\` | \`${p}\` | \`${k}\` | \`${v}\` | **${h}** | ${s} |"
    done
    ;;
  json)
    python3 - "${OPENSSL_VER}" "${TLS_GROUPS}" "${RESULTS[@]}" <<'PY'
import json, sys
ver, groups, *rows = sys.argv[1:]
items = []
for row in rows:
    endpoint, protocol, group, verify, hybrid, status = row.split("\t", 5)
    items.append({
        "endpoint": endpoint,
        "protocol": protocol,
        "negotiated_group": group,
        "cert_verified": verify == "OK",
        "cert_verify_detail": verify,
        "hybrid_pq": hybrid == "YES",
        "status": status,
    })
print(json.dumps({"openssl": ver, "offered_groups": groups, "results": items}, indent=2))
PY
    ;;
esac

if (( STRICT == 1 && FAILURES > 0 )); then
  exit 1
fi

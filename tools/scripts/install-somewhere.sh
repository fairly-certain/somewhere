#!/bin/sh
set -eu

# Zero-privilege, zero-gh public POSIX sh installer for Somewhere (`somewhere` / `sw` + `swd`).
# Designed for: curl -fsSL https://somewhere.fairlycertain.dev/install.sh | sh

GITHUB_RELEASES="https://github.com/fairly-certain/somewhere/releases"
DEFAULT_CHANNEL="stable"
DEFAULT_SIG_NAMESPACE="sw-release"
# Official release signing key (rotated alongside official_trust_roots.json at Epoch-0 v0.1.0).
DEFAULT_ALLOWED_SIGNER='release@fairlycertain.dev namespaces="sw-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINTDlkWlCOLEXlgd8ROugRUjH5RNnBYxRX39Wf6lR5GJ'

usage() {
  cat <<'EOF'
Usage: install-somewhere.sh [options]

Install a verified Somewhere release (`somewhere`, `sw`, `swd`, and host helpers)
without sudo and without GitHub CLI (`gh`).

Options:
  --version <vX.Y.Z>          Install a specific release tag (default: latest for channel)
  --channel <name>            Release channel: stable, beta, or canary (default: stable)
  --base-url <url>            Release root URL (https://... or file://...)
  --bin-dir <dir>             Directory for CLI links (default: $SOMEWHERE_BIN_DIR or ~/.local/bin)
  --install-root <dir>        Directory for releases (default: $SOMEWHERE_INSTALL_ROOT or ~/.local/share/somewhere)
  --trust-root <file>         OpenSSH allowed_signers file for SSHSIG verification
  --sig-namespace <ns>        OpenSSH signature namespace (default: sw-release)
  --skip-daemon               Skip running `somewhere admin daemon install`
  --check-doctor              Run `somewhere doctor` after daemon install and fail if it fails
  -h, --help                  Show this help

Environment variables:
  SOMEWHERE_INSTALL_ROOT, SOMEWHERE_BIN_DIR, SOMEWHERE_BASE_URL,
  SOMEWHERE_CHANNEL, SOMEWHERE_VERSION, SOMEWHERE_TRUST_ROOT,
  SOMEWHERE_SIG_NAMESPACE, SOMEWHERE_SKIP_DAEMON, SOMEWHERE_CHECK_DOCTOR
EOF
}

die() {
  printf 'somewhere installer: %s\n' "$*" >&2
  exit 1
}

strip_trailing_slash() {
  printf '%s' "$1" | sed 's:/*$::'
}

valid_stable_version() {
  LC_ALL=C awk -v v="$1" 'BEGIN {
    if (v ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) exit 0
    exit 1
  }'
}

valid_beta_version() {
  LC_ALL=C awk -v v="$1" 'BEGIN {
    if (v ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta\.(0|[1-9][0-9]*)$/) exit 0
    exit 1
  }'
}

valid_canary_version() {
  LC_ALL=C awk -v v="$1" 'BEGIN {
    if (v !~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-canary\.(0|[1-9][0-9]*)\.[0-9a-f]+$/) exit 1
    n = split(v, parts, ".")
    commit = parts[n]
    if (length(commit) < 7 || length(commit) > 40) exit 1
    exit 0
  }'
}

valid_any_release_version() {
  valid_stable_version "$1" || valid_beta_version "$1" || valid_canary_version "$1"
}

channel_allows_version() {
  _cav_chan="$1"
  _cav_ver="$2"
  case "$_cav_chan" in
    stable) valid_stable_version "$_cav_ver" ;;
    beta) valid_stable_version "$_cav_ver" || valid_beta_version "$_cav_ver" ;;
    canary) valid_any_release_version "$_cav_ver" ;;
    *) return 1 ;;
  esac
}

valid_sha256_hex() {
  LC_ALL=C awk -v h="$1" 'BEGIN {
    if (length(h) == 64 && h ~ /^[0-9a-f]+$/) exit 0
    exit 1
  }'
}

valid_plain_name() {
  LC_ALL=C awk -v n="$1" 'BEGIN {
    if (n ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/) exit 0
    exit 1
  }'
}

validate_url() {
  _vu_url="$1"
  _vu_allow_file="$2"
  LC_ALL=C awk -v u="$_vu_url" -v af="$_vu_allow_file" 'BEGIN {
    if (u == "" || u ~ /[[:space:]"'"'"'\\`<>]/) exit 1
    if (u ~ /^https:\/\/[^[:space:]]+$/) exit 0
    if (af == "1" && u ~ /^file:\/\/\/[^[:space:]]+$/) exit 0
    exit 1
  }'
}

fetch_url() {
  _fu_url="$1"
  _fu_dest="$2"
  _fu_allow_file="$3"
  validate_url "$_fu_url" "$_fu_allow_file" || die "refusing disallowed URL: $_fu_url"
  case "$_fu_url" in
    https://*)
      curl -fsSL --proto '=https' --tlsv1.3 -o "$_fu_dest" "$_fu_url"
      ;;
    file:///*)
      curl -fsSL --proto '=file' -o "$_fu_dest" "$_fu_url"
      ;;
    *)
      return 1
      ;;
  esac
}

compute_sha256() {
  _cs_file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_cs_file" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$_cs_file" | awk '{print tolower($1)}'
  fi
}

verify_file_sha256() {
  _vf_file="$1"
  _vf_want="$2"
  _vf_label="$3"
  valid_sha256_hex "$_vf_want" || die "invalid SHA-256 digest for $_vf_label"
  _vf_got="$(compute_sha256 "$_vf_file")" || die "cannot compute SHA-256 for $_vf_label"
  [ "$_vf_got" = "$_vf_want" ] || die "SHA-256 verification failed for $_vf_label (expected $_vf_want, got $_vf_got)"
}

verify_sshsig() {
  _vs_payload="$1"
  _vs_sig="$2"
  _vs_signers="$3"
  _vs_ns="$4"

  command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required to verify release signature $_vs_sig"
  [ -s "$_vs_sig" ] || die "release signature is empty"

  _vs_principals="$(ssh-keygen -Y find-principals -f "$_vs_signers" -s "$_vs_sig" 2>/dev/null || true)"
  [ -n "$_vs_principals" ] || die "release signature was not produced by a trusted signer"

  _vs_verified=0
  _vs_old_ifs="$IFS"
  IFS='
'
  for _vs_principal in $_vs_principals; do
    [ -n "$_vs_principal" ] || continue
    if ssh-keygen -Y verify -f "$_vs_signers" -I "$_vs_principal" -n "$_vs_ns" -s "$_vs_sig" <"$_vs_payload" >/dev/null 2>&1; then
      _vs_verified=1
      break
    fi
  done
  IFS="$_vs_old_ifs"

  [ "$_vs_verified" = "1" ] || die "SSHSIG verification failed for namespace '$_vs_ns'"
}

# Flattens a JSON object file into tab-separated `path<TAB>value` rows in pure POSIX awk.
# Handles compact or pretty-printed JSON, nested objects, strings with escapes, numbers, booleans, and null.
json_flatten() {
  LC_ALL=C awk '
    BEGIN { buf = "" }
    { buf = buf $0 "\n" }
    END {
      len = length(buf)
      pos = 1
      depth = 0
      parse_value("")
      skip_ws()
      if (pos <= len) exit 2
    }
    function skip_ws() {
      while (pos <= len) {
        c = substr(buf, pos, 1)
        if (c == " " || c == "\t" || c == "\n" || c == "\r") pos++
        else break
      }
    }
    function parse_string(    out, c, esc) {
      if (substr(buf, pos, 1) != "\"") exit 3
      pos++
      out = ""
      while (pos <= len) {
        c = substr(buf, pos, 1)
        pos++
        if (c == "\"") return out
        if (c == "\\") {
          if (pos > len) exit 4
          esc = substr(buf, pos, 1)
          pos++
          if (esc == "\"" || esc == "\\" || esc == "/") out = out esc
          else if (esc == "n") out = out "\n"
          else if (esc == "r") out = out "\r"
          else if (esc == "t") out = out "\t"
          else if (esc == "b") out = out "\b"
          else if (esc == "f") out = out "\f"
          else if (esc == "u") {
            if (pos + 3 > len) exit 4
            pos += 4
          } else exit 4
        } else {
          out = out c
        }
      }
      exit 5
    }
    function parse_value(path,    c, key, next_path, val, start) {
      skip_ws()
      if (pos > len) exit 6
      c = substr(buf, pos, 1)
      if (c == "{") {
        pos++
        skip_ws()
        if (substr(buf, pos, 1) == "}") { pos++; return }
        while (1) {
          skip_ws()
          key = parse_string()
          skip_ws()
          if (substr(buf, pos, 1) != ":") exit 7
          pos++
          next_path = (path == "" ? key : path "\034" key)
          parse_value(next_path)
          skip_ws()
          c = substr(buf, pos, 1)
          if (c == ",") { pos++; continue }
          if (c == "}") { pos++; return }
          exit 8
        }
      } else if (c == "[") {
        pos++
        skip_ws()
        if (substr(buf, pos, 1) == "]") { pos++; return }
        while (1) {
          parse_value(path "\034[]")
          skip_ws()
          c = substr(buf, pos, 1)
          if (c == ",") { pos++; continue }
          if (c == "]") { pos++; return }
          exit 9
        }
      } else if (c == "\"") {
        val = parse_string()
        gsub(/[\t\r\n]/, " ", val)
        printf "%s\t%s\n", path, val
      } else {
        start = pos
        while (pos <= len) {
          c = substr(buf, pos, 1)
          if (c == "," || c == "}" || c == "]" || c == " " || c == "\t" || c == "\n" || c == "\r") break
          pos++
        }
        val = substr(buf, start, pos - start)
        if (val == "") exit 10
        printf "%s\t%s\n", path, val
      }
    }
  ' "$1"
}

json_get() {
  _jg_flat="$1"
  _jg_key="$2"
  LC_ALL=C awk -F '\t' -v k="$_jg_key" '$1 == k { print $2; found = 1; exit } END { if (!found) exit 1 }' "$_jg_flat"
}

# Atomically replace a file symlink.
atomic_file_link() {
  _afl_target="$1"
  _afl_link="$2"
  _afl_tmp="$(mktemp "${_afl_link}.new.XXXXXX")" || return 1
  rm -f "$_afl_tmp"
  if ! ln -s "$_afl_target" "$_afl_tmp"; then
    rm -f "$_afl_tmp"
    return 1
  fi
  if ! mv -f "$_afl_tmp" "$_afl_link"; then
    rm -f "$_afl_tmp"
    return 1
  fi
}

# Atomically replace a directory symlink (avoids POSIX mv descending into an existing dir symlink).
atomic_dir_link() {
  _adl_target="$1"
  _adl_link="$2"
  _adl_tmp="$(mktemp "${_adl_link}.new.XXXXXX")" || return 1
  rm -f "$_adl_tmp"
  if ! ln -s "$_adl_target" "$_adl_tmp"; then
    rm -f "$_adl_tmp"
    return 1
  fi
  if mv -Tf "$_adl_tmp" "$_adl_link" 2>/dev/null; then
    return 0
  fi
  # BSD/macOS mv lacks -T: if destination is not an existing dir symlink, mv -f is atomic;
  # otherwise fall back to ln -sfn without moving inside the target directory.
  if [ ! -e "$_adl_link" ] && [ ! -L "$_adl_link" ]; then
    if mv -f "$_adl_tmp" "$_adl_link"; then
      return 0
    fi
  fi
  rm -f "$_adl_tmp"
  ln -sfn "$_adl_target" "$_adl_link"
}

managed_release_dir_link() {
  _mrd_link="$1"
  _mrd_target="$(readlink "$_mrd_link")" || return 1
  _mrd_prefix="${install_root}/releases/"
  case "$_mrd_target" in
    "${_mrd_prefix}"*) ;;
    *) return 1 ;;
  esac
  _mrd_ver="${_mrd_target#"$_mrd_prefix"}"
  case "$_mrd_ver" in
    */*|"") return 1 ;;
  esac
  valid_any_release_version "$_mrd_ver" || return 1
  [ ! -L "${install_root}/releases" ] && [ ! -L "$_mrd_target" ] && [ -d "$_mrd_target" ] || return 1
  printf '%s\n' "$_mrd_target"
}

managed_bin_link() {
  _mbl_link="$1"
  _mbl_target="$(readlink "$_mbl_link")" || return 1
  if [ "$_mbl_target" = "${install_root}/current/somewhere" ]; then
    if [ -L "${install_root}/current" ]; then
      managed_release_dir_link "${install_root}/current" >/dev/null || return 1
    elif [ -e "${install_root}/current" ]; then
      return 1
    fi
    return 0
  fi
  _mbl_prefix="${install_root}/releases/"
  case "$_mbl_target" in
    "${_mbl_prefix}"*/somewhere) ;;
    *) return 1 ;;
  esac
  _mbl_rel="${_mbl_target#"$_mbl_prefix"}"
  _mbl_ver="${_mbl_rel%/somewhere}"
  case "$_mbl_ver" in
    */*|"") return 1 ;;
  esac
  valid_any_release_version "$_mbl_ver" || return 1
  [ ! -L "${install_root}/releases" ] && [ ! -L "${install_root}/releases/${_mbl_ver}" ] && [ ! -L "$_mbl_target" ] || return 1
  return 0
}

canonical_dir() {
  _cd_dir="$1"
  if [ -d "$_cd_dir" ]; then
    (cd "$_cd_dir" 2>/dev/null && pwd -P) || strip_trailing_slash "$_cd_dir"
  else
    strip_trailing_slash "$_cd_dir"
  fi
}

# Inspect tar archive safely before extracting: reject absolute paths, `..`,
# subdirectories, symlinks, hardlinks, and any non-regular member.
verify_and_extract_tar() {
  _vet_archive="$1"
  _vet_dest="$2"

  _vet_list="$(tar -tzf "$_vet_archive")" || die "cannot list archive $_vet_archive"
  [ -n "$_vet_list" ] || die "archive $_vet_archive is empty"

  _vet_old_ifs="$IFS"
  IFS='
'
  for _vet_entry in $_vet_list; do
    _vet_clean="${_vet_entry#./}"
    if [ "$_vet_entry" = "." ] || [ "$_vet_entry" = "./" ]; then
      continue
    fi
    case "$_vet_entry" in
      /*|*/../*|../*|*/..|..)
        IFS="$_vet_old_ifs"
        die "archive $_vet_archive contains unsafe path: $_vet_entry"
        ;;
    esac
    case "$_vet_clean" in
      */*)
        IFS="$_vet_old_ifs"
        die "archive $_vet_archive contains unexpected nested path: $_vet_entry"
        ;;
    esac
    valid_plain_name "$_vet_clean" || {
      IFS="$_vet_old_ifs"
      die "archive $_vet_archive contains invalid filename: $_vet_entry"
    }
  done

  _vet_verbose="$(LC_ALL=C tar -tvzf "$_vet_archive")" || {
    IFS="$_vet_old_ifs"
    die "cannot inspect archive $_vet_archive"
  }
  for _vet_line in $_vet_verbose; do
    _vet_mode="$(printf '%s\n' "$_vet_line" | awk '{print $1}')"
    _vet_type="$(printf '%s' "$_vet_mode" | cut -c1)"
    case "$_vet_type" in
      -)
        ;;
      d)
        # Only root directory header (`.` or `./`) is permitted.
        _vet_name="$(printf '%s\n' "$_vet_line" | awk '{print $NF}')"
        if [ "$_vet_name" != "." ] && [ "$_vet_name" != "./" ]; then
          IFS="$_vet_old_ifs"
          die "archive $_vet_archive contains unexpected directory member: $_vet_name"
        fi
        ;;
      *)
        IFS="$_vet_old_ifs"
        die "archive $_vet_archive contains non-regular member ($_vet_mode)"
        ;;
    esac
  done
  IFS="$_vet_old_ifs"

  mkdir -p "$_vet_dest"
  tar -xzf "$_vet_archive" -C "$_vet_dest" || die "failed to extract $_vet_archive"

  for _vet_extracted in "$_vet_dest"/*; do
    [ -e "$_vet_extracted" ] || continue
    [ -f "$_vet_extracted" ] && [ ! -L "$_vet_extracted" ] && [ -s "$_vet_extracted" ] \
      || die "extracted member is not a non-empty regular file: $_vet_extracted"
    chmod 0755 "$_vet_extracted"
  done
}

# Returns (prints) conflicting foreign `sw` path if one exists at `${bin_dir}/sw`
# or earlier on `$PATH` (or anywhere on `$PATH` if `${bin_dir}` is not on `$PATH`).
detect_sw_conflict() {
  _dsc_bin_dir="$1"
  _dsc_sw_link="${_dsc_bin_dir}/sw"

  # 1. Check an unmanaged file/symlink directly at `${bin_dir}/sw`.
  if [ -e "$_dsc_sw_link" ] || [ -L "$_dsc_sw_link" ]; then
    if [ ! -L "$_dsc_sw_link" ] || ! managed_bin_link "$_dsc_sw_link"; then
      printf '%s\n' "$_dsc_sw_link"
      return 0
    fi
  fi

  # 2. Scan every $PATH entry in precedence order, including POSIX empty components
  #    (leading `:`, middle `::`, and trailing `:`, each of which means `.`).
  _dsc_norm_bin="$(canonical_dir "$_dsc_bin_dir")"
  if [ -n "${PATH:-}" ]; then
    _dsc_rem="$PATH"
    while :; do
      case "$_dsc_rem" in
        *:*)
          _dsc_entry="${_dsc_rem%%:*}"
          _dsc_rem="${_dsc_rem#*:}"
          _dsc_more=1
          ;;
        *)
          _dsc_entry="$_dsc_rem"
          _dsc_rem=""
          _dsc_more=0
          ;;
      esac
      [ -n "$_dsc_entry" ] || _dsc_entry="."
      _dsc_norm_entry="$(canonical_dir "$_dsc_entry")"
      if [ "$_dsc_norm_entry" != "$_dsc_norm_bin" ]; then
        _dsc_cand="${_dsc_entry}/sw"
        if [ -x "$_dsc_cand" ] && [ ! -d "$_dsc_cand" ]; then
          if [ ! -L "$_dsc_cand" ] || ! managed_bin_link "$_dsc_cand"; then
            printf '%s\n' "$_dsc_cand"
            return 0
          fi
        fi
      fi
      [ "$_dsc_more" -eq 1 ] || break
    done
  fi
  return 1
}

# Returns (prints) the first executable `<bin_name>` on $PATH strictly before `<bin_dir>`
# that would shadow `${bin_dir}/<bin_name>`. Ignores directories resolving to the same
# canonical path as `<bin_dir>`.
detect_path_shadow() {
  _dps_name="$1"
  _dps_bin_dir="$2"
  _dps_norm_bin="$(canonical_dir "$_dps_bin_dir")"
  [ -n "${PATH:-}" ] || return 1
  _dps_rem="$PATH"
  while :; do
    case "$_dps_rem" in
      *:*)
        _dps_entry="${_dps_rem%%:*}"
        _dps_rem="${_dps_rem#*:}"
        _dps_more=1
        ;;
      *)
        _dps_entry="$_dps_rem"
        _dps_rem=""
        _dps_more=0
        ;;
    esac
    [ -n "$_dps_entry" ] || _dps_entry="."
    _dps_norm_entry="$(canonical_dir "$_dps_entry")"
    if [ "$_dps_norm_entry" = "$_dps_norm_bin" ]; then
      return 1
    fi
    _dps_cand="${_dps_entry}/${_dps_name}"
    if [ -x "$_dps_cand" ] && [ ! -d "$_dps_cand" ]; then
      printf '%s\n' "$_dps_cand"
      return 0
    fi
    [ "$_dps_more" -eq 1 ] || break
  done
  return 1
}

version_output_matches() {
  _vom_out="$1"
  _vom_ver="$2"
  _vom_bare="${_vom_ver#v}"
  LC_ALL=C awk -v out="$_vom_out" -v ver="$_vom_ver" -v bare="$_vom_bare" 'BEGIN {
    esc_ver = ver; gsub(/\./, "\\.", esc_ver); gsub(/-/, "\\-", esc_ver)
    esc_bare = bare; gsub(/\./, "\\.", esc_bare); gsub(/-/, "\\-", esc_bare)
    if (out ~ ("(^|[^0-9A-Za-z._-])" esc_ver "($|[^0-9A-Za-z._-])")) exit 0
    if (out ~ ("(^|[^0-9A-Za-z._-])" esc_bare "($|[^0-9A-Za-z._-])")) exit 0
    exit 1
  }'
}

requested_version="${SOMEWHERE_VERSION:-}"
channel="${SOMEWHERE_CHANNEL:-$DEFAULT_CHANNEL}"
base_url="${SOMEWHERE_BASE_URL:-}"
bin_dir="${SOMEWHERE_BIN_DIR:-${HOME}/.local/bin}"
install_root="${SOMEWHERE_INSTALL_ROOT:-${HOME}/.local/share/somewhere}"
trust_root="${SOMEWHERE_TRUST_ROOT:-}"
sig_namespace="${SOMEWHERE_SIG_NAMESPACE:-$DEFAULT_SIG_NAMESPACE}"
skip_daemon="${SOMEWHERE_SKIP_DAEMON:-0}"
check_doctor="${SOMEWHERE_CHECK_DOCTOR:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      requested_version="$2"
      shift 2
      ;;
    --version=*)
      requested_version="${1#--version=}"
      shift
      ;;
    --channel)
      [ "$#" -ge 2 ] || die "--channel requires a value"
      channel="$2"
      shift 2
      ;;
    --channel=*)
      channel="${1#--channel=}"
      shift
      ;;
    --base-url)
      [ "$#" -ge 2 ] || die "--base-url requires a value"
      base_url="$2"
      shift 2
      ;;
    --base-url=*)
      base_url="${1#--base-url=}"
      shift
      ;;
    --bin-dir)
      [ "$#" -ge 2 ] || die "--bin-dir requires a value"
      bin_dir="$2"
      shift 2
      ;;
    --bin-dir=*)
      bin_dir="${1#--bin-dir=}"
      shift
      ;;
    --install-root)
      [ "$#" -ge 2 ] || die "--install-root requires a value"
      install_root="$2"
      shift 2
      ;;
    --install-root=*)
      install_root="${1#--install-root=}"
      shift
      ;;
    --trust-root)
      [ "$#" -ge 2 ] || die "--trust-root requires a value"
      trust_root="$2"
      shift 2
      ;;
    --trust-root=*)
      trust_root="${1#--trust-root=}"
      shift
      ;;
    --sig-namespace)
      [ "$#" -ge 2 ] || die "--sig-namespace requires a value"
      sig_namespace="$2"
      shift 2
      ;;
    --sig-namespace=*)
      sig_namespace="${1#--sig-namespace=}"
      shift
      ;;
    --skip-daemon)
      skip_daemon=1
      shift
      ;;
    --check-doctor)
      check_doctor=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

case "$channel" in
  stable|beta|canary) ;;
  *) die "invalid channel '$channel' (expected stable, beta, or canary)" ;;
esac

if [ -n "$requested_version" ]; then
  channel_allows_version "$channel" "$requested_version" \
    || die "version '$requested_version' is invalid for channel '$channel'"
fi

# Stable and pinned installs use the assets produced by the release workflows.
# An explicit mirror retains its channels/<channel>.json and releases/<tag>/ layout.
public_release=0
if [ -z "$base_url" ]; then
  base_url="$GITHUB_RELEASES"
  public_release=1
fi
base_url="$(strip_trailing_slash "$base_url")"
allow_file_urls=0
case "$base_url" in
  file:///*) allow_file_urls=1 ;;
esac
validate_url "$base_url" "$allow_file_urls" \
  || die "base URL must be https:// (or file:/// for local fixtures), got: $base_url"

bin_dir="$(strip_trailing_slash "$bin_dir")"
install_root="$(strip_trailing_slash "$install_root")"
[ -n "$bin_dir" ] || die "--bin-dir must not be empty"
[ -n "$install_root" ] || die "--install-root must not be empty"
[ -n "$sig_namespace" ] || die "--sig-namespace must not be empty"

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
host_arch="$(uname -m)"
case "$host_arch" in
  arm64|aarch64) host_arch="arm64" ;;
  x86_64|amd64) host_arch="amd64" ;;
esac
host_platform="${host_os}-${host_arch}"
case "$host_platform" in
  darwin-arm64|darwin-amd64|linux-arm64|linux-amd64) ;;
  *) die "unsupported host platform '${host_platform}' (supported: darwin-arm64, darwin-amd64, linux-arm64, linux-amd64)" ;;
esac
archive_platform="${host_os}_${host_arch}"

command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
  die "sha256sum or shasum is required"
fi

trust_root_explicit=0
if [ -n "$trust_root" ]; then
  [ -f "$trust_root" ] && [ -r "$trust_root" ] || die "trust root file is missing or unreadable: $trust_root"
  trust_root_explicit=1
fi

# Pre-flight unmanaged path checks before downloading anything.
releases_dir="${install_root}/releases"
current_link="${install_root}/current"
previous_link="${install_root}/previous"
somewhere_link="${bin_dir}/somewhere"
sw_link="${bin_dir}/sw"

[ ! -L "$releases_dir" ] || die "refusing to install through an unmanaged releases symlink: $releases_dir"
if [ -e "$current_link" ] || [ -L "$current_link" ]; then
  if [ ! -L "$current_link" ]; then
    die "refusing to replace unmanaged current path: $current_link"
  fi
  managed_release_dir_link "$current_link" >/dev/null \
    || die "refusing to trust unmanaged current symlink: $current_link"
fi
if [ -e "$somewhere_link" ] || [ -L "$somewhere_link" ]; then
  if [ ! -L "$somewhere_link" ]; then
    die "refusing to overwrite unmanaged file: $somewhere_link"
  fi
  managed_bin_link "$somewhere_link" \
    || die "refusing to overwrite unmanaged symlink: $somewhere_link"
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-install.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

if [ "$trust_root_explicit" = "1" ]; then
  signers_file="$trust_root"
else
  signers_file="${work_dir}/allowed_signers"
  printf '%s\n' "$DEFAULT_ALLOWED_SIGNER" >"$signers_file"
fi

# Step 1: Resolve release version and URLs.
resolved_version="$requested_version"
manifest_url=""
signature_url=""
assets_base_url=""

if [ "$public_release" = 1 ] && [ -z "$resolved_version" ] && [ "$channel" != stable ]; then
  # GitHub's "latest" excludes prereleases. Its anonymous API lists published
  # releases newest first. Inspect only top-level release tags, never asset names.
  page=1
  while [ "$page" -le 5 ]; do
    fetch_url "https://api.github.com/repos/fairly-certain/somewhere/releases?per_page=100&page=${page}" "${work_dir}/tags.json" 0 \
      || die "failed to list published releases for ${channel}"
    json_flatten "${work_dir}/tags.json" >"${work_dir}/tags.flat" || die "invalid GitHub release list"
    awk -F '\t' '$1 == "\034[]\034tag_name" { print $2 }' "${work_dir}/tags.flat" >"${work_dir}/tags"
    while IFS= read -r tag; do
      if channel_allows_version "$channel" "$tag"; then resolved_version="$tag"; break; fi
    done <"${work_dir}/tags"
    [ -z "$resolved_version" ] && [ -s "${work_dir}/tags" ] || break
    page=$((page + 1))
  done
  [ -n "$resolved_version" ] || die "no published release found for ${channel}"
fi

if [ -z "$resolved_version" ]; then
  channel_url="${base_url}/channels/${channel}.json"
  if [ "$public_release" = 1 ]; then
    channel_url="${GITHUB_RELEASES}/latest/download/channel-stable.json"
  fi
  fetch_url "$channel_url" "${work_dir}/channel.json" "$allow_file_urls" \
    || die "failed to fetch channel metadata from ${channel_url}"
  json_flatten "${work_dir}/channel.json" >"${work_dir}/channel.flat" \
    || die "channel metadata is not valid JSON: ${channel_url}"

  channel_reported="$(json_get "${work_dir}/channel.flat" "channel" || true)"
  if [ -n "$channel_reported" ] && [ "$channel_reported" != "$channel" ]; then
    die "channel metadata reported '${channel_reported}', expected '${channel}'"
  fi
  resolved_version="$(json_get "${work_dir}/channel.flat" "version" || true)"
  [ -n "$resolved_version" ] || die "channel metadata does not name a release version"
  channel_allows_version "$channel" "$resolved_version" \
    || die "channel '${channel}' resolved invalid version '${resolved_version}'"

  manifest_url="$(json_get "${work_dir}/channel.flat" "manifest_url" || true)"
  signature_url="$(json_get "${work_dir}/channel.flat" "signature_url" || true)"
  assets_base_url="$(json_get "${work_dir}/channel.flat" "assets_base_url" || true)"
  if [ -z "$assets_base_url" ]; then
    assets_base_url="${base_url}/releases/${resolved_version}"
  fi
  assets_base_url="$(strip_trailing_slash "$assets_base_url")"
  validate_url "$assets_base_url" "$allow_file_urls" \
    || die "channel metadata returned disallowed assets_base_url: $assets_base_url"
  if [ -n "$manifest_url" ]; then
    validate_url "$manifest_url" "$allow_file_urls" \
      || die "channel metadata returned disallowed manifest_url: $manifest_url"
  fi
  if [ -n "$signature_url" ]; then
    validate_url "$signature_url" "$allow_file_urls" \
      || die "channel metadata returned disallowed signature_url: $signature_url"
  fi
fi

if [ "$public_release" = 1 ]; then
  assets_base_url="${GITHUB_RELEASES}/download/${resolved_version}"
  manifest_url="${assets_base_url}/release-manifest.json"
  signature_url="${assets_base_url}/release-manifest.sig"
fi

version_dir="${releases_dir}/${resolved_version}"
[ ! -L "$version_dir" ] || die "refusing to install through an unmanaged version symlink: $version_dir"

# Step 2: Fetch and verify release-manifest.json (preferred) or checksums.txt.
used_manifest=0
manifest_file="${work_dir}/release-manifest.json"
sig_file="${work_dir}/release-manifest.sig"

if [ -n "$manifest_url" ]; then
  fetch_url "$manifest_url" "$manifest_file" "$allow_file_urls" \
    || die "failed to download release manifest from ${manifest_url}"
  used_manifest=1
else
  if fetch_url "${base_url}/releases/${resolved_version}/release-manifest.json" "$manifest_file" "$allow_file_urls" 2>/dev/null; then
    assets_base_url="${base_url}/releases/${resolved_version}"
    used_manifest=1
  elif fetch_url "${base_url}/release-manifest.json" "$manifest_file" "$allow_file_urls" 2>/dev/null; then
    assets_base_url="${base_url}"
    used_manifest=1
  fi
fi

mkdir -p "${work_dir}/archives" "${work_dir}/extracted"

binary_version="$resolved_version"
if [ "$used_manifest" = "1" ]; then
  if [ -n "$signature_url" ]; then
    fetch_url "$signature_url" "$sig_file" "$allow_file_urls" \
      || die "failed to download required release manifest signature from ${signature_url}"
  else
    fetch_url "${assets_base_url}/release-manifest.sig" "$sig_file" "$allow_file_urls" 2>/dev/null \
      || die "release-manifest.sig is missing (signed release metadata is required)"
  fi
  verify_sshsig "$manifest_file" "$sig_file" "$signers_file" "$sig_namespace"

  json_flatten "$manifest_file" >"${work_dir}/manifest.flat" \
    || die "release-manifest.json is not valid JSON"

  manifest_version="$(json_get "${work_dir}/manifest.flat" "version" || true)"
  [ "$manifest_version" = "$resolved_version" ] \
    || die "release manifest version '${manifest_version}' does not match expected '${resolved_version}'"

  # Promotion preserves the binary built for the original signed release.
  build_version="$(json_get "${work_dir}/manifest.flat" "build_version" || true)"
  if [ -n "$build_version" ]; then
    valid_any_release_version "$build_version" || die "invalid build version in signed manifest"
    binary_version="$build_version"
  fi

  manifest_channel="$(json_get "${work_dir}/manifest.flat" "channel" || true)"
  if [ -n "$manifest_channel" ]; then
    case "$channel" in
      stable) [ "$manifest_channel" = "stable" ] || die "manifest channel '${manifest_channel}' is not allowed on stable" ;;
      beta)
        [ "$manifest_channel" = "stable" ] || [ "$manifest_channel" = "beta" ] \
          || die "manifest channel '${manifest_channel}' is not allowed on beta"
        ;;
      canary)
        [ "$manifest_channel" = "stable" ] || [ "$manifest_channel" = "beta" ] || [ "$manifest_channel" = "canary" ] \
          || die "manifest channel '${manifest_channel}' is not allowed on canary"
        ;;
    esac
  fi

  # Extract platform components: <component>\t<archive>\t<archive_sha256>\t<binary>\t<binary_sha256>
  LC_ALL=C awk -F '\t' -v plat="$host_platform" '
    BEGIN { sep = "\034"; prefix = "platforms" sep plat sep "components" sep }
    index($1, prefix) == 1 {
      rest = substr($1, length(prefix) + 1)
      pos = index(rest, sep)
      if (pos <= 1) next
      comp = substr(rest, 1, pos - 1)
      field = substr(rest, pos + 1)
      comps[comp] = 1
      data[comp, field] = $2
    }
    END {
      for (c in comps) {
        printf "%s\t%s\t%s\t%s\t%s\n", c, data[c, "archive"], data[c, "archive_sha256"], data[c, "binary"], data[c, "binary_sha256"]
      }
    }
  ' "${work_dir}/manifest.flat" | LC_ALL=C sort >"${work_dir}/components.tsv"

  [ -s "${work_dir}/components.tsv" ] \
    || die "release manifest contains no components for ${host_platform}"

  : >"${work_dir}/downloaded.list"
  while IFS="$(printf '\t')" read -r comp_name comp_archive comp_archive_sha comp_binary comp_binary_sha; do
    [ -n "$comp_name" ] || continue
    valid_plain_name "$comp_archive" || die "invalid archive name in manifest for ${comp_name}: ${comp_archive}"
    valid_sha256_hex "$comp_archive_sha" || die "invalid archive_sha256 in manifest for ${comp_name}"
    valid_plain_name "$comp_binary" || die "invalid binary name in manifest for ${comp_name}: ${comp_binary}"
    if [ -n "$comp_binary_sha" ]; then
      valid_sha256_hex "$comp_binary_sha" || die "invalid binary_sha256 in manifest for ${comp_name}"
    fi

    if ! grep -Fqx "$comp_archive" "${work_dir}/downloaded.list"; then
      fetch_url "${assets_base_url}/${comp_archive}" "${work_dir}/archives/${comp_archive}" "$allow_file_urls" \
        || die "failed to download release archive ${comp_archive}"
      verify_file_sha256 "${work_dir}/archives/${comp_archive}" "$comp_archive_sha" "$comp_archive"
      verify_and_extract_tar "${work_dir}/archives/${comp_archive}" "${work_dir}/extracted"
      printf '%s\n' "$comp_archive" >>"${work_dir}/downloaded.list"
    fi

    [ -f "${work_dir}/extracted/${comp_binary}" ] && [ ! -L "${work_dir}/extracted/${comp_binary}" ] \
      || die "archive ${comp_archive} did not provide expected binary ${comp_binary}"
    if [ -n "$comp_binary_sha" ]; then
      verify_file_sha256 "${work_dir}/extracted/${comp_binary}" "$comp_binary_sha" "$comp_binary"
    fi
  done <"${work_dir}/components.tsv"
else
  checksums_file="${work_dir}/checksums.txt"
  checksums_sig="${work_dir}/checksums.txt.sig"
  if fetch_url "${base_url}/releases/${resolved_version}/checksums.txt" "$checksums_file" "$allow_file_urls" 2>/dev/null; then
    assets_base_url="${base_url}/releases/${resolved_version}"
  elif fetch_url "${base_url}/checksums.txt" "$checksums_file" "$allow_file_urls" 2>/dev/null; then
    assets_base_url="${base_url}"
  else
    die "failed to download release-manifest.json or checksums.txt for ${resolved_version}"
  fi

  fetch_url "${assets_base_url}/checksums.txt.sig" "$checksums_sig" "$allow_file_urls" 2>/dev/null \
    || die "checksums.txt.sig is missing (signed release metadata is required)"
  verify_sshsig "$checksums_file" "$checksums_sig" "$signers_file" "$sig_namespace"

  # Validate checksums.txt strictly: every non-blank line must be `<64-hex>  <filename>`, no duplicate filenames.
  LC_ALL=C awk '
    /^[[:space:]]*$/ { next }
    NF != 2 { exit 2 }
    {
      sum = tolower($1)
      name = $2
      sub(/^\*/, "", name)
      if (length(sum) != 64 || sum !~ /^[0-9a-f]+$/) exit 3
      if (name in seen) exit 4
      seen[name] = sum
      printf "%s\t%s\n", name, sum
    }
  ' "$checksums_file" >"${work_dir}/checksums.tsv" || die "checksums.txt is malformed or contains duplicate entries"

  primary_archive="somewhere_${archive_platform}.tar.gz"
  primary_sha="$(LC_ALL=C awk -F '\t' -v n="$primary_archive" '$1 == n { print $2; found = 1; exit } END { if (!found) exit 1 }' "${work_dir}/checksums.tsv" || true)"
  [ -n "$primary_sha" ] || die "checksums.txt does not contain an entry for ${primary_archive}"

  fetch_url "${assets_base_url}/${primary_archive}" "${work_dir}/archives/${primary_archive}" "$allow_file_urls" \
    || die "failed to download ${primary_archive}"
  verify_file_sha256 "${work_dir}/archives/${primary_archive}" "$primary_sha" "$primary_archive"
  verify_and_extract_tar "${work_dir}/archives/${primary_archive}" "${work_dir}/extracted"

  # Support split swd archive if listed alongside somewhere archive in checksums.txt.
  daemon_archive="swd_${archive_platform}.tar.gz"
  daemon_sha="$(LC_ALL=C awk -F '\t' -v n="$daemon_archive" '$1 == n { print $2; found = 1; exit } END { if (!found) exit 1 }' "${work_dir}/checksums.tsv" || true)"
  if [ -n "$daemon_sha" ]; then
    fetch_url "${assets_base_url}/${daemon_archive}" "${work_dir}/archives/${daemon_archive}" "$allow_file_urls" \
      || die "failed to download ${daemon_archive}"
    verify_file_sha256 "${work_dir}/archives/${daemon_archive}" "$daemon_sha" "$daemon_archive"
    verify_and_extract_tar "${work_dir}/archives/${daemon_archive}" "${work_dir}/extracted"
  fi
fi

# Step 3: Smoke-test extracted binaries before mutating install_root or bin_dir.
extracted_somewhere="${work_dir}/extracted/somewhere"
[ -f "$extracted_somewhere" ] && [ ! -L "$extracted_somewhere" ] && [ -s "$extracted_somewhere" ] \
  || die "release archive did not contain a valid 'somewhere' executable"
chmod 0755 "$extracted_somewhere"

version_out="$("$extracted_somewhere" --version 2>&1)" \
  || die "downloaded 'somewhere' binary failed '--version' smoke check"
version_output_matches "$version_out" "$binary_version" \
  || die "downloaded 'somewhere' reported unexpected version: ${version_out} (expected ${binary_version})"

if [ -e "${work_dir}/extracted/swd" ]; then
  [ -f "${work_dir}/extracted/swd" ] && [ ! -L "${work_dir}/extracted/swd" ] && [ -s "${work_dir}/extracted/swd" ] \
    || die "release archive contains an invalid 'swd' file"
  chmod 0755 "${work_dir}/extracted/swd"
fi

# Step 4: Stage release directory under ${install_root}/releases/${resolved_version}/.
mkdir -p "$releases_dir"
if [ ! -e "$version_dir" ]; then
  stage_dir="$(mktemp -d "${releases_dir}/.${resolved_version}.XXXXXX")"
  for bin_file in "${work_dir}/extracted"/*; do
    [ -f "$bin_file" ] || continue
    bin_name="$(basename "$bin_file")"
    cp "$bin_file" "${stage_dir}/${bin_name}"
    chmod 0755 "${stage_dir}/${bin_name}"
  done
  mv "$stage_dir" "$version_dir"
else
  [ -d "$version_dir" ] && [ ! -L "$version_dir" ] \
    || die "refusing to use unmanaged release path: $version_dir"
  for bin_file in "${work_dir}/extracted"/*; do
    [ -f "$bin_file" ] || continue
    bin_name="$(basename "$bin_file")"
    installed_file="${version_dir}/${bin_name}"
    if [ -e "$installed_file" ] || [ -L "$installed_file" ]; then
      if [ -L "$installed_file" ] || ! cmp -s "$installed_file" "$bin_file"; then
        die "installed ${bin_name} at ${installed_file} differs from verified release ${resolved_version}"
      fi
    else
      cp "$bin_file" "$installed_file"
      chmod 0755 "$installed_file"
    fi
  done
fi

[ ! -L "$releases_dir" ] && [ ! -L "$version_dir" ] && [ -f "${version_dir}/somewhere" ] && [ ! -L "${version_dir}/somewhere" ] && [ -x "${version_dir}/somewhere" ] \
  || die "refusing to activate unmanaged release target: ${version_dir}/somewhere"

# Step 5: Atomically flip `${install_root}/current` (preserving `${install_root}/previous`).
old_current=""
previous_changed=0
had_previous=0
old_previous=""

if [ -L "$current_link" ]; then
  old_current="$(managed_release_dir_link "$current_link")" \
    || die "refusing to trust unmanaged current symlink: $current_link"
  if [ "$old_current" != "$version_dir" ]; then
    if [ -e "$previous_link" ] || [ -L "$previous_link" ]; then
      if [ ! -L "$previous_link" ]; then
        die "refusing to replace unmanaged rollback path: $previous_link"
      fi
      old_previous="$(managed_release_dir_link "$previous_link")" \
        || die "refusing to trust unmanaged rollback symlink: $previous_link"
      had_previous=1
    fi
    atomic_dir_link "$old_current" "$previous_link" || die "cannot stage rollback link at $previous_link"
    previous_changed=1
  fi
fi

if ! atomic_dir_link "$version_dir" "$current_link"; then
  if [ "$previous_changed" = "1" ]; then
    if [ "$had_previous" = "1" ]; then
      atomic_dir_link "$old_previous" "$previous_link" || true
    else
      rm -f "$previous_link"
    fi
  fi
  die "cannot activate Somewhere ${resolved_version} at ${current_link}"
fi

# Step 6: Link guaranteed `${bin_dir}/somewhere` and apply loud-on-conflict `sw` shim rule.
mkdir -p "$bin_dir"
atomic_file_link "${current_link}/somewhere" "$somewhere_link" \
  || die "cannot link ${somewhere_link} -> ${current_link}/somewhere"

sw_conflict="$(detect_sw_conflict "$bin_dir" || true)"
sw_linked=0
if [ -n "$sw_conflict" ]; then
  cat >&2 <<EOF

========================================================================
WARNING: Conflicting 'sw' executable detected at:
  ${sw_conflict}

Somewhere did NOT overwrite or shadow your existing 'sw' command.
The guaranteed 'somewhere' binary is installed and ready at:
  ${somewhere_link}

To use 'sw' in your interactive shell without touching ${sw_conflict}, add:
  alias sw=somewhere
========================================================================

EOF
else
  atomic_file_link "${current_link}/somewhere" "$sw_link" \
    || die "cannot link ${sw_link} -> ${current_link}/somewhere"
  sw_linked=1
fi

printf 'Installed Somewhere %s (%s)\n' "$resolved_version" "$host_platform"
printf '  Release:   %s\n' "$version_dir"
printf '  Binary:    %s -> %s\n' "$somewhere_link" "${current_link}/somewhere"
if [ "$sw_linked" = "1" ]; then
  printf '  CLI shim:  %s -> %s\n' "$sw_link" "${current_link}/somewhere"
else
  printf '  CLI shim:  skipped due to conflict at %s (use: alias sw=somewhere)\n' "$sw_conflict"
fi

# Step 7: Optional daemon installation (`somewhere admin daemon install`).
if [ "$skip_daemon" = "1" ]; then
  printf '  Daemon:    skipped (--skip-daemon); run '\''%s admin daemon install'\'' to start swd\n' "$somewhere_link"
  if [ "$check_doctor" = "1" ]; then
    printf '  Doctor:    skipped (--skip-daemon)\n'
  fi
elif [ -x "${current_link}/swd" ]; then
  daemon_rc=0
  "$somewhere_link" admin daemon install || daemon_rc=$?
  if [ "$daemon_rc" -ne 0 ]; then
    die "'${somewhere_link} admin daemon install' exited with status ${daemon_rc}; retry once your user service manager is available"
  fi
  if [ "$check_doctor" = "1" ]; then
    doctor_rc=0
    "$somewhere_link" doctor || doctor_rc=$?
    if [ "$doctor_rc" -ne 0 ]; then
      die "'${somewhere_link} doctor' exited with status ${doctor_rc}; resolve the readiness checks above"
    fi
  else
    if [ "$sw_linked" = "1" ]; then
      printf '  Next:      run '\''sw doctor'\'' to verify host readiness\n'
    else
      printf '  Next:      run '\''somewhere doctor'\'' to verify host readiness\n'
    fi
  fi
fi

# Step 7b: PATH shadow warnings for `somewhere` and `swd` (earlier PATH entries).
for _shadow_bin in somewhere swd; do
  if [ "$_shadow_bin" = "swd" ] && [ ! -e "${bin_dir}/swd" ] && [ ! -x "${current_link}/swd" ]; then
    continue
  fi
  _shadow_path="$(detect_path_shadow "$_shadow_bin" "$bin_dir" || true)"
  if [ -n "$_shadow_path" ]; then
    printf '\nWARNING: %s at %s precedes %s on your PATH and shadows the installed binary.\n' "$_shadow_bin" "$_shadow_path" "$bin_dir" >&2
    printf 'Fix PATH ordering by placing %s earlier (this installer does not edit shell startup files):\n' "$bin_dir" >&2
    printf '  export PATH="%s:%sPATH"\n' "$bin_dir" '$' >&2
  fi
done

# Step 8: PATH hint (never mutates shell startup files).
in_path=0
norm_bin_dir="$(canonical_dir "$bin_dir")"
path_rem="${PATH:-}"
while [ -n "$path_rem" ]; do
  case "$path_rem" in
    *:*)
      path_entry="${path_rem%%:*}"
      path_rem="${path_rem#*:}"
      ;;
    *)
      path_entry="$path_rem"
      path_rem=""
      ;;
  esac
  [ -n "$path_entry" ] || path_entry="."
  if [ "$(canonical_dir "$path_entry")" = "$norm_bin_dir" ]; then
    in_path=1
    break
  fi
done

if [ "$in_path" != "1" ]; then
  printf '\n%s is not currently on your PATH.\n' "$bin_dir" >&2
  printf 'Add it to your shell profile (this installer does not edit ~/.bashrc or ~/.zshrc):\n' >&2
  printf '  export PATH="%s:%sPATH"\n' "$bin_dir" '$' >&2
fi

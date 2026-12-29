# shellcheck shell=bash
# Pinned guest installs. provision.sh sources this file; every URL, digest and
# package version comes from toolchains.json beside it, never from this file.
# Each installer is idempotent: it records the digest it installed under
# ~/.local/share/somewhere/pins and does nothing when that record matches.

PINS_FILE="${PINS_FILE:-$(dirname "${BASH_SOURCE[0]}")/toolchains.json}"
PIN_STATE="${PIN_STATE:-$HOME/.local/share/somewhere/pins}"

pin_arch() {
  case "$(dpkg --print-architecture 2>/dev/null || uname -m)" in
    amd64|x86_64) echo amd64 ;;
    arm64|aarch64) echo arm64 ;;
    *) echo "pinned installs support amd64 and arm64 guests only" >&2; return 1 ;;
  esac
}

# pin_file SECTION KEY prints "URL SHA256" for this guest's architecture, or
# the architecture-independent file. A missing pin is an error, not a fallback.
pin_file() {
  local arch
  arch=$(pin_arch) || return 1
  jq -er --arg s "$1" --arg k "$2" --arg a "$arch" \
    '.[$s][$k].files | (.[$a] // .any) | select(.url and .sha256) | "\(.url) \(.sha256)"' "$PINS_FILE" 2>/dev/null ||
    { echo "toolchains.json has no $1 pin for $2 on $arch" >&2; return 1; }
}

# pin_value SECTION KEY [FIELD] prints a scalar pin: a version or an npm version.
pin_value() {
  jq -er --arg s "$1" --arg k "$2" --arg f "${3:-}" \
    '.[$s][$k] | if $f == "" then . else .[$f] end | strings' "$PINS_FILE" 2>/dev/null ||
    { echo "toolchains.json has no $1 pin for $2" >&2; return 1; }
}

# pin_matches SELECTOR EXACT: a configured "12" selects the pinned 12.18.0; an
# exact configured version must equal the pin.
pin_matches() { [ "$1" = "$2" ] || [ "${2#"$1".}" != "$2" ]; }

pin_sha() { local spec; spec=$(pin_file "$1" "$2") || return 1; echo "${spec#* }"; }
pin_done() { local sha; sha=$(pin_sha "$1" "$2") && [ "$(cat "$PIN_STATE/$1-$2" 2>/dev/null)" = "$sha" ] && [ -e "$3" ]; }
pin_mark() { mkdir -p "$PIN_STATE"; pin_sha "$1" "$2" > "$PIN_STATE/$1-$2"; }

# pin_cache_url prints the host's artefact cache (docs/machines/artifact-cache.md), which serves
# every pinned file by digest: http://<host alias>:9419 in a Forge guest, the base URL that
# SOMEWHERE_ARTIFACT_CACHE names, or nothing when it is off or the guest has no host alias.
pin_cache_url() {
  case "${SOMEWHERE_ARTIFACT_CACHE:-}" in
    off) return 1 ;;
    "") [ -n "${SOMEWHERE_HOST_ALIAS:-}" ] || return 1; echo "http://${SOMEWHERE_HOST_ALIAS}:9419" ;;
    *) echo "${SOMEWHERE_ARTIFACT_CACHE%/}" ;;
  esac
}
# Set once the cache does not answer, so the rest of the run goes straight to the pinned URLs.
PIN_CACHE_DOWN="${PIN_CACHE_DOWN:-0}"

# Reads the file on stdin and compares the digest, so the check needs no GNU-only
# sha256sum flags and also runs in the host's unit tests on macOS.
pin_digest_ok() { local actual; actual=$(sha256sum <"$2") || return 1; [ "${actual%% *}" = "$1" ]; }

# pin_fetch SECTION KEY TARGET downloads the pinned file and checks its digest: from the host's
# artefact cache first, then from the pinned URL on any failure. Either source must match the
# pin, and each run logs which one served the file.
pin_fetch() {
  local spec url sha cache rc
  spec=$(pin_file "$1" "$2") || return 1
  url=${spec% *} sha=${spec#* }
  if [ "$PIN_CACHE_DOWN" != 1 ] && cache=$(pin_cache_url); then
    rc=0
    curl --fail --silent --noproxy '*' --connect-timeout 3 --speed-limit 1048576 --speed-time 30 \
      "$cache/sha256/$sha" -o "$3" 2>/dev/null || rc=$?
    if [ "$rc" = 0 ] && pin_digest_ok "$sha" "$3"; then
      echo "   $1 $2: host artefact cache" >&2
      return 0
    fi
    rm -f "$3"
    case "$rc" in
      0) echo "   $1 $2: the host artefact cache served other bytes than the pin; using $url" >&2 ;;
      6|7|28) PIN_CACHE_DOWN=1; echo "   the host artefact cache at $cache does not answer (curl $rc); using pinned URLs" >&2 ;;
      *) echo "   $1 $2: not in the host artefact cache (curl $rc); using $url" >&2 ;;
    esac
  fi
  curl --fail --location --silent --show-error --retry 3 --connect-timeout 15 --max-time 1200 "$url" -o "$3" || return 1
  if ! pin_digest_ok "$sha" "$3"; then
    echo "digest mismatch for $url (expected $sha)" >&2
    rm -f "$3"
    return 1
  fi
  echo "   $1 $2: $url" >&2
}

pin_workdir() { mktemp -d "${TMPDIR:-/tmp}/forge-pin.XXXXXX"; }

# pin_extract SECTION KEY DESTINATION unpacks a pinned tarball or zip with its
# single top directory removed, replacing DESTINATION only after a full unpack.
pin_extract() {
  local work archive staged rc=0
  work=$(pin_workdir)
  archive="$work/archive"
  staged="$work/staged"
  mkdir -p "$staged"
  if pin_fetch "$1" "$2" "$archive"; then
    case "$(pin_file "$1" "$2")" in
      *.zip\ *) unzip -q "$archive" -d "$work/zip" && cp -a "$work/zip"/*/. "$staged/" || rc=1 ;;
      *) tar -xf "$archive" --strip-components=1 -C "$staged" || rc=1 ;;
    esac
  else
    rc=1
  fi
  if [ "$rc" = 0 ]; then
    rm -rf "${3:?}.forge-new"
    mkdir -p "$(dirname "$3")"
    mv "$staged" "$3.forge-new"
    rm -rf "$3"
    mv "$3.forge-new" "$3"
  fi
  rm -rf "$work"
  return "$rc"
}

# ---------------------------------------------------------------- SDKMAN, JDKs, Maven
# SDKMAN's own installer is a moving script; this lays out the same tree from
# its pinned release archives, with self-update off so the pin holds.
pin_install_sdkman() {
  local dir="$HOME/.sdkman" version native platform work
  version=$(pin_value downloads sdkman version) || return 1
  native=$(pin_value downloads sdkman-native version) || return 1
  if [ "$(cat "$dir/var/version" 2>/dev/null)" != "$version" ] || [ ! -s "$dir/bin/sdkman-init.sh" ]; then
    work=$(pin_workdir)
    if ! pin_fetch downloads sdkman "$work/cli.zip" || ! unzip -q "$work/cli.zip" -d "$work/cli"; then
      rm -rf "$work"
      return 1
    fi
    mkdir -p "$dir"/{tmp,ext,etc,var,candidates}
    cp -rf "$work"/cli/sdkman-*/. "$dir/"
    rm -rf "$work"
    echo "$version" > "$dir/var/version"
  fi
  if [ "$(cat "$dir/var/version_native" 2>/dev/null)" != "$native" ]; then
    work=$(pin_workdir)
    if ! pin_fetch downloads sdkman-native "$work/native.zip" || ! unzip -q "$work/native.zip" -d "$work/native"; then
      rm -rf "$work"
      return 1
    fi
    cp -rf "$work"/native/sdkman-*/. "$dir/"
    rm -rf "$work"
    echo "$native" > "$dir/var/version_native"
  fi
  case "$(pin_arch)" in amd64) platform=linuxx64 ;; *) platform=linuxarm64 ;; esac
  echo "$platform" > "$dir/var/platform"
  echo 'java,maven' > "$dir/var/candidates"
  cat > "$dir/etc/config" <<'CONFIG'
sdkman_auto_answer=true
sdkman_auto_complete=true
sdkman_auto_env=true
sdkman_beta_channel=false
sdkman_checksum_enable=true
sdkman_colour_enable=true
sdkman_curl_connect_timeout=7
sdkman_curl_max_time=10
sdkman_debug_mode=false
sdkman_healthcheck_enable=false
sdkman_insecure_ssl=false
sdkman_native_enable=true
sdkman_selfupdate_feature=false
CONFIG
}

# pin_install_candidate java|maven IDENTIFIER installs under SDKMAN's candidate
# tree, so `sdk use`, `.sdkmanrc` and Gradle's toolchain probe find it.
pin_install_candidate() {
  local target="$HOME/.sdkman/candidates/$1/$2" probe=bin/java
  [ "$1" = maven ] && probe=bin/mvn
  [ -x "$target/$probe" ] && return 0
  pin_extract "$1" "$2" "$target" && [ -x "$target/$probe" ]
}

pin_default_candidate() { ln -sfn "$2" "$HOME/.sdkman/candidates/$1/current"; }

# ---------------------------------------------------------------- mise and Node
pin_install_mise() {
  pin_install_binary mise "$HOME/.local/bin/mise"
}

# pin_node_key SELECTOR: the pin a configured major (26) or exact version (26.13.0)
# selects. An approved public build selects exact versions, a ticket host majors.
pin_node_key() {
  jq -er --arg v "$1" '.node | to_entries[] | select(.key == $v or .value.version == ("v" + $v) or .value.version == $v) | .key' \
    "$PINS_FILE" 2>/dev/null | head -n 1 | grep . ||
    { echo "toolchains.json has no node pin for $1" >&2; return 1; }
}

# pin_install_node SELECTOR prints the exact pinned version it installed.
pin_install_node() {
  local key version target
  key=$(pin_node_key "$1") || return 1
  version=$(pin_value node "$key" version) || return 1
  target="${MISE_DATA_DIR:-$HOME/.local/share/mise}/installs/node/${version#v}"
  if [ ! -x "$target/bin/node" ]; then
    pin_extract node "$key" "$target" && [ -x "$target/bin/node" ] || return 1
  fi
  echo "$version"
}

# pin_npm_global PACKAGE [VERSION]: install the pinned version globally for the
# active Node unless it is already there. A version from configuration must
# match the pin when the package has one.
pin_npm_global() {
  local package=$1 version=${2:-} pinned current
  pinned=$(jq -er --arg p "$package" '.npm[$p] // empty' "$PINS_FILE" 2>/dev/null || true)
  if [ -z "$version" ]; then
    version=$pinned
  elif [ -n "$pinned" ] && pin_matches "$version" "$pinned"; then
    version=$pinned
  fi
  [ -n "$version" ] || { echo "toolchains.json has no npm pin for $package" >&2; return 1; }
  current=$(npm ls -g --depth=0 --json 2>/dev/null | jq -r --arg p "$package" '.dependencies[$p].version // empty' 2>/dev/null || true)
  [ "$current" = "$version" ] && return 0
  npm install -g --force "$package@$version" >/dev/null 2>&1 && mise reshim
}

# ---------------------------------------------------------------- single binaries and trees
# pin_install_binary KEY TARGET: a raw executable, a tarball member or a zip member.
pin_install_binary() {
  local key=$1 target=$2 work member rc=0
  pin_done downloads "$key" "$target" && return 0
  work=$(pin_workdir)
  if pin_fetch downloads "$key" "$work/download"; then
    case "$(pin_file downloads "$key")" in
      *.zip\ *) unzip -q "$work/download" -d "$work/x" || rc=1 ;;
      *.tar.gz\ *) mkdir -p "$work/x" && tar -xzf "$work/download" -C "$work/x" || rc=1 ;;
      *) mkdir -p "$work/x" && mv "$work/download" "$work/x/$(basename "$target")" ;;
    esac
    if [ "$rc" = 0 ]; then
      member=$(find "$work/x" -type f -name "$(basename "$target")" | head -n 1)
      if [ -n "$member" ]; then
        mkdir -p "$(dirname "$target")"
        install -m 755 "$member" "$target.forge-new" && mv -f "$target.forge-new" "$target" && pin_mark downloads "$key" || rc=1
      else
        echo "pinned $key archive has no $(basename "$target")" >&2
        rc=1
      fi
    fi
  else
    rc=1
  fi
  rm -rf "$work"
  return "$rc"
}

# pin_install_tree KEY DESTINATION [KEEP]: a whole release tree, keeping the
# relative path KEEP (for example oh-my-zsh's custom/ directory) across updates.
pin_install_tree() {
  local key=$1 target=$2 keep=${3:-} saved=""
  pin_done downloads "$key" "$target" && return 0
  if [ -n "$keep" ] && [ -d "$target/$keep" ]; then
    saved=$(pin_workdir)
    cp -a "$target/$keep/." "$saved/"
  fi
  pin_extract downloads "$key" "$target" || { [ -z "$saved" ] || rm -rf "$saved"; return 1; }
  if [ -n "$saved" ]; then
    mkdir -p "$target/$keep"
    cp -a "$saved/." "$target/$keep/"
    rm -rf "$saved"
  fi
  pin_mark downloads "$key"
}

# The Claude Code native layout: versions under ~/.local/share/claude and the
# command linked from ~/.local/bin. The updater stays off (DISABLE_AUTOUPDATER
# in ~/.stackrc) so every ticket of a base runs the same release.
pin_install_claude() {
  local version target
  version=$(pin_value downloads claude version) || return 1
  target="$HOME/.local/share/claude/versions/$version"
  pin_install_binary claude "$target" || return 1
  mkdir -p "$HOME/.local/bin"
  ln -sfn "$target" "$HOME/.local/bin/claude"
}

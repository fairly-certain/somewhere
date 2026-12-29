#!/usr/bin/env bash
# Provision an Ubuntu guest (Firecracker VM) as a self-contained Somewhere workspace.
#
#   provision.sh base              what a base holds: packages, pinned toolchains and agents,
#                                  repositories at default heads, caches, Playwright, container
#                                  images, PostgreSQL and the slice. The public builder runs it.
#   provision.sh ticket BRANCH     only what a ticket adds to its base: machine settings,
#                                  credentials, the ticket branch (host mirror first, then
#                                  GitLab), migrations when the base heads moved, the boot unit.
#   provision.sh repair [BRANCH]   the base phase's idempotent installs, then the ticket phase,
#                                  for a ticket whose base is missing something.
#
# SOMEWHERE_PROVISION_DRY_RUN=1 prints the phase's steps and exits before changing anything.
# Everything lives under ~/workspace and ~/stack on the guest's own disk. Somewhere passes
# configuration as SOMEWHERE_* variables and pushes credentials as private guest copies.
# Pins live in toolchains.json.
set -euo pipefail

usage() {
  echo 'usage: provision.sh base | ticket BRANCH | repair [BRANCH]' >&2
  exit 2
}

# ---------------------------------------------------------------- phases
# Each phase is an ordered list of steps; a step is the function step_<name>.
BASE_STEPS=(system git toolchains tools agents shell environment dotfiles repositories caches
  frontend playwright browser postgres images services_files guides runner database deployment
  boot_unit base_heads)
TICKET_STEPS=(git environment dotfiles credentials ticket_repositories guides runner containers mailpit
  ticket_database deployment boot_unit start)
REPAIR_STEPS=(system git toolchains tools agents shell environment dotfiles frontend playwright
  browser postgres images services_files credentials ticket_repositories guides runner containers mailpit
  ticket_database deployment boot_unit start)

select_phase() {
  PHASE="${1:-}"
  case "$PHASE" in
    base)
      [ "$#" -eq 1 ] || usage
      BRANCH=master STEPS=("${BASE_STEPS[@]}") ;;
    ticket)
      [ "$#" -eq 2 ] && [ -n "$2" ] || usage
      BRANCH=$2 STEPS=("${TICKET_STEPS[@]}") ;;
    repair)
      [ "$#" -le 2 ] || usage
      BRANCH="${2:-${SOMEWHERE_BRANCH:-master}}" STEPS=("${REPAIR_STEPS[@]}") ;;
    *)
      echo "provision.sh: unknown phase '${PHASE}'; use base, ticket BRANCH or repair [BRANCH]" >&2
      exit 2 ;;
  esac
}

# ---------------------------------------------------------------- settings
settings() {
  T0=$(date +%s)
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # the provisioning bundle (pushed copy)
  VM_USER="${SOMEWHERE_GUEST_USER:-$(id -un)}"
  BACKEND="${SOMEWHERE_BACKEND:-firecracker}"
  # Guests keep their own files; no host home is mounted by default.
  MAC="${SOMEWHERE_HOST_HOME:-}"
  WORKSPACE_DIR="$HOME/workspace"
  STACK_DIR="$HOME/stack"
  LOCAL_CONF="$HOME/.config/somewhere"          # pushed secrets/.env and machine.env live here
  if has_host; then
    HOST_APPS="${SOMEWHERE_HOST_APPS:-$MAC/workspace}"
    CACHE_ROOT="${SOMEWHERE_CACHE_ROOT:-$MAC}"
    SECRETS_FILE="$MAC/.config/somewhere/secrets.env"
    ENV_FILE="$MAC/.config/somewhere/.env"
  else
    HOST_APPS="${SOMEWHERE_HOST_APPS:-$HOME/workspace-seeds}"   # a seed may carry the source cache locally
    CACHE_ROOT="${SOMEWHERE_CACHE_ROOT:-}"
    SECRETS_FILE="$LOCAL_CONF/secrets.env"
    ENV_FILE="$LOCAL_CONF/.env"
  fi
  URL_HOST="${SOMEWHERE_URL_HOST:-$(hostname).somewhere.test}"   # browser links: <machine>.sw.localhost, served by the host daemon
  SSH_HOST="${SOMEWHERE_SSH_HOST:-$(hostname).somewhere.test}"   # SSH and every other direct client
  HOST_ALIAS="${SOMEWHERE_HOST_ALIAS:-host.somewhere.internal}"
  SOCKS_PROXY="${SOMEWHERE_SOCKS_PROXY:-}"           # host:port; set only in forward mode (Firecracker guest behind the VPN gateway)
  NETWORK_MODE="${SOMEWHERE_NETWORK_MODE:-}"         # direct | forward; empty when no host gateway is configured
  REMOTE_DB_HOST="${SOMEWHERE_DB_HOST:-}"            # forward mode: the bridge address that forwards to the remote database
  REMOTE_DB_PORT="${SOMEWHERE_DB_PORT:-}"
  DB_SETUP_MODE="${SOMEWHERE_DB_SETUP_MODE:-reuse}"
  HOSTS_EXTRA="${SOMEWHERE_HOSTS_EXTRA:-}"           # forward mode: "ip name" for hosts Java must resolve locally
  GIT_HOST="${SOMEWHERE_GITLAB_SSH_URL:-}"           # configured git SSH base URL
  GIT_SSH_HOST="${SOMEWHERE_GIT_SSH_HOST:-}"
  GIT_SSH_PORT="${SOMEWHERE_GIT_SSH_PORT:-22}"
  # The host's read-only Git mirrors (docs/machines/git-mirror.md): git://<host alias> unless
  # SOMEWHERE_GIT_MIRROR names another base URL, or is off.
  case "${SOMEWHERE_GIT_MIRROR:-}" in
    off) GIT_MIRROR="" ;;
    "") GIT_MIRROR="git://$HOST_ALIAS" ;;
    *) GIT_MIRROR="${SOMEWHERE_GIT_MIRROR%/}" ;;
  esac
  # bake pulls the pinned container images into the base; skip leaves the stores empty for a
  # sealing policy that still requires them empty.
  CONTAINER_IMAGES="${SOMEWHERE_BASE_CONTAINER_IMAGES:-bake}"
  # git identity: what the host has configured (passed by Somewhere), else defaults
  GIT_NAME="${SOMEWHERE_GIT_NAME:-${GIT_NAME:-$(git -C "$HERE" config user.name 2>/dev/null || echo "Developer")}}"
  GIT_EMAIL="${SOMEWHERE_GIT_EMAIL:-${GIT_EMAIL:-$(git -C "$HERE" config user.email 2>/dev/null || echo "developer@example.invalid")}}"

  # Configuration selects; toolchains.json pins. A selection without a pin fails the step.
  JAVA_SERVICES="${SOMEWHERE_JAVA_SERVICES:-21.0.12-amzn}" # default service JDK
  JAVA_SERVICES_EXTRA="${SOMEWHERE_JAVA_SERVICES_EXTRA:-11.0.25-tem 17.0.13-tem 25.0.1.0+8-amzn}" # additional SDKMAN JDKs
  MAVEN_VERSION="${SOMEWHERE_MAVEN_VERSION:-3.9.16}"
  NODE_DEFAULT="${SOMEWHERE_NODE_DEFAULT:-26}"
  NODE_EXTRA="${SOMEWHERE_NODE_EXTRA:-14 18 22 23}"
  PNPM_VERSION="${SOMEWHERE_PNPM_VERSION:-12}"
  YARN_VERSION="${SOMEWHERE_YARN_VERSION:-4}"
  COREPACK_VERSION="${SOMEWHERE_COREPACK_VERSION:-}"
  AGENT_BROWSER_VERSION="${SOMEWHERE_AGENT_BROWSER_VERSION:-0.36.0}"
  case "$(dpkg --print-architecture 2>/dev/null || uname -m)" in
    arm64|aarch64) PW_ARCH=arm64 ;;
    *) PW_ARCH=x64 ;;
  esac

  PROVISION_STATE_DIR="$HOME/.local/state/somewhere/provision"
  PROVISION_LOG="$PROVISION_STATE_DIR/latest.log"
  FAIL_FILE="$PROVISION_STATE_DIR/latest-failures"
  WARN_FILE="$PROVISION_STATE_DIR/latest-warnings"
  BASE_HEADS="$HOME/.local/state/somewhere/base-heads"
  PINS_FILE="$HERE/toolchains.json"
  export MISE_DATA_DIR="${MISE_DATA_DIR:-$HOME/.local/share/mise}"
  export PATH="$HOME/.local/bin:$PATH"
}

has_host() { [ -n "${MAC:-}" ] && [ -d "$MAC" ]; }

# Approved base builds validate code before package installation or host-data access.
# The flag is process-local: ordinary ticket provisioning keeps its existing policy.
# main resets it; a test that sources the script may preset it.
PINNED_INPUTS="${PINNED_INPUTS:-0}"
verify_base_inputs() {
  "${SOMEWHERE_BASE_INPUTS_COMPANION:?checked Forge companion required}" internal verify-materialized-base-inputs \
    "${SOMEWHERE_BASE_INPUTS_DIRECTORY:?approved input directory required}" \
    --sha256 "${SOMEWHERE_BASE_INPUTS_SHA256:?approved input digest required}" --target "$STACK_DIR" >/dev/null
}
pinned_preflight() {
  [ -n "${SOMEWHERE_BASE_INPUTS_DIRECTORY:-}${SOMEWHERE_BASE_INPUTS_SHA256:-}${SOMEWHERE_BASE_INPUTS_COMPANION:-}" ] || return 0
  if [ "$BACKEND" != firecracker ] || [ -n "$MAC" ] || [ "${SOMEWHERE_NO_CREDENTIALS:-0}" != 1 ] || \
    [ "${SOMEWHERE_DB_SETUP_MODE:-reuse}" != defer ] || [ "$PHASE" != base ] || \
    [ "$HERE" != "$STACK_DIR/.forge-base-inputs/provision/guest" ]; then
    echo 'Approved base provisioning requires the base phase on Firecracker, no host mount or credentials, deferred database setup, and its captured provisioning bundle.' >&2
    exit 1
  fi
  verify_base_inputs
  PINNED_INPUTS=1
}

start_log() {
  mkdir -p "$LOCAL_CONF"; chmod 700 "$LOCAL_CONF"
  mkdir -p "$PROVISION_STATE_DIR"; chmod 700 "$PROVISION_STATE_DIR"
  : > "$PROVISION_LOG"; : > "$FAIL_FILE"; : > "$WARN_FILE"
  chmod 600 "$PROVISION_LOG" "$FAIL_FILE" "$WARN_FILE"
  printf '%s\n' "$PHASE" > "$PROVISION_STATE_DIR/phase"
  # Keep a durable copy even when `set -e` exits before the summary. Output still
  # streams to Forge, while the last run remains inspectable inside a failed VM.
  exec > >(tee -a "$PROVISION_LOG") 2>&1
}

log()  { printf '%s\n' "$*" > "$PROVISION_STATE_DIR/stage"; printf '\n\033[1;34m==> %s\033[0m  (+%ss)\n' "$*" "$(( $(date +%s) - T0 ))"; }
# Required step failures make provisioning fail. Optional developer tooling is
# reported separately so a missing helper cannot make an otherwise usable VM fail.
fail() { echo "   FAILED: $*"; echo "$*" >> "$FAIL_FILE"; }
warn() { echo "   WARNING: $*"; echo "$*" >> "$WARN_FILE"; }
link() { # link <relative path>: ~/X -> $MAC/X if the host mount has it
  has_host || return 0
  [ -e "$MAC/$1" ] || return 0
  [ -L "$HOME/$1" ] && return 0
  rm -rf "$HOME/${1:?}"; mkdir -p "$(dirname "$HOME/$1")"; ln -s "$MAC/$1" "$HOME/$1"; echo "   ~/$1 -> mac"
}
load_mise() {
  local selected
  selected=$(mise -C "$HOME" env --shell bash) || return 1
  eval "$selected"
}
load_sdkman() { set +u; [ -s "$HOME/.sdkman/bin/sdkman-init.sh" ] && source "$HOME/.sdkman/bin/sdkman-init.sh"; set -u; }
somewhere_bin() { echo "$HOME/.local/bin/somewhere"; }

# ---------------------------------------------------------------- apt
# Every apt package a guest needs. The bootstrap image installs each of them from
# its dated archive (runtime/image/configure.sh), so a base build only checks them
# and makes no request to the archive (F113).
GUEST_APT_PACKAGES=(git curl zip unzip xz-utils build-essential ca-certificates rsync psmisc python3
  python-is-python3 postgresql-client socat tmux jq netcat-openbsd podman docker-compose-v2
  zsh fd-find ripgrep silversearcher-ag tree fzf bat neovim direnv zoxide gh glab)

# missing_packages PACKAGE...: prints each package dpkg does not hold as installed.
missing_packages() {
  local package
  for package in "$@"; do
    # shellcheck disable=SC2016 # dpkg-query expands its own format fields
    [ "$(dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null)" = "ii " ] || printf '%s\n' "$package"
  done
}

# install_missing_packages PACKAGE...: the fallback for a guest whose image lacks a
# package. It downloads only the missing ones, warns that it had to, and returns
# apt's status for the caller to judge.
install_missing_packages() {
  local missing=() pkg
  while IFS= read -r pkg; do
    [ -n "$pkg" ] && missing+=("$pkg")
  done < <(missing_packages "$@")
  [ "${#missing[@]}" -eq 0 ] && return 0
  warn "the bootstrap image lacks ${missing[*]}; downloading them from the archive (rebuild the image)"
  sudo apt-get -o DPkg::Lock::Timeout=300 update -qq &&
    sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "${missing[@]}" >/dev/null
}

step_system() {
if command -v cloud-init >/dev/null 2>&1; then
  log "waiting for cloud-init"
  if sudo timeout 300 cloud-init status --wait; then
    :
  else
    cloud_init_exit=$?
    if [ "$cloud_init_exit" -eq 2 ]; then
      warn "cloud-init completed with recoverable warnings; inspect sudo cloud-init status --long"
    else
      fail "cloud-init failed or exceeded 300 seconds (exit $cloud_init_exit); inspect sudo cloud-init status --long and sudo journalctl -u cloud-final.service"
      exit 1
    fi
  fi
fi
log "apt packages (installed by the bootstrap image)"
# A timer may acquire dpkg's lock after boot; the fallback lets APT acquire it atomically.
if ! install_missing_packages "${GUEST_APT_PACKAGES[@]}"; then
  fail "apt packages the bootstrap image lacks did not install"
  exit 1
fi
mkdir -p "$HOME/.local/bin" "${WORKSPACE_DIR:-$HOME/workspace}"
if command -v fdfind >/dev/null 2>&1 && ! command -v fd >/dev/null 2>&1; then
  if [ -e "$HOME/.local/bin/fd" ] && [ ! -L "$HOME/.local/bin/fd" ]; then
    fail "fd command compatibility link (existing ~/.local/bin/fd is not a symlink)"
  else
    ln -sfn "$(command -v fdfind)" "$HOME/.local/bin/fd"
  fi
fi
[ -e ~/.local/bin/bat ] || ln -s "$(command -v batcat)" ~/.local/bin/bat
}

# ---------------------------------------------------------------- git
step_git() {
log "git"
if has_host && [ -f "$MAC/.gitconfig" ]; then
  git config --global include.path "$MAC/.gitconfig"    # host aliases/colours/lfs
  git config --global core.excludesfile ""               # host path in the include is invalid here
fi
git config --global core.fsmonitor false
git config --global user.name  "$GIT_NAME"
git config --global user.email "$GIT_EMAIL"
git config --global pull.rebase false
mkdir -p ~/.ssh; chmod 700 ~/.ssh
touch ~/.ssh/known_hosts
# The base records the configured Git SSH host key; a ticket scans only when its copy lacks one.
if [ -n "${GIT_SSH_HOST:-}" ]; then
  local host_spec="$GIT_SSH_HOST"
  [ "${GIT_SSH_PORT:-22}" = 22 ] || host_spec="[$GIT_SSH_HOST]:$GIT_SSH_PORT"
  if ! ssh-keygen -F "$host_spec" -f ~/.ssh/known_hosts >/dev/null 2>&1; then
    ssh-keyscan -p "${GIT_SSH_PORT:-22}" "$GIT_SSH_HOST" 2>/dev/null >> ~/.ssh/known_hosts || true
  fi
fi
sort -u ~/.ssh/known_hosts -o ~/.ssh/known_hosts
# Silence OpenSSH banner warnings (post-quantum KEX notices etc.) that git prints on every fetch.
if ! grep -qs '^# somewhere-guest' ~/.ssh/config; then
  printf '# somewhere-guest: keep git fetch output clean\nHost *\n  LogLevel ERROR\n' >> ~/.ssh/config; chmod 600 ~/.ssh/config
fi
# Firecracker guests have no VPN of their own: configured Git SSH goes through the SOCKS gateway on the host bridge.
if [ -n "${GIT_SSH_HOST:-}" ] && [ -n "$SOCKS_PROXY" ] && ! grep -qs '^# somewhere-guest git proxy' ~/.ssh/config; then
  printf '# somewhere-guest git proxy\nHost %s\n  Port %s\n  User git\n  ProxyCommand nc -X 5 -x %s %%h %%p\n  StrictHostKeyChecking accept-new\n' "$GIT_SSH_HOST" "${GIT_SSH_PORT:-22}" "$SOCKS_PROXY" >> ~/.ssh/config
fi
}

# ---------------------------------------------------------------- java + maven, node (pinned)
step_toolchains() {
# shellcheck source=pinned.sh
. "$HERE/pinned.sh"
local v diagnostic default_version="" exact pnpm_pin="" yarn_pin=""
log "java $JAVA_SERVICES, java $JAVA_SERVICES_EXTRA, maven $MAVEN_VERSION (pinned)"
if pin_install_sdkman; then
  for v in "$JAVA_SERVICES" $JAVA_SERVICES_EXTRA; do
    pin_install_candidate java "$v" || fail "java $v (needs a pin in toolchains.json)"
  done
  for v in $JAVA_SERVICES_EXTRA; do
    for diagnostic in jcmd jstack jfr; do
      [ -x "$HOME/.sdkman/candidates/java/$v/bin/$diagnostic" ] || fail "java $v $diagnostic diagnostics"
    done
  done
  if pin_install_candidate maven "$MAVEN_VERSION"; then
    pin_default_candidate maven "$MAVEN_VERSION"
  else
    fail "maven $MAVEN_VERSION (needs a pin in toolchains.json)"
  fi
  [ ! -d "$HOME/.sdkman/candidates/java/$JAVA_SERVICES" ] || pin_default_candidate java "$JAVA_SERVICES"
else
  fail "SDKMAN (pinned release)"
fi
load_sdkman

log "node $NODE_DEFAULT (default) + $NODE_EXTRA, pnpm $PNPM_VERSION, yarn $YARN_VERSION (pinned)"
pin_install_mise || { fail "mise (pinned release)"; return 0; }
for v in $NODE_DEFAULT $NODE_EXTRA; do
  if exact=$(pin_install_node "$v"); then
    [ "$v" != "$NODE_DEFAULT" ] || default_version=$exact
  else
    fail "node $v (needs a pin in toolchains.json)"
  fi
done
if [ -z "$default_version" ] || ! command -v mise >/dev/null 2>&1; then
  fail "default node $NODE_DEFAULT"
  return 0
fi
# The exact version, not the major: a later install of the same major must not move the default.
mise settings add idiomatic_version_file_enable_tools node
mise use --global "node@${default_version#v}" >/dev/null
load_mise
pnpm_pin=$(pin_value npm pnpm) || true
yarn_pin=$(pin_value npm yarn) || true
if [ -z "$pnpm_pin" ] || ! pin_matches "$PNPM_VERSION" "$pnpm_pin"; then
  fail "pnpm $PNPM_VERSION is not the pinned ${pnpm_pin:-version}; change toolchains.json"
fi
if [ -z "$yarn_pin" ] || ! pin_matches "$YARN_VERSION" "$yarn_pin"; then
  fail "yarn $YARN_VERSION is not the pinned ${yarn_pin:-version}; change toolchains.json"
fi
[ -n "$COREPACK_VERSION" ] || fail "Somewhere must supply the Corepack version (SOMEWHERE_COREPACK_VERSION)"
pin_npm_global pnpm "$PNPM_VERSION" || fail "pnpm $pnpm_pin"
[ -z "$COREPACK_VERSION" ] || pin_npm_global corepack "$COREPACK_VERSION" || fail "corepack $COREPACK_VERSION"
# The npm `yarn` package still publishes 1.x, so modern yarn comes from corepack. A repo that pins
# `packageManager` still wins; this only decides what a repo without a pin gets.
corepack enable yarn >/dev/null 2>&1 || true
corepack prepare "yarn@$yarn_pin" --activate >/dev/null 2>&1 || fail "yarn $yarn_pin (corepack)"
corepack prepare "pnpm@$pnpm_pin" --activate >/dev/null 2>&1 || fail "pnpm $pnpm_pin (corepack)"
mise reshim
load_mise
export PNPM_HOME="$HOME/.local/share/pnpm"; mkdir -p "$PNPM_HOME"; export PATH="$PNPM_HOME:$PATH"
pnpm config set store-dir ~/.local/share/pnpm/store/v11 >/dev/null 2>&1 || true
# The installed pins join the toolchain digest base refreshes fingerprint builds with.
install -D -m 644 "$PINS_FILE" "$HOME/.local/share/somewhere/toolchains.json"
}

# ---------------------------------------------------------------- dev tooling (pinned)
step_tools() {
# shellcheck source=pinned.sh
. "$HERE/pinned.sh"
load_mise
log "tooling: diagnostics, ast-grep, starship, atuin and bun (pinned)"
pin_npm_global @ast-grep/cli || warn "ast-grep"
bash "$HERE/install-diagnostics.sh" || fail "pinned diagnostics tooling"
pin_install_binary starship "$HOME/.local/bin/starship" || warn "starship"
pin_install_binary atuin "$HOME/.atuin/bin/atuin" || warn "atuin"
if [ -x "$HOME/.atuin/bin/atuin" ] && [ ! -e "$HOME/.local/bin/atuin" ]; then
  ln -s "$HOME/.atuin/bin/atuin" "$HOME/.local/bin/atuin"
fi
# bun: needed by oh-my-pi (omp), and `bun check` (1.4.3+) is the frontend's fast type check
if pin_install_binary bun "$HOME/.bun/bin/bun"; then
  ln -sfn bun "$HOME/.bun/bin/bunx"
else
  warn "bun"
fi
export BUN_INSTALL="$HOME/.bun"; export PATH="$BUN_INSTALL/bin:$PATH"
}

# ---------------------------------------------------------------- agents (pinned)
step_agents() {
# shellcheck source=pinned.sh
. "$HERE/pinned.sh"
load_mise
log "agents: claude codex opencode pi oh-my-pi herdr (pinned)"
pin_install_claude || warn "claude"
local package
for package in @openai/codex opencode-ai @earendil-works/pi-coding-agent @oh-my-pi/pi-coding-agent; do
  pin_npm_global "$package" || warn "$package"
done
pin_install_binary herdr "$HOME/.local/bin/herdr" || warn "herdr (herdr --remote from the Mac works regardless)"
}

# ---------------------------------------------------------------- dotfiles, agent config from the Mac
step_dotfiles() {
log "dotfiles + agent configuration"
link .tmux.conf
link .vimrc
link .config/starship.toml
link .config/nvim
link .config/atuin
link .aws
# Claude Code: shared instructions/agents/commands/skills. The model login is the static token from
# agent-tokens.env (forge auth setup claude); the Mac's OAuth login is not shared.
mkdir -p ~/.claude/projects
for f in CLAUDE.md agents commands skills; do link ".claude/$f"; done
# Codex: shared auth + config + global AGENTS.md; sessions/history stay machine-local.
mkdir -p ~/.codex
for f in auth.json config.toml AGENTS.md skills rules; do link ".codex/$f"; done
link .config/codex
# pi / oh-my-pi
link .pi
# Agent skills (Agent Skills SKILL.md format) ship inside the Forge binary; install them for every agent.
# ~/.agents/skills is the shared user-level location, ~/.claude/skills and ~/.codex/skills get links.
if [ -x "$(somewhere_bin)" ]; then
  "$(somewhere_bin)" skills install --output quiet >/dev/null 2>&1 || warn "somewhere skills install"
fi
# Without this, TERM=xterm-ghostty is unknown to the machine and zsh's line editor echoes doubled
# characters. Host provisioning exports terminfo entries into ~/.config/somewhere/.
for ti in "$MAC"/.config/somewhere/*.terminfo "$LOCAL_CONF"/*.terminfo; do
  [ -f "$ti" ] && tic -x "$ti" 2>/dev/null && echo "   terminfo: $(basename "$ti" .terminfo)"
done
return 0
}

# ---------------------------------------------------------------- zsh (pinned)
step_shell() {
# shellcheck source=pinned.sh
. "$HERE/pinned.sh"
log "zsh + oh-my-zsh (pinned)"
pin_install_tree oh-my-zsh "$HOME/.oh-my-zsh" custom || warn "oh-my-zsh"
pin_install_tree zsh-syntax-highlighting "$HOME/.oh-my-zsh/custom/plugins/zsh-syntax-highlighting" || warn "zsh-syntax-highlighting"
[ "$(getent passwd "$USER" | cut -d: -f7)" = "$(command -v zsh)" ] || sudo chsh -s "$(command -v zsh)" "$USER"
}

# ---------------------------------------------------------------- machine settings
# Everything here depends on the machine's name, network route or bundle version, so both the
# base and every ticket write it.
step_environment() {
log "machine settings: zshrc, machine.env, shell startup files, network routing"
mkdir -p "$LOCAL_CONF" "${WORKSPACE_DIR:-$HOME/workspace}"; chmod 700 "$LOCAL_CONF"
cp "$HERE/zshrc.vm" ~/.zshrc
# machine.env: how this guest is reached and which backend owns it; read by zshrc.vm, .stackrc and guest tools
cat > "$LOCAL_CONF/machine.env" <<ENV
SOMEWHERE_BACKEND="$BACKEND"
SOMEWHERE_MACHINE="$(hostname)"
SOMEWHERE_BRANCH="$BRANCH"
SOMEWHERE_URL_HOST="$URL_HOST"
SOMEWHERE_SSH_HOST="$SSH_HOST"
SOMEWHERE_HOST_ALIAS="$HOST_ALIAS"
SOMEWHERE_HOST_HOME="$MAC"
SOMEWHERE_SOCKS_PROXY="$SOCKS_PROXY"
SOMEWHERE_NETWORK_MODE="$NETWORK_MODE"
SOMEWHERE_DB_HOST="$REMOTE_DB_HOST"
SOMEWHERE_DB_PORT="$REMOTE_DB_PORT"
SOMEWHERE_HOSTS_EXTRA="$HOSTS_EXTRA"
SOMEWHERE_GUEST_USER="$VM_USER"
ENV
# Empty values must not shadow defaults when machine.env is exported.
sed -i '/^SOMEWHERE_DB_HOST=""$/d; /^SOMEWHERE_DB_PORT=""$/d; /^SOMEWHERE_HOSTS_EXTRA=""$/d' "$LOCAL_CONF/machine.env"
chmod 600 "$LOCAL_CONF/machine.env"
sudo install -d -m 755 /etc/somewhere
echo guest | sudo tee /etc/somewhere/role >/dev/null
# Forward mode: Java resolves names before using the SOCKS proxy, so pin gateway-resolved addresses in /etc/hosts.
sudo sed -i '/# somewhere-gateway$/d' /etc/hosts
if [ -n "$HOSTS_EXTRA" ]; then
  echo "$HOSTS_EXTRA # somewhere-gateway" | sudo tee -a /etc/hosts >/dev/null
  echo "   hosts: $HOSTS_EXTRA"
fi
# Forward mode: Gradle builds resolve private registries through the
# same SOCKS gateway. Gradle ignores MAVEN_OPTS and daemon JVM flags for dependency downloads, so the
# proxy goes into a managed block of ~/.gradle/gradle.properties as build-JVM system properties.
# Direct mode guests get no proxy: the block is removed so Gradle connects directly.
mkdir -p ~/.gradle
GRADLE_PROPS=~/.gradle/gradle.properties
touch "$GRADLE_PROPS"
sed -i '/^# somewhere-gateway-begin$/,/^# somewhere-gateway-end$/d' "$GRADLE_PROPS"
if [ "$NETWORK_MODE" = forward ] && [ -n "$SOCKS_PROXY" ]; then
  cat >> "$GRADLE_PROPS" <<PROPS
# somewhere-gateway-begin
systemProp.socksProxyHost=${SOCKS_PROXY%:*}
systemProp.socksProxyPort=${SOCKS_PROXY##*:}
systemProp.http.nonProxyHosts=localhost|127.*|10.*|*.localhost.localstack.cloud
# somewhere-gateway-end
PROPS
  echo "   gradle: SOCKS proxy $SOCKS_PROXY in $GRADLE_PROPS"
fi
# Forward mode: npm/pnpm can route private registries through the SOCKS gateway. pnpm honours https-proxy from
# ~/.npmrc (not ~/.config/pnpm/rc), and socks5h resolves names through the gateway, so no hosts entry
# is needed. Without it an install stalls on lockfile verification until every fetch times out.
NPMRC=~/.npmrc
touch "$NPMRC"
sed -i '/^# forge-gateway-begin$/,/^# forge-gateway-end$/d; /^# somewhere-gateway-begin$/,/^# somewhere-gateway-end$/d' "$NPMRC"
if [ "$NETWORK_MODE" = forward ] && [ -n "$SOCKS_PROXY" ]; then
  while IFS= read -r line; do
    printf '%s\n' "${line//@SOMEWHERE_SOCKS_PROXY@/"$SOCKS_PROXY"}"
  done < "$HERE/npm-routing.conf.in" >> "$NPMRC"
  echo "   pnpm: SOCKS proxy $SOCKS_PROXY in $NPMRC"
fi
# bash gets the same env so non-interactive commands see toolchains and pushed secrets
cat > ~/.stackrc <<RC
export PATH="\$HOME/.local/bin:\$HOME/.local/share/pnpm:\$HOME/.bun/bin:\$PATH"
export MISE_DATA_DIR="\${MISE_DATA_DIR:-\$HOME/.local/share/mise}"
export PATH="\$MISE_DATA_DIR/shims:\$PATH"
export SDKMAN_DIR="\$HOME/.sdkman"; [ -s "\$SDKMAN_DIR/bin/sdkman-init.sh" ] && source "\$SDKMAN_DIR/bin/sdkman-init.sh"
export WORKSPACE_DIR="\$HOME/workspace" STACK_DIR="\$HOME/stack" MAVEN_OPTS="-Xmx2g"
set -a; [ -f "\$HOME/.config/somewhere/machine.env" ] && source "\$HOME/.config/somewhere/machine.env"; set +a
# Forward mode: Java builds reach private registries through the SOCKS gateway; local, bridge and
# LocalStack (*.localhost.localstack.cloud resolves to 127.0.0.1) traffic stays direct.
if [ "\${SOMEWHERE_NETWORK_MODE:-}" = forward ] && [ -n "\${SOMEWHERE_SOCKS_PROXY:-}" ]; then
  export MAVEN_OPTS="\$MAVEN_OPTS -DsocksProxyHost=\${SOMEWHERE_SOCKS_PROXY%:*} -DsocksProxyPort=\${SOMEWHERE_SOCKS_PROXY##*:} -DsocksNonProxyHosts=localhost|127.*|10.*|*.localhost.localstack.cloud"
fi
export SOMEWHERE_MAC_HOME="$MAC" VM_USER="$VM_USER"
export AWS_REGION=eu-west-1 AWS_DEFAULT_REGION=eu-west-1
# Node heap: tsc/vite on large frontends blow the 2 GB default. Explicit NODE_OPTIONS in the env still wins.
export NODE_OPTIONS="\${NODE_OPTIONS:---max-old-space-size=4096}"
# The base pins Claude Code's release (toolchains.json); every ticket of a base runs the same one.
export DISABLE_AUTOUPDATER=1
export PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-$PW_ARCH
export AGENT_BROWSER_EXECUTABLE_PATH="\$(ls -d \$HOME/.cache/ms-playwright/chromium-*/chrome-linux/chrome 2>/dev/null | tail -1)"
export AGENT_BROWSER_SCREENSHOT_DIR="\$HOME/stack/shots"
[ -f "$SECRETS_FILE" ] && source "$SECRETS_FILE"
# Static coding-agent tokens (somewhere auth setup); rotating logins are made inside the machine.
[ -f "\${SOMEWHERE_MAC_HOME:-\$HOME}/.config/somewhere/agent-tokens.env" ] && . "\${SOMEWHERE_MAC_HOME:-\$HOME}/.config/somewhere/agent-tokens.env"
if [ -n "\${SOMEWHERE_DB_CREDENTIAL_FILE:-}" ] && [ -f "\$SOMEWHERE_DB_CREDENTIAL_FILE" ]; then
  source "\$SOMEWHERE_DB_CREDENTIAL_FILE"
fi
if [ -f "$ENV_FILE" ]; then set -a; source "$ENV_FILE"; set +a; fi
RC
grep -q '.stackrc' ~/.bashrc 2>/dev/null || echo '[ -f ~/.stackrc ] && source ~/.stackrc' >> ~/.bashrc
# Non-interactive zsh (ssh <machine> forge ..., zsh -lc) reads only .zshenv; give it the same environment once.
cat > ~/.zshenv <<'ZENV'
if [ -z "${SOMEWHERE_STACKRC_LOADED:-}" ] && [ -f "$HOME/.stackrc" ]; then
  export SOMEWHERE_STACKRC_LOADED=1
  source "$HOME/.stackrc"
fi
ZENV
# `bash -lc` (orb run -m X bash -lc ...) reads .bash_profile, and Ubuntu's .bashrc bails out when
# non-interactive, so source .stackrc from .bash_profile explicitly.
printf '[ -f ~/.stackrc ] && source ~/.stackrc\n[ -f ~/.bashrc ] && source ~/.bashrc\n' > ~/.bash_profile
# sh -lc and other POSIX login shells read only ~/.profile: give them the toolchain forge exec gets.
install -m 0644 "$HERE/toolchain.sh" "$LOCAL_CONF/toolchain.sh"
# shellcheck disable=SC2016 # $HOME expands when ~/.profile runs
grep -q 'somewhere/toolchain.sh' ~/.profile 2>/dev/null ||
  printf '[ -r "$HOME/.config/somewhere/toolchain.sh" ] && . "$HOME/.config/somewhere/toolchain.sh"\n' >> ~/.profile
export PATH="$HOME/.local/bin:$PATH"
}

# ---------------------------------------------------------------- repos
prepare_stack_dir() {
mkdir -p "${WORKSPACE_DIR:-$HOME/workspace}" "$STACK_DIR"
[ -O "$STACK_DIR" ] || sudo chown "$(id -u):$(id -g)" "$STACK_DIR"
for d in config logs docs shots; do
  [ -e "$STACK_DIR/$d" ] && [ ! -O "$STACK_DIR/$d" ] && sudo chown -R "$(id -u):$(id -g)" "$STACK_DIR/$d"
done
for f in AGENTS.md CLAUDE.md TICKET.md; do
  [ -L "$STACK_DIR/$f" ] && rm -f "$STACK_DIR/$f"
done
# Parent directories must be real directories, not symlinks into another tree (serial: clones run in parallel below).
if [ -f "$HERE/repos.txt" ]; then
  while IFS=' ' read -r rel _; do
    acc="$STACK_DIR"
    IFS=/ read -ra segs <<< "$(dirname "$rel")"
    for seg in "${segs[@]}"; do
      [ "$seg" = . ] && continue
      acc="$acc/$seg"
      [ -L "$acc" ] && { rm -f "$acc"; echo "   $acc: replaced symlinked parent directory"; }
      mkdir -p "$acc"
    done
  done < <(grep -vE '^\s*(#|$)' "$HERE/repos.txt")
fi
}

clone_one() { # <path under stack> <gitlab path> <seed under HOST_APPS>
  local dir="$STACK_DIR/$1" url="$GIT_HOST/$2.git" seed="$HOST_APPS/$3" name="$1"
  mkdir -p "$(dirname "$dir")"
  # A seed built by another tool may expose repositories as symlinks; replace the link with a real clone.
  [ -L "$dir" ] && rm -f "$dir"
  # A directory without .git is not a repository (for example a leftover build cache); park it so the clone can proceed.
  if [ -d "$dir" ] && [ ! -e "$dir/.git" ]; then
    local stray
    stray="$HOME/.local/state/somewhere/stray/$(echo "$1" | tr / -)-$(date +%Y%m%d%H%M%S)"
    mkdir -p "$(dirname "$stray")"; mv "$dir" "$stray"; echo "   $name: moved non-repository directory to $stray"
  fi
  # Seed order: local source cache, the host mirror, then GitLab over the VPN.
  if [ ! -e "$dir/.git" ]; then
    if [ -e "$seed/.git" ]; then
      git clone -q "$seed" "$dir" 2>/dev/null || { echo "   $name: seed clone failed, cloning from gitlab"; git clone -q "$url" "$dir" || { fail "clone $name"; return 0; }; }
      git -C "$dir" remote set-url origin "$url" || { fail "origin $name"; return 1; }
    elif [ "${MIRROR_OK:-0}" = 1 ] && git clone -q "$GIT_MIRROR/$2.git" "$dir" 2>/dev/null; then
      git -C "$dir" remote set-url origin "$url" || { fail "origin $name"; return 1; }
    else
      git clone -q "$url" "$dir" || { fail "clone $name"; return 0; }
    fi
  fi
  # Base/seed provisioning must fail before resetting the database if any
  # repository cannot be aligned to a freshly fetched master/main revision.
  if [ "$BRANCH" = master ]; then
    if ! bash "$HERE/refresh-default-repo.sh" "$dir"; then
      fail "refresh $name"
      return 1
    fi
    return 0
  fi
  ticket_fetch "$dir" "$2"
}

# On a blobless partial clone seeded from the host mirror, switch lazy promisor fetches
# to origin (GitLab) and explicitly disable remote.mirror.promisor so subsequent guest
# git fetch/merge/commit/push commands never fail against git-daemon or need manual -c flags.
configure_guest_promisor() {
  local dir=$1
  local partial_remote mirror_promisor mirror_filter
  partial_remote=$(git -C "$dir" config --local --get extensions.partialclone 2>/dev/null || true)
  mirror_promisor=$(git -C "$dir" config --local --type=bool --get remote.mirror.promisor 2>/dev/null || true)
  mirror_filter=$(git -C "$dir" config --local --get remote.mirror.partialclonefilter 2>/dev/null || true)
  if [ "$partial_remote" = mirror ] || [ "$mirror_promisor" = true ] || [ -n "$mirror_filter" ]; then
    git -C "$dir" config --local extensions.partialclone origin
    git -C "$dir" config --local remote.origin.promisor true
    git -C "$dir" config --local remote.origin.partialclonefilter blob:none
    git -C "$dir" config --local remote.mirror.promisor false
    git -C "$dir" config --local --unset-all remote.mirror.partialclonefilter 2>/dev/null || true
  fi
}

# ticket_fetch <checkout> <gitlab path>: the ticket branch where it exists, else master or main.
# The mirror contract (docs/machines/git-mirror.md): the default branch comes from the host mirror;
# GitLab decides the ticket branch's tip, and only commits the mirror lacks travel from GitLab.
# Without a reachable mirror every fetch goes to GitLab, as before. Nothing is pruned from the mirror.
ticket_fetch() {
  local dir=$1 path=$2 name="${1#"$STACK_DIR"/}" source=gitlab default want
  if [ "${MIRROR_OK:-0}" = 1 ]; then
    for default in master main; do
      if git -C "$dir" fetch -q --no-tags "$GIT_MIRROR/$path.git" "+refs/heads/$default:refs/remotes/origin/$default" 2>/dev/null; then
        source=mirror
        break
      fi
    done
  fi
  if [ "$source" = mirror ]; then
    if [ "$BRANCH" != master ] && [ "$BRANCH" != main ]; then
      git -C "$dir" fetch -q --no-tags "$GIT_MIRROR/$path.git" "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" 2>/dev/null || true
      # The mirror may lag GitLab by a refresh: fetch from GitLab unless the mirror brought
      # GitLab's tip. Compare refs, not objects: in a blobless clone, cat-file -e on a missing
      # commit fetches it from the mirror on demand.
      want=$(git -C "$dir" ls-remote origin "refs/heads/$BRANCH" 2>/dev/null | cut -f1)
      if [ -n "$want" ] && [ "$want" != "$(git -C "$dir" rev-parse -q --verify "refs/remotes/origin/$BRANCH" 2>/dev/null)" ]; then
        git -C "$dir" fetch -q origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" 2>/dev/null && source=mirror+gitlab
      fi
    fi
  else
    git -C "$dir" fetch -q origin master "$BRANCH" 2>/dev/null || git -C "$dir" fetch -q origin master 2>/dev/null || true
  fi
  # Without a reachable mirror, disable mirror promisor before checkout so Git fetches
  # missing blobs directly from origin instead of probing the unreachable mirror.
  if [ "$source" = gitlab ]; then
    configure_guest_promisor "$dir"
  fi
  # While a fresh base checkout still uses the reachable host mirror as its promisor,
  # keep origin off the promisor list for this checkout so fork-point blobs come from the mirror.
  local promisor_args=()
  if [ "$source" != gitlab ] && [ "$(git -C "$dir" config --local --type=bool --get remote.mirror.promisor 2>/dev/null || true)" = true ]; then
    promisor_args=(-c remote.origin.promisor=false)
  fi
  # Ticket checkout: requested branch, else master, else main
  git "${promisor_args[@]}" -C "$dir" checkout -q "$BRANCH" 2>/dev/null \
    || git "${promisor_args[@]}" -C "$dir" checkout -q -t "origin/$BRANCH" 2>/dev/null \
    || git "${promisor_args[@]}" -C "$dir" checkout -q master 2>/dev/null \
    || git "${promisor_args[@]}" -C "$dir" checkout -q -t origin/master 2>/dev/null \
    || git "${promisor_args[@]}" -C "$dir" checkout -q main 2>/dev/null || true
  local cur; cur="$(git -C "$dir" rev-parse --abbrev-ref HEAD)"
  git -C "$dir" branch -q --set-upstream-to="origin/$cur" 2>/dev/null || true
  # The fetch above already brought origin/<branch>; fast-forward from it without another round trip.
  git "${promisor_args[@]}" -C "$dir" merge -q --ff-only "origin/$cur" >/dev/null 2>&1 || true
  # Finalize guest promisor settings so day-to-day Git commands use origin and never fail on mirror.
  configure_guest_promisor "$dir"
  # Drop stale remote-tracking refs inherited from the base, against GitLab only.
  [ "$source" != gitlab ] || git -C "$dir" remote prune origin >/dev/null 2>&1 || true
  printf '   %-50s %-28s %s\n' "$name" "$cur" "$source"
}

# Probe the host mirror once; an unreachable mirror means origin for every repository, as before.
probe_mirror() {
  MIRROR_OK=0
  [ -n "$GIT_MIRROR" ] || return 0
  [ -f "$HERE/repos.txt" ] || return 0
  local first
  first=$(grep -vE '^\s*(#|$)' "$HERE/repos.txt" | awk 'NR == 1 { print $2 }')
  if [ -n "$first" ] && timeout 10 git ls-remote "$GIT_MIRROR/$first.git" HEAD >/dev/null 2>&1; then
    MIRROR_OK=1
    echo "   host mirror: $GIT_MIRROR"
  else
    warn "host Git mirror $GIT_MIRROR unreachable; fetching from origin"
  fi
}

run_repositories() {
[ -f "$HERE/repos.txt" ] || return 0
export -f clone_one ticket_fetch configure_guest_promisor fail; export STACK_DIR GIT_HOST GIT_MIRROR MIRROR_OK HOST_APPS BRANCH MAC VM_USER FAIL_FILE HERE
# 6 repos at a time: each needs one or two SSH round-trips to origin.
grep -vE '^\s*(#|$)' "$HERE/repos.txt" | xargs -P 6 -L1 bash -c 'clone_one "$@"' _ | sort
}

step_repositories() {
log "repos -> $STACK_DIR (default heads)"
prepare_stack_dir
if [ "$PINNED_INPUTS" = 1 ]; then
  # Preserve the approved default commits. No clone, fetch, pull or reset runs.
  verify_base_inputs
else
  probe_mirror
  run_repositories
fi
repository_gate
}

step_ticket_repositories() {
log "repos -> $STACK_DIR (branch: $BRANCH, else master/main)"
prepare_stack_dir
probe_mirror
run_repositories
repository_gate
}

# Clone failures are recorded rather than returned by ticket provisioning too.
# Never run database setup after a required provisioning failure.
repository_gate() {
if [ -s "$FAIL_FILE" ]; then
  echo "Required provisioning steps failed; database setup was not attempted." >&2
  exit 1
fi
}

# ---------------------------------------------------------------- build caches from the Mac
step_caches() {
log "build caches (rsync from the host, skips existing)"
seed() { [ -n "$1" ] && [ -d "$1" ] || return 0; mkdir -p "$2"; rsync -a --ignore-existing "$1/" "$2/"; printf '   %-40s %s\n' "$2" "$(du -sh "$2" | cut -f1)"; }
# pnpm 10+ indexes its store in SQLite (index.db). Content files are immutable, so skipping existing ones
# is safe, but an index kept from an older copy beside newer files (and a stale -wal/-shm) is a malformed
# database: installs fail with ERR_PNPM_UNEXPECTED_PKG_CONTENT_IN_STORE. Always take the host's index whole.
seed_pnpm() {
  seed "$1" "$2"
  [ -n "$1" ] && [ -f "$1/index.db" ] || return 0
  rm -f "$2/index.db-wal" "$2/index.db-shm"
  cp -f "$1/index.db" "$2/index.db"
  if [ -f "$1/index.db-wal" ]; then cp -f "$1/index.db-wal" "$2/index.db-wal"; fi
}
if [ -n "$CACHE_ROOT" ] && [ -d "$CACHE_ROOT/m2" ]; then
  # Forge attached the host caches read-only under one root (Firecracker): <root>/{m2,pnpm,gradle}
  seed "$CACHE_ROOT/m2"     ~/.m2/repository
  seed_pnpm "$CACHE_ROOT/pnpm"   ~/.local/share/pnpm/store/v11
  seed "$CACHE_ROOT/gradle" ~/.gradle/caches/modules-2
elif [ -n "$CACHE_ROOT" ]; then
  # An explicitly supplied source directory: Mac or Linux layouts
  seed "$CACHE_ROOT/.m2/repository"                 ~/.m2/repository
  seed_pnpm "$CACHE_ROOT/Library/pnpm/store/v11"         ~/.local/share/pnpm/store/v11
  seed_pnpm "$CACHE_ROOT/.local/share/pnpm/store/v11"    ~/.local/share/pnpm/store/v11
  seed "$CACHE_ROOT/.gradle/caches/modules-2"       ~/.gradle/caches/modules-2
else
  echo "   no host cache available; caches fill on first build"
fi
# Gradle's version-scoped compile cache does not survive cloning/rsync (javaCompile.lock ends up with a bad
# protocol header -> "Unexpected lock protocol found in lock file. Expected 3, found 0."). It is a pure cache.
rm -rf ~/.gradle/caches/*/javaCompile 2>/dev/null || true
}

# ---------------------------------------------------------------- optional workspace warm-up hook
step_frontend() {
if [ -x "${WORKSPACE_DIR:-$HOME/workspace}/.somewhere/warm.sh" ]; then
  log "workspace dependency warm-up"
  load_mise
  if ! "${WORKSPACE_DIR:-$HOME/workspace}/.somewhere/warm.sh"; then
    fail "workspace warm-up hook"
  fi
elif [ -x "$STACK_DIR/workload-warm.sh" ]; then
  log "workload dependency warm-up"
  load_mise
  if ! "$STACK_DIR/workload-warm.sh"; then
    fail "workload warm-up hook"
  fi
fi
}

# ---------------------------------------------------------------- playwright chromium for the frontend's pinned version
step_playwright() {
log "playwright chromium (shared cache ~/.cache/ms-playwright)"
load_mise
# This frontend pins Playwright 1.54.1. Its bundled ZIP extractor stalls on Node 26;
# use the selected Node 22 for browser tooling while the frontend keeps its default.
local pw_node="" v
for v in $NODE_DEFAULT $NODE_EXTRA; do
  case "$v" in 22|22.*) pw_node="$v"; break ;; esac
done
local pw_cli="$STACK_DIR/frontends/frontend/node_modules/@playwright/test/cli.js"
# Playwright does not know Ubuntu 26.04 yet; use its supported Ubuntu 24.04 build.
export PLAYWRIGHT_HOST_PLATFORM_OVERRIDE=ubuntu24.04-$PW_ARCH
if [ -f "$pw_cli" ] && [ -n "$pw_node" ]; then
  mise exec "node@$pw_node" -- node "$pw_cli" --version 2>/dev/null | sed 's/^/   /'
  # The image holds Chromium's system libraries. install-deps refreshes the apt lists
  # and runs only when its own dry run names a package the guest lacks.
  local deps missing
  deps=$(mise exec "node@$pw_node" -- node "$pw_cli" install-deps --dry-run chromium 2>/dev/null |
    sed -n 's/.*--no-install-recommends //p' | tr -d '"' || true)
  # shellcheck disable=SC2086 # the dry run's package names are single words
  missing=$(missing_packages $deps)
  if [ -n "$deps" ] && [ -z "$missing" ]; then
    echo "   system libraries: installed by the bootstrap image"
  else
    [ -z "$deps" ] || warn "the bootstrap image lacks Playwright's ${missing//$'\n'/ }; downloading them from the archive (rebuild the image)"
    sudo -n true 2>/dev/null && mise exec "node@$pw_node" -- node "$pw_cli" install-deps chromium >/dev/null 2>&1 || echo "   install-deps skipped"
  fi
  if mise exec "node@$pw_node" -- node "$pw_cli" install chromium >/dev/null 2>&1; then
    echo "   chromium: $(find ~/.cache/ms-playwright -mindepth 1 -maxdepth 1 -type d -name 'chromium-*' -exec basename {} \; | tr '\n' ' ')"
  else
    warn "playwright chromium install"
  fi
else
  warn "playwright requires frontend dependencies and a selected Node 22 runtime"
fi
}

# ---------------------------------------------------------------- agent browser, MCP servers, mobile tooling (pinned)
step_browser() {
# shellcheck source=pinned.sh
. "$HERE/pinned.sh"
load_mise
log "agent tooling: agent-browser $AGENT_BROWSER_VERSION, Playwright/DevTools MCP, maestro (pinned)"
if pin_npm_global agent-browser "$AGENT_BROWSER_VERSION"; then
  echo "   agent-browser $(agent-browser --version 2>/dev/null | head -1)"
else
  warn "agent-browser install"
fi
# agent-browser has no arm64 Linux Chromium of its own; it uses Playwright's via AGENT_BROWSER_EXECUTABLE_PATH (zshrc.vm/.stackrc).
# Chromium's sandbox needs unprivileged user namespaces, which Ubuntu 24.04 restricts by
# default. Without this the browser dies before writing DevToolsActivePort ("No usable
# sandbox!") and every agent-browser command fails. A drop-in keeps it across reboots.
if [ -e /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]; then
  echo 'kernel.apparmor_restrict_unprivileged_userns = 0' | sudo tee /etc/sysctl.d/60-forge-chromium-userns.conf >/dev/null
  sudo sysctl -q -p /etc/sysctl.d/60-forge-chromium-userns.conf >/dev/null 2>&1 || fail "chromium userns sysctl"
else
  echo '   AppArmor namespace restriction is absent; no override needed'
fi
# Playwright remains available alongside Forge's pinned DevTools MCP, at the pinned release.
local playwright_mcp
if playwright_mcp=$(pin_value npm @playwright/mcp); then
  if command -v claude >/dev/null; then
    if ! claude mcp get playwright 2>/dev/null | grep -q "@playwright/mcp@$playwright_mcp"; then
      claude mcp remove -s user playwright >/dev/null 2>&1 || true
      claude mcp add -s user playwright -- npx -y "@playwright/mcp@$playwright_mcp" --browser chromium --headless >/dev/null 2>&1 || warn "Playwright MCP registration"
    fi
  fi
  # prefetch the MCP package so the first agent session does not stall on npx
  npx -y "@playwright/mcp@$playwright_mcp" --version >/dev/null 2>&1 || true
else
  warn "Playwright MCP pin"
fi
SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION="${SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION:?Forge must supply the MCP version}" \
  bash "$HERE/sync-agent-tools.sh" || fail "agent tools synchronization"
# Maestro (JVM, arm64 ok) + adb client: devices live on the Mac, see ANDROID_ADB_SERVER_ADDRESS in zshrc.vm
install_missing_packages adb || warn "adb did not install"
pin_install_tree maestro "$HOME/.maestro" || warn "maestro install"
[ -x "$HOME/.maestro/bin/maestro" ] && echo "   maestro $(pin_value downloads maestro version)"
mkdir -p "$STACK_DIR/shots"
}

# ---------------------------------------------------------------- credentials and logins (ticket)
step_credentials() {
log "credentials: glab"
# glab: token comes from secrets.env (private guest copy)
[ -f "$SECRETS_FILE" ] || { echo "   no secrets.env (credentials intentionally absent)"; return 0; }
set +u
# shellcheck disable=SC1090
source "$SECRETS_FILE"
set -u
[ -n "${GITLAB_ACCESS_TOKEN:-}" ] || return 0
local gitlab_host="${SOMEWHERE_GITLAB_HOST:-}"
[ -n "$gitlab_host" ] || return 0
if glab auth status -h "$gitlab_host" >/dev/null 2>&1 || glab auth login -h "$gitlab_host" -t "$GITLAB_ACCESS_TOKEN" >/dev/null 2>&1; then
  echo "   glab: authenticated to $gitlab_host"
else
  warn "glab auth"
fi
if [ -n "${GIT_SSH_HOST:-}" ] && [ "$GIT_SSH_HOST" != "$gitlab_host" ]; then
  glab config set -h "$GIT_SSH_HOST" api_host "$gitlab_host" >/dev/null 2>&1 || true
  glab config set -h "$GIT_SSH_HOST" api_protocol https >/dev/null 2>&1 || true
  glab config set -h "$GIT_SSH_HOST" token "$GITLAB_ACCESS_TOKEN" >/dev/null 2>&1 || true
fi
}

# ---------------------------------------------------------------- local PostgreSQL 16 (PGDG) for the tenant slice
step_postgres() {
log "postgresql 16 (local tenant slice target)"
if ! command -v /usr/lib/postgresql/16/bin/postgres >/dev/null; then
  # shellcheck source=pinned.sh
  . "$HERE/pinned.sh"
  local key
  key=$(pin_workdir)/pgdg.asc
  if pin_fetch downloads pgdg-key "$key"; then
    sudo install -d /usr/share/postgresql-common/pgdg
    sudo install -m 644 "$key" /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt $(. /etc/os-release && echo "$VERSION_CODENAME")-pgdg main" | sudo tee /etc/apt/sources.list.d/pgdg.list >/dev/null
    sudo apt-get update -qq
    sudo DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq postgresql-16 postgresql-client-16 >/dev/null
  else
    fail "PostgreSQL apt key (pinned)"
  fi
  rm -rf "$(dirname "$key")"
fi
sudo systemctl enable --now postgresql >/dev/null 2>&1 || true
echo "   $(sudo -u postgres psql -qtA -c 'show server_version' 2>/dev/null || echo 'postgres not responding')"
}

# ---------------------------------------------------------------- pinned container images (option I)
docker_cmd() { if docker info >/dev/null 2>&1; then docker "$@"; else sudo -n docker "$@"; fi; }
step_images() {
log "container images (digest-pinned, from toolchains.json)"
if [ "$CONTAINER_IMAGES" = skip ]; then
  echo "   skipped: this builder's sealing policy requires empty container stores"
  return 0
fi
local image
if command -v docker >/dev/null 2>&1; then
  sudo -n systemctl start docker.service >/dev/null 2>&1 || true
  while IFS= read -r image; do
    docker_cmd image inspect "$image" >/dev/null 2>&1 || docker_cmd pull -q "$image" >/dev/null || warn "docker pull $image"
  done < <(jq -r '.images.docker[]' "$HERE/toolchains.json")
else
  warn "docker is not installed; service dependency images pull on first use"
fi
while IFS= read -r image; do
  sudo -n podman image exists "$image" 2>/dev/null || sudo -n podman pull -q "$image" >/dev/null || warn "podman pull $image"
done < <(jq -r '.images.podman[]' "$HERE/toolchains.json")
}

# ---------------------------------------------------------------- container runtime (ticket)
# A builder boots with docker masked and its images step skipped, so a clone
# arrives with docker disabled and, from an older base, without the compose
# plugin; the stack's service groups need both (F119).
step_containers() {
log "container runtime: docker enabled, compose plugin present"
if systemctl list-unit-files docker.service >/dev/null 2>&1; then
  sudo -n systemctl unmask docker.service docker.socket containerd.service >/dev/null 2>&1 || true
  sudo -n systemctl enable --now docker.service >/dev/null 2>&1 || warn "docker.service did not start"
fi
# A clone from a current image has the plugin. One from an older image downloads
# it, after refreshing the apt lists the image does not keep.
if ! docker compose version >/dev/null 2>&1; then
  install_missing_packages docker-compose-v2 || warn "docker-compose-v2 did not install"
fi
echo "   docker: $(systemctl is-active docker.service 2>/dev/null)  compose: $(docker compose version 2>/dev/null | head -1 || echo absent)"
}

# ---------------------------------------------------------------- guest helper files
step_services_files() {
log "guest helpers: Mailpit scripts"
prepare_stack_dir_files
}
prepare_stack_dir_files() {
mkdir -p "$STACK_DIR/docs"
install -m 755 "$HERE/mailpit.sh" "$STACK_DIR/mailpit.sh"
install -m 644 "$HERE/mailpit.service" "$STACK_DIR/mailpit.service"
install -m 644 "$HERE/../docs/mailpit.md" "$STACK_DIR/docs/MAILPIT.md"
}

# Mailpit's container and unit belong to the ticket: the base holds only its pinned image.
step_mailpit() {
log "Mailpit (local SMTP capture, VM-accessible inbox, starts at boot)"
prepare_stack_dir_files
if ! "$STACK_DIR/mailpit.sh" install; then
  warn "Mailpit setup"
fi
}

# ---------------------------------------------------------------- agent instructions for workspace
step_guides() {
mkdir -p "$STACK_DIR/docs"
python3 "$HERE/sync-guides.py" "$STACK_DIR/docs/somewhere" --source "$HERE/../docs/somewhere" >/dev/null
cp "$HERE/guest-AGENTS.md" "$STACK_DIR/AGENTS.md"
# Relative target: it resolves inside the machine and through a host mount,
# so an agent reading CLAUDE.md from the host follows it too.
ln -sfn AGENTS.md "$STACK_DIR/CLAUDE.md"
}

# ---------------------------------------------------------------- workload runner hook (no-op unless workload pack supplies one)
step_runner() {
mkdir -p ~/.local/bin
}

# ---------------------------------------------------------------- database
# Apply the explicit lifecycle database policy when a workload pack provides a hook.
step_database() {
log "validating database"
[ "$PINNED_INPUTS" = 0 ] || verify_base_inputs
if [ "$DB_SETUP_MODE" = defer ]; then
  echo '   local database initialisation deferred until credentialed provisioning'
elif [ -x "$STACK_DIR/workload-db.sh" ]; then
  if ! bash -lc '"$1" provision "--$2"' _ "$STACK_DIR/workload-db.sh" "$DB_SETUP_MODE"; then
    fail "local database setup"
  fi
fi
}

# The commits the base phase left each repository on.
step_base_heads() {
local rel heads
mkdir -p "$(dirname "$BASE_HEADS")"
heads=$(mktemp "$BASE_HEADS.XXXXXX")
if [ -f "$HERE/repos.txt" ]; then
  while IFS=' ' read -r rel _; do
    [ -e "$STACK_DIR/$rel/.git" ] || continue
    printf '%s %s\n' "$rel" "$(git -C "$STACK_DIR/$rel" rev-parse HEAD 2>/dev/null || echo unknown)" >> "$heads"
  done < <(grep -vE '^\s*(#|$)' "$HERE/repos.txt")
fi
chmod 644 "$heads"
mv -f "$heads" "$BASE_HEADS"
echo "   base heads: $(wc -l < "$BASE_HEADS" | tr -d ' ') repositories recorded in $BASE_HEADS"
}

primary_repo_moved() {
local rel="${SOMEWHERE_PRIMARY_REPO:-}" recorded current
[ -n "$rel" ] || return 0
recorded=$(awk -v r="$rel" '$1 == r { print $2 }' "$BASE_HEADS" 2>/dev/null || true)
current=$(git -C "$STACK_DIR/$rel" rev-parse HEAD 2>/dev/null || true)
[ -z "$recorded" ] || [ -z "$current" ] || [ "$recorded" != "$current" ]
}

step_ticket_database() {
log "validating database"
if [ "$DB_SETUP_MODE" = defer ]; then
  echo '   local database initialisation deferred'
  return 0
fi
[ -x "$STACK_DIR/workload-db.sh" ] || return 0
local migrate=never
if [ "$DB_SETUP_MODE" = refresh ] || primary_repo_moved; then
  migrate=always
else
  echo '   primary repository is on its base head; the base slice is already migrated'
fi
if ! SOMEWHERE_DB_MIGRATE=$migrate bash -lc '"$1" provision "--$2"' _ "$STACK_DIR/workload-db.sh" "$DB_SETUP_MODE"; then
  fail "local database setup"
fi
}

# ---------------------------------------------------------------- optional workload deployment docs
step_deployment() {
if [ -f "$ENV_FILE" ]; then
  echo "   workload env: $ENV_FILE found"
elif [ "${SOMEWHERE_NO_CREDENTIALS:-0}" = 1 ]; then
  echo "   credentials intentionally absent (seed build)"
fi
}

# ---------------------------------------------------------------- boot unit (only when a workload pack installs one)
step_boot_unit() {
log "systemd: guest boot unit check"
}

step_start() {
log "starting services"
}

# ---------------------------------------------------------------- summary
summary() {
[ "$PINNED_INPUTS" = 0 ] || verify_base_inputs
log "$PHASE phase done in $(( $(date +%s) - T0 ))s"
load_mise
local ssh_hint="ssh $VM_USER@$SSH_HOST"
cat <<SUMMARY
  machine : $(hostname)  [$BACKEND, $PHASE phase]  http://$URL_HOST:<port>   $ssh_hint
  node    : $(node -v 2>/dev/null || echo none) default, extra: $NODE_EXTRA   pnpm $(pnpm -v 2>/dev/null || echo none)   yarn $(yarn -v 2>/dev/null || echo none)
  agents  : $(for t in claude codex opencode pi omp herdr; do command -v $t >/dev/null && printf '%s ' $t || printf 'NO-%s ' $t; done)
  git     : $(git config user.email)
  repos   : $(find "$STACK_DIR" -maxdepth 4 -name .git -not -path "*/node_modules/*" 2>/dev/null | wc -l | tr -d " ") under $STACK_DIR
SUMMARY
if [ -s "$WARN_FILE" ]; then
  printf '\n\033[1;33mDEGRADED: %s optional step(s) unavailable\033[0m (the core VM is usable)\n' "$(wc -l < "$WARN_FILE" | tr -d ' ')"
  sed 's/^/  - /' "$WARN_FILE"
fi
if [ -s "$FAIL_FILE" ]; then
  printf '\n\033[1;31mFAILED: %s required step(s) failed\033[0m (re-run the phase to retry; provision.sh repair reinstalls what a base lacks)\n' "$(wc -l < "$FAIL_FILE" | tr -d ' ')"
  sed 's/^/  - /' "$FAIL_FILE"
  printf '  log: %s\n' "$PROVISION_LOG"
  exit 1
fi
}

main() {
  select_phase "$@"
  settings
  if [ "${SOMEWHERE_PROVISION_DRY_RUN:-0}" = 1 ]; then
    printf 'phase %s branch %s\n' "$PHASE" "$BRANCH"
    printf 'step %s\n' "${STEPS[@]}"
    exit 0
  fi
  PINNED_INPUTS=0
  pinned_preflight
  start_log
  local step
  for step in "${STEPS[@]}"; do
    "step_$step"
  done
  summary
}

# Sourcing the script defines its steps without running a phase (the tests do).
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi

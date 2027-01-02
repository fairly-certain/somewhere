#!/usr/bin/env bash
# Lean Apple container machine profile. The OCI image owns the toolchain;
# Somewhere supplies repositories, credentials and generic guest setup.
set -Eeuo pipefail
trap 'rc=$?; printf "apple provision: line %d failed (exit %d): %s\n" "$LINENO" "$rc" "$BASH_COMMAND" >&2; exit "$rc"' ERR

phase=${1:?usage: provision-apple.sh prepare|activate BRANCH | units|quiesce|seal}
branch=${2:-}
if [[ $phase != units && $phase != seal && $phase != quiesce && -z $branch ]]; then
  echo 'apple provision: branch required' >&2; exit 2
fi
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace_dir="$HOME/workspace"
stack_dir="$HOME/stack"
state_dir="$HOME/.local/state/somewhere"
guest_user=$(id -un)
mkdir -p "$workspace_dir" "$stack_dir/docs" "$stack_dir/logs" "$state_dir"

install_doc_if_absent() {
  local source=$1 target=$2
  if [[ ! -e "$target" ]]; then
    install -m 644 "$source" "$target"
  elif ! cmp -s "$source" "$target"; then
    printf 'apple provision: preserving modified %s; use sw machine sync-docs to review updates\n' "$target" >&2
  fi
}

# The user environment provision.sh gives other guests: machine.env, Git
# identity and shell startup files, so interactive shells, `sw exec`
# and guest tools all see secrets and machine settings.
configure_user() {
  local conf="$HOME/.config/somewhere"
  install -d -m 700 "$conf"
  (umask 077; cat > "$conf/machine.env" <<ENV
SOMEWHERE_BACKEND="apple"
SOMEWHERE_MACHINE="$(hostname)"
SOMEWHERE_BRANCH="$branch"
SOMEWHERE_URL_HOST="${SOMEWHERE_URL_HOST:-$(hostname).sw.localhost}"
SOMEWHERE_HOST_ALIAS="${SOMEWHERE_HOST_ALIAS:-}"
SOMEWHERE_HOST_HOME=""
SOMEWHERE_GUEST_USER="$guest_user"
ENV
  )
  # Empty values must not shadow defaults when machine.env is exported.
  sed -i '/^SOMEWHERE_HOST_ALIAS=""$/d' "$conf/machine.env"

  sudo install -d -m 755 /etc/somewhere
  echo guest | sudo tee /etc/somewhere/role >/dev/null

  if [[ -n "${SOMEWHERE_GIT_NAME:-}" ]]; then git config --global user.name "$SOMEWHERE_GIT_NAME"; fi
  if [[ -n "${SOMEWHERE_GIT_EMAIL:-}" ]]; then git config --global user.email "$SOMEWHERE_GIT_EMAIL"; fi
  git config --global core.fsmonitor false
  git config --global pull.rebase false
  git config --global user.email >/dev/null ||
    echo 'apple provision: Git user.email is unset; set it on the host and re-run sw machine provision' >&2

  # The image puts the toolchain in /usr/local/bin; this adds the guest
  # companion and the pushed secrets for non-interactive shells.
  cat > "$HOME/.stackrc" <<'RC'
export PATH="$HOME/.local/bin:$HOME/.local/share/pnpm:$PATH"
export MISE_DATA_DIR=/opt/somewhere/mise SDKMAN_DIR=/opt/somewhere/sdkman
export WORKSPACE_DIR="$HOME/workspace" STACK_DIR="$HOME/stack" MAVEN_OPTS="-Xmx2g"
set -a; [ -f "$HOME/.config/somewhere/machine.env" ] && . "$HOME/.config/somewhere/machine.env"; set +a
export SOMEWHERE_MAC_HOME="" VM_USER="$(id -un)"
export AWS_REGION="${AWS_REGION:-eu-west-1}" AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-eu-west-1}"
export NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=4096}"
export AGENT_BROWSER_SCREENSHOT_DIR="$HOME/stack/shots"
[ -f "$HOME/.config/somewhere/secrets.env" ] && . "$HOME/.config/somewhere/secrets.env"
# Static coding-agent tokens (sw auth setup); rotating logins are made inside the machine.
[ -f "${SOMEWHERE_MAC_HOME:-$HOME}/.config/somewhere/agent-tokens.env" ] && . "${SOMEWHERE_MAC_HOME:-$HOME}/.config/somewhere/agent-tokens.env"
if [ -f "$HOME/.config/somewhere/.env" ]; then set -a; . "$HOME/.config/somewhere/.env"; set +a; fi
RC
  grep -q '.stackrc' "$HOME/.bashrc" 2>/dev/null || echo '[ -f ~/.stackrc ] && source ~/.stackrc' >> "$HOME/.bashrc"
  cat > "$HOME/.zshenv" <<'ZENV'
if [ -z "${SOMEWHERE_STACKRC_LOADED:-}" ] && [ -f "$HOME/.stackrc" ]; then
  export SOMEWHERE_STACKRC_LOADED=1
  source "$HOME/.stackrc"
fi
ZENV
  printf '[ -f ~/.stackrc ] && source ~/.stackrc\n[ -f ~/.bashrc ] && source ~/.bashrc\n' > "$HOME/.bash_profile"
  install -m 644 "$here/zshrc.vm" "$HOME/.zshrc"

  if [[ ! -d /opt/somewhere/oh-my-zsh && ! -d "$HOME/.oh-my-zsh" ]]; then
    git clone -q --depth 1 https://github.com/ohmyzsh/ohmyzsh.git "$HOME/.oh-my-zsh" &&
      git clone -q --depth 1 https://github.com/zsh-users/zsh-syntax-highlighting \
        "$HOME/.oh-my-zsh/custom/plugins/zsh-syntax-highlighting" ||
      echo 'apple provision: oh-my-zsh unavailable; zsh starts with a plain prompt' >&2
  fi
  local zsh_path
  if zsh_path=$(command -v zsh); then
    [[ "$(getent passwd "$guest_user" | cut -d: -f7)" == "$zsh_path" ]] || sudo chsh -s "$zsh_path" "$guest_user"
  else
    echo 'apple provision: zsh is not installed; keeping current login shell' >&2
  fi
}

install_container_tools() {
  if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1 || ! command -v rsync >/dev/null; then
    sudo -n apt-get -o DPkg::Lock::Timeout=300 update -qq
    sudo -n DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq docker.io docker-compose-v2 rsync
  fi
  sudo -n systemctl enable --now docker.service >/dev/null
  id -nG "$guest_user" | tr ' ' '\n' | grep -qx docker || sudo -n usermod -aG docker "$guest_user"
}

prepare() {
  configure_user
  bash "$here/sync-agent-tools.sh"
  bash "$here/install-diagnostics.sh"
  install_container_tools
  install_doc_if_absent "$here/guest-AGENTS.md" "$stack_dir/AGENTS.md"
  if [[ ! -e "$stack_dir/CLAUDE.md" && ! -L "$stack_dir/CLAUDE.md" ]]; then
    ln -s AGENTS.md "$stack_dir/CLAUDE.md"
  fi
  install -d -m 700 "$HOME/.ssh"

  if ! locale -a | grep -qi '^en_US\.utf8$'; then
    if [[ ! -d /usr/share/i18n/charmaps ]] && command -v apt-get >/dev/null 2>&1; then
      sudo -n apt-get -o DPkg::Lock::Timeout=300 update -qq
      sudo -n DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq locales
    fi
    sudo localedef -i en_US -f UTF-8 en_US.UTF-8
  fi

  # The first provision rotates image-generated SSH host keys. The marker
  # makes reprovisioning stable for Remote SSH host-key pinning.
  if [[ ! -e /etc/somewhere-apple-ssh-ready ]]; then
    for algorithm in rsa ecdsa ed25519; do
      for suffix in '' .pub; do
        key="/etc/ssh/ssh_host_${algorithm}_key${suffix}"
        if [[ -e "$key" ]]; then
          sudo mv -- "$key" "${key}.image"
        fi
      done
    done
    sudo ssh-keygen -A
    sudo install -m 644 /dev/null /etc/somewhere-apple-ssh-ready
    for algorithm in rsa ecdsa ed25519; do
      sudo rm -f -- "/etc/ssh/ssh_host_${algorithm}_key.image" "/etc/ssh/ssh_host_${algorithm}_key.pub.image"
    done
  fi
  sudo systemctl enable --now ssh.service
  if systemctl list-unit-files postgresql.service >/dev/null 2>&1; then
    sudo systemctl enable --now postgresql.service
  fi
  printf 'apple provision: base tools, SSH and optional services ready for %s\n' "$branch"
}

# Disable any optional workload units installed by an external pack when preparing a seed.
disable_workload_units() {
  local unit
  for unit in /etc/systemd/system/somewhere-workload-*.service; do
    [[ -e "$unit" ]] || continue
    unit=$(basename "$unit")
    if sudo -n systemctl cat "$unit" >/dev/null 2>&1; then
      sudo -n systemctl disable --now "$unit"
    fi
  done
}

activate() {
  if [[ $(hostname) == base ]]; then
    units
    return
  fi
  if [[ -x "$workspace_dir/.somewhere/activate.sh" ]]; then
    "$workspace_dir/.somewhere/activate.sh" "$branch"
    return
  fi
  if [[ -x "$stack_dir/workload-activate.sh" ]]; then
    "$stack_dir/workload-activate.sh" "$branch"
    return
  fi
  printf 'apple provision: workspace ready for %s\n' "$branch"
}

units() {
  if [[ $(hostname) == base ]]; then
    disable_workload_units
    echo 'apple provision: seed workload services disabled'
    return
  fi
  echo 'apple provision: no workload units to refresh'
}

# Native disk clones retain their bound identity until the runtime rotates it.
# Both providers stop application and database writers through this owner.
quiesce_writers() {
  disable_workload_units
  if systemctl cat ssh.socket >/dev/null 2>&1; then
    sudo -n systemctl stop ssh.socket
  fi
  # The oneshot meta unit can finish stopping before the individual cluster
  # jobs. Await those jobs explicitly before checking or copying the disk.
  sudo -n systemctl stop ssh.service 'postgresql@*.service' postgresql.service
  if command -v pg_lsclusters >/dev/null 2>&1 && pg_lsclusters --no-header | awk '$4 == "online" { found=1 } END { exit !found }'; then
    echo 'apple seed: PostgreSQL is still running; refusing publication' >&2
    exit 1
  fi
}

# Apple copies have no native identity owner. systemd creates their machine-id
# and this unit creates fresh SSH host keys before SSH can listen.
seal() {
  quiesce_writers
  sudo -n tee /etc/systemd/system/somewhere-clone-identity.service >/dev/null <<'UNIT'
[Unit]
Description=Create private SSH host keys for a Somewhere disk copy
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
  sudo -n systemctl daemon-reload
  sudo -n systemctl enable somewhere-clone-identity.service ssh.service >/dev/null
  sudo -n rm -f /etc/ssh/ssh_host_* /var/lib/dbus/machine-id
  sudo -n truncate -s 0 /etc/machine-id
  sudo -n ln -s /etc/machine-id /var/lib/dbus/machine-id
  rm -f "$HOME/.config/somewhere/machine.env"
  printf 'apple seed: database stopped; workload services disabled; clone identity cleared\n'
  trim_published_disk
}

# The host disk is a sparse file. Blocks the guest frees stay allocated on the
# host until the guest discards them, so each refresh accumulates dead space.
# Drop rebuildable logs and caches, then trim. Dependency caches stay.
trim_published_disk() {
  sudo -n journalctl --vacuum-size=64M >/dev/null 2>&1 || true
  sudo -n rm -rf /root/.npm
  if [[ -d $HOME/.gradle/daemon ]]; then
    find "$HOME/.gradle/daemon" -name '*.log' -type f -delete
  fi
  sync
  if ! sudo -n fstrim -v /; then
    echo 'apple seed: fstrim failed; the published disk keeps freed blocks' >&2
  fi
}

case "$phase" in
  prepare) prepare ;;
  activate) activate ;;
  units) units ;;
  quiesce)
    quiesce_writers
    rm -f "$HOME/.config/somewhere/machine.env"
    trim_published_disk
    ;;
  seal) seal ;;
  *) echo 'usage: provision-apple.sh prepare|activate BRANCH | units|quiesce|seal' >&2; exit 2 ;;
esac

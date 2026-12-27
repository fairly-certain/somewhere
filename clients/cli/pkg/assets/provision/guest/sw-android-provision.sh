#!/usr/bin/env bash
# Run only on a fresh, disposable Debian/Ubuntu image builder as the future AVD user.
set -euo pipefail
fail() { echo "sw-android-provision: $*" >&2; exit 1; }
[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm && $(uname -m) == x86_64 ]] ||
    fail "Android 15 x86_64 requires accessible /dev/kvm. Enable nested KVM on the guest."
[[ ${1:-} == --seal-disposable ]] || fail "requires --seal-disposable on a dedicated image builder"
root=()
if ((EUID != 0)); then root=(sudo -n); fi
as_root() { "${root[@]}" "$@"; }

export ANDROID_HOME=/opt/sw-android/sdk
export ANDROID_AVD_HOME="$HOME/.android/avd"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/emulator:/opt/sw-android/bin:$PATH"
avd=sw-android-15
image='system-images;android-35;google_apis;x86_64'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Never seal a developer checkout, already-used AVD, or credential-bearing home.
# Cloud VM builders commonly pre-create ~/.ssh/authorized_keys, so check for
# personal SSH keys/config rather than the ~/.ssh directory itself.
for path in .ssh/id_rsa .ssh/id_ed25519 .ssh/id_ecdsa .ssh/config .aws .config/gcloud .config/somewhere .git-credentials .netrc .npmrc .gradle/gradle.properties \
    .android/adbkey .android/debug.keystore .emulator_console_auth_token .local/state/sw-android; do
    [[ ! -e $HOME/$path ]] || fail "builder has existing personal state ($path), use a clean base"
done
# Install OS packages and Android SDK 35 only when missing so delta refreshes
# against an existing clean boat-android-emu snapshot avoid gigabyte disk writes.
sdk_ready=0
if [[ -d $ANDROID_HOME/platforms/android-35 && -d $ANDROID_HOME/build-tools/35.0.0 \
    && -d $ANDROID_HOME/system-images/android-35/google_apis/x86_64 \
    && -x $ANDROID_HOME/emulator/emulator && -x $ANDROID_HOME/platform-tools/adb ]]; then
    sdk_ready=1
fi
if ((sdk_ready == 0)); then
    as_root apt-get update
    pkgs=(ca-certificates curl unzip jq openjdk-17-jdk-headless git libgl1 libpulse0 libnss3
        libx11-6 libxcomposite1 libxcursor1 libxi6 libxrandr2 libxrender1 libxtst6)
    if ! command -v npm >/dev/null 2>&1; then pkgs+=(npm); fi
    if ! ldconfig -p 2>/dev/null | grep -q 'libasound\.so\.2'; then
        if apt-cache show libasound2t64 >/dev/null 2>&1; then pkgs+=(libasound2t64); else pkgs+=(libasound2); fi
    fi
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
fi
as_root install -d -o "$(id -u)" -g "$(id -g)" /opt/sw-android "$ANDROID_HOME" /run/somewhere
mkdir -p "$ANDROID_HOME/cmdline-tools" "$ANDROID_AVD_HOME"
download() {
    curl --fail --silent --show-error --location --retry 3 "$1" -o "$tmp/$2"
    printf '%s  %s\n' "$3" "$tmp/$2" | sha256sum -c -
}
if ((sdk_ready == 0)); then
    if [[ ! -x $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager ]]; then
        download https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip tools.zip \
            2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258
        unzip -q "$tmp/tools.zip" -d "$tmp"
        mv "$tmp/cmdline-tools" "$ANDROID_HOME/cmdline-tools/latest"
    fi
    # sdkmanager closes its input after the final licence. Ignore only yes's SIGPIPE.
    { yes || true; } | sdkmanager --sdk_root="$ANDROID_HOME" --licenses >/dev/null
    sdkmanager --sdk_root="$ANDROID_HOME" platform-tools emulator 'platforms;android-35' 'build-tools;35.0.0' "$image"
fi
emulator -accel-check || fail "Android emulator could not use KVM"
# Create an unbooted, Quick Boot-enabled AVD if absent. Each clone generates its own keys,
# Android identity and first Quick Boot snapshot on graceful shutdown.
config="$ANDROID_AVD_HOME/$avd.avd/config.ini"
if [[ ! -f $config ]]; then
    echo no | avdmanager create avd --force --name "$avd" --package "$image"
fi
sed -i '/^fastboot\./d' "$config"
printf 'fastboot.forceColdBoot=no\nfastboot.forceFastBoot=yes\n' >>"$config"

scrcpy_sha='a0f70b20aa4998fbf658c94118cd6c8dab6abbb0647a3bdab344d70bc1ebcbb8'
if ! printf '%s  %s\n' "$scrcpy_sha" /usr/local/share/scrcpy/scrcpy-server | sha256sum -c - >/dev/null 2>&1; then
    download https://github.com/Genymobile/scrcpy/releases/download/v3.3.1/scrcpy-server-v3.3.1 scrcpy-server "$scrcpy_sha"
    as_root install -Dm644 "$tmp/scrcpy-server" /usr/local/share/scrcpy/scrcpy-server
fi
want_agent_device='0.22.4'
have_agent_device=''
if [[ -x /opt/sw-android/bin/agent-device-real ]]; then
    have_agent_device=$(/opt/sw-android/bin/agent-device-real --version 2>/dev/null || true)
elif [[ -x /opt/sw-android/bin/agent-device ]] && ! grep -q 'sw-android-emu.sh agent-device' /opt/sw-android/bin/agent-device 2>/dev/null; then
    have_agent_device=$(/opt/sw-android/bin/agent-device --version 2>/dev/null || true)
fi
if [[ $have_agent_device != "$want_agent_device" ]]; then
    rm -f /opt/sw-android/bin/agent-device /opt/sw-android/bin/agent-device-real
    npm --cache "$tmp/npm" install -g --prefix /opt/sw-android --no-audit --no-fund node@22 "agent-device@$want_agent_device"
fi
if [[ -x /opt/sw-android/bin/agent-device-real ]]; then
    /opt/sw-android/bin/agent-device-real --version
else
    agent-device --version
fi
as_root install -m755 "$(dirname "$0")/sw-android-emu.sh" /usr/local/bin/sw-android-emu.sh
if [[ -f $(dirname "$0")/sw-emu-bridge ]]; then
    as_root install -m755 "$(dirname "$0")/sw-emu-bridge" /usr/local/bin/sw-emu-bridge
    /usr/local/bin/sw-emu-bridge --version
    if [[ ! -x /opt/sw-android/bin/agent-device-real ]] || ! grep -q 'sw-android-emu.sh agent-device' /opt/sw-android/bin/agent-device 2>/dev/null; then
        mv -f /opt/sw-android/bin/agent-device /opt/sw-android/bin/agent-device-real
    fi
    cat >/opt/sw-android/bin/agent-device <<'WRAPPER'
#!/usr/bin/env bash
exec /usr/local/bin/sw-android-emu.sh agent-device "$@"
WRAPPER
    chmod 755 /opt/sw-android/bin/agent-device
fi
cat >"$tmp/android.sh" <<'PROFILE'
export ANDROID_HOME=/opt/sw-android/sdk
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmdline-tools/latest/bin:/opt/sw-android/bin:$PATH"
PROFILE
as_root install -m644 "$tmp/android.sh" /etc/profile.d/sw-android.sh
printf 'd /run/somewhere 0755 %s %s -\n' "$(id -u)" "$(id -g)" >"$tmp/tmpfiles"
as_root install -Dm644 "$tmp/tmpfiles" /etc/tmpfiles.d/sw-android.conf

# The base image must regenerate its OS identity and SSH host keys at boot.
rm -rf "$HOME/.android/cache" "$HOME/.android/analytics.settings" "$HOME/.android/adbkey"*
rm -f "$HOME/.bash_history" "$HOME/.emulator_console_auth_token"
as_root apt-get clean
if command -v cloud-init >/dev/null; then as_root cloud-init clean --logs; fi
as_root sh -c 'rm -f /etc/ssh/ssh_host_* /var/lib/systemd/random-seed /var/lib/dbus/machine-id
    : >/etc/machine-id
    ln -s /etc/machine-id /var/lib/dbus/machine-id'
sync

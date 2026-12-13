#!/usr/bin/env bash
# One AVD per isolated guest. Only stdout is the contract array.
set -euo pipefail
umask 077
export ANDROID_HOME=${ANDROID_HOME:-/opt/sw-android/sdk}
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/build-tools/35.0.0:$PATH"
serial=emulator-5554
avd=sw-android-15
dir="$HOME/.local/state/sw-android"
mkdir -p "$dir"
exec 9>"$dir/lock"
flock -w 300 9
state_file=/run/somewhere/emulators.json
if [[ ! -d /run/somewhere || ! -w /run/somewhere ]]; then
    state_file=${XDG_RUNTIME_DIR:-/tmp}/somewhere-emulators.json
fi

fail() { echo "sw-android-emu: $*" >&2; exit 1; }
device() { timeout 10 adb -s "$serial" "$@" 9>&- | tr -d '\r'; }
bridge=/usr/local/bin/sw-emu-bridge
fence="$dir/control-fence.json"
bridge_running() {
    local pid address
    [[ -f $dir/bridge.pid && -f $dir/bridge.ready ]] || return 1
    pid=$(<"$dir/bridge.pid")
    address=$(<"$dir/bridge.ready")
    [[ $pid =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef $bridge &&
        ( $address == 0.0.0.0:27183 || $address == 127.0.0.1:27183 ) ]]
}

start_bridge() {
    [[ -x $bridge ]] || return 0
    if bridge_running; then return; fi
    rm -f "$dir/bridge.ready"
    nohup "$bridge" --listen 0.0.0.0:27183 --state-file "$state_file" --ready-file "$dir/bridge.ready" \
        </dev/null >"$dir/bridge.log" 2>&1 9>&- &
    local pid=$!
    echo "$pid" >"$dir/bridge.pid"
    for _ in {1..100}; do
        if bridge_running; then return; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    if [[ /proc/$pid/exe -ef $bridge ]]; then kill "$pid" || true; fi
    fail "bridge failed to listen; see $dir/bridge.log"
}

stop_bridge() {
    if bridge_running; then
        local pid
        pid=$(<"$dir/bridge.pid")
        kill "$pid"
        for _ in {1..100}; do
            if ! bridge_running; then break; fi
            sleep 0.05
        done
        if bridge_running; then fail "bridge did not exit"; fi
    fi
    rm -f "$dir/bridge.ready" "$dir/bridge.pid"
}

# Keep fd 9 locked until the agent action finishes. The bridge takes this
# same lock to grant or return control. An unreadable fence fails closed.
fence_check() {
    [[ ! -e $fence && ! -L $fence ]] || fail "human control active; release control first"
}

boot_id=
package=
digest=
revision=
state=stopped
publish() {
    local controller=idle tmp stream=null
    if [[ $state == ready ]]; then controller=agent; fi
    if [[ -f $fence ]] && jq -e --arg boot "$boot_id" \
        '.controller=="human" and (.boot_id==null or .boot_id==$boot)' "$fence" >/dev/null; then
        controller=human
    fi
    if bridge_running; then stream=27183; fi
    tmp=$(mktemp "$state_file.XXXXXX")
    jq -n --arg boot "$boot_id" --arg state "$state" --arg controller "$controller" \
        --arg package "$package" --arg digest "$digest" --arg revision "$revision" \
        --arg now "$(date -u +%FT%TZ)" --argjson stream "$stream" \
        '[{id:"emu-5554",platform:"android",serial:"emulator-5554",boot_id:$boot,
           state:$state,headless:true,controller:$controller,adb_port:5555,stream_port:$stream,
           app_package:$package,apk_sha256:$digest,js_revision:$revision,updated_at:$now}]' >"$tmp"
    mv -fT "$tmp" "$state_file"
}

probe() {
    state=booting
    boot_id=
    if [[ $(device get-state 2>/dev/null || true) != device ]]; then
        if [[ ! -f $dir/pid ]]; then state=stopped
        elif ! kill -0 "$(<"$dir/pid")" 2>/dev/null; then state=degraded
        fi
        return
    fi
    [[ $(device emu avd name | sed -n '1p') == "$avd" ]] || fail "foreign device on $serial"
    state=adb_ready
    boot_id=$(device shell getprop sys.boot_id || true)
    if [[ -z $boot_id ]]; then boot_id=$(device shell cat /proc/sys/kernel/random/boot_id || true); fi
    if [[ ! $boot_id =~ ^[a-zA-Z0-9._-]+$ ]]; then boot_id=; fi
    if [[ -n $boot_id && $(device shell getprop sys.boot_completed) == 1 ]] &&
        device shell pm path android | grep -q '^package:'; then
        state=ready
    fi
}

installed_digest() {
    local installed actual
    [[ $1 =~ ^[a-zA-Z0-9_.]+$ ]] || return 1
    installed=$(device shell pm path "$1" | sed -n '1s/^package://p') || return 1
    [[ $installed =~ ^/data/app/[a-zA-Z0-9_./=+~-]+$ ]] || return 1
    actual=$(device shell sha256sum "$installed") || return 1
    printf '%s\n' "${actual%% *}"
}

# A new Android boot, uninstall or package replacement invalidates observations.
restore_app() {
    [[ $state == ready && -f $state_file && ! -L $state_file && -O $state_file ]] || return 0
    local previous
    previous=$(jq -r --arg boot "$boot_id" '.[0] | select(.boot_id==$boot) |
        [.app_package,.apk_sha256,.js_revision] | @tsv' "$state_file")
    if [[ -n $previous ]]; then
        IFS=$'\t' read -r package digest revision <<<"$previous"
        if [[ -n $package && $(installed_digest "$package" 2>/dev/null || true) != "$digest" ]]; then
            package=
            digest=
            revision=
        fi
    fi
}

case ${1:-status} in
    fence-check)
        fence_check
        exit 0
        ;;
    agent-device)
        fence_check
        shift
        /opt/sw-android/bin/agent-device-real "$@" 9>&-
        exit $?
        ;;
    start)
        fence_check
        [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail "accessible /dev/kvm required; enable nested KVM"
        emulator -accel-check >&2 || fail "KVM acceleration unavailable"
        probe
        if [[ $state == stopped || $state == degraded ]]; then
            nohup emulator -avd "$avd" -port 5554 -accel on -no-window -gpu swiftshader_indirect \
                -no-audio -no-boot-anim </dev/null >"$dir/emulator.log" 2>&1 9>&- &
            echo "$!" >"$dir/pid"
        fi
        deadline=$((SECONDS + 240))
        while true; do
            probe
            restore_app
            publish
            [[ $state != ready ]] || break
            if [[ $state == degraded || $SECONDS -ge $deadline ]]; then
                state=degraded
                publish
                fail "boot failed; see $dir/emulator.log"
            fi
            sleep 2
        done
        start_bridge
        publish
        ;;
    status)
        probe
        restore_app
        publish
        ;;
    install)
        fence_check
        apk=${2:?expected APK path}
        if [[ $apk == \~/* ]]; then apk="$HOME/${apk#\~/}"; fi
        expected=${3:?expected APK SHA-256}
        [[ $expected =~ ^[0-9a-f]{64}$ && $(sha256sum <"$apk") == "$expected  -" ]] || fail "APK SHA-256 mismatch"
        app=$(aapt dump badging "$apk" | sed -n "s/^package: name='\([^']*\)'.*/\1/p")
        [[ $app =~ ^[a-zA-Z0-9_.]+$ ]] || fail "invalid APK package"
        probe
        [[ $state == ready && $boot_id == "${4:-$boot_id}" ]] || fail "device not ready or boot changed"
        before=$boot_id
        timeout 180 adb -s "$serial" install -r "$apk" >&2
        probe
        [[ $state == ready && $before == "$boot_id" ]] || fail "boot changed during install"
        [[ $(installed_digest "$app") == "$expected" ]] || fail "installed APK SHA-256 mismatch"
        package=$app
        digest=$expected
        revision=${5:-}
        publish
        ;;
    stop)
        fence_check
        probe
        stop_bridge
        if [[ $state == ready || $state == adb_ready ]]; then
            device emu kill >&2
        elif [[ $state == booting ]]; then
            fail "ADB unavailable; cannot verify device before stop"
        fi
        if [[ -f $dir/pid ]]; then
            deadline=$((SECONDS + 60))
            while kill -0 "$(<"$dir/pid")" 2>/dev/null; do
                ((SECONDS < deadline)) || fail "emulator did not exit"
                sleep 1
            done
            rm -f "$dir/pid"
        fi
        state=stopped
        publish
        ;;
    *) fail "usage: sw-android-emu.sh start|status|stop|fence-check|agent-device ARGS...|install APK SHA256 [BOOT_ID [JS_REVISION]]" ;;
esac
cat "$state_file"

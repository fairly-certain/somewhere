#!/usr/bin/env bash
# One disposable simulator per Mac user. Stdout belongs to emulators[].
set -euo pipefail
umask 077
# Include the normal Homebrew and user tool paths in non-login SSH sessions.
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"
dir="$HOME/.local/state/sw-ios"
runtime=${XDG_RUNTIME_DIR:-$HOME/.local/state/somewhere}
if [[ -d /run/somewhere && -w /run/somewhere ]]; then runtime=/run/somewhere; fi
mkdir -p "$dir" "$runtime"
state_file="$runtime/emulators.json"
fence="$dir/control-fence.json"
fail() { echo "sw-ios-sim: $*" >&2; exit 1; }

# macOS has no flock(1). Lock the inherited open file description, shared
# with the bridge's File::lock, until the whole operation has finished.
exec 9>"$dir/lock"
perl -e 'open my $lock, ">&=9" or die $!; alarm 300; flock $lock, 2 or die $!'
sim() { xcrun simctl "$@" </dev/null 9>&-; }
fence_check() {
    [[ ! -e $fence && ! -L $fence ]] || fail "human control active; release control first"
}
udid='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
serial=
boot_id=
state=stopped
package=
digest=
revision=
stamp=
session=
bridge_pid=
bridge_running() {
    [[ -f $dir/bridge.pid ]] || return 1
    bridge_pid=$(<"$dir/bridge.pid")
    [[ $bridge_pid =~ ^[1-9][0-9]*$ ]] || return 1
    local args
    args=$(ps -ww -p "$bridge_pid" -o command=) || return 1
    [[ $args == *"sw-emu-bridge --platform ios --serial $serial --state-file $state_file --dir $dir --ready-file $dir/bridge.ready" ]]
}
bridge_ready() {
    [[ -f $dir/bridge.ready && $(<"$dir/bridge.ready") == 127.0.0.1:27183 ]] && bridge_running
}
stop_bridge() {
    if bridge_running; then
        kill "$bridge_pid"
        for _ in {1..100}; do
            if ! bridge_running; then break; fi
            sleep 0.05
        done
        if bridge_running; then fail "bridge did not exit"; fi
    fi
    rm -f "$dir/bridge.ready" "$dir/bridge.pid"
}
start_bridge() {
    if bridge_ready; then return; fi
    command -v sw-emu-bridge >/dev/null || return 0
    stop_bridge
    nohup sw-emu-bridge --platform ios --serial "$serial" --state-file "$state_file" \
        --dir "$dir" --ready-file "$dir/bridge.ready" \
        </dev/null >"$dir/bridge.log" 2>&1 9>&- &
    local pid=$!
    echo "$pid" >"$dir/bridge.pid"
    for _ in {1..100}; do
        if bridge_ready; then return; fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
    done
    stop_bridge
    return 1
}
publish() {
    local controller=idle tmp stream=null
    if [[ $state == ready ]]; then
        controller=agent
        if bridge_ready; then stream=27183; fi
    fi
    if [[ -e $fence || -L $fence ]]; then controller=human; fi
    tmp=$(mktemp "$state_file.XXXXXX")
    jq -n --arg serial "$serial" --arg boot "$boot_id" --arg state "$state" \
        --arg controller "$controller" --arg package "$package" --arg digest "$digest" \
        --arg revision "$revision" --arg now "$(date -u +%FT%TZ)" --argjson stream "$stream" \
        '[{id:"sw-ios-sim",platform:"ios",serial:$serial,boot_id:$boot,state:$state,
           headless:true,controller:$controller,adb_port:null,stream_port:$stream,
           app_package:$package,apk_sha256:$digest,js_revision:$revision,updated_at:$now}]' >"$tmp"
    mv -f "$tmp" "$state_file"
}

# A .app is a directory. Hash its sorted relative paths and file digests,
# independent of the container path, timestamps and archive metadata.
bundle_digest() {
    perl -MDigest::SHA -MFile::Find -e '
        chdir shift or die $!;
        my @paths;
        find({no_chdir=>1, wanted=>sub {push @paths, $_ if -l || !-d}}, ".");
        my $hash = Digest::SHA->new(256);
        for my $p (sort @paths) {
            $hash->add("$p\0");
            if (-l $p) { $hash->add("link\0", readlink($p), "\0"); next }
            -f $p or die "not a regular file";
            open my $f, "<", $p or die $!;
            $hash->add("file\0", Digest::SHA->new(256)->addfile($f)->digest);
        }
        print $hash->hexdigest' "$1"
}
installed_digest() {
    local path
    path=$(sim get_app_container "$serial" "$1" app) || return 1
    [[ -d $path ]] && bundle_digest "$path"
}
restore_app() {
    [[ $state == ready && -f $state_file && ! -L $state_file && -O $state_file ]] || return 0
    local previous app
    previous=$(jq -c --arg boot "$boot_id" --arg serial "$serial" \
        '.[0] | select(.platform=="ios" and .serial==$serial and .boot_id==$boot)' "$state_file")
    [[ -n $previous ]] || return 0
    app=$(jq -r '.app_package' <<<"$previous")
    [[ $app =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || return 0
    local expected
    expected=$(jq -r '.apk_sha256' <<<"$previous")
    if [[ $expected =~ ^[0-9a-f]{64}$ && $(installed_digest "$app" 2>/dev/null || true) == "$expected" ]]; then
        package=$app
        digest=$expected
        revision=$(jq -r '.js_revision' <<<"$previous")
    fi
}

create() {
    local device runtime_id
    runtime_id=$(jq -er '
        [.runtimes[] | select(.isAvailable and (.identifier | contains(".iOS-")))]
        | max_by(.version | split(".") | map(tonumber)) | .identifier // empty' <<<"$inventory") ||
        fail "no available iOS runtime"
    device=$(jq -er --arg runtime "$runtime_id" '
        (.runtimes[] | select(.identifier==$runtime) | .supportedDeviceTypes // [] | map(.identifier)) as $supported |
        [.devicetypes[] | select((.name | startswith("iPhone")) and .isAvailable != false)
         | select(.identifier as $id | ($supported | length)==0 or ($supported | index($id)))]
        | sort_by(.minRuntimeVersion // 0, (.name | [scan("[0-9]+") | tonumber])) | last.identifier // empty' \
        <<<"$inventory") || fail "no compatible iPhone device type"
    serial=$(sim create sw-ios-sim "$device" "$runtime_id")
    [[ $serial =~ $udid ]] || fail "invalid simulator UDID"
    echo "$serial" >"$dir/serial"
}
probe() {
    local row
    boot_id=
    session=
    state=stopped
    row=$(sim list devices -j | jq -c --arg id "$serial" \
        '[.devices[][] | select(.udid==$id and .name=="sw-ios-sim" and .isAvailable!=false)] | .[0] // empty')
    observed=$(jq -r '.state' <<<"$row")
    stamp=$(jq -r '.lastBootedAt // ""' <<<"$row")
    case "$observed" in
        Booted)
            state=degraded
            if [[ -f $dir/boot ]]; then
                boot_id=$(jq -r --arg id "$serial" --arg stamp "$stamp" \
                    'select(.serial==$id and .stamp==$stamp) | .boot_id' "$dir/boot")
                if [[ $boot_id =~ $udid ]]; then
                    session=$(jq -r '.session // ""' "$dir/boot")
                    state=ready
                    return
                fi
            fi ;;
        Booting) state=booting ;;
        Shutdown) ;;
        *) state=degraded ;;
    esac
    boot_id=
    rm -f "$dir/boot"
}

action=${1:-status}
case "$action" in
    fence-check) fence_check; exit 0 ;;
    start|stop|install|agent-device) fence_check ;;
    status) ;;
    *) fail "usage: sw-ios-sim.sh start|status|stop|fence-check|agent-device ARGS...|install APP SHA256 [BOOT_ID [JS_REVISION]]" ;;
esac
if [[ -f $dir/serial ]]; then
    serial=$(<"$dir/serial")
    [[ $serial =~ $udid ]] || fail "invalid saved UDID"
elif [[ $action == start ]]; then
    inventory=$(sim list -j)
    serial=$(jq -er '[.devices[][] | select(.name=="sw-ios-sim")] |
        if length>1 then error("ambiguous simulator") else .[0].udid // "" end' <<<"$inventory")
    if [[ -z $serial ]]; then create
    elif [[ $serial =~ $udid ]]; then echo "$serial" >"$dir/serial"
    else fail "invalid simulator UDID"; fi
elif [[ $action == status || $action == stop ]]; then
    publish
    cat "$state_file"
    exit 0
else
    fail "start the simulator first"
fi
probe
case "$action" in
    start)
        started=false
        if [[ -n ${SW_IOS_SESSION:-} && $state == ready && $session != "$SW_IOS_SESSION" ]]; then
            fail "simulator already in use by another session"
        fi
        if [[ $state == stopped ]]; then
            state=booting
            publish
            if ! sim boot "$serial" >&2; then
                state=degraded
                publish
                fail "simulator boot failed"
            fi
            started=true
            if ! sim bootstatus "$serial" >&2; then
                sim shutdown "$serial" >&2 || echo "shutdown unconfirmed" >&2
                state=degraded
                publish
                fail "simulator did not become ready"
            fi
            probe
            [[ $observed == Booted ]] || { publish; fail "simulator did not boot"; }
            boot_id=$(uuidgen)
            jq -n --arg id "$serial" --arg boot "$boot_id" --arg stamp "$stamp" \
                --arg session "${SW_IOS_SESSION:-}" '{serial:$id,boot_id:$boot,stamp:$stamp,session:$session}' >"$dir/boot"
            state=ready
        fi
        [[ $state == ready ]] || { publish; fail "cannot verify simulator boot"; }
        restore_app
        publish
        if ! start_bridge; then
            # A failed bind must not strand a new boot without a CLI session.
            if [[ $started == true ]]; then
                sim shutdown "$serial" >&2 || echo "shutdown unconfirmed" >&2
                probe
                publish
            fi
            fail "bridge failed to listen; see $dir/bridge.log"
        fi
        ;;
    status) restore_app ;;
    stop)
        if [[ -n ${SW_IOS_SESSION:-} && $state == ready && $session != "$SW_IOS_SESSION" ]]; then
            fail "simulator session changed"
        fi
        [[ -z ${2:-} || ($serial == "$2" && ($state == stopped || $boot_id == "${3:-}")) ]] ||
            fail "simulator identity or boot changed"
        [[ $state == ready || $state == stopped ]] || fail "cannot verify simulator before shutdown"
        stop_bridge
        if [[ $state == ready ]]; then sim shutdown "$serial" >&2; fi
        probe
        [[ $state == stopped ]] || fail "shutdown unconfirmed"
        ;;
    agent-device)
        [[ $state == ready ]] || fail "simulator not ready"
        shift
        agent-device "$@" --platform ios --udid "$serial" 9>&-
        exit $?
        ;;
    install)
        app=${2:?expected .app directory}
        if [[ $app == \~/* ]]; then app="$HOME/${app#\~/}"; fi
        expected=${3:?expected app SHA-256}
        [[ -d $app && ! -L $app && $expected =~ ^[0-9a-f]{64}$ && $(bundle_digest "$app") == "$expected" ]] ||
            fail "app SHA-256 mismatch"
        app_id=$(plutil -extract CFBundleIdentifier raw -o - "$app/Info.plist")
        [[ $app_id =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || fail "invalid app bundle ID"
        probe
        [[ $state == ready && $boot_id == "${4:-$boot_id}" ]] || fail "device not ready or boot changed"
        before=$boot_id
        sim install "$serial" "$app" >&2
        probe
        [[ $state == ready && $before == "$boot_id" ]] || fail "boot changed during install"
        [[ $(installed_digest "$app_id") == "$expected" ]] || fail "installed app SHA-256 mismatch"
        package=$app_id
        digest=$expected
        revision=${5:-}
        ;;
esac
publish
cat "$state_file"

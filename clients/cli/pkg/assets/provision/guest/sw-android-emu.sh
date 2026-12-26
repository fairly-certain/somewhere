#!/usr/bin/env bash
# One AVD per isolated guest. Keep diagnostics separate from the emulators.json array.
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
ctrl_sock="$dir/bridge.ctrl.sock"
bridge_running() {
    local pid address
    [[ -f $dir/bridge.pid && -f $dir/bridge.ready ]] || return 1
    pid=$(<"$dir/bridge.pid")
    address=$(<"$dir/bridge.ready")
    [[ $pid =~ ^[1-9][0-9]*$ && /proc/$pid/exe -ef $bridge &&
        ( $address == 0.0.0.0:27183 || $address == 127.0.0.1:27183 ) ]]
}

bridge_ctl_active() {
    bridge_running && [[ -S $ctrl_sock ]]
}

bridge_ctl() {
    bridge_ctl_active || return 1
    timeout 5 "$bridge" ctl "$ctrl_sock" "$1" 9>&-
}

bridge_route_add() {
    local remote=$1 port=$2 owner=$3 req reply
    req=$(jq -cn --argjson r "$remote" --argjson l "$port" --arg b "$boot_id" --arg o "$owner" \
        '{cmd:"route_add",remote_port:$r,local_port:$l,boot_id:$b,owner:$o}')
    reply=$(bridge_ctl "$req") || return 1
    jq -er 'select(.ok == true) | .relay_port | select(type=="number" and floor==. and .>=1 and .<=65535)' <<<"$reply"
}

bridge_route_revoke() {
    local remote=$1 req reply
    req=$(jq -cn --argjson r "$remote" '{cmd:"route_revoke",remote_port:$r}')
    reply=$(bridge_ctl "$req") || return 1
    jq -er 'select(.ok == true) | .aborted_streams | select(type=="number" and floor==. and .>=0)' <<<"$reply"
}

bridge_route_revoke_all() {
    local reply
    reply=$(bridge_ctl '{"cmd":"route_revoke_all"}') || return 1
    jq -er 'select(.ok == true) | .aborted_streams | select(type=="number" and floor==. and .>=0)' <<<"$reply"
}

bridge_revoke_viewers() {
    local reply
    reply=$(bridge_ctl '{"cmd":"revoke_viewers"}') || return 1
    jq -er 'select(.ok == true) | .aborted_streams | select(type=="number" and floor==. and .>=0)' <<<"$reply"
}

bridge_route_list() {
    local reply
    reply=$(bridge_ctl '{"cmd":"route_list"}') || return 1
    jq -ce 'select(.ok == true and (.routes | type == "array")) | .routes' <<<"$reply"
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
    rm -f "$dir/bridge.ready" "$dir/bridge.pid" "$ctrl_sock"
}

# Remove a fence left behind only when it is a regular file owned by us with a
# positive integer PID whose process is gone or exited (Z/X). Missing/null PIDs,
# symlinks, unreadable files, and live processes always fail closed.
prune_stale_fence() {
    [[ -f $fence && ! -L $fence && -O $fence ]] || return 0
    local pid stat state_ch
    pid=$(jq -r 'if (.pid | type) == "number" and (.pid | floor) == .pid and .pid >= 1 then (.pid | tostring) else "" end' "$fence" 2>/dev/null) || return 0
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 0
    if [[ ! -e /proc/$pid/stat ]]; then
        rm -f "$fence"
        echo "sw-android-emu: warning: removed stale control fence for dead pid $pid" >&2
        return 0
    fi
    if stat=$(<"/proc/$pid/stat") 2>/dev/null; then
        state_ch=${stat##*) }
        state_ch=${state_ch%% *}
        if [[ $state_ch == Z || $state_ch == X ]]; then
            rm -f "$fence"
            echo "sw-android-emu: warning: removed stale control fence for exited pid $pid (state $state_ch)" >&2
        fi
    fi
}

# Keep fd 9 locked until the agent action finishes. The bridge takes this
# same lock to grant or return control. An unreadable fence fails closed.
fence_check() {
    prune_stale_fence
    [[ ! -e $fence && ! -L $fence ]] || fail "human control active; release control first"
}

boot_id=
package=
digest=
revision=
state=stopped
read_controller() {
    prune_stale_fence
    controller=idle
    if [[ $state == ready ]]; then controller=agent; fi
    if [[ -f $fence ]] && jq -e --arg boot "$boot_id" \
        '.controller=="human" and (.boot_id==null or .boot_id==$boot)' "$fence" >/dev/null; then
        controller=human
    fi
}

publish() {
    local controller tmp stream=null
    read_controller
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

emulator_running() {
    local pid
    [[ -f $dir/pid ]] || return 1
    pid=$(<"$dir/pid")
    [[ $pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null
}

probe() {
    local transport name completed
    state=booting
    boot_id=
    if ! transport=$(device get-state 2>/dev/null) || [[ $transport != device ]]; then
        if [[ ! -f $dir/pid ]]; then state=stopped
        elif ! emulator_running; then state=degraded
        fi
        return
    fi
    if ! name=$(device emu avd name | sed -n '1p') || [[ $name != "$avd" ]]; then
        [[ ${1:-} == liveness ]] || fail "foreign device on $serial"
        state=degraded
        return
    fi
    state=adb_ready
    boot_id=$(device shell getprop sys.boot_id) || boot_id=
    if [[ -z $boot_id ]]; then boot_id=$(device shell cat /proc/sys/kernel/random/boot_id) || boot_id=; fi
    if [[ ! $boot_id =~ ^[a-zA-Z0-9._-]+$ ]]; then boot_id=; fi
    if [[ -n $boot_id ]] && completed=$(device shell getprop sys.boot_completed) && [[ $completed == 1 ]] &&
        device shell pm path android | grep -q '^package:'; then
        state=ready
    fi
}

check_apk() {
    local apk=$1 abis
    # Listing the central directory alone misses damaged entry data.
    unzip -tqq "$apk" </dev/null >&2 || fail "corrupt or unreadable APK archive"
    abis=$(unzip -Z1 "$apk" | awk -F/ 'NF==3 && $1=="lib" && $2!="" && $3~/\.so$/ {print $2}' | sort -u) ||
        fail "cannot inspect APK archive"
    if [[ -n $abis ]] && ! grep -Fxq x86_64 <<<"$abis"; then
        fail "APK ABIs: ${abis//$'\n'/, }. x86_64 is required for $avd"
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

routes_file="$dir/routes.json"
routes='[]'
load_routes() {
    [[ -e $routes_file || -L $routes_file ]] || return 0
    [[ -f $routes_file && ! -L $routes_file && -O $routes_file ]] || fail "unsafe route file"
    routes=$(jq -ces '
        def port: type=="number" and floor==. and .>=1 and .<=65535;
        select(length==1) | .[0] | select(type=="array" and
            (length == (unique_by(.remote_port) | length)) and
            all(.[]; (.remote_port|port) and (.local_port|port) and
                (.relay_port == null or (.relay_port|port)) and
                (.boot_id|type=="string" and length>0) and
                (.owner|type=="string" and length>0) and (.updated_at|type=="string")))' \
        "$routes_file") || fail "invalid route file"
}

save_routes() {
    local tmp
    tmp=$(mktemp "$routes_file.XXXXXX") || fail "cannot create temporary route file"
    printf '%s\n' "$routes" >"$tmp" || { rm -f "$tmp"; fail "cannot write temporary route file"; }
    mv -fT "$tmp" "$routes_file" || { rm -f "$tmp"; fail "cannot persist route file"; }
}

check_port() {
    [[ $1 =~ ^[1-9][0-9]{0,4}$ && $1 -le 65535 ]] || fail "expected TCP port 1..65535"
}

check_boot() {
    [[ -z $1 || -z $boot_id || $boot_id == "$1" ]] || fail "boot changed"
    [[ $state == ready ]] || fail "device not ready"
}

require_boot() {
    probe
    check_boot "$1"
}

require_route_boot() {
    load_routes
    jq -e --arg boot "$boot_id" 'all(.[]; .boot_id==$boot)' <<<"$routes" >/dev/null ||
        fail "boot changed since reverse routes were recorded"
}

# adb prints [transport] remote local. Keep non-TCP destinations too: those
# ports are occupied. An unreadable list is never evidence of a free port.
live=
read_mappings() {
    local listing
    listing=$(device reverse --list) || return 1
    live=$(awk 'NF >= 2 && $(NF-1) ~ /^tcp:/ {print $(NF-1), $NF}' <<<"$listing")
}

destination() {
    awk -v remote="tcp:$1" '$1 == remote {print $2}' <<<"$live"
}

route_report() {
    local report=$1
    jq -n --arg serial "$serial" --arg boot "$boot_id" --argjson routes "$report" \
        '{serial:$serial,boot_id:$boot,routes:$routes}'
}

add_route() {
    local remote=$1 port=$2 owner=$4 existing existing_relay='' relay_port='' expected_port current record bridge_routes='' relay_ok=true
    check_port "$remote"
    check_port "$port"
    require_boot "$3"
    require_route_boot
    read_mappings || fail "cannot list reverse mappings"
    current=$(destination "$remote")
    existing=$(jq -c --argjson r "$remote" '.[] | select(.remote_port==$r)' <<<"$routes")
    if [[ -n $existing ]]; then
        jq -e --arg o "$owner" --argjson p "$port" \
            '.owner==$o and .local_port==$p' <<<"$existing" >/dev/null ||
            fail "route conflict: owner or local port changed for tcp:$remote"
        existing_relay=$(jq -r '.relay_port // empty' <<<"$existing")
    fi
    expected_port=${existing_relay:-$port}
    if [[ -n $current && ( $current != "tcp:$expected_port" || -z $existing ) ]]; then
        fail "route conflict: tcp:$remote already maps to $current"
    fi
    if bridge_ctl_active; then
        if [[ -n $current && -n $existing_relay ]]; then
            bridge_routes=$(bridge_route_list) || fail "cannot query bridge relay status for tcp:$remote"
            if jq -e --argjson r "$remote" --argjson rp "$existing_relay" \
                'any(.[]; .remote_port == $r and .relay_port == $rp)' <<<"$bridge_routes" >/dev/null; then
                relay_port=$existing_relay
            else
                relay_ok=false
            fi
        elif [[ -n $current && -z $existing_relay ]]; then
            # Existing direct route bound before the bridge control socket started.
            relay_port=
        fi
        if [[ -z $current || $relay_ok == false ]]; then
            if [[ -n $current ]]; then
                require_boot "$boot_id"
                device reverse --remove "tcp:$remote" >&2 || fail "cannot replace stale mapping for tcp:$remote"
            fi
            relay_port=$(bridge_route_add "$remote" "$port" "$owner") || fail "failed to allocate bridge relay for tcp:$remote"
            require_boot "$boot_id"
            if ! device reverse --no-rebind "tcp:$remote" "tcp:$relay_port" >&2; then
                bridge_route_revoke "$remote" >/dev/null 2>&1 || true
                fail "cannot bind tcp:$remote without replacing another route"
            fi
        fi
    elif [[ -n $existing_relay ]]; then
        fail "bridge unavailable for relay route tcp:$remote"
    elif [[ -z $current ]]; then
        require_boot "$boot_id"
        device reverse --no-rebind "tcp:$remote" "tcp:$port" >&2 || fail "cannot bind tcp:$remote without replacing another route"
    fi
    record=$(jq -cn --argjson r "$remote" --argjson p "$port" --arg rp "$relay_port" --arg b "$boot_id" \
        --arg o "$owner" --arg now "$(date -u +%FT%TZ)" \
        '{remote_port:$r,local_port:$p,boot_id:$b,owner:$o,updated_at:$now}
         + (if $rp!="" then {relay_port:($rp|tonumber)} else {} end)')
    routes=$(jq -c --argjson row "$record" 'map(select(.remote_port!=$row.remote_port)) + [$row]' <<<"$routes")
    save_routes
    route_report "$(jq -c '[. + {active:true,status:"ok"}]' <<<"$record")"
}

remove_route() {
    local remote=$1 record current port relay expected_port aborted=''
    check_port "$remote"
    load_routes
    record=$(jq -ce --argjson r "$remote" '.[] | select(.remote_port==$r)' <<<"$routes") ||
        fail "route tcp:$remote is not owned"
    require_boot "$2"
    [[ $(jq -r '.boot_id' <<<"$record") == "$boot_id" ]] || fail "boot changed since route was recorded"
    read_mappings || fail "cannot list reverse mappings"
    current=$(destination "$remote")
    port=$(jq -r '.local_port' <<<"$record")
    relay=$(jq -r '.relay_port // empty' <<<"$record")
    expected_port=${relay:-$port}
    if [[ -n $current ]]; then
        [[ $current == "tcp:$expected_port" ]] || fail "route conflict: tcp:$remote now maps to $current"
        require_boot "$boot_id"
        device reverse --remove "tcp:$remote" >&2
    fi
    if [[ -n $relay ]] && bridge_ctl_active; then
        aborted=$(bridge_route_revoke "$remote") || fail "failed to revoke bridge relay for tcp:$remote"
    fi
    routes=$(jq -c --argjson r "$remote" 'map(select(.remote_port!=$r))' <<<"$routes")
    save_routes
    route_report "$(jq -c --arg aborted "$aborted" \
        '[. + {active:false,status:"removed"} + (if $aborted!="" then {aborted_streams:($aborted|tonumber)} else {} end)]' <<<"$record")"
}

# Liveness and recovery report the same ownership checks. Only recovery
# may fill a missing mapping, and only after checking every recorded boot.
inspect_routes() {
    local action=$1 available=false remote port relay recorded owner current expected_port status reason conflict rows
    local bridge_routes='' relay_inventory_state=inactive relay_ok new_relay clear_relay
    local entry current_record updated_record
    local -a report_items=()
    if [[ $routes == '[]' ]]; then echo '[]'; return; fi
    if [[ $state == ready || $state == adb_ready ]] && read_mappings; then available=true; fi
    if bridge_ctl_active; then
        if bridge_routes=$(bridge_route_list); then
            relay_inventory_state=active
        else
            relay_inventory_state=error
            bridge_routes=''
        fi
    fi
    rows=$(jq -r '.[] | [.remote_port,.local_port,(.relay_port // "-"),.boot_id,.owner] | @tsv' <<<"$routes")
    while read -r remote port relay recorded owner; do
        status=blocked
        conflict=
        reason=
        new_relay=
        clear_relay=false
        relay_ok=true
        expected_port=$port
        if [[ $relay != "-" ]]; then expected_port=$relay; fi
        current=$(destination "$remote")
        if [[ $available == false ]]; then
            reason="reverse mappings unavailable"
        elif [[ $recorded != "$boot_id" ]]; then
            reason="boot changed"
        elif [[ -n $current && $current != "tcp:$expected_port" ]]; then
            conflict="tcp:$remote maps to $current"
            reason=$conflict
        elif [[ $relay != "-" && $relay_inventory_state == error ]]; then
            reason="relay status unavailable"
        elif [[ $relay != "-" && $relay_inventory_state == inactive ]]; then
            if [[ $action == liveness ]]; then
                reason="bridge unavailable"
            else
                # The emulator can reboot independently of the helper's lock.
                require_boot "$recorded" </dev/null
                if [[ -n $current ]] && ! device reverse --remove "tcp:$remote" </dev/null >&2; then
                    reason="failed to remove stale mapping for tcp:$remote"
                elif device reverse --no-rebind "tcp:$remote" "tcp:$port" </dev/null >&2; then
                    status=restored
                    clear_relay=true
                else
                    reason="adb reverse --no-rebind failed for tcp:$remote"
                fi
            fi
        else
            if [[ $relay != "-" && $relay_inventory_state == active ]]; then
                if ! jq -e --argjson r "$remote" --argjson rp "$relay" \
                    'any(.[]; .remote_port == $r and .relay_port == $rp)' <<<"$bridge_routes" >/dev/null; then
                    relay_ok=false
                fi
            fi
            if [[ $current == "tcp:$expected_port" && $relay_ok == true ]]; then
                status=ok
            elif [[ $action == liveness ]]; then
                if [[ $relay_ok == false ]]; then
                    reason="relay missing"
                else
                    reason="route missing"
                fi
            else
                # The emulator can reboot independently of the helper's lock.
                require_boot "$recorded" </dev/null
                if bridge_ctl_active && [[ $relay == "-" || $relay_ok == false ]]; then
                    if [[ -n $current ]] && ! device reverse --remove "tcp:$remote" </dev/null >&2; then
                        reason="failed to remove stale mapping for tcp:$remote"
                    elif ! new_relay=$(bridge_route_add "$remote" "$port" "$owner" </dev/null); then
                        reason="failed to allocate bridge relay for tcp:$remote"
                    elif device reverse --no-rebind "tcp:$remote" "tcp:$new_relay" </dev/null >&2; then
                        status=restored
                    else
                        bridge_route_revoke "$remote" </dev/null >/dev/null 2>&1 || true
                        new_relay=
                        reason="adb reverse --no-rebind failed for tcp:$remote"
                    fi
                elif bridge_ctl_active; then
                    if device reverse --no-rebind "tcp:$remote" "tcp:$relay" </dev/null >&2; then
                        status=restored
                    else
                        reason="adb reverse --no-rebind failed for tcp:$remote"
                    fi
                else
                    if device reverse --no-rebind "tcp:$remote" "tcp:$port" </dev/null >&2; then
                        status=restored
                        if [[ $relay != "-" ]]; then clear_relay=true; fi
                    else
                        reason="adb reverse --no-rebind failed for tcp:$remote"
                    fi
                fi
            fi
        fi
        entry=$(jq -cn --arg status "$status" --arg reason "$reason" --arg conflict "$conflict" \
            --arg new_relay "$new_relay" \
            '{active:($status!="blocked"),status:$status}
             + (if $reason!="" then {reason:$reason} else {} end)
             + (if $conflict!="" then {conflict:$conflict} else {} end)
             + (if $new_relay!="" then {relay_port:($new_relay|tonumber)} else {} end)')
        current_record=$(jq -c --argjson r "$remote" '.[] | select(.remote_port==$r)' <<<"$routes")
        if [[ $action == recover && $status == restored && ( -n $new_relay || $clear_relay == true ) ]]; then
            updated_record=$(jq -c --arg new_relay "$new_relay" --argjson clear_relay "$clear_relay" \
                'if $new_relay!="" then .relay_port=($new_relay|tonumber)
                 elif $clear_relay then del(.relay_port)
                 else . end' <<<"$current_record")
            routes=$(jq -c --argjson row "$updated_record" \
                'map(if .remote_port==$row.remote_port then $row else . end)' <<<"$routes")
            save_routes || return 1
            current_record=$updated_record
        fi
        report_items+=("$(jq -cn --argjson rec "$current_record" --argjson st "$entry" '$rec + $st')")
    done <<<"$rows"
    printf '%s\n' "${report_items[@]}" | jq -cs .
}

aborted_streams=0
stop_routes() {
    aborted_streams=0
    local rows remote port relay expected_port
    if bridge_ctl_active; then
        aborted_streams=$(bridge_route_revoke_all) || fail "failed to revoke bridge routes"
    fi
    load_routes
    if [[ -n $boot_id && $routes != '[]' ]]; then
        rows=$(jq -r --arg boot "$boot_id" '.[] | select(.boot_id==$boot) | [.remote_port,.local_port,(.relay_port // "-")] | @tsv' <<<"$routes")
        if [[ -n $rows ]]; then
            while read -r remote port relay; do
                read_mappings || fail "cannot list reverse mappings"
                expected_port=$port
                if [[ $relay != "-" ]]; then expected_port=$relay; fi
                if [[ $(destination "$remote") == "tcp:$expected_port" ]]; then
                    device reverse --remove "tcp:$remote" >&2
                fi
            done <<<"$rows"
        fi
    fi
}

reconnect_transport() {
    local limit=${SW_ANDROID_RECOVER_TIMEOUT_SECONDS:-15}
    [[ $limit =~ ^([1-9][0-9]*|0\.[0-9]*[1-9][0-9]*)$ ]] || fail "invalid ADB reconnect timeout"
    # Bound the entire loop, including a stalled reconnect. Keep each adb
    # in the outer timeout's process group so it cannot outlive this attempt.
    if ! timeout --signal=KILL "$limit" bash -s -- "$serial" "$(<"$dir/pid")" 9>&- >/dev/null 2>&1 <<'EOF'
while kill -0 "$2" 2>/dev/null; do
    timeout --foreground 5 adb reconnect offline
    timeout --foreground 5 adb -s "$1" wait-for-device
    if transport=$(timeout --foreground 5 adb -s "$1" get-state) && [[ $transport == device ]]; then exit 0; fi
    sleep 0.2
done </dev/null
exit 1
EOF
    then
        fail "ADB transport did not recover for $serial"
    fi
}

recover() {
    local report running=false restarted=false
    probe
    if [[ $state == booting ]]; then
        reconnect_transport
        probe
    fi
    check_boot "$1"
    require_route_boot
    if ! bridge_running && [[ -x $bridge ]]; then
        start_bridge
        restarted=true
    fi
    report=$(inspect_routes recover) || fail "route recovery failed"
    load_routes
    require_boot "$boot_id"
    restore_app
    if bridge_running; then running=true; fi
    publish
    route_report "$report" | jq --argjson running "$running" --argjson restarted "$restarted" \
        '. + {bridge_running:$running,bridge_restarted:$restarted}'
}

revoke() {
    local aborted_viewers=0 controller bridge_pid fence_pid
    probe
    check_boot "$1"
    restore_app
    if bridge_ctl_active; then
        aborted_viewers=$(bridge_revoke_viewers) || fail "failed to revoke bridge viewers"
        if [[ -f $fence && ! -L $fence && -O $fence && -f $dir/bridge.pid ]]; then
            bridge_pid=$(<"$dir/bridge.pid")
            fence_pid=$(jq -r 'if (.pid|type)=="number" and (.pid|floor)==.pid then .pid else "" end' "$fence" 2>/dev/null || true)
            if [[ -n $fence_pid && $fence_pid == "$bridge_pid" ]]; then
                rm -f "$fence"
            fi
        fi
    fi
    prune_stale_fence
    publish
    stop_routes
    routes='[]'
    save_routes
    read_controller
    jq -n --arg serial "$serial" --arg boot "$boot_id" --arg controller "$controller" \
        --argjson aborted_viewers "$aborted_viewers" --argjson aborted_streams "$aborted_streams" \
        '{serial:$serial,boot_id:$boot,routes:[],aborted_viewers:$aborted_viewers,aborted_streams:$aborted_streams,controller:$controller}'
}

foreground() {
    local dump service
    for service in activity window; do
        if [[ $service == activity ]]; then
            dump=$(device shell dumpsys activity activities) || continue
        else
            dump=$(device shell dumpsys window) || continue
        fi
        if awk '
            /[Rr]esumedActivity|mCurrentFocus|mFocusedApp/ &&
            match($0, /[[:alnum:]_.$]+\/[[:alnum:]_.$]+/) && !found {
                print substr($0,RSTART,RLENGTH); found=1
            }
            END {exit !found}' <<<"$dump"; then return; fi
    done
}

liveness() {
    local controller transport=false boot=false input=false running=false activity='' screen='' report
    probe liveness
    read_controller
    if bridge_running; then running=true; fi
    if [[ $state == ready || $state == adb_ready ]]; then
        transport=true
        if device shell dumpsys input | grep -Ei 'input (manager|reader|dispatcher)' >/dev/null; then input=true; fi
        activity=$(foreground) || activity=
    fi
    if [[ $state == ready ]]; then
        boot=true
        # The text device wrapper strips CR bytes and would corrupt a PNG.
        if screen=$(timeout 10 adb -s "$serial" exec-out screencap -p 9>&- | sha256sum); then
            screen=${screen%% *}
            if [[ $screen == e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ]]; then screen=; fi
        else
            screen=
        fi
    fi
    load_routes
    report=$(inspect_routes liveness)
    route_report "$report" | jq --arg state "$state" --arg controller "$controller" \
        --arg now "$(date -u +%FT%TZ)" --argjson transport "$transport" --argjson boot "$boot" \
        --argjson input "$input" --arg activity "$activity" --arg screen "$screen" --argjson running "$running" \
        '. + {state:$state,controller:$controller,checked_at:$now,transport_ok:$transport,
              boot_ok:$boot,input_probe_ok:$input,foreground_activity:$activity,
              screen_sha256:$screen,bridge_running:$running}'
}

case ${1:-status} in
    liveness)
        liveness
        exit 0
        ;;
    route-add)
        fence_check
        add_route "${2:-}" "${3:-}" "${4:-}" "${5:-agent}"
        exit 0
        ;;
    route-remove)
        fence_check
        remove_route "${2:-}" "${3:-}"
        exit 0
        ;;
    recover)
        fence_check
        recover "${2:-}"
        exit 0
        ;;
    revoke)
        revoke "${2:-}"
        exit 0
        ;;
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
        prune_stale_fence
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
        check_apk "$apk"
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
        stop_routes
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
        rm -f "$routes_file"
        state=stopped
        publish
        ;;
    *) fail "usage: sw-android-emu.sh start|status|stop|liveness|recover [BOOT_ID]|revoke [BOOT_ID]|route-add REMOTE LOCAL [BOOT_ID [OWNER]]|route-remove REMOTE [BOOT_ID]|fence-check|agent-device ARGS...|install APK SHA256 [BOOT_ID [JS_REVISION]]" ;;
esac
cat "$state_file"

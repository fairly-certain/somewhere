#!/usr/bin/env bash
# Manage headless Android emulators (default slot 0, or isolated slots 0..63 via SW_ANDROID_SLOT).
# Keep diagnostics separate from the emulators.json array.
set -euo pipefail
umask 077
export ANDROID_HOME=${ANDROID_HOME:-/opt/sw-android/sdk}
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/build-tools/35.0.0:$PATH"
avd=sw-android-15
fail() { echo "sw-android-emu: $*" >&2; exit 1; }

max_ram_mib=1048576

require_pos_int() {
    local name=$1 val=$2
    if [[ ! $val =~ ^[1-9][0-9]*$ ]] || ((${#val} > 12)); then
        fail "$name must be a positive integer"
    fi
}

require_ram_mib() {
    local name=$1 val=$2
    if [[ ! $val =~ ^[1-9][0-9]*$ ]] || ((${#val} > 7 || val > max_ram_mib)); then
        fail "$name must be an integer between 1 and $max_ram_mib MiB"
    fi
}

require_bool_flag() {
    local name=$1 val=$2
    if [[ $val != 0 && $val != 1 ]]; then
        fail "$name must be 0 or 1"
    fi
}

read_avd_ram_mib() {
    local avd_home=${ANDROID_AVD_HOME:-$HOME/.android/avd} config val rc=0
    config="$avd_home/$avd.avd/config.ini"
    [[ -r $config ]] || { echo 1024; return 0; }
    val=$(awk '
        BEGIN { IGNORECASE = 1 }
        /^[[:space:]]*hw\.ramSize[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=/, "", line)
            gsub(/[[:space:]\r]/, "", line)
            raw = line
            found = 1
        }
        END {
            if (!found) exit 3
            if (raw ~ /^[0-9]+(M|MB)?$/) {
                sub(/(M|MB)$/, "", raw)
                print raw
                exit 0
            }
            if (raw ~ /^[0-9]+(G|GB)$/) {
                sub(/(G|GB)$/, "", raw)
                print raw * 1024
                exit 0
            }
            exit 2
        }
    ' "$config") || rc=$?
    if ((rc == 3)); then
        echo 1024
        return 0
    fi
    if ((rc != 0)); then
        fail "invalid hw.ramSize in $config"
    fi
    require_ram_mib "hw.ramSize ($config)" "$val"
    printf '%s\n' "$val"
}

slot=${SW_ANDROID_SLOT:-0}
if [[ ! $slot =~ ^(0|[1-9][0-9]*)$ ]] || ((${#slot} > 2 || slot > 63)); then
    fail "SW_ANDROID_SLOT must be an integer between 0 and 63"
fi
if ((slot <= 15)); then
    port=$((5554 + 2 * slot))
else
    port=$((5586 + 2 * (slot - 16)))
fi
adb_port=$((port + 1))
bridge_port=$((27183 + slot))
id="emu-$port"
serial="emulator-$port"

base_dir="$HOME/.local/state/sw-android"
if ((slot == 0)); then
    dir="$base_dir"
else
    dir="$base_dir/slot-$slot"
fi
state_file=/run/somewhere/emulators.json
if [[ ! -d /run/somewhere || ! -w /run/somewhere ]]; then
    state_file=${XDG_RUNTIME_DIR:-/tmp}/somewhere-emulators.json
fi
if ((slot == 0)); then
    slot_state_file="$state_file"
else
    slot_state_file="$dir/emulators.json"
fi
pool_inventory_file="$base_dir/pool-inventory.json"
admission_lock="$base_dir/admission.lock"
reservations_dir="$base_dir/reservations"
reservation_file="$reservations_dir/slot-$slot.json"
nonce_file="$dir/launch-nonce"
mode_file="$dir/launch-mode"

reserve_mib=
emu_ram_mib=
emu_ram_mib_explicit=0
disposable=${SW_ANDROID_DISPOSABLE:-0}
require_bool_flag SW_ANDROID_DISPOSABLE "$disposable"
skip_ram_check=${SW_ANDROID_SKIP_RAM_CHECK:-0}
require_bool_flag SW_ANDROID_SKIP_RAM_CHECK "$skip_ram_check"

load_ram_config() {
    local skip_avd_ram=${1:-0}
    reserve_mib=${SW_ANDROID_RESERVE_MIB:-768}
    require_ram_mib SW_ANDROID_RESERVE_MIB "$reserve_mib"
    emu_ram_mib_explicit=0
    if [[ -n ${SW_ANDROID_EMU_RAM_MIB:-} ]]; then
        emu_ram_mib=$SW_ANDROID_EMU_RAM_MIB
        emu_ram_mib_explicit=1
        require_ram_mib SW_ANDROID_EMU_RAM_MIB "$emu_ram_mib"
    elif ((skip_avd_ram == 0)); then
        emu_ram_mib=$(read_avd_ram_mib)
    else
        emu_ram_mib=1024
    fi
}

pid_is_live() {
    local pid=$1 stat state_ch
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
    [[ -e /proc/$pid/stat ]] || return 1
    if stat=$(<"/proc/$pid/stat") 2>/dev/null; then
        state_ch=${stat##*) }
        state_ch=${state_ch%% *}
        [[ $state_ch != Z && $state_ch != X ]]
        return
    fi
    return 1
}

read_memavailable_mib() {
    local meminfo=${SW_ANDROID_MEMINFO_FILE:-/proc/meminfo} val rc=0
    [[ -r $meminfo ]] || fail "cannot read meminfo file: $meminfo"
    val=$(awk '
        $1 == "MemAvailable:" {
            if ($2 ~ /^[0-9]+$/ && ($3 == "kB" || $3 == "KB" || $3 == "")) {
                print int($2 / 1024)
                found = 1
                exit 0
            }
            exit 2
        }
        END { if (!found) exit 1 }
    ' "$meminfo") || rc=$?
    if ((rc != 0)) || [[ ! $val =~ ^(0|[1-9][0-9]*)$ ]]; then
        fail "cannot parse MemAvailable from $meminfo"
    fi
    printf '%s\n' "$val"
}

quick_boot_file_backed() {
    local avd_home=${ANDROID_AVD_HOME:-$HOME/.android/avd}
    [[ -s "$avd_home/$avd.avd/snapshots/default_boot/ram.img" ]]
}

# Sum live pending RAM reservations across slots (excluding exclude_slot if non-empty).
# When prune=1 (caller must hold admission.lock), remove reservations for dead/zombie PIDs.
sum_pending_reservations() {
    local exclude_slot=$1 prune=$2 total=0 f rec rec_slot rec_pid rec_mib
    [[ -d $reservations_dir ]] || { echo 0; return 0; }
    local -a files=()
    shopt -s nullglob
    files=("$reservations_dir"/slot-*.json)
    shopt -u nullglob
    for f in "${files[@]}"; do
        if [[ ! -f $f || -L $f || ! -O $f ]]; then
            fail "unsafe reservation file: $f"
        fi
        rec=$(jq -r 'select(type=="object" and (.slot|type)=="number" and (.slot|floor)==.slot and (.pid|type)=="number" and (.pid|floor)==.pid and (.reserved_mib|type)=="number" and (.reserved_mib|floor)==.reserved_mib and .reserved_mib>=1) | [.slot,.pid,.reserved_mib] | @tsv' "$f") ||
            fail "invalid reservation file: $f"
        [[ -n $rec ]] || fail "invalid reservation file: $f"
        IFS=$'\t' read -r rec_slot rec_pid rec_mib <<<"$rec"
        if ! pid_is_live "$rec_pid"; then
            if ((prune == 1)); then
                rm -f "$f"
            fi
            continue
        fi
        if [[ -n $exclude_slot && $rec_slot == "$exclude_slot" ]]; then
            continue
        fi
        total=$((total + rec_mib))
    done
    printf '%s\n' "$total"
}

write_reservation_file() {
    local res_slot=$1 res_pid=$2 res_mib=$3 tmp=''
    mkdir -p "$reservations_dir"
    tmp=$(mktemp "$reservation_file.XXXXXX")
    trap '[[ -n ${tmp:-} ]] && rm -f "$tmp"' RETURN
    jq -n --argjson slot "$res_slot" --argjson pid "$res_pid" --argjson reserved_mib "$res_mib" \
        '{slot:$slot,pid:$pid,reserved_mib:$reserved_mib}' >"$tmp"
    mv -fT "$tmp" "$reservation_file"
    tmp=''
}

reservation_held=0
release_ram_reservation() {
    ((reservation_held == 1)) || return 0
    reservation_held=0
    [[ -d $base_dir ]] || return 0
    (
        exec 8>"$admission_lock"
        flock -w 30 8 || exit 0
        if [[ -f $reservation_file && ! -L $reservation_file && -O $reservation_file ]]; then
            local owner_pid
            owner_pid=$(jq -r '.pid // empty' "$reservation_file" 2>/dev/null || true)
            if [[ $owner_pid == "$$" ]]; then
                rm -f "$reservation_file"
            fi
        fi
    ) || true
}

acquire_ram_reservation() {
    local guest_mib=$1 res_mib=$2
    mkdir -p "$reservations_dir"
    (
        exec 8>"$admission_lock"
        flock -w 60 8
        local pending_mib available_mib effective_avail required_mib
        pending_mib=$(sum_pending_reservations "$slot" 1)
        available_mib=$(read_memavailable_mib)
        effective_avail=$((available_mib - pending_mib))
        required_mib=$((guest_mib + res_mib))
        if ((effective_avail < required_mib)); then
            fail "insufficient host RAM: available ${available_mib} MiB (pending reserved ${pending_mib} MiB, effective ${effective_avail} MiB) < required ${required_mib} MiB (guest ${guest_mib} MiB + reserve ${res_mib} MiB)"
        fi
        write_reservation_file "$slot" "$$" "$guest_mib"
    )
    reservation_held=1
}

capacity_cmd() {
    local requested=1 cap_ram='' cap_reserve='' ram_cli_set=0
    local available_mib pending_mib effective_avail max_fit=0 fits=false qb=false
    while (($# > 0)); do
        case $1 in
            --count)
                (($# >= 2)) || fail "missing value for --count"
                requested=$2
                shift 2
                ;;
            --count=*)
                requested=${1#--count=}
                shift
                ;;
            --ram-mib)
                (($# >= 2)) || fail "missing value for --ram-mib"
                cap_ram=$2
                ram_cli_set=1
                shift 2
                ;;
            --ram-mib=*)
                cap_ram=${1#--ram-mib=}
                ram_cli_set=1
                shift
                ;;
            --reserve-mib)
                (($# >= 2)) || fail "missing value for --reserve-mib"
                cap_reserve=$2
                shift 2
                ;;
            --reserve-mib=*)
                cap_reserve=${1#--reserve-mib=}
                shift
                ;;
            *)
                fail "unknown capacity option: $1"
                ;;
        esac
    done
    load_ram_config "$ram_cli_set"
    if [[ -z $cap_ram ]]; then cap_ram=$emu_ram_mib; fi
    if [[ -z $cap_reserve ]]; then cap_reserve=$reserve_mib; fi
    require_pos_int --count "$requested"
    require_ram_mib --ram-mib "$cap_ram"
    require_ram_mib --reserve-mib "$cap_reserve"
    available_mib=$(read_memavailable_mib)
    pending_mib=$(sum_pending_reservations "" 0)
    effective_avail=$((available_mib - pending_mib))
    if ((effective_avail >= cap_reserve)); then
        max_fit=$(((effective_avail - cap_reserve) / cap_ram))
    fi
    if ((requested <= max_fit)); then fits=true; fi
    if quick_boot_file_backed; then qb=true; fi
    jq -n \
        --argjson available_mib "$available_mib" \
        --argjson pending_reserved_mib "$pending_mib" \
        --argjson reserve_mib "$cap_reserve" \
        --argjson per_emu_mib "$cap_ram" \
        --argjson requested "$requested" \
        --argjson max_fit "$max_fit" \
        --argjson fits "$fits" \
        --argjson qb "$qb" \
        --argjson slot "$slot" \
        --arg serial "$serial" \
        --argjson port "$port" \
        --argjson adb_port "$adb_port" \
        --argjson bridge_port "$bridge_port" \
        '{available_mib:$available_mib,pending_reserved_mib:$pending_reserved_mib,
          reserve_mib:$reserve_mib,per_emu_mib:$per_emu_mib,
          requested:$requested,max_fit:$max_fit,fits:$fits,quick_boot_file_backed:$qb,
          slot:$slot,serial:$serial,port:$port,adb_port:$adb_port,bridge_port:$bridge_port}'
}

pool_status_cmd() {
    if [[ ! -e $pool_inventory_file && ! -L $pool_inventory_file ]]; then
        echo '[]'
        return 0
    fi
    if [[ ! -f $pool_inventory_file || -L $pool_inventory_file || ! -O $pool_inventory_file ]]; then
        fail "unsafe pool inventory file: $pool_inventory_file"
    fi
    jq 'if type=="array" then . else error("not an array") end' "$pool_inventory_file" ||
        fail "invalid pool inventory file: $pool_inventory_file"
}

case ${1:-status} in
    capacity)
        shift
        capacity_cmd "$@"
        exit 0
        ;;
    pool-status)
        pool_status_cmd
        exit 0
        ;;
esac

mkdir -p "$dir"
exec 9>"$dir/lock"
flock -w 300 9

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
        ( $address == "0.0.0.0:$bridge_port" || $address == "127.0.0.1:$bridge_port" ) ]]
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
    local -a bridge_args=()
    if ((slot > 0)); then
        bridge_args=(--serial "$serial" --dir "$dir" --listen "0.0.0.0:$bridge_port"
            --state-file "$slot_state_file" --ready-file "$dir/bridge.ready"
            --control-socket "$ctrl_sock")
    else
        bridge_args=(--listen "0.0.0.0:$bridge_port" --state-file "$slot_state_file"
            --ready-file "$dir/bridge.ready")
    fi
    nohup "$bridge" "${bridge_args[@]}" \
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

write_atomic_text() {
    local target=$1 value=$2 tmp=''
    tmp=$(mktemp "$target.XXXXXX")
    trap '[[ -n ${tmp:-} ]] && rm -f "$tmp"' RETURN
    printf '%s\n' "$value" >"$tmp"
    mv -fT "$tmp" "$target"
    tmp=''
}

write_launch_nonce() {
    local nonce
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        nonce=$(tr -d '\r\n-' </proc/sys/kernel/random/uuid)
    else
        nonce=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    fi
    if [[ ! $nonce =~ ^[a-zA-Z0-9]+$ || ${#nonce} -lt 12 ]]; then
        fail "failed to generate launch nonce"
    fi
    write_atomic_text "$nonce_file" "$nonce"
}

write_mode_file() {
    local mode=$1
    case $mode in
        writable|disposable|slot) ;;
        *) fail "invalid launch mode: $mode" ;;
    esac
    write_atomic_text "$mode_file" "$mode"
}

read_mode_file() {
    local mode
    if [[ ! -e $mode_file && ! -L $mode_file ]]; then
        if ((slot == 0)); then
            echo writable
        else
            echo slot
        fi
        return 0
    fi
    [[ -f $mode_file && ! -L $mode_file && -O $mode_file ]] || fail "unsafe launch mode file: $mode_file"
    mode=$(<"$mode_file")
    case $mode in
        writable|disposable|slot) printf '%s\n' "$mode" ;;
        *) fail "invalid launch mode file: $mode_file" ;;
    esac
}

validate_state_files() {
    if [[ -e $pool_inventory_file || -L $pool_inventory_file ]]; then
        [[ -f $pool_inventory_file && ! -L $pool_inventory_file && -O $pool_inventory_file ]] ||
            fail "unsafe pool inventory file: $pool_inventory_file"
        jq -e 'type=="array"' "$pool_inventory_file" >/dev/null ||
            fail "invalid pool inventory file: $pool_inventory_file"
    fi
    if [[ -e $slot_state_file || -L $slot_state_file ]]; then
        [[ -f $slot_state_file && ! -L $slot_state_file && -O $slot_state_file ]] ||
            fail "unsafe state file: $slot_state_file"
        jq -e 'type=="array"' "$slot_state_file" >/dev/null ||
            fail "invalid state file: $slot_state_file"
    fi
}

launched_pid=
start_succeeded=false
cleanup_start() {
    if [[ $start_succeeded != true && -n $launched_pid ]]; then
        if pid_is_live "$launched_pid"; then
            kill "$launched_pid" 2>/dev/null || true
            for _ in {1..50}; do
                if ! pid_is_live "$launched_pid"; then break; fi
                sleep 0.05
            done
            if pid_is_live "$launched_pid"; then
                kill -9 "$launched_pid" 2>/dev/null || true
            fi
            wait "$launched_pid" 2>/dev/null || true
        else
            wait "$launched_pid" 2>/dev/null || true
        fi
        rm -f "$dir/pid" "$nonce_file" "$mode_file"
    fi
    release_ram_reservation
}

read_or_create_launch_nonce() {
    local nonce
    if [[ -e $nonce_file || -L $nonce_file ]]; then
        [[ -f $nonce_file && ! -L $nonce_file && -O $nonce_file ]] || fail "unsafe launch nonce file: $nonce_file"
        nonce=$(<"$nonce_file")
        [[ $nonce =~ ^[a-zA-Z0-9]+$ && ${#nonce} -ge 12 ]] || fail "invalid launch nonce file: $nonce_file"
        printf '%s\n' "$nonce"
        return 0
    fi
    write_launch_nonce
    cat "$nonce_file"
}

check_unique_boot_id() {
    local candidate=$1
    [[ -n $candidate && $state != stopped ]] || return 0
    if [[ ! -e $pool_inventory_file && ! -L $pool_inventory_file ]]; then
        return 0
    fi
    if [[ ! -f $pool_inventory_file || -L $pool_inventory_file || ! -O $pool_inventory_file ]]; then
        fail "unsafe pool inventory file: $pool_inventory_file"
    fi
    local collision
    collision=$(jq -r --arg id "$id" --arg boot "$candidate" '
        if type=="array" then
            [.[] | select(.id != $id and .state != "stopped" and .boot_id == $boot) | .id] | first // empty
        else
            error("not an array")
        end' "$pool_inventory_file") || fail "invalid pool inventory file: $pool_inventory_file"
    if [[ -n $collision ]]; then
        fail "duplicate boot_id $candidate already active on $collision"
    fi
}

publish() {
    local controller stream=null qb=false entry
    read_controller
    if bridge_running; then stream=$bridge_port; fi
    if quick_boot_file_backed; then qb=true; fi
    entry=$(jq -cn --arg id "$id" --arg serial "$serial" --argjson adb_port "$adb_port" \
        --arg boot "$boot_id" --arg state "$state" --arg controller "$controller" \
        --arg package "$package" --arg digest "$digest" --arg revision "$revision" \
        --arg now "$(date -u +%FT%TZ)" --argjson stream "$stream" --argjson qb "$qb" \
        '{id:$id,platform:"android",serial:$serial,boot_id:$boot,
          state:$state,headless:true,controller:$controller,adb_port:$adb_port,stream_port:$stream,
          app_package:$package,apk_sha256:$digest,js_revision:$revision,quick_boot_file_backed:$qb,updated_at:$now}')
    # Update aggregate pool inventory fail-closed under emulators.lock before
    # publishing the slot's single-row emulators.json file.
    (
        local inv_tmp='' slot_tmp='' existing='[]' collision
        mkdir -p "$base_dir"
        exec 7>"$base_dir/emulators.lock"
        flock -w 30 7
        if [[ -e $pool_inventory_file || -L $pool_inventory_file ]]; then
            [[ -f $pool_inventory_file && ! -L $pool_inventory_file && -O $pool_inventory_file ]] ||
                fail "unsafe pool inventory file: $pool_inventory_file"
            existing=$(jq -ce 'if type=="array" then . else error("not an array") end' "$pool_inventory_file") ||
                fail "invalid pool inventory file: $pool_inventory_file"
        fi
        if [[ -e $slot_state_file || -L $slot_state_file ]]; then
            [[ -f $slot_state_file && ! -L $slot_state_file && -O $slot_state_file ]] ||
                fail "unsafe state file: $slot_state_file"
            jq -e 'type=="array"' "$slot_state_file" >/dev/null ||
                fail "invalid state file: $slot_state_file"
        fi
        if [[ -n $boot_id && $state != stopped ]]; then
            collision=$(jq -r --arg id "$id" --arg boot "$boot_id" \
                '[.[] | select(.id != $id and .state != "stopped" and .boot_id == $boot) | .id] | first // empty' <<<"$existing")
            if [[ -n $collision ]]; then
                fail "duplicate boot_id $boot_id already active on $collision"
            fi
        fi
        inv_tmp=$(mktemp "$pool_inventory_file.XXXXXX")
        slot_tmp=$(mktemp "$slot_state_file.XXXXXX")
        trap '[[ -n ${inv_tmp:-} ]] && rm -f "$inv_tmp"; [[ -n ${slot_tmp:-} ]] && rm -f "$slot_tmp"' EXIT
        jq -n --argjson existing "$existing" --argjson entry "$entry" \
            '($existing | map(select(.id != $entry.id))) + [$entry] | sort_by(.adb_port)' >"$inv_tmp"
        jq -n --argjson entry "$entry" '[$entry]' >"$slot_tmp"
        mv -fT "$inv_tmp" "$pool_inventory_file"
        inv_tmp=''
        mv -fT "$slot_tmp" "$slot_state_file"
        slot_tmp=''
    )
}

emulator_running() {
    local pid
    [[ -f $dir/pid ]] || return 1
    pid=$(<"$dir/pid")
    [[ $pid =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null
}

probe() {
    local transport name completed raw_boot_id nonce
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
    raw_boot_id=$(device shell getprop sys.boot_id) || raw_boot_id=
    if [[ -z $raw_boot_id ]]; then raw_boot_id=$(device shell cat /proc/sys/kernel/random/boot_id) || raw_boot_id=; fi
    if [[ ! $raw_boot_id =~ ^[a-zA-Z0-9._-]+$ ]]; then raw_boot_id=; fi
    if [[ -n $raw_boot_id ]]; then
        if [[ -e $nonce_file || -L $nonce_file ]] || ((slot > 0)); then
            nonce=$(read_or_create_launch_nonce)
            boot_id="${raw_boot_id}.s${slot}-${nonce}"
        else
            boot_id=$raw_boot_id
        fi
    fi
    if [[ -n $boot_id ]] && completed=$(device shell getprop sys.boot_completed) && [[ $completed == 1 ]] &&
        device shell pm path android | grep -q '^package:'; then
        state=ready
    fi
    check_unique_boot_id "$boot_id"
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
    [[ $state == ready ]] || return 0
    if [[ ! -e $slot_state_file && ! -L $slot_state_file ]]; then return 0; fi
    if [[ ! -f $slot_state_file || -L $slot_state_file || ! -O $slot_state_file ]]; then
        fail "unsafe state file: $slot_state_file"
    fi
    local previous
    previous=$(jq -r --arg id "$id" --arg boot "$boot_id" 'if type=="array" then .[] | select(.id==$id and .boot_id==$boot) |
        [.app_package,.apk_sha256,.js_revision] | @tsv else error("not an array") end' "$slot_state_file") ||
        fail "invalid state file: $slot_state_file"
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

chrome_cdp_port() {
    local port=${1:-9222}
    check_port "$port"
    printf '%s\n' "$port"
}

forward_target() {
    local port=$1 listing
    listing=$(device forward --list) || return 1
    awk -v serial="$serial" -v local="tcp:$port" '
        $1 == serial && $2 == local {print $3; found=1}
        END {if (!found) exit 1}' <<<"$listing"
}

chrome_cdp_start() {
    local port target remote=localabstract:chrome_devtools_remote ready=false flags
    port=$(chrome_cdp_port "${1:-}")
    require_boot ""
    if ! device shell pm path com.android.chrome 2>/dev/null | grep -q '^package:'; then
        fail "Chrome (com.android.chrome) is not installed on $serial"
    fi
    device shell am force-stop com.android.chrome >/dev/null 2>&1 || true
    flags="chrome --disable-fre --no-first-run --no-default-browser-check --disable-notifications --disable-search-engine-choice-screen --remote-debugging-port=$port --remote-allow-origins=*"
    printf '%s\n' "$flags" | device shell 'cat > /data/local/tmp/chrome-command-line && chmod 644 /data/local/tmp/chrome-command-line'
    device shell am start -a android.intent.action.VIEW -d about:blank \
        -n com.android.chrome/com.google.android.apps.chrome.Main >/dev/null
    for _ in {1..60}; do
        if device shell cat /proc/net/unix 2>/dev/null | grep -q 'chrome_devtools_remote'; then
            ready=true
            break
        fi
        sleep 0.5
    done
    [[ $ready == true ]] || fail "Chrome DevTools socket did not appear on $serial"
    if target=$(forward_target "$port"); then
        [[ $target == "$remote" ]] || fail "tcp:$port is already forwarded to $target"
    else
        device forward --no-rebind "tcp:$port" "$remote" >/dev/null
    fi
    jq -n --arg serial "$serial" --arg boot "$boot_id" --argjson port "$port" \
        --arg target "$remote" \
        '{serial:$serial,boot_id:$boot,port:$port,forward:"tcp:\($port)",target:$target,status:"ready"}'
}

chrome_cdp_stop() {
    local port target remote=localabstract:chrome_devtools_remote removed=false
    port=$(chrome_cdp_port "${1:-}")
    probe
    if [[ $state == ready || $state == adb_ready ]] && target=$(forward_target "$port"); then
        if [[ $target == "$remote" ]]; then
            device forward --remove "tcp:$port" >/dev/null
            removed=true
        fi
    fi
    jq -n --arg serial "$serial" --argjson port "$port" --argjson removed "$removed" \
        '{serial:$serial,port:$port,forward:"tcp:\($port)",removed:$removed,status:"removed"}'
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
        load_ram_config 0
        launched_pid=
        start_succeeded=false
        trap cleanup_start EXIT
        validate_state_files
        probe
        if ((disposable == 1)); then
            requested_mode=disposable
        elif ((slot > 0)); then
            requested_mode=slot
        else
            requested_mode=writable
        fi
        if [[ $state == stopped || $state == degraded ]]; then
            if ((skip_ram_check == 0)); then
                acquire_ram_reservation "$emu_ram_mib" "$reserve_mib"
            fi
            [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail "accessible /dev/kvm required; enable nested KVM"
            emulator -accel-check >&2 || fail "KVM acceleration unavailable"
            if ((slot > 0 || disposable == 1)); then
                write_launch_nonce
            else
                rm -f "$nonce_file"
            fi
            write_mode_file "$requested_mode"
            emu_args=(-avd "$avd" -port "$port" -accel on -no-window -gpu swiftshader_indirect \
                -no-audio -no-boot-anim)
            if ((disposable == 1)); then
                emu_args+=(-read-only)
            fi
            if ((disposable == 1 || slot > 0 || emu_ram_mib_explicit == 1)); then
                emu_args+=(-memory "$emu_ram_mib")
            fi
            nohup emulator "${emu_args[@]}" </dev/null >"$dir/emulator.log" 2>&1 9>&- &
            launched_pid=$!
            echo "$launched_pid" >"$dir/pid"
        else
            existing_mode=$(read_mode_file)
            if [[ $existing_mode != "$requested_mode" ]]; then
                fail "emulator already running in ${existing_mode} mode; stop it first"
            fi
            [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || fail "accessible /dev/kvm required; enable nested KVM"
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
        start_succeeded=true
        release_ram_reservation
        ;;
    status)
        probe
        restore_app
        publish
        ;;
    chrome-cdp-start)
        fence_check
        chrome_cdp_start "${2:-}"
        exit 0
        ;;
    chrome-cdp-stop)
        fence_check
        chrome_cdp_stop "${2:-}"
        exit 0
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
        rm -f "$routes_file" "$nonce_file" "$mode_file"
        state=stopped
        publish
        ;;
    *) fail "usage: sw-android-emu.sh capacity [--count N] [--ram-mib M] [--reserve-mib R]|pool-status|start|status|stop|liveness|recover [BOOT_ID]|revoke [BOOT_ID]|route-add REMOTE LOCAL [BOOT_ID [OWNER]]|route-remove REMOTE [BOOT_ID]|fence-check|agent-device ARGS...|chrome-cdp-start [PORT]|chrome-cdp-stop [PORT]|install APK SHA256 [BOOT_ID [JS_REVISION]]" ;;
esac
cat "$slot_state_file"

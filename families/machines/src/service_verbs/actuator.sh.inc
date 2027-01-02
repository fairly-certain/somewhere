
# sw-svc guest service actuator
set -u

action="${SOMEWHERE_SVC_ACTION:-}"
slot="${SOMEWHERE_SVC_SLOT:-}"
uid="$(id -u)"

if [ -z "$slot" ]; then
  printf '{"ok":false,"error":"invalid_slot","detail":"missing slot key"}\n'
  exit 43
fi

if [ -n "${SOMEWHERE_SVC_STATE_DIR:-}" ]; then
  base_state_dir="$SOMEWHERE_SVC_STATE_DIR"
elif [ -n "${HOME:-}" ]; then
  base_state_dir="$HOME/.local/state/forge-services"
else
  base_state_dir="/tmp/forge-services-$uid"
fi
if [ -d "$base_state_dir" ]; then
  base_state_dir="$(cd "$base_state_dir" && pwd -P)" || exit 45
fi

slot_dir="$base_state_dir/$slot"
handle_file="$slot_dir/state.json"
log_file="$slot_dir/$slot.log"
env_file="$slot_dir/env.sh"
run_file="$slot_dir/run.sh"
unit_name="sw-svc-$slot.service"

boot_id="unknown-boot"
if [ -r /proc/sys/kernel/random/boot_id ]; then
  b="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '[:space:]')"
  [ -n "$b" ] && boot_id="$b"
elif command -v sysctl >/dev/null 2>&1; then
  b="$(sysctl -n kern.boottime 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  [ -n "$b" ] && boot_id="$b"
fi

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr '\r\n\t' '   '
}

if [ "${SOMEWHERE_SVC_FORCE_BACKEND+x}" = "x" ] && [ "$SOMEWHERE_SVC_FORCE_BACKEND" != "systemd" ] && [ "$SOMEWHERE_SVC_FORCE_BACKEND" != "setsid" ]; then
  printf '{"ok":false,"error":"invalid_backend","detail":"unsupported force_backend %s (expected systemd or setsid)"}\n' \
    "$(json_escape "$SOMEWHERE_SVC_FORCE_BACKEND")"
  exit 43
fi

detect_backend() {
  if [ "${SOMEWHERE_SVC_FORCE_BACKEND:-}" = "systemd" ]; then
    echo "systemd"
    return 0
  fi
  if [ "${SOMEWHERE_SVC_FORCE_BACKEND:-}" = "setsid" ]; then
    echo "setsid"
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1 \
     && [ -S "${XDG_RUNTIME_DIR:-/run/user/$uid}/systemd/private" ] \
     && systemctl --user show-environment >/dev/null 2>&1; then
    echo "systemd"
  else
    echo "setsid"
  fi
}

backend="$(detect_backend)"
if [ "$backend" = "systemd" ]; then
  caps_json='{"offline_boot":true,"memory_ceiling":true,"auto_restart":true}'
else
  caps_json='{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}'
fi

sh_quote_write() {
  printf "'"
  _q_rem="$1"
  while :; do
    case "$_q_rem" in
      *\'*)
        printf "%s'\\''" "${_q_rem%%\'*}"
        _q_rem="${_q_rem#*\'}"
        ;;
      *)
        printf "%s" "$_q_rem"
        break
        ;;
    esac
  done
  printf "'"
}

systemd_escape_path() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g'
}

clamp_grace() {
  _g="${1:-5}"
  case "$_g" in
    ''|*[!0-9]*) _g=5 ;;
  esac
  [ "$_g" -lt 1 ] && _g=1
  [ "$_g" -gt 30 ] && _g=30
  echo "$_g"
}

read_json_str() {
  [ -f "$handle_file" ] || return 0
  sed -n 's/^[[:space:]]*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$handle_file" | head -n 1
}

read_json_num() {
  [ -f "$handle_file" ] || return 0
  sed -n 's/^[[:space:]]*"'"$1"'"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$handle_file" | head -n 1
}

read_json_bool() {
  [ -f "$handle_file" ] || return 0
  sed -n 's/^[[:space:]]*"'"$1"'"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p' "$handle_file" | head -n 1
}

read_json_array() {
  [ -f "$handle_file" ] || return 0
  sed -n 's/^[[:space:]]*"'"$1"'"[[:space:]]*:[[:space:]]*\(\[.*\]\)[[:space:]]*,\{0,1\}[[:space:]]*$/\1/p' "$handle_file" | head -n 1
}

proc_stat_fields() {
  # Prints "<state> <pgid> <starttime>" from /proc/<pid>/stat safely even if comm has spaces/parens,
  # or on macOS/BSD from `ps` + UTC epoch seconds via `date -j` (matching hostdir managed_services).
  p="$1"
  if [ -r "/proc/$p/stat" ]; then
    rest="$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null)" || return 1
    [ -n "$rest" ] || return 1
    awk '{print $1 " " $3 " " $20}' <<EOF
$rest
EOF
  else
    meta="$(LC_ALL=C ps -o stat=,pgid= -p "$p" 2>/dev/null | awk 'NR==1{print $1 " " $2}')" || return 1
    [ -n "$meta" ] || return 1
    ls_raw="$(TZ=UTC0 LC_ALL=C ps -o lstart= -p "$p" 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')" || return 1
    [ -n "$ls_raw" ] || return 1
    st_epoch="$(TZ=UTC0 LC_ALL=C date -j -f "%a %b %e %T %Y" "$ls_raw" +%s 2>/dev/null || true)"
    [ -n "$st_epoch" ] || return 1
    printf '%s %s\n' "$meta" "$st_epoch"
  fi
}

is_owned_alive() {
  p="$1"
  expected_start="$2"
  expected_boot="$3"
  [ -n "$p" ] && [ "$p" -gt 0 ] 2>/dev/null || return 1
  [ -n "$expected_start" ] || return 1
  [ "$expected_boot" = "$boot_id" ] || return 1
  kill -0 "$p" 2>/dev/null || return 1
  fields="$(proc_stat_fields "$p")" || return 1
  set -- $fields
  pstate="${1:-}"
  actual_start="${3:-}"
  case "$pstate" in Z*|X*) return 1 ;; esac
  [ "$actual_start" = "$expected_start" ]
}

proc_pgid() {
  fields="$(proc_stat_fields "$1")" || return 1
  set -- $fields
  echo "${2:-}"
}

list_port_listeners() {
  port="$1"
  [ -n "$port" ] && [ "$port" -gt 0 ] 2>/dev/null || return 0

  if command -v ss >/dev/null 2>&1; then
    pids="$(ss -tlnp "sport = :$port" 2>/dev/null | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | sort -u)"
    if [ -n "$pids" ]; then
      printf '%s\n' "$pids"
      return 0
    fi
  fi

  port_hex="$(printf '%04X' "$port")"
  inodes=""
  for tbl in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$tbl" ] || continue
    found="$(awk -v ph=":$port_hex" 'NR > 1 && $4 == "0A" { if (substr($2, length($2) - length(ph) + 1) == ph) print $10 }' "$tbl" 2>/dev/null)"
    inodes="$inodes $found"
  done
  for ino in $inodes; do
    [ -n "$ino" ] && [ "$ino" != "0" ] || continue
    target="socket:[$ino]"
    for fd in /proc/[0-9]*/fd/*; do
      [ -L "$fd" ] || continue
      link="$(readlink "$fd" 2>/dev/null || true)"
      if [ "$link" = "$target" ]; then
        p="${fd#/proc/}"
        p="${p%%/*}"
        printf '%s\n' "$p"
      fi
    done
  done | sort -u
}

is_owned_pid() {
  cand="$1"
  owned_pid="${2:-0}"
  owned_pgid="${3:-0}"
  owned_grp="${4:-false}"
  if [ -n "$owned_pid" ] && [ "$owned_pid" -gt 0 ] 2>/dev/null && [ "$cand" = "$owned_pid" ]; then
    return 0
  fi
  if [ "$owned_grp" = "true" ] && [ -n "$owned_pgid" ] && [ "$owned_pgid" -gt 1 ] 2>/dev/null && [ "$owned_pgid" = "$owned_pid" ]; then
    pg="$(proc_pgid "$cand" 2>/dev/null || true)"
    if [ "$pg" = "$owned_pgid" ]; then
      return 0
    fi
  fi
  return 1
}

find_port_listener() {
  # Outputs a foreign PID listening on TCP $1 (not matching owned_pid=$2 or owned_pgid=$3 when group_owned=$4).
  port="$1"
  owned_pid="${2:-0}"
  owned_pgid="${3:-0}"
  owned_grp="${4:-false}"
  [ -n "$port" ] && [ "$port" -gt 0 ] 2>/dev/null || return 0
  for p in $(list_port_listeners "$port"); do
    if is_owned_pid "$p" "$owned_pid" "$owned_pgid" "$owned_grp"; then
      continue
    fi
    echo "$p"
    return 0
  done
}

has_owned_port_listener() {
  port="$1"
  owned_pid="${2:-0}"
  owned_pgid="${3:-0}"
  owned_grp="${4:-false}"
  [ -n "$port" ] && [ "$port" -gt 0 ] 2>/dev/null || return 1
  for p in $(list_port_listeners "$port"); do
    if is_owned_pid "$p" "$owned_pid" "$owned_pgid" "$owned_grp"; then
      return 0
    fi
  done
  return 1
}

write_env_sh() {
  tmp_env="$env_file.tmp.$$"
  (
    umask 077
    : >"$tmp_env"
    chmod 600 "$tmp_env" 2>/dev/null || true
    if [ -n "${SOMEWHERE_SVC_ENV_KEYS:-}" ]; then
      for k in $SOMEWHERE_SVC_ENV_KEYS; do
        case "$k" in
          SOMEWHERE_SVC_*|'') continue ;;
        esac
        eval "_v=\${$k-}"
        printf 'export %s=' "$k" >>"$tmp_env"
        sh_quote_write "$_v" >>"$tmp_env"
        printf '\n' >>"$tmp_env"
      done
    else
      for k in $(env | awk -F= '/^[A-Za-z_][A-Za-z0-9_]*=/ { print $1 }' | sort -u); do
        case "$k" in
          SOMEWHERE_SVC_*|SHLVL|_|PWD|OLDPWD) continue ;;
        esac
        eval "_v=\${$k-}"
        printf 'export %s=' "$k" >>"$tmp_env"
        sh_quote_write "$_v" >>"$tmp_env"
        printf '\n' >>"$tmp_env"
      done
    fi
  ) || return 1
  mv -f "$tmp_env" "$env_file"
}

write_run_sh() {
  w_cwd="$1"
  shift
  tmp_run="$run_file.tmp.$$"
  (
    umask 077
    {
      printf '#!/bin/sh\nset -e\n'
      printf 'if [ -f '
      sh_quote_write "$env_file"
      printf ' ]; then\n  . '
      sh_quote_write "$env_file"
      printf '\nfi\n'
      if [ -n "$w_cwd" ]; then
        printf 'cd '
        sh_quote_write "$w_cwd"
        printf '\n'
      fi
      printf 'exec'
      for arg in "$@"; do
        printf ' '
        sh_quote_write "$arg"
      done
      printf '\n'
    } >"$tmp_run"
    chmod 700 "$tmp_run" 2>/dev/null || true
  ) || return 1
  mv -f "$tmp_run" "$run_file"
}

write_handle() {
  w_inv="$1"
  w_lkey="$2"
  w_req="$3"
  w_fence="$4"
  w_pid="$5"
  w_pgid="$6"
  w_grp="$7"
  w_start="$8"
  w_boot="$9"
  shift 9
  w_backend="$1"
  w_unit="$2"
  w_state="$3"
  w_ready_argv="${4:-}"
  tmp="$handle_file.tmp.$$"
  (
    umask 077
    {
      printf '{\n'
      printf '  "invocation_id": "%s",\n' "$(json_escape "$w_inv")"
      printf '  "launch_key": "%s",\n' "$(json_escape "$w_lkey")"
      printf '  "request_id": "%s",\n' "$(json_escape "$w_req")"
      printf '  "fence": %s,\n' "$w_fence"
      printf '  "pid": %s,\n' "$w_pid"
      printf '  "pgid": %s,\n' "$w_pgid"
      printf '  "group_owned": %s,\n' "$w_grp"
      printf '  "start_time": "%s",\n' "$(json_escape "$w_start")"
      printf '  "boot_id": "%s",\n' "$(json_escape "$w_boot")"
      printf '  "supervision_backend": "%s",\n' "$(json_escape "$w_backend")"
      printf '  "unit_name": "%s",\n' "$(json_escape "$w_unit")"
      if [ -n "$w_ready_argv" ]; then
        printf '  "state": "%s",\n' "$(json_escape "$w_state")"
        printf '  "ready_argv": %s\n' "$w_ready_argv"
      else
        printf '  "state": "%s"\n' "$(json_escape "$w_state")"
      fi
      printf '}\n'
    } >"$tmp"
    chmod 600 "$tmp" 2>/dev/null || true
  ) || return 1
  mv -f "$tmp" "$handle_file"
}

load_handle() {
  h_exists=0
  h_valid=0
  h_inv=""
  h_lkey=""
  h_req=""
  h_fence=0
  h_pid=0
  h_pgid=0
  h_group_owned="false"
  h_start=""
  h_boot=""
  h_backend="$backend"
  h_unit=""
  h_state=""
  h_ready_argv=""
  h_alive=0
  h_exit_json=""
  h_active_unit_pid=0

  if [ "$backend" = "systemd" ] && systemctl --user is-active --quiet "$unit_name" 2>/dev/null; then
    _up="$(systemctl --user show -p MainPID --value "$unit_name" 2>/dev/null || echo 0)"
    if [ -n "$_up" ] && [ "$_up" -gt 0 ] 2>/dev/null; then
      h_active_unit_pid="$_up"
    fi
  fi

  [ -f "$handle_file" ] || return 0
  h_exists=1
  h_inv="$(read_json_str invocation_id)"
  h_lkey="$(read_json_str launch_key)"
  h_req="$(read_json_str request_id)"
  h_fence="$(read_json_num fence)"
  h_pid="$(read_json_num pid)"
  h_pgid="$(read_json_num pgid)"
  hg="$(read_json_bool group_owned)"
  [ -n "$hg" ] && h_group_owned="$hg"
  h_start="$(read_json_str start_time)"
  h_boot="$(read_json_str boot_id)"
  hb="$(read_json_str supervision_backend)"
  [ -n "$hb" ] && h_backend="$hb"
  h_unit="$(read_json_str unit_name)"
  h_state="$(read_json_str state)"
  h_ready_argv="$(read_json_array ready_argv)"

  if [ -z "$h_inv" ] || [ -z "$h_lkey" ] || [ -z "$h_fence" ]; then
    h_valid=0
    return 0
  fi
  h_valid=1
  [ -n "$h_pid" ] || h_pid=0
  [ -n "$h_pgid" ] || h_pgid=0

  if [ "$h_state" = "stopped" ]; then
    h_alive=0
    return 0
  fi

  if [ "$h_backend" = "systemd" ] && [ -n "$h_unit" ]; then
    active="$(systemctl --user show -p ActiveState --value "$h_unit" 2>/dev/null || true)"
    mpid="$(systemctl --user show -p MainPID --value "$h_unit" 2>/dev/null || true)"
    estatus="$(systemctl --user show -p ExecMainStatus --value "$h_unit" 2>/dev/null || true)"
    if [ "$active" = "active" ] && [ -n "$mpid" ] && [ "$mpid" -gt 0 ] 2>/dev/null; then
      h_alive=1
      h_pid="$mpid"
      h_active_unit_pid="$mpid"
      h_boot="$boot_id"
      fields="$(proc_stat_fields "$mpid" 2>/dev/null || true)"
      if [ -n "$fields" ]; then
        set -- $fields
        h_pgid="${2:-$mpid}"
        h_start="${3:-$h_start}"
      fi
    else
      h_alive=0
      if [ -n "$estatus" ]; then
        h_exit_json=",\"exit_receipt\":{\"exit_code\":$estatus,\"detail\":\"systemd state: $(json_escape "$active")\"}"
      fi
    fi
  else
    if is_owned_alive "$h_pid" "$h_start" "$h_boot"; then
      h_alive=1
    else
      h_alive=0
      if [ "$h_boot" != "$boot_id" ]; then
        h_exit_json=',"exit_receipt":{"detail":"boot_id changed since launch"}'
      else
        h_exit_json=',"exit_receipt":{"detail":"process not alive or start_time mismatch"}'
      fi
    fi
  fi
}

wait_reap_if_zombie() {
  _zp="$1"
  _zk=0
  while [ "$_zk" -lt 50 ] && kill -0 "$_zp" 2>/dev/null; do
    _zf="$(proc_stat_fields "$_zp" 2>/dev/null || true)"
    case "$_zf" in
      Z\ *|X\ *|x\ *) sleep 0.02 ;;
      *) break ;;
    esac
    _zk=$((_zk + 1))
  done
}

stop_owned() {
  s_backend="$1"
  s_unit="$2"
  s_pid="$3"
  s_pgid="$4"
  s_grp="$5"
  s_start="$6"
  s_boot="$7"
  s_grace="$(clamp_grace "${8:-5}")"
  s_port="${9:-}"

  if [ "$s_backend" = "systemd" ] && [ -n "$s_unit" ]; then
    systemctl --user disable --now "$s_unit" >/dev/null 2>&1 || true
    tries=$((s_grace * 10))
    [ "$tries" -lt 1 ] && tries=1
    i=0
    while [ "$i" -lt "$tries" ]; do
      act="$(systemctl --user show -p ActiveState --value "$s_unit" 2>/dev/null || true)"
      if [ "$act" != "active" ] && [ "$act" != "activating" ] && [ "$act" != "deactivating" ]; then
        if [ -z "$s_port" ] || ! has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; then
          break
        fi
      fi
      sleep 0.1
      i=$((i + 1))
    done
    act="$(systemctl --user show -p ActiveState --value "$s_unit" 2>/dev/null || true)"
    if [ "$act" = "active" ] || [ "$act" = "activating" ] || [ "$act" = "deactivating" ] \
       || { [ -n "$s_port" ] && has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; }; then
      systemctl --user kill -s KILL "$s_unit" >/dev/null 2>&1 || true
      systemctl --user disable "$s_unit" >/dev/null 2>&1 || true
      j=0
      while [ "$j" -lt 20 ]; do
        act="$(systemctl --user show -p ActiveState --value "$s_unit" 2>/dev/null || true)"
        if [ "$act" != "active" ] && [ "$act" != "activating" ] && [ "$act" != "deactivating" ]; then
          if [ -z "$s_port" ] || ! has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; then
            break
          fi
        fi
        sleep 0.1
        j=$((j + 1))
      done
    fi
    if ! _show="$(systemctl --user show -p LoadState -p ActiveState "$s_unit" 2>/dev/null)"; then
      return 1
    fi
    _load="$(printf '%s\n' "$_show" | sed -n 's/^LoadState=//p' | head -n 1)"
    act="$(printf '%s\n' "$_show" | sed -n 's/^ActiveState=//p' | head -n 1)"
    if [ -z "$act" ] || [ "$act" = "active" ] || [ "$act" = "activating" ] || [ "$act" = "deactivating" ]; then
      return 1
    fi
    if [ "$_load" != "not-found" ]; then
      en="$(systemctl --user is-enabled "$s_unit" 2>/dev/null || true)"
      case "$en" in
        disabled|static|indirect|masked|not-found)
          ;;
        *)
          return 1
          ;;
      esac
    fi
    if [ -n "$s_port" ] && has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; then
      return 1
    fi
    return 0
  fi

  if ! is_owned_alive "$s_pid" "$s_start" "$s_boot"; then
    wait_reap_if_zombie "$s_pid"
    return 0
  fi

  can_kill_grp=0
  if [ "$s_grp" = "true" ] && [ -n "$s_pgid" ] && [ "$s_pgid" -gt 1 ] 2>/dev/null && [ "$s_pgid" = "$s_pid" ]; then
    can_kill_grp=1
  fi

  if [ "$can_kill_grp" -eq 1 ]; then
    kill -TERM -- "-$s_pgid" 2>/dev/null || kill -TERM "$s_pid" 2>/dev/null || true
  else
    kill -TERM "$s_pid" 2>/dev/null || true
  fi

  tries=$((s_grace * 10))
  [ "$tries" -lt 1 ] && tries=1
  i=0
  while [ "$i" -lt "$tries" ]; do
    if ! is_owned_alive "$s_pid" "$s_start" "$s_boot"; then
      if [ -z "$s_port" ] || ! has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; then
        wait_reap_if_zombie "$s_pid"
        return 0
      fi
    fi
    sleep 0.1
    i=$((i + 1))
  done

  if is_owned_alive "$s_pid" "$s_start" "$s_boot" || { [ -n "$s_port" ] && has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; }; then
    if [ "$can_kill_grp" -eq 1 ]; then
      kill -KILL -- "-$s_pgid" 2>/dev/null || kill -KILL "$s_pid" 2>/dev/null || true
    else
      kill -KILL "$s_pid" 2>/dev/null || true
    fi
    j=0
    while [ "$j" -lt 20 ]; do
      if ! is_owned_alive "$s_pid" "$s_start" "$s_boot"; then
        if [ -z "$s_port" ] || ! has_owned_port_listener "$s_port" "$s_pid" "$s_pgid" "$s_grp"; then
          wait_reap_if_zombie "$s_pid"
          return 0
        fi
      fi
      sleep 0.05
      j=$((j + 1))
    done
    return 1
  fi
  wait_reap_if_zombie "$s_pid"
  return 0
}

case "$action" in
  inspect)
    if [ ! -f "$handle_file" ]; then
      if [ "$backend" = "systemd" ]; then
        if ! _show="$(systemctl --user show -p LoadState -p ActiveState -p MainPID "$unit_name" 2>/dev/null)"; then
          printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
            "$(json_escape "$boot_id")" "$caps_json"
          exit 0
        fi
        _load="$(printf '%s\n' "$_show" | sed -n 's/^LoadState=//p' | head -n 1)"
        _act="$(printf '%s\n' "$_show" | sed -n 's/^ActiveState=//p' | head -n 1)"
        _mpid="$(printf '%s\n' "$_show" | sed -n 's/^MainPID=//p' | head -n 1)"
        if [ "$_act" = "active" ] || [ "$_act" = "activating" ] || [ "$_act" = "deactivating" ] || { [ -n "$_mpid" ] && [ "$_mpid" -gt 0 ] 2>/dev/null; }; then
          _pid_json=""
          if [ -n "$_mpid" ] && [ "$_mpid" -gt 0 ] 2>/dev/null; then
            _pid_json=",\"pid\":$_mpid"
          fi
          printf '{"ok":true,"state":"running","alive":true%s,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
            "$_pid_json" "$(json_escape "$boot_id")" "$caps_json"
          exit 0
        fi
        if [ -z "$_act" ] || [ -z "$_load" ]; then
          printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
            "$(json_escape "$boot_id")" "$caps_json"
          exit 0
        fi
        if [ "$_load" != "not-found" ]; then
          _en="$(systemctl --user is-enabled "$unit_name" 2>/dev/null || true)"
          case "$_en" in
            enabled|enabled-runtime|linked|linked-runtime)
              printf '{"ok":true,"state":"stopped","alive":false,"boot_enabled":true,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
                "$(json_escape "$boot_id")" "$caps_json"
              exit 0
              ;;
            disabled|static|indirect|masked|not-found)
              ;;
            *)
              printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
                "$(json_escape "$boot_id")" "$caps_json"
              exit 0
              ;;
          esac
        fi
      fi
      printf '{"ok":true,"state":"absent","alive":false,"boot_id":"%s","supervision_backend":"%s","capabilities":%s}\n' \
        "$(json_escape "$boot_id")" "$backend" "$caps_json"
      exit 0
    fi
    load_handle
    if [ "$h_exists" -eq 0 ]; then
      if [ "$h_active_unit_pid" -gt 0 ] 2>/dev/null; then
        printf '{"ok":true,"state":"running","alive":true,"pid":%s,"boot_id":"%s","supervision_backend":"systemd","capabilities":{"offline_boot":true,"memory_ceiling":true,"auto_restart":true}}\n' \
          "$h_active_unit_pid" "$(json_escape "$boot_id")"
        exit 0
      fi
      printf '{"ok":true,"state":"absent","alive":false,"boot_id":"%s","supervision_backend":"%s","capabilities":%s}\n' \
        "$(json_escape "$boot_id")" "$backend" "$caps_json"
      exit 0
    fi
    if [ "$h_valid" -eq 0 ]; then
      printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"%s","capabilities":%s}\n' \
        "$(json_escape "$boot_id")" "$backend" "$caps_json"
      exit 0
    fi
    if [ "$h_backend" = "systemd" ]; then
      hcaps='{"offline_boot":true,"memory_ceiling":true,"auto_restart":true}'
    else
      hcaps='{"offline_boot":false,"memory_ceiling":false,"auto_restart":false}'
    fi
    if [ "$h_alive" -eq 1 ]; then
      st="running"
      al="true"
    else
      st="stopped"
      al="false"
    fi
    ready_json=""
    if [ -n "$h_ready_argv" ]; then
      ready_json=",\"ready_argv\":$h_ready_argv"
    fi
    boot_en_json=""
    if [ "$h_backend" = "systemd" ] && [ -n "$h_unit" ]; then
      if _hload_raw="$(systemctl --user show -p LoadState "$h_unit" 2>/dev/null)"; then
        _hload="$(printf '%s\n' "$_hload_raw" | sed -n 's/^LoadState=//p' | head -n 1)"
      else
        _hload=""
      fi
      if [ -z "$_hload" ]; then
        if [ "$h_alive" -eq 0 ]; then
          printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
            "$(json_escape "$boot_id")" "$hcaps"
          exit 0
        fi
      else
        _hen="$(systemctl --user is-enabled "$h_unit" 2>/dev/null || true)"
        case "$_hen" in
          enabled|enabled-runtime|linked|linked-runtime)
            boot_en_json=',"boot_enabled":true'
            ;;
          disabled|static|indirect|masked|not-found)
            boot_en_json=',"boot_enabled":false'
            ;;
          *)
            if [ "$_hload" = "not-found" ]; then
              boot_en_json=',"boot_enabled":false'
            elif [ "$h_alive" -eq 0 ]; then
              printf '{"ok":true,"state":"unknown","alive":false,"boot_id":"%s","supervision_backend":"systemd","capabilities":%s}\n' \
                "$(json_escape "$boot_id")" "$hcaps"
              exit 0
            fi
            ;;
        esac
      fi
    fi
    printf '{"ok":true,"state":"%s","alive":%s,"invocation_id":"%s","launch_key":"%s","request_id":"%s","boot_id":"%s","fence":%s,"pid":%s,"pgid":%s,"start_time":"%s","supervision_backend":"%s","capabilities":%s%s%s%s}\n' \
      "$st" "$al" "$(json_escape "$h_inv")" "$(json_escape "$h_lkey")" "$(json_escape "$h_req")" \
      "$(json_escape "$h_boot")" "$h_fence" "$h_pid" "$h_pgid" "$(json_escape "$h_start")" \
      "$h_backend" "$hcaps" "$boot_en_json" "$ready_json" "$h_exit_json"
    exit 0
    ;;

  ensure)
    mkdir -p "$base_state_dir" || exit 45
    chmod 700 "$base_state_dir" 2>/dev/null || true
    base_state_dir="$(cd "$base_state_dir" && pwd -P)" || exit 45
    slot_dir="$base_state_dir/$slot"
    mkdir -p "$slot_dir" || exit 45
    chmod 700 "$slot_dir" 2>/dev/null || true
    handle_file="$slot_dir/state.json"
    log_file="$slot_dir/$slot.log"
    env_file="$slot_dir/env.sh"
    run_file="$slot_dir/run.sh"

    req_id="${SOMEWHERE_SVC_REQUEST_ID:?missing request_id}"
    lkey="${SOMEWHERE_SVC_LAUNCH_KEY:?missing launch_key}"
    fence="${SOMEWHERE_SVC_FENCE:?missing fence}"
    new_inv="${SOMEWHERE_SVC_NEW_INVOCATION_ID:?missing new_invocation_id}"
    port="${SOMEWHERE_SVC_PORT:-}"
    cwd="${SOMEWHERE_SVC_CWD:-}"
    mem_bytes="${SOMEWHERE_SVC_MEMORY_MAX_BYTES:-}"
    mem_mandatory="${SOMEWHERE_SVC_MEMORY_MAX_MANDATORY:-0}"
    ready_argv_json="${SOMEWHERE_SVC_READY_ARGV_JSON:-}"

    if [ "$mem_mandatory" = "1" ] && [ -n "$mem_bytes" ] && [ "$backend" != "systemd" ]; then
      printf '{"ok":false,"error":"memory_ceiling_unsupported","detail":"memory_max_bytes is mandatory but backend %s does not enforce memory ceilings","supervision_backend":"%s","capabilities":%s}\n' \
        "$backend" "$backend" "$caps_json"
      exit 44
    fi

    load_handle
    if [ "$h_valid" -eq 1 ] && [ "$h_fence" -gt "$fence" ] 2>/dev/null; then
      printf '{"ok":false,"error":"stale_fence","recorded_fence":%s,"fence":%s,"current_invocation_id":"%s","detail":"presented fence %s is older than recorded fence %s"}\n' \
        "$h_fence" "$fence" "$(json_escape "$h_inv")" "$fence" "$h_fence"
      exit 41
    fi

    if [ "$h_valid" -eq 1 ] && [ "$h_alive" -eq 1 ] && [ "$h_req" = "$req_id" ]; then
      printf '{"ok":true,"action":"replayed","alive":true,"invocation_id":"%s","launch_key":"%s","request_id":"%s","boot_id":"%s","fence":%s,"pid":%s,"pgid":%s,"start_time":"%s","supervision_backend":"%s","capabilities":%s}\n' \
        "$(json_escape "$h_inv")" "$(json_escape "$h_lkey")" "$(json_escape "$h_req")" \
        "$(json_escape "$h_boot")" "$h_fence" "$h_pid" "$h_pgid" "$(json_escape "$h_start")" \
        "$h_backend" "$caps_json"
      exit 0
    fi

    if [ "$h_valid" -eq 1 ] && [ "$h_alive" -eq 1 ] && [ "$h_lkey" = "$lkey" ]; then
      keep_ready="$ready_argv_json"
      [ -z "$keep_ready" ] && keep_ready="$h_ready_argv"
      write_handle "$h_inv" "$h_lkey" "$req_id" "$fence" "$h_pid" "$h_pgid" "$h_group_owned" "$h_start" "$h_boot" "$h_backend" "$h_unit" "running" "$keep_ready"
      printf '{"ok":true,"action":"unchanged","alive":true,"invocation_id":"%s","launch_key":"%s","request_id":"%s","boot_id":"%s","fence":%s,"pid":%s,"pgid":%s,"start_time":"%s","supervision_backend":"%s","capabilities":%s}\n' \
        "$(json_escape "$h_inv")" "$(json_escape "$h_lkey")" "$(json_escape "$req_id")" \
        "$(json_escape "$h_boot")" "$fence" "$h_pid" "$h_pgid" "$(json_escape "$h_start")" \
        "$h_backend" "$caps_json"
      exit 0
    fi

    replaced_inv=""
    if [ "$h_valid" -eq 1 ] && [ "$h_alive" -eq 1 ]; then
      replaced_inv="$h_inv"
      if ! stop_owned "$h_backend" "$h_unit" "$h_pid" "$h_pgid" "$h_group_owned" "$h_start" "$h_boot" 5 "$port"; then
        printf '{"ok":false,"error":"stop_failed","detail":"failed to stop existing service invocation %s before replacement"}\n' "$(json_escape "$h_inv")"
        exit 46
      fi
    elif [ "$h_active_unit_pid" -gt 0 ] 2>/dev/null; then
      # Active systemd unit for this slot_key survived a reboot or missing state.json; stop it as owned.
      if ! stop_owned "systemd" "$unit_name" "$h_active_unit_pid" 0 "false" "" "$boot_id" 5 "$port"; then
        printf '{"ok":false,"error":"stop_failed","detail":"failed to stop active systemd unit %s before replacement"}\n' "$(json_escape "$unit_name")"
        exit 46
      fi
    fi

    if [ -n "$port" ]; then
      foreign="$(find_port_listener "$port" 0 0 "false")"
      if [ -n "$foreign" ]; then
        printf '{"ok":false,"error":"port_conflict","port":%s,"foreign_pid":%s,"detail":"port %s is held by foreign unowned process %s; refusing SIGKILL"}\n' \
          "$port" "$foreign" "$port" "$foreign"
        exit 42
      fi
    fi

    if [ "$#" -lt 1 ]; then
      printf '{"ok":false,"error":"invalid_argv","detail":"missing service argv"}\n'
      exit 43
    fi

    if [ -n "$cwd" ]; then
      abs_cwd="$(cd "$cwd" && pwd -P)" || {
        printf '{"ok":false,"error":"invalid_cwd","detail":"cannot cd into %s"}\n' "$(json_escape "$cwd")"
        exit 45
      }
    else
      abs_cwd="$(pwd -P)" || {
        printf '{"ok":false,"error":"invalid_cwd","detail":"cannot resolve working directory"}\n'
        exit 45
      }
    fi

    if [ -f "$log_file" ]; then
      log_size="$(wc -c <"$log_file" 2>/dev/null | tr -d '[:space:]')"
      if [ -n "$log_size" ] && [ "$log_size" -gt 4194304 ] 2>/dev/null; then
        mv -f "$log_file" "$log_file.prev" 2>/dev/null || : >"$log_file"
      fi
    fi

    write_env_sh || {
      printf '{"ok":false,"error":"env_write_failed","detail":"failed to write env.sh"}\n'
      exit 45
    }
    write_run_sh "$abs_cwd" "$@" || {
      printf '{"ok":false,"error":"run_write_failed","detail":"failed to write run.sh"}\n'
      exit 45
    }

    new_pid=0
    new_pgid=0
    new_group_owned="false"
    new_start=""
    used_unit=""

    if [ "$backend" = "systemd" ]; then
      used_unit="$unit_name"
      unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
      mkdir -p "$unit_dir"
      esc_run="$(systemd_escape_path "$run_file")"
      esc_cwd="$(printf '%s' "$abs_cwd" | sed 's/%/%%/g')"
      {
        printf '[Unit]\nDescription=Somewhere managed service slot %s\n\n[Service]\nType=simple\n' "$slot"
        printf 'WorkingDirectory=%s\n' "$esc_cwd"
        printf 'ExecStart=/bin/sh "%s"\nRestart=on-failure\nKillMode=control-group\n' "$esc_run"
        [ -n "$mem_bytes" ] && printf 'MemoryMax=%s\n' "$mem_bytes"
        printf '\n[Install]\nWantedBy=default.target\n'
      } >"$unit_dir/$unit_name"

      sd_err_file="$slot_dir/systemctl.err.$$"
      if ! systemctl --user daemon-reload 2>"$sd_err_file"; then
        sd_err="$(cat "$sd_err_file" 2>/dev/null || true)"
        rm -f "$sd_err_file"
        printf '{"ok":false,"error":"systemd_start_failed","detail":"systemctl daemon-reload failed: %s"}\n' "$(json_escape "$sd_err")"
        exit 1
      fi
      if ! systemctl --user enable "$unit_name" >/dev/null 2>"$sd_err_file"; then
        sd_err="$(cat "$sd_err_file" 2>/dev/null || true)"
        rm -f "$sd_err_file"
        printf '{"ok":false,"error":"systemd_start_failed","detail":"systemctl enable %s failed: %s"}\n' "$(json_escape "$unit_name")" "$(json_escape "$sd_err")"
        exit 1
      fi
      if ! systemctl --user restart "$unit_name" >/dev/null 2>"$sd_err_file"; then
        sd_err="$(cat "$sd_err_file" 2>/dev/null || true)"
        rm -f "$sd_err_file"
        printf '{"ok":false,"error":"systemd_start_failed","detail":"systemctl restart %s failed: %s"}\n' "$(json_escape "$unit_name")" "$(json_escape "$sd_err")"
        exit 1
      fi
      rm -f "$sd_err_file"

      sd_active=""
      w=0
      while [ "$w" -lt 25 ]; do
        sd_active="$(systemctl --user show -p ActiveState --value "$unit_name" 2>/dev/null || true)"
        new_pid="$(systemctl --user show -p MainPID --value "$unit_name" 2>/dev/null || echo 0)"
        case "$sd_active" in
          active)
            if [ -n "$new_pid" ] && [ "$new_pid" -gt 0 ] 2>/dev/null; then
              break
            fi
            ;;
          activating)
            ;;
          *)
            break
            ;;
        esac
        sleep 0.1
        w=$((w + 1))
      done
      if { [ "$sd_active" != "active" ] && [ "$sd_active" != "activating" ]; } || [ -z "$new_pid" ] || [ "$new_pid" -le 0 ] 2>/dev/null; then
        printf '{"ok":false,"error":"systemd_start_failed","detail":"systemd unit %s did not reach active state with MainPID > 0 (ActiveState=%s, MainPID=%s)"}\n' \
          "$(json_escape "$unit_name")" "$(json_escape "$sd_active")" "${new_pid:-0}"
        exit 1
      fi
      fields="$(proc_stat_fields "$new_pid" 2>/dev/null || true)"
      if [ -n "$fields" ]; then
        set -- $fields
        new_pgid="${2:-$new_pid}"
        new_start="${3:-0}"
      fi
      if [ "$new_pgid" -gt 1 ] 2>/dev/null && [ "$new_pgid" = "$new_pid" ]; then
        new_group_owned="true"
      else
        new_pgid=0
        new_group_owned="false"
      fi
    else
      pidinfo="$slot_dir/pidinfo.$$"
      rm -f "$pidinfo"
      if command -v setsid >/dev/null 2>&1; then
        SOMEWHERE_SVC_PIDINFO="$pidinfo" setsid sh -c '
          if [ -r "/proc/$$/stat" ]; then
            rest=$(sed "s/^.*) //" "/proc/$$/stat" 2>/dev/null || true)
            pg=$(printf "%s\n" "$rest" | awk '\''{print $3}'\'')
            st=$(printf "%s\n" "$rest" | awk '\''{print $20}'\'')
          else
            pg=$(LC_ALL=C ps -o pgid= -p "$$" 2>/dev/null | tr -d "[:space:]")
            ls_raw=$(TZ=UTC0 LC_ALL=C ps -o lstart= -p "$$" 2>/dev/null | sed "s/^[[:space:]]*//; s/[[:space:]]*$//")
            st=$(TZ=UTC0 LC_ALL=C date -j -f "%a %b %e %T %Y" "$ls_raw" +%s 2>/dev/null || echo 0)
          fi
          printf "%s %s %s\n" "$$" "${pg:-0}" "${st:-0}" >"$SOMEWHERE_SVC_PIDINFO.tmp" && mv -f "$SOMEWHERE_SVC_PIDINFO.tmp" "$SOMEWHERE_SVC_PIDINFO"
          unset SOMEWHERE_SVC_PIDINFO SOMEWHERE_SVC_ACTION SOMEWHERE_SVC_SLOT SOMEWHERE_SVC_ENV_KEYS SOMEWHERE_SVC_READY_ARGV_JSON \
                SOMEWHERE_SVC_REQUEST_ID SOMEWHERE_SVC_LAUNCH_KEY SOMEWHERE_SVC_FENCE \
                SOMEWHERE_SVC_NEW_INVOCATION_ID SOMEWHERE_SVC_PORT SOMEWHERE_SVC_CWD SOMEWHERE_SVC_STATE_DIR \
                SOMEWHERE_SVC_FORCE_BACKEND SOMEWHERE_SVC_MEMORY_MAX_BYTES SOMEWHERE_SVC_MEMORY_MAX_MANDATORY \
                SOMEWHERE_SVC_EXPECTED_INVOCATION SOMEWHERE_SVC_GRACE_SECONDS
          exec /bin/sh "$1"
        ' sw-svc-exec "$run_file" </dev/null >>"$log_file" 2>&1 &
        bg_pid=$!
        w=0
        while [ "$w" -lt 100 ] && [ ! -f "$pidinfo" ]; do
          sleep 0.02
          w=$((w + 1))
        done
        if [ -f "$pidinfo" ]; then
          read -r new_pid new_pgid new_start <"$pidinfo" || true
          rm -f "$pidinfo"
        else
          new_pid="$bg_pid"
          fields="$(proc_stat_fields "$new_pid" 2>/dev/null || true)"
          set -- $fields
          new_pgid="${2:-0}"
          new_start="${3:-0}"
        fi
        if [ -n "$new_pgid" ] && [ "$new_pgid" -gt 1 ] 2>/dev/null && [ "$new_pgid" = "$new_pid" ]; then
          new_group_owned="true"
        else
          new_pgid=0
          new_group_owned="false"
        fi
      else
        # setsid unavailable: NEVER record the inherited shell's PGID as an owned process group.
        SOMEWHERE_SVC_PIDINFO="$pidinfo" sh -c '
          if [ -r "/proc/$$/stat" ]; then
            rest=$(sed "s/^.*) //" "/proc/$$/stat" 2>/dev/null || true)
            st=$(printf "%s\n" "$rest" | awk '\''{print $20}'\'')
          else
            ls_raw=$(TZ=UTC0 LC_ALL=C ps -o lstart= -p "$$" 2>/dev/null | sed "s/^[[:space:]]*//; s/[[:space:]]*$//")
            st=$(TZ=UTC0 LC_ALL=C date -j -f "%a %b %e %T %Y" "$ls_raw" +%s 2>/dev/null || echo 0)
          fi
          printf "%s 0 %s\n" "$$" "${st:-0}" >"$SOMEWHERE_SVC_PIDINFO.tmp" && mv -f "$SOMEWHERE_SVC_PIDINFO.tmp" "$SOMEWHERE_SVC_PIDINFO"
          unset SOMEWHERE_SVC_PIDINFO SOMEWHERE_SVC_ACTION SOMEWHERE_SVC_SLOT SOMEWHERE_SVC_ENV_KEYS SOMEWHERE_SVC_READY_ARGV_JSON \
                SOMEWHERE_SVC_REQUEST_ID SOMEWHERE_SVC_LAUNCH_KEY SOMEWHERE_SVC_FENCE \
                SOMEWHERE_SVC_NEW_INVOCATION_ID SOMEWHERE_SVC_PORT SOMEWHERE_SVC_CWD SOMEWHERE_SVC_STATE_DIR \
                SOMEWHERE_SVC_FORCE_BACKEND SOMEWHERE_SVC_MEMORY_MAX_BYTES SOMEWHERE_SVC_MEMORY_MAX_MANDATORY \
                SOMEWHERE_SVC_EXPECTED_INVOCATION SOMEWHERE_SVC_GRACE_SECONDS
          exec /bin/sh "$1"
        ' sw-svc-exec "$run_file" </dev/null >>"$log_file" 2>&1 &
        bg_pid=$!
        w=0
        while [ "$w" -lt 100 ] && [ ! -f "$pidinfo" ]; do
          sleep 0.02
          w=$((w + 1))
        done
        if [ -f "$pidinfo" ]; then
          read -r new_pid _ignored_pgid new_start <"$pidinfo" || true
          rm -f "$pidinfo"
        else
          new_pid="$bg_pid"
          fields="$(proc_stat_fields "$new_pid" 2>/dev/null || true)"
          set -- $fields
          new_start="${3:-0}"
        fi
        new_pgid=0
        new_group_owned="false"
      fi
    fi

    write_handle "$new_inv" "$lkey" "$req_id" "$fence" "$new_pid" "$new_pgid" "$new_group_owned" "$new_start" "$boot_id" "$backend" "$used_unit" "running" "$ready_argv_json"
    act="started"
    repl_json=""
    if [ -n "$replaced_inv" ]; then
      act="replaced"
      repl_json=",\"replaced_invocation_id\":\"$(json_escape "$replaced_inv")\""
    fi
    printf '{"ok":true,"action":"%s","alive":true,"invocation_id":"%s","launch_key":"%s","request_id":"%s","boot_id":"%s","fence":%s,"pid":%s,"pgid":%s,"start_time":"%s","supervision_backend":"%s","capabilities":%s%s}\n' \
      "$act" "$(json_escape "$new_inv")" "$(json_escape "$lkey")" "$(json_escape "$req_id")" \
      "$(json_escape "$boot_id")" "$fence" "$new_pid" "$new_pgid" "$(json_escape "$new_start")" \
      "$backend" "$caps_json" "$repl_json"
    exit 0
    ;;

  stop)
    fence="${SOMEWHERE_SVC_FENCE:?missing fence}"
    expected_inv="${SOMEWHERE_SVC_EXPECTED_INVOCATION:-}"
    port="${SOMEWHERE_SVC_PORT:-}"
    grace="$(clamp_grace "${SOMEWHERE_SVC_GRACE_SECONDS:-5}")"

    load_handle
    if [ "$h_exists" -eq 0 ] || [ "$h_valid" -eq 0 ]; then
      if [ "$backend" = "systemd" ]; then
        if ! stop_owned "systemd" "$unit_name" 0 0 "false" "" "" "$grace" "$port"; then
          printf '{"ok":false,"error":"stop_failed","detail":"service slot %s remained active, enabled, or listening on its port after stop"}\n' "$(json_escape "$slot")"
          exit 46
        fi
      fi
      if [ -n "$port" ]; then
        foreign="$(find_port_listener "$port" 0 0 "false")"
        if [ -n "$foreign" ]; then
          printf '{"ok":false,"error":"port_conflict","port":%s,"foreign_pid":%s,"detail":"port %s is held by foreign unowned process %s; refusing SIGKILL"}\n' \
            "$port" "$foreign" "$port" "$foreign"
          exit 42
        fi
      fi
      printf '{"ok":true,"stopped":false,"outcome":"absent","fence":%s,"supervision_backend":"%s","capabilities":%s,"boot_disabled":true}\n' \
        "$fence" "$backend" "$caps_json"
      exit 0
    fi

    if [ "$h_fence" -gt "$fence" ] 2>/dev/null; then
      printf '{"ok":true,"stopped":false,"outcome":"stale_fence","current_invocation_id":"%s","fence":%s,"recorded_fence":%s,"supervision_backend":"%s","capabilities":%s,"boot_disabled":false}\n' \
        "$(json_escape "$h_inv")" "$fence" "$h_fence" "$h_backend" "$caps_json"
      exit 0
    fi

    if [ -n "$expected_inv" ] && [ "$h_inv" != "$expected_inv" ]; then
      printf '{"ok":true,"stopped":false,"outcome":"stale_invocation","current_invocation_id":"%s","fence":%s,"supervision_backend":"%s","capabilities":%s,"boot_disabled":false}\n' \
        "$(json_escape "$h_inv")" "$fence" "$h_backend" "$caps_json"
      exit 0
    fi

    was_alive="$h_alive"
    if ! stop_owned "$h_backend" "$h_unit" "$h_pid" "$h_pgid" "$h_group_owned" "$h_start" "$h_boot" "$grace" "$port"; then
      printf '{"ok":false,"error":"stop_failed","detail":"service slot %s remained active, enabled, or listening on its port after stop"}\n' "$(json_escape "$slot")"
      exit 46
    fi
    new_fence="$fence"
    [ "$h_fence" -gt "$new_fence" ] 2>/dev/null && new_fence="$h_fence"
    write_handle "$h_inv" "$h_lkey" "$h_req" "$new_fence" "$h_pid" "$h_pgid" "$h_group_owned" "$h_start" "$h_boot" "$h_backend" "$h_unit" "stopped" "$h_ready_argv"

    if [ -n "$port" ]; then
      foreign="$(find_port_listener "$port" "$h_pid" "$h_pgid" "$h_group_owned")"
      if [ -n "$foreign" ]; then
        printf '{"ok":false,"error":"port_conflict","port":%s,"foreign_pid":%s,"detail":"port %s is held by foreign unowned process %s; refusing SIGKILL"}\n' \
          "$port" "$foreign" "$port" "$foreign"
        exit 42
      fi
    fi

    if [ "$was_alive" -eq 1 ]; then
      out="stopped"
      stp="true"
    else
      out="already_stopped"
      stp="false"
    fi
    printf '{"ok":true,"stopped":%s,"outcome":"%s","stopped_invocation_id":"%s","fence":%s,"supervision_backend":"%s","capabilities":%s,"boot_disabled":true}\n' \
      "$stp" "$out" "$(json_escape "$h_inv")" "$new_fence" "$h_backend" "$caps_json"
    exit 0
    ;;

  *)
    printf '{"ok":false,"error":"unknown_action","detail":"unknown actuator action %s"}\n' "$(json_escape "$action")"
    exit 43
    ;;
esac

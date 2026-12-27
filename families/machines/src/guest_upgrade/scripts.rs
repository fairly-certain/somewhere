//! Shell scripts and transaction-ID helpers for live `sw-guestd` hot-swap, rollback, and
//! watchdog disarming inside a guest.

use std::sync::atomic::{AtomicU64, Ordering};

use jiff::SignedDuration;
use sw_compute::{Executor, OperationContext};

use crate::stages::guest_io;

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generates a shell-safe transaction ID derived from the operation and a monotonic sequence.
pub(crate) fn make_tx_id(op: &OperationContext, suffix: &str) -> String {
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    let raw = format!("{}_{}_{}", op.attempt.operation, seq, suffix);
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect()
}

pub(crate) const SWAP_SCRIPT: &str = r#"set -eu
deadline_s="${1:-30}"
tx_id="${2:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/libexec/sw-guestd"
dest_dir="$(dirname "$dest")"
staged="${dest}.staged.${tx_id}"
prev="${dest}.prev.${tx_id}"
first="${dest}.first_install.${tx_id}"
marker="/tmp/.sw-guestd-upgrade.pending"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
umask 077
tmp="/tmp/sw-guestd.staged.$$"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
chmod 0755 "$tmp"
"$tmp" --version >/dev/null
if [ -n "$priv" ]; then $priv chown 0:0 "$tmp" 2>/dev/null || true; fi
$priv mkdir -p "$dest_dir"
$priv mv -f "$tmp" "$staged"
$priv rm -f "$prev" "$first"
if [ -e "$dest" ]; then
  $priv cp -p "$dest" "$prev"
else
  $priv touch "$first"
fi
printf '%s\n%s\n' "$deadline_s" "$tx_id" > "$marker"
watchdog='sleep "$1"; if [ -f "$2" ] && [ "$(sed -n "2p" "$2" 2>/dev/null || true)" = "$6" ]; then if [ -x "$3" ]; then cp -p "$3" "${4}.rb" && mv -f "${4}.rb" "$4"; elif [ -f "$5" ]; then rm -f "$4"; fi; if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then systemctl restart --no-block sw-guestd.service || true; fi; rm -f "$2" "$3" "$5"; fi'
if command -v systemd-run >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  $priv systemd-run --quiet --no-block --collect -- sh -c "$watchdog" _ "$deadline_s" "$marker" "$prev" "$dest" "$first" "$tx_id"
else
  (
    sleep "$deadline_s"
    if [ -f "$marker" ] && [ "$(sed -n '2p' "$marker" 2>/dev/null || true)" = "$tx_id" ]; then
      if [ -x "$prev" ]; then
        $priv cp -p "$prev" "${dest}.rb"
        $priv mv -f "${dest}.rb" "$dest"
      elif [ -f "$first" ]; then
        $priv rm -f "$dest"
      fi
      if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
        $priv systemctl restart --no-block sw-guestd.service || true
      fi
      $priv rm -f "$marker" "$prev" "$first"
    fi
  ) </dev/null >/dev/null 2>&1 &
fi
$priv mv -f "$staged" "$dest"
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  if command -v systemd-run >/dev/null 2>&1; then
    $priv systemd-run --quiet --no-block --collect -- systemctl restart sw-guestd.service
  else
    $priv systemctl restart --no-block sw-guestd.service
  fi
fi"#;

pub(crate) const ROLLBACK_SCRIPT: &str = r#"set -eu
tx_id="${1:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/libexec/sw-guestd"
dest_dir="$(dirname "$dest")"
staged="${dest}.staged.${tx_id}"
prev="${dest}.prev.${tx_id}"
first="${dest}.first_install.${tx_id}"
marker="/tmp/.sw-guestd-upgrade.pending"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
$priv rm -f "$staged"
if [ -x "$prev" ]; then
  tmp="${dest}.rb.$$"
  $priv cp -p "$prev" "$tmp"
  $priv chmod 0755 "$tmp"
  $priv mv -f "$tmp" "$dest"
  $priv rm -f "$prev" "$first"
elif [ -f "$first" ]; then
  $priv rm -f "$dest" "$first"
else
  if [ -f "$marker" ] && [ "$(sed -n '2p' "$marker" 2>/dev/null || true)" = "$tx_id" ]; then
    rm -f "$marker"
  fi
  if [ -x "$dest" ]; then "$dest" --version; fi
  exit 0
fi
if [ -f "$marker" ] && [ "$(sed -n '2p' "$marker" 2>/dev/null || true)" = "$tx_id" ]; then
  rm -f "$marker"
fi
if [ -x "$dest" ]; then "$dest" --version; fi
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet sw-guestd.service 2>/dev/null; then
  if command -v systemd-run >/dev/null 2>&1; then
    $priv systemd-run --quiet --no-block --collect -- systemctl restart sw-guestd.service
  else
    $priv systemctl restart --no-block sw-guestd.service
  fi
fi"#;

pub(crate) const DISARM_SCRIPT: &str = r#"set -eu
tx_id="${1:?missing tx_id}"
case "$tx_id" in *[!A-Za-z0-9_-]*) echo "invalid tx_id" >&2; exit 1;; esac
dest="/usr/local/libexec/sw-guestd"
dest_dir="$(dirname "$dest")"
marker="/tmp/.sw-guestd-upgrade.pending"
priv=""
if [ ! -w "$dest_dir" ] 2>/dev/null || { [ -e "$dest" ] && [ ! -w "$dest" ]; }; then
  if [ "$(id -u)" != "0" ] && command -v sudo >/dev/null 2>&1; then
    priv="sudo -n"
  fi
fi
if [ ! -f "$marker" ] || [ -L "$marker" ] || [ "$(sed -n '2p' "$marker" 2>/dev/null || true)" != "$tx_id" ]; then
  echo "watchdog marker missing or owned by another transaction" >&2
  exit 1
fi
rm -f "$marker"
test ! -e "$marker"
$priv rm -f "${dest}.prev.${tx_id}" "${dest}.first_install.${tx_id}" "${dest}.staged.${tx_id}""#;

pub(crate) async fn disarm_guestd_watchdog(
    executor: &dyn Executor,
    op: &OperationContext,
    machine: &str,
    tx_id: &str,
) -> Result<(), String> {
    guest_io::run_checked(
        executor,
        op,
        machine,
        vec![
            "sh".into(),
            "-c".into(),
            DISARM_SCRIPT.into(),
            "_".into(),
            tx_id.into(),
        ],
        Default::default(),
        None,
        false,
        SignedDuration::from_secs(10),
        "disarm sw-guestd watchdog",
    )
    .await
    .map(|_| ())
    .map_err(|e| format!("failed to disarm sw-guestd watchdog: {e}"))
}

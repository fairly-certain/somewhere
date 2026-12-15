//! POSIX shell script templates and standard base64 helpers for [`super::ExecutorTransferFallback`].

use crate::file_transfer::sha256_hex;

/// Prefixes relative paths with `./` so leading-dash filenames cannot be parsed as command flags.
pub(crate) fn shell_operand_path(clean: &str) -> String {
    if clean.starts_with('/') {
        clean.to_owned()
    } else {
        format!("./{clean}")
    }
}

/// Destination-bound stage tag (`<stage_id>-<sha256(clean)[0..12]>`) so two destinations in the
/// same directory never collide even if they reuse a `stage_id`.
pub(crate) fn bound_stage_tag(stage_id: &str, clean_path: &str) -> String {
    let digest = sha256_hex(clean_path.as_bytes());
    format!("{stage_id}-{}", &digest[..12])
}

/// Shared POSIX shell helpers. All internal variables use `_sw_` prefixes so caller variables
/// (`p`, `st`, `off`, etc.) are never clobbered.
const POSIX_HELPERS: &str = concat!(
    "check_no_links(){ ",
    "_sw_p=$1; ",
    "case \"$_sw_p\" in ",
    "/*) _sw_acc=''; _sw_rest=${_sw_p#/};; ",
    "*) _sw_acc='.'; _sw_rest=${_sw_p#./};; ",
    "esac; ",
    "while [ -n \"$_sw_rest\" ]; do ",
    "case \"$_sw_rest\" in */*) _sw_seg=${_sw_rest%%/*}; _sw_rest=${_sw_rest#*/};; *) _sw_seg=$_sw_rest; _sw_rest='';; esac; ",
    "[ -z \"$_sw_seg\" ] || [ \"$_sw_seg\" = '.' ] && continue; ",
    "if [ -z \"$_sw_acc\" ]; then _sw_acc=\"/$_sw_seg\"; else _sw_acc=\"$_sw_acc/$_sw_seg\"; fi; ",
    "[ -L \"$_sw_acc\" ] && return 1; ",
    "done; return 0; }; ",
    "check_parent_links(){ case \"$1\" in */*) check_no_links \"${1%/*}\";; *) return 0;; esac; }; ",
    "hash_file(){ ",
    "if command -v sha256sum >/dev/null 2>&1; then sha256sum -- \"$1\" | awk '{print $1}'; ",
    "elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -- \"$1\" | awk '{print $1}'; ",
    "elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 \"$1\" | awk '{print $NF}'; ",
    "else return 80; fi; }; ",
    "file_mode(){ ",
    "stat -c '%a' -- \"$1\" 2>/dev/null || stat -f '%Lp' -- \"$1\" 2>/dev/null || printf '600'; }; ",
    "stage_path(){ ",
    "_sw_sp=$1; _sw_tag=$2; ",
    "case \"$_sw_sp\" in ",
    "/*) _sw_d=${_sw_sp%/*}; [ -z \"$_sw_d\" ] && _sw_d='/'; printf '%s/.sw-stage-%s.tmp' \"$_sw_d\" \"$_sw_tag\";; ",
    "*/*) printf '%s/.sw-stage-%s.tmp' \"${_sw_sp%/*}\" \"$_sw_tag\";; ",
    "*) printf './.sw-stage-%s.tmp' \"$_sw_tag\";; ",
    "esac; }; "
);

pub(crate) fn stat_script() -> String {
    format!(
        "set -e; {POSIX_HELPERS} \
         p=$1; \
         check_no_links \"$p\" || exit 77; \
         if [ ! -e \"$p\" ]; then printf 'absent\\n'; exit 0; fi; \
         if [ -d \"$p\" ]; then printf 'dir\\t0\\t\\t%s\\n' \"$(file_mode \"$p\")\"; exit 0; fi; \
         if [ ! -f \"$p\" ]; then printf 'other\\t0\\t\\t0\\n'; exit 0; fi; \
         sz=$(wc -c < \"$p\" | tr -d '[:space:]'); \
         h=$(hash_file \"$p\"); \
         m=$(file_mode \"$p\"); \
         printf 'reg\\t%s\\t%s\\t%s\\n' \"$sz\" \"$h\" \"$m\";"
    )
}

pub(crate) fn download_range_script() -> String {
    format!(
        "set -e; umask 077; {POSIX_HELPERS} \
         p=$1; off=$2; len=$3; \
         check_no_links \"$p\" || exit 77; \
         if [ ! -e \"$p\" ]; then exit 74; fi; \
         if [ ! -f \"$p\" ]; then exit 77; fi; \
         sz=$(wc -c < \"$p\" | tr -d '[:space:]'); \
         _tmp=$(mktemp) || exit 78; \
         trap 'rm -f -- \"$_tmp\"' EXIT; \
         if [ \"$off\" -lt \"$sz\" ] && [ \"$len\" -gt 0 ]; then \
           if dd if=\"$p\" of=\"$_tmp\" bs=65536 skip=\"$off\" count=\"$len\" iflag=skip_bytes,count_bytes 2>/dev/null; then \
             :; \
           else \
             dd if=\"$p\" of=\"$_tmp\" bs=1 skip=\"$off\" count=\"$len\" 2>/dev/null || exit 78; \
           fi; \
         fi; \
         printf '%s\\n' \"$sz\"; \
         if [ -s \"$_tmp\" ]; then base64 < \"$_tmp\" | tr -d '\\r\\n'; fi;"
    )
}

pub(crate) fn stage_write_script() -> String {
    format!(
        "set -e; umask 077; {POSIX_HELPERS} \
         p=$1; tag=$2; off=$3; want_len=$4; want_sha=$5; \
         check_parent_links \"$p\" || exit 77; \
         case \"$p\" in */*) _dir=${{p%/*}}; [ -n \"$_dir\" ] && mkdir -p -- \"$_dir\";; esac; \
         check_parent_links \"$p\" || exit 77; \
         if printf 'YQ==' | base64 -d >/dev/null 2>&1; then _b64='base64 -d'; \
         elif printf 'YQ==' | base64 -D >/dev/null 2>&1; then _b64='base64 -D'; \
         else exit 80; fi; \
         _chunk=$(mktemp) || exit 78; \
         trap 'rm -f -- \"$_chunk\"' EXIT; \
         $_b64 > \"$_chunk\" || exit 76; \
         got_len=$(wc -c < \"$_chunk\" | tr -d '[:space:]'); \
         [ \"$got_len\" -eq \"$want_len\" ] || exit 76; \
         got_sha=$(hash_file \"$_chunk\" | tr 'A-F' 'a-f'); \
         [ \"$got_sha\" = \"$want_sha\" ] || exit 76; \
         st=$(stage_path \"$p\" \"$tag\"); \
         [ -L \"$st\" ] && exit 77; \
         if [ \"$off\" -eq 0 ]; then \
           ( set -C; : > \"$st\" ) 2>/dev/null || exit 79; \
           chmod 600 -- \"$st\"; \
         else \
           [ -f \"$st\" ] || exit 75; \
           cur=$(wc -c < \"$st\" | tr -d '[:space:]'); \
           [ \"$cur\" -eq \"$off\" ] || exit 75; \
         fi; \
         cat -- \"$_chunk\" >> \"$st\" || exit 78; \
         chmod 600 -- \"$st\"; \
         printf '%s\\t%s\\n' \"$got_len\" \"$got_sha\";"
    )
}

pub(crate) fn commit_staged_script() -> String {
    format!(
        "set -e; umask 077; {POSIX_HELPERS} \
         p=$1; tag=$2; want_sz=$3; want_sha=$4; mode=$5; \
         check_parent_links \"$p\" || exit 77; \
         st=$(stage_path \"$p\" \"$tag\"); \
         if [ ! -f \"$st\" ] || [ -L \"$st\" ]; then exit 74; fi; \
         if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -f -- \"$st\"; exit 77; fi; \
         got_sz=$(wc -c < \"$st\" | tr -d '[:space:]'); \
         if [ \"$got_sz\" -ne \"$want_sz\" ]; then rm -f -- \"$st\"; exit 76; fi; \
         got_sha=$(hash_file \"$st\" | tr 'A-F' 'a-f'); \
         if [ \"$got_sha\" != \"$want_sha\" ]; then rm -f -- \"$st\"; exit 76; fi; \
         chmod \"$mode\" -- \"$st\"; \
         sync 2>/dev/null || true; \
         check_parent_links \"$p\" || {{ rm -f -- \"$st\"; exit 77; }}; \
         if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -f -- \"$st\"; exit 77; fi; \
         mv -f -- \"$st\" \"$p\"; \
         sync 2>/dev/null || true; \
         printf '%s\\t%s\\n' \"$got_sz\" \"$got_sha\";"
    )
}

pub(crate) fn abort_staged_script() -> String {
    format!(
        "set -e; {POSIX_HELPERS} \
         p=$1; tag=$2; \
         check_parent_links \"$p\" || exit 0; \
         st=$(stage_path \"$p\" \"$tag\"); \
         [ ! -L \"$st\" ] && rm -f -- \"$st\" || true;"
    )
}

pub(crate) fn decode_base64_std(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Some(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for (idx, quad) in clean.chunks(4).enumerate() {
        let last = idx + 1 == clean.len() / 4;
        let pad = quad.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for (i, b) in quad.iter().enumerate() {
            let v = if i >= 4 - pad {
                0
            } else {
                ALPHABET.iter().position(|a| a == b)? as u32
            };
            n = (n << 6) | v;
        }
        let decoded = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&decoded[..3 - pad]);
    }
    Some(out)
}

pub(crate) fn encode_base64_std(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

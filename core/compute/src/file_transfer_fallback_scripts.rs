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

/// Destination- and generation-bound stage tag (`<stage_id>-<sha256(gen\0clean)[0..16]>`) so
/// two destinations or two machine generations never collide even if they reuse a `stage_id`.
pub(crate) fn bound_stage_tag(stage_id: &str, clean_path: &str, generation_token: &str) -> String {
    let mut material = Vec::with_capacity(generation_token.len() + 1 + clean_path.len());
    material.extend_from_slice(generation_token.as_bytes());
    material.push(0);
    material.extend_from_slice(clean_path.as_bytes());
    let digest = sha256_hex(&material);
    format!("{stage_id}-{}", &digest[..16])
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
    let py_dl = r#"
import base64, errno, os, stat, sys
p, off, length = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
if not p or "\0" in p or off < 0 or length < 0:
    sys.exit(77)
is_abs = p.startswith("/")
parts = [s for s in p.split("/") if s and s != "."]
if not parts or any(s == ".." for s in parts):
    sys.exit(77)
leaf = parts[-1]
parents = parts[:-1]
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
cur_fd = os.open("/" if is_abs else ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    for seg in parents:
        try:
            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            sys.exit(74)
        except OSError:
            sys.exit(77)
        os.close(cur_fd)
        cur_fd = nxt
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(leaf, file_flags, dir_fd=cur_fd)
    except FileNotFoundError:
        sys.exit(74)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            sys.exit(77)
        sys.exit(78)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            sys.exit(77)
        sz = info.st_size
        sys.stdout.buffer.write(f"{sz}\n".encode("ascii"))
        if off < sz and length > 0:
            os.lseek(fd, off, os.SEEK_SET)
            rem = min(length, sz - off)
            chunks = []
            while rem > 0:
                buf = os.read(fd, min(rem, 65536))
                if not buf:
                    break
                chunks.append(buf)
                rem -= len(buf)
            if chunks:
                sys.stdout.buffer.write(base64.b64encode(b"".join(chunks)))
        sys.stdout.buffer.flush()
    finally:
        os.close(fd)
finally:
    os.close(cur_fd)
"#;
    format!(
        "set -e; umask 077; \
         if command -v python3 >/dev/null 2>&1; then \
           exec python3 -c '{py_dl}' \"$1\" \"$2\" \"$3\"; \
         fi; \
         {POSIX_HELPERS} \
         p=$1; off=$2; len=$3; \
         check_no_links \"$p\" || exit 77; \
         if [ ! -e \"$p\" ]; then exit 74; fi; \
         if [ ! -f \"$p\" ]; then exit 77; fi; \
         sz=$(wc -c < \"$p\" | tr -d '[:space:]'); \
         _tmp=$(mktemp) || exit 78; \
         trap 'rm -f -- \"$_tmp\"' EXIT; \
         if [ \"$off\" -lt \"$sz\" ] && [ \"$len\" -gt 0 ]; then \
           _want=$((sz - off)); [ \"$_want\" -gt \"$len\" ] && _want=\"$len\"; \
           if dd if=\"$p\" of=\"$_tmp\" bs=65536 skip=\"$off\" count=\"$len\" iflag=skip_bytes,count_bytes 2>/dev/null; then \
             :; \
           elif [ $((off % 65536)) -eq 0 ] && [ $((len % 65536)) -eq 0 ] && \
                dd if=\"$p\" of=\"$_tmp\" bs=65536 skip=$((off / 65536)) count=$((len / 65536)) 2>/dev/null; then \
             :; \
           elif tail -c +$((off + 1)) \"$p\" 2>/dev/null | head -c \"$len\" > \"$_tmp\" 2>/dev/null && \
                [ \"$(wc -c < \"$_tmp\" | tr -d '[:space:]')\" -eq \"$_want\" ]; then \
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
    let py_stage = r#"
import base64, hashlib, os, stat, sys
p, tag, off, want_len, want_sha = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5].lower()
if not p or "\0" in p:
    sys.exit(77)
is_abs = p.startswith("/")
parts = [s for s in p.split("/") if s and s != "."]
if not parts or any(s == ".." for s in parts):
    sys.exit(77)
parents = parts[:-1]
stage_name = f".sw-stage-{tag}.tmp"
raw_b64 = sys.stdin.buffer.read()
try:
    chunk = base64.b64decode(raw_b64, validate=True)
except Exception:
    sys.exit(76)
if len(chunk) != want_len:
    sys.exit(76)
got_sha = hashlib.sha256(chunk).hexdigest()
if got_sha != want_sha:
    sys.exit(76)
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
cur_fd = os.open("/" if is_abs else ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    for seg in parents:
        try:
            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError:
                sys.exit(77)
        except OSError:
            sys.exit(77)
        os.close(cur_fd)
        cur_fd = nxt
    if off == 0:
        try:
            st_fd = os.open(stage_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=cur_fd)
        except FileExistsError:
            sys.exit(79)
        except OSError:
            sys.exit(77)
    else:
        try:
            st_fd = os.open(stage_name, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=cur_fd)
        except FileNotFoundError:
            sys.exit(75)
        except OSError:
            sys.exit(77)
    try:
        info = os.fstat(st_fd)
        if not stat.S_ISREG(info.st_mode):
            sys.exit(77)
        if info.st_size != off:
            sys.exit(75)
        os.lseek(st_fd, off, os.SEEK_SET)
        view = memoryview(chunk)
        written = 0
        while written < len(view):
            n = os.write(st_fd, view[written:])
            if n <= 0:
                sys.exit(78)
            written += n
        os.fchmod(st_fd, 0o600)
    finally:
        os.close(st_fd)
    sys.stdout.write(f"{len(chunk)}\t{got_sha}\n")
finally:
    os.close(cur_fd)
"#;
    format!(
        "set -e; umask 077; \
         if command -v python3 >/dev/null 2>&1; then \
           exec python3 -c '{py_stage}' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\"; \
         fi; \
         {POSIX_HELPERS} \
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
    // When python3 is available, perform kernel descriptor-relative O_NOFOLLOW ancestor traversal,
    // verify the opened staging descriptor, fsync the file, rename via src_dir_fd/dst_dir_fd, and
    // fsync the containing directory. Otherwise run POSIX sh and propagate sync failures (exit 81).
    let py_commit = r#"
import hashlib, os, stat, sys
p, tag, want_sz, want_sha, mode = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4].lower(), int(sys.argv[5], 8)
if not p or "\0" in p:
    sys.exit(77)
is_abs = p.startswith("/")
parts = [s for s in p.split("/") if s and s != "."]
if not parts or any(s == ".." for s in parts):
    sys.exit(77)
leaf = parts[-1]
parents = parts[:-1]
stage_name = f".sw-stage-{tag}.tmp"
dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
cur_fd = os.open("/" if is_abs else ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
try:
    for seg in parents:
        try:
            nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
        except OSError:
            sys.exit(77)
        os.close(cur_fd)
        cur_fd = nxt
    try:
        st_fd = os.open(stage_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=cur_fd)
    except FileNotFoundError:
        sys.exit(74)
    except OSError:
        sys.exit(77)
    try:
        st_info = os.fstat(st_fd)
        if not stat.S_ISREG(st_info.st_mode):
            sys.exit(77)
        h = hashlib.sha256()
        got_sz = 0
        while True:
            buf = os.read(st_fd, 65536)
            if not buf:
                break
            got_sz += len(buf)
            h.update(buf)
        got_sha = h.hexdigest()
        if got_sz != want_sz or got_sha != want_sha:
            try:
                os.unlink(stage_name, dir_fd=cur_fd)
            except OSError:
                pass
            sys.exit(76)
        try:
            dst_info = os.lstat(leaf, dir_fd=cur_fd)
            if not stat.S_ISREG(dst_info.st_mode):
                try:
                    os.unlink(stage_name, dir_fd=cur_fd)
                except OSError:
                    pass
                sys.exit(77)
        except FileNotFoundError:
            pass
        os.fchmod(st_fd, mode)
        try:
            os.fsync(st_fd)
        except OSError:
            sys.exit(81)
    finally:
        os.close(st_fd)
    os.replace(stage_name, leaf, src_dir_fd=cur_fd, dst_dir_fd=cur_fd)
    try:
        os.fsync(cur_fd)
    except OSError:
        sys.exit(81)
    sys.stdout.write(f"{got_sz}\t{got_sha}\n")
finally:
    os.close(cur_fd)
"#;
    format!(
        "set -e; umask 077; \
         if command -v python3 >/dev/null 2>&1; then \
           exec python3 -c '{py_commit}' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\"; \
         fi; \
         {POSIX_HELPERS} \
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
         if command -v sync >/dev/null 2>&1; then sync || exit 81; else exit 80; fi; \
         check_parent_links \"$p\" || {{ rm -f -- \"$st\"; exit 77; }}; \
         if [ -L \"$p\" ] || ( [ -e \"$p\" ] && [ ! -f \"$p\" ] ); then rm -f -- \"$st\"; exit 77; fi; \
         mv -f -- \"$st\" \"$p\"; \
         sync || exit 81; \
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

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    use super::*;

    fn run_dl_script(
        dir: &Path,
        path_env: Option<&Path>,
        operand: &str,
        offset: u64,
        length: u64,
    ) -> (i32, Vec<u8>) {
        let script = download_range_script();
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            &script,
            "sw-transfer",
            operand,
            &offset.to_string(),
            &length.to_string(),
        ])
        .current_dir(dir);
        if let Some(p) = path_env {
            cmd.env("PATH", p);
        }
        let out = cmd.output().expect("run sh");
        (out.status.code().unwrap_or(-1), out.stdout)
    }

    fn make_bin_dir_without_python(dir: &Path) {
        let tools = [
            "sh", "dd", "tail", "head", "wc", "tr", "mktemp", "rm", "base64", "stat", "awk",
        ];
        for tool in tools {
            for candidate_dir in ["/bin", "/usr/bin"] {
                let src = Path::new(candidate_dir).join(tool);
                if src.exists() {
                    let dst = dir.join(tool);
                    if !dst.exists() {
                        std::os::unix::fs::symlink(&src, &dst).expect("symlink tool");
                    }
                    break;
                }
            }
        }
    }

    fn decode_dl_output(stdout: &[u8]) -> (u64, Vec<u8>) {
        let text = String::from_utf8(stdout.to_vec()).expect("utf8 stdout");
        let mut lines = text.splitn(2, '\n');
        let sz = lines
            .next()
            .expect("size line")
            .trim()
            .parse::<u64>()
            .expect("parse size");
        let b64 = lines.next().unwrap_or("");
        let data = decode_base64_std(b64).expect("decode b64");
        (sz, data)
    }

    #[test]
    fn download_range_script_python3_and_posix_fallbacks_match_exact_ranges() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_len = 256 * 1024 + 37;
        let payload: Vec<u8> = (0..data_len).map(|i| ((i * 17 + 3) & 0xff) as u8).collect();
        let file = tmp.path().join("blob.bin");
        std::fs::write(&file, &payload).expect("write blob");
        std::fs::write(tmp.path().join("empty.bin"), []).expect("write empty");
        std::fs::create_dir_all(tmp.path().join("adir")).expect("mkdir");
        std::os::unix::fs::symlink(&file, tmp.path().join("alink")).expect("symlink");

        let no_py_bin = tmp.path().join("no-py-bin");
        std::fs::create_dir_all(&no_py_bin).expect("no-py-bin");
        make_bin_dir_without_python(&no_py_bin);

        let script = download_range_script();
        assert!(script.contains("python3 -c"));
        assert!(script.contains("tail -c +$((off + 1))"));

        let cases: &[(u64, u64)] = &[
            (0, 65536),
            (65536, 131072),
            (0, 0),
            (13, 100),
            (65535, 4096),
            (data_len as u64 - 10, 50),
            (data_len as u64, 16),
            (data_len as u64 + 100, 16),
        ];

        for path_env in [None, Some(no_py_bin.as_path())] {
            for &(off, len) in cases {
                let (code, stdout) = run_dl_script(tmp.path(), path_env, "./blob.bin", off, len);
                assert_eq!(code, 0, "path_env={path_env:?} off={off} len={len}");
                let start = (off as usize).min(payload.len());
                let end = start.saturating_add(len as usize).min(payload.len());
                let expected_slice = &payload[start..end];
                let expected_b64 = encode_base64_std(expected_slice);
                let text = String::from_utf8(stdout.clone()).expect("utf8 stdout");
                let (first_line, rest) = text.split_once('\n').expect("size header line");
                assert_eq!(
                    first_line,
                    payload.len().to_string(),
                    "size line must precede payload (path_env={path_env:?} off={off} len={len})"
                );
                assert_eq!(
                    rest.trim_end_matches(['\r', '\n']),
                    expected_b64,
                    "base64 line must match slice exactly (path_env={path_env:?} off={off} len={len})"
                );
                let (sz, got) = decode_dl_output(&stdout);
                assert_eq!(sz, payload.len() as u64);
                assert_eq!(got, expected_slice, "off={off} len={len}");
            }

            let (code, stdout) = run_dl_script(tmp.path(), path_env, "./empty.bin", 0, 100);
            assert_eq!(code, 0);
            assert_eq!(decode_dl_output(&stdout), (0, Vec::new()));

            assert_eq!(
                run_dl_script(tmp.path(), path_env, "./missing.bin", 0, 10).0,
                74
            );
            assert_eq!(run_dl_script(tmp.path(), path_env, "./alink", 0, 10).0, 77);
            assert_eq!(run_dl_script(tmp.path(), path_env, "./adir", 0, 10).0, 77);
        }
    }
}

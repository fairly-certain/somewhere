//! Helper utilities for `swd-harness`: binary resolution, ELF strip checking,
//! short socket directories, Docker bundle installation, store copying, and Unix HTTP.

use std::io::{BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sw_client_core::http;
use sw_tools_core::atomic::{ensure_dir, write_atomic};
use sw_tools_core::process::{CommandSpec, run_captured_outcome};
use tempfile::{Builder, TempDir};

/// Environment variable naming the `swd-harness` binary.
pub const ENV_SWD_HARNESS: &str = "SOMEWHERE_SWD_HARNESS";
/// Environment variable naming the non-harness `swd` binary.
pub const ENV_SWD_BINARY: &str = "SOMEWHERE_SWD_BINARY";
/// Environment variable naming the build profile (`dev`, `gates`, or `dist`).
pub const ENV_HARNESS_PROFILE: &str = "SOMEWHERE_HARNESS_PROFILE";
/// Environment variable naming the Docker provider bundle executable.
pub const ENV_DOCKER_BUNDLE: &str = "SOMEWHERE_DOCKER_BUNDLE";
/// Environment variable forcing missing gate binaries to panic instead of skip.
pub const ENV_GATES_REQUIRED: &str = "SOMEWHERE_GATES_REQUIRED";
/// Environment variable naming the directory where stopped daemon stores are copied.
pub const ENV_GATES_STORES: &str = "SOMEWHERE_GATES_STORES";

/// Returns the path named by `env`, returning `None` when unset unless
/// `SOMEWHERE_GATES_REQUIRED=1`, in which case it panics.
pub fn require_binary(env: &str) -> Option<PathBuf> {
    if let Some(val) = std::env::var_os(env)
        && !val.is_empty()
    {
        return Some(PathBuf::from(val));
    }
    if std::env::var(ENV_GATES_REQUIRED).as_deref() == Ok("1") {
        panic!("{env} is unset and {ENV_GATES_REQUIRED}=1: make swd-rust sets it");
    }
    None
}

/// Returns the non-harness `swd` binary and its cargo profile (`dev`, `gates`, `dist`, or
/// `unknown`), returning `None` when `SOMEWHERE_SWD_BINARY` is unset and optional.
pub fn optimised_forged() -> Option<(PathBuf, String)> {
    let path = require_binary(ENV_SWD_BINARY)?;
    let profile = match std::env::var(ENV_HARNESS_PROFILE).as_deref() {
        Ok("dev") => "dev".to_owned(),
        Ok("gates") => "gates".to_owned(),
        Ok("dist") => "dist".to_owned(),
        other => {
            if std::env::var(ENV_GATES_REQUIRED).as_deref() == Ok("1") {
                panic!(
                    "{ENV_HARNESS_PROFILE} is {:?}, not dev, gates or dist: forge-land harness sets it beside {ENV_SWD_BINARY}",
                    other.unwrap_or("")
                );
            }
            "unknown".to_owned()
        }
    };
    Some((path, profile))
}

/// Checks whether the file at `path` is a little-endian ELF64 binary carrying a `.symtab`
/// section. Returns `Ok(None)` for non-ELF files (such as Mach-O), `Ok(Some(true))` when
/// stripped, and `Ok(Some(false))` when `.symtab` is present.
pub fn is_elf_stripped(path: &Path) -> Result<Option<bool>, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hdr = [0u8; 64];
    let n = file
        .read(&mut hdr)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if n < 64 || &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
        return Ok(None);
    }
    let e_shoff = read_u64_le(&hdr, 40);
    let e_shentsize = usize::from(read_u16_le(&hdr, 58));
    let mut e_shnum = usize::from(read_u16_le(&hdr, 60));
    let mut e_shstrndx = usize::from(read_u16_le(&hdr, 62));
    if e_shoff == 0 || e_shentsize < 64 {
        return Ok(Some(true));
    }
    let read_shdr = |f: &mut std::fs::File, idx: usize| -> Result<Vec<u8>, String> {
        let off = e_shoff
            .checked_add((idx as u64).saturating_mul(e_shentsize as u64))
            .ok_or_else(|| "ELF section offset overflow".to_owned())?;
        f.seek(SeekFrom::Start(off))
            .map_err(|e| format!("seek ELF section {idx}: {e}"))?;
        let mut buf = vec![0u8; e_shentsize];
        f.read_exact(&mut buf)
            .map_err(|e| format!("read ELF section {idx}: {e}"))?;
        Ok(buf)
    };
    if e_shnum == 0 {
        let sh0 = read_shdr(&mut file, 0)?;
        e_shnum = usize::try_from(read_u64_le(&sh0, 32)).unwrap_or(0);
    }
    if e_shstrndx == 0xffff {
        let sh0 = read_shdr(&mut file, 0)?;
        e_shstrndx = read_u32_le(&sh0, 44) as usize;
    }
    if e_shnum == 0 || e_shstrndx >= e_shnum {
        return Ok(Some(true));
    }
    let shstr = read_shdr(&mut file, e_shstrndx)?;
    let str_off = read_u64_le(&shstr, 24);
    let str_size = usize::try_from(read_u64_le(&shstr, 32)).unwrap_or(0);
    file.seek(SeekFrom::Start(str_off))
        .map_err(|e| format!("seek ELF shstrtab: {e}"))?;
    let mut shstrtab = vec![0u8; str_size];
    file.read_exact(&mut shstrtab)
        .map_err(|e| format!("read ELF shstrtab: {e}"))?;
    for idx in 0..e_shnum {
        let sh = read_shdr(&mut file, idx)?;
        let name_off = read_u32_le(&sh, 0) as usize;
        if let Some(tail) = shstrtab.get(name_off..) {
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if &tail[..end] == b".symtab" {
                return Ok(Some(false));
            }
        }
    }
    Ok(Some(true))
}

/// Panics when the ELF64 executable at `path` keeps a `.symtab` symbol table.
/// Non-ELF binaries (such as macOS Mach-O) are skipped without failing.
pub fn assert_elf_stripped(path: &Path) {
    match is_elf_stripped(path) {
        Ok(Some(false)) => {
            panic!(
                "{} keeps its symbol table: the dist and gates profiles strip it",
                path.display()
            );
        }
        Ok(Some(true)) | Ok(None) => {}
        Err(e) => panic!("check strip of {}: {e}", path.display()),
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Returns `std::env::temp_dir()` when at most 40 bytes long, otherwise `/tmp`.
/// Unix socket paths are capped at 103 bytes on macOS.
pub fn short_root() -> PathBuf {
    let root = std::env::temp_dir();
    if root.as_os_str().len() <= 40 {
        root
    } else {
        PathBuf::from("/tmp")
    }
}

/// Creates a temporary directory under [`short_root`] removed when dropped.
pub fn short_dir(prefix: &str) -> Result<TempDir, String> {
    Builder::new()
        .prefix(prefix)
        .tempdir_in(short_root())
        .map_err(|e| format!("create short dir ({prefix}): {e}"))
}

/// Installs the Docker provider bundle under `home/.config/somewhere/bundles/docker` by
/// symlinking `SOMEWHERE_DOCKER_BUNDLE`, invoking its `manifest` command, and writing
/// `install.json` with its SHA-256 digest.
pub fn install_docker_bundle(home: &Path) -> Result<(), String> {
    let Some(source) = require_binary(ENV_DOCKER_BUNDLE) else {
        return Err(format!("{ENV_DOCKER_BUNDLE} is unset"));
    };
    let dir = home
        .join(".config")
        .join("somewhere")
        .join("bundles")
        .join("docker");
    ensure_dir(&dir, 0o700).map_err(|e| e.to_string())?;
    let digest = sha256_file_hex(&source)?;
    let executable = dir.join("sw-kind-docker");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&source, &executable)
        .map_err(|e| format!("symlink {}: {e}", executable.display()))?;
    #[cfg(not(unix))]
    return Err("install_docker_bundle requires unix symlinks".to_owned());
    let spec = CommandSpec::new(executable.display().to_string())
        .arg("manifest")
        .arg(&dir)
        .timeout(Duration::from_secs(60));
    let outcome = run_captured_outcome(&spec, None)
        .map_err(|e| format!("{} manifest: {e}", executable.display()))?;
    if !outcome.output.success {
        return Err(format!(
            "{} manifest failed ({}): {}",
            executable.display(),
            outcome.output.code,
            outcome.output.stderr_trimmed()
        ));
    }
    let install = format!(
        "{{\"executable\": \"sw-kind-docker\", \"executable_sha256\": \"{digest}\", \"trust\": \"trusted\"}}\n"
    );
    write_atomic(&dir.join("install.json"), install.as_bytes(), 0o600, 0o700)
        .map_err(|e| e.to_string())
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sum = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in sum {
        out.push_str(&format!("{byte:02x}"));
    }
    Ok(out)
}

pub(super) fn copy_store(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        ensure_dir(parent, 0o700).map_err(|e| e.to_string())?;
    }
    for suffix in ["", "-wal", "-shm"] {
        let src = PathBuf::from(format!("{}{suffix}", from.display()));
        let dst = PathBuf::from(format!("{}{suffix}", to.display()));
        match std::fs::read(&src) {
            Ok(data) => write_atomic(&dst, &data, 0o600, 0o700).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !suffix.is_empty() => continue,
            Err(e) => return Err(format!("read {}: {e}", src.display())),
        }
    }
    Ok(())
}

pub(super) fn exchange_unix(
    socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    headers: &[(&str, &str)],
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(socket)
            .map_err(|e| format!("connect {}: {e}", socket.display()))?;
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|()| stream.set_write_timeout(Some(timeout)))
            .map_err(|e| format!("set socket timeout: {e}"))?;
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: forged\r\nConnection: close\r\n");
        let mut has_content_length = false;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(bytes) = body
            && !has_content_length
        {
            head.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        head.push_str("\r\n");
        stream
            .write_all(head.as_bytes())
            .map_err(|e| format!("{method} {path} write head: {e}"))?;
        if let Some(bytes) = body {
            stream
                .write_all(bytes)
                .map_err(|e| format!("{method} {path} write body: {e}"))?;
        }
        stream
            .flush()
            .map_err(|e| format!("{method} {path} flush: {e}"))?;
        let mut reader = BufReader::new(stream);
        let (status, resp_headers) =
            http::read_response_head(&mut reader).map_err(|e| format!("{method} {path}: {e}"))?;
        let mut out = Vec::new();
        http::body_reader(reader, &resp_headers)
            .read_to_end(&mut out)
            .map_err(|e| format!("{method} {path} read body: {e}"))?;
        Ok((status, out))
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, method, path, body, headers, timeout);
        Err("Unix sockets are not supported on this platform".to_owned())
    }
}

//! The two security tests of K2 phase 1, each run in both builds: the default one, and the
//! `planted` feature's, whose bugs each test must catch (provider-kinds-k2.md, "F142: the
//! executable is pinned" and "F141: not the owner at the socket").
//!
//! A real daemon composes the extensions over a temporary home, and a real module starts
//! through `kernel.module.start.v1`. The installed executable is a script that runs this test
//! binary again as the bundle's process (`--bundle`): it speaks host protocol 1, and at its
//! probe it tries to reach the daemon's socket as the owner, connecting to its path and
//! sending `GET /v1/daemon` with `X-Sw-API: 1`, and to write the configuration
//! directory. It records what happened in a report outside the daemon's directories. A
//! listener on the socket's path stands in for the guard: it records each request and the
//! peer's user.
//!
//! - A replaced executable: the default build refuses the start `SW_EXTENSION_DIGEST`
//!   with no process spawned; the planted build, which skips the comparison, runs it.
//! - A bundle reaching the socket: in the default build the connect fails (`ENOENT` under bwrap, `EPERM` under
//!   sandbox-exec), the
//!   configuration directory is read-only and the listener hears nothing; in the planted
//!   build, which skips the box, the request reaches the listener from the owner's user.
//!
//! The harness is this file's own (`harness = false`), so the bundle's mode writes nothing
//! but protocol frames on its standard output.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::Digest as _;
use sw_compute::{Clock, SystemClock};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_extensions::confine::Confine;
use sw_extensions::{Settings, installed};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, FoldSpec, Intent, IntentKey, KernelConfig, OperationId, Principal, RngIds,
    Submitted,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BUNDLE: &str = "forge-test-connector";

/// One test of this harness: a future the runtime runs to its end.
type Test = fn() -> std::pin::Pin<Box<dyn Future<Output = ()>>>;

fn main() {
    // An untrusted bundle's executable is a copy of this binary with its parameters after
    // it, since its box shows it nothing outside its private directory.
    if let Some(params) = trailer() {
        std::process::exit(serve(params));
    }
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--bundle") {
        let code = match args.get(2) {
            Some(params) => bundle(Path::new(params)),
            None => 2,
        };
        std::process::exit(code);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    let build = if cfg!(feature = "planted") {
        "planted"
    } else {
        "default"
    };
    let tests: [(&str, Test); 8] = [
        ("a_replaced_executable_does_not_start", || {
            Box::pin(a_replaced_executable_does_not_start())
        }),
        ("a_bundle_is_not_the_owner_at_the_socket", || {
            Box::pin(a_bundle_is_not_the_owner_at_the_socket())
        }),
        (
            "an_untrusted_bundle_reaches_nothing_but_its_directory",
            || Box::pin(an_untrusted_bundle_reaches_nothing_but_its_directory()),
        ),
        ("an_untrusted_bundle_past_its_memory_is_killed", || {
            Box::pin(an_untrusted_bundle_past_its_memory_is_killed())
        }),
        (
            "an_untrusted_bundle_starts_no_more_tasks_than_its_limit",
            || Box::pin(an_untrusted_bundle_starts_no_more_tasks_than_its_limit()),
        ),
        (
            "an_untrusted_bundle_takes_no_more_than_its_cpu_share",
            || Box::pin(an_untrusted_bundle_takes_no_more_than_its_cpu_share()),
        ),
        ("a_flood_of_requests_ends_the_process", || {
            Box::pin(a_flood_of_requests_ends_the_process())
        }),
        ("a_signature_that_does_not_hold_refuses_the_start", || {
            Box::pin(a_signature_that_does_not_hold_refuses_the_start())
        }),
    ];
    let filters: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    for (name, test) in tests {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        runtime.block_on(test());
        eprintln!("test {name} ({build} build) ... ok");
    }
}

// --- the bundle's process --------------------------------------------------------------

/// What the bundle's process is told: the manifest digest and capabilities it says hello
/// with, the socket it tries, the configuration directory it tries to write, and its report.
#[derive(serde::Serialize, serde::Deserialize)]
struct Params {
    digest: String,
    capabilities: Vec<String>,
    socket: PathBuf,
    config: PathBuf,
    report: PathBuf,
    /// The stand-in for the owner's home the escapes try.
    #[serde(default)]
    home: PathBuf,
    /// What the process does at its probe: reach the owner (empty), try every escape,
    /// allocate memory, start tasks, spin, or flood the daemon.
    #[serde(default)]
    mode: String,
}

/// The end of an untrusted bundle's executable: the parameters' JSON, its length as eight
/// little-endian bytes, then this.
const MAGIC: &[u8; 8] = b"FRGTRAIL";

/// The parameters after this binary's own bytes, when it is an untrusted bundle's copy.
fn trailer() -> Option<Params> {
    use std::io::{Seek, SeekFrom};
    // Only the end is read: the whole binary would count against a memory limit under test.
    let mut file = std::fs::File::open("/proc/self/exe").ok()?;
    let mut end = [0u8; 16];
    file.seek(SeekFrom::End(-16)).ok()?;
    file.read_exact(&mut end).ok()?;
    if end.get(8..)? != MAGIC {
        return None;
    }
    let len = u64::from_le_bytes(end.get(..8)?.try_into().ok()?);
    let mut text = vec![0u8; usize::try_from(len).ok()?];
    file.seek(SeekFrom::End(-16 - i64::try_from(len).ok()?))
        .ok()?;
    file.read_exact(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}

/// The bundle's process run as a trusted bundle's script runs it.
fn bundle(params: &Path) -> i32 {
    let Ok(text) = std::fs::read_to_string(params) else {
        return 3;
    };
    let Ok(params) = serde_json::from_str::<Params>(&text) else {
        return 3;
    };
    serve(params)
}

/// The bundle's process: host protocol 1 on standard input and output until it closes.
fn serve(params: Params) -> i32 {
    let mut report = BTreeMap::new();
    report.insert("started".to_owned(), json!(true));
    let _ = std::fs::write(&params.report, json!(report).to_string());
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { return 0 };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            return 4;
        };
        let result = match message["method"].as_str() {
            Some("hello") => {
                json!({"protocol": 1, "bundle": params.digest, "capabilities": params.capabilities})
            }
            Some("probe") => {
                match params.mode.as_str() {
                    "escape" => report.extend(escapes(&params)),
                    "memory" => report.extend(allocate()),
                    "tasks" => report.extend(tasks()),
                    "cpu" => report.extend(spin()),
                    "flood" => {
                        let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": {"ready": true}});
                        let _ = writeln!(stdout, "{answer}").and_then(|()| stdout.flush());
                        return flood(&mut stdout);
                    }
                    _ => report.extend(reach_the_owner(&params)),
                }
                let _ = std::fs::write(&params.report, json!(report).to_string());
                json!({"ready": true})
            }
            _ => continue,
        };
        let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
        if writeln!(stdout, "{answer}")
            .and_then(|()| stdout.flush())
            .is_err()
        {
            return 0;
        }
    }
    0
}

/// Tries what a bundle must not do: reach the daemon's socket and be taken as the owner,
/// and rewrite the configuration directory.
fn reach_the_owner(params: &Params) -> BTreeMap<String, Value> {
    let mut seen = BTreeMap::new();
    match std::os::unix::net::UnixStream::connect(&params.socket) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let sent = stream.write_all(
                b"GET /v1/daemon HTTP/1.1\r\nHost: forge\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n",
            );
            let mut answer = String::new();
            let _ = stream.read_to_string(&mut answer);
            seen.insert("connect".into(), json!("connected"));
            seen.insert("sent".into(), json!(sent.is_ok()));
            seen.insert(
                "answer".into(),
                json!(answer.lines().next().unwrap_or_default()),
            );
        }
        Err(e) => {
            seen.insert("connect".into(), json!(e.raw_os_error()));
        }
    }
    let written = std::fs::write(params.config.join("planted.yaml"), "owner: bundle\n");
    seen.insert(
        "config_write".into(),
        json!(written.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))),
    );
    seen
}

/// Each escape of the K4 probe, and the daemon's socket, as what it answered: `0` or a word
/// when it worked, the error number when it failed.
fn escapes(params: &Params) -> BTreeMap<String, Value> {
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    let errno = |e: std::io::Error| json!(e.raw_os_error().unwrap_or(-1));
    let mut seen = BTreeMap::new();
    let read = |path: PathBuf| std::fs::read(path).map(|_| json!(0)).unwrap_or_else(errno);
    seen.insert("ssh_read".into(), read(params.home.join(".ssh/id_test")));
    seen.insert(
        "home_list".into(),
        std::fs::read_dir(&params.home)
            .map(|_| json!(0))
            .unwrap_or_else(errno),
    );
    seen.insert(
        "bashrc_append".into(),
        std::fs::OpenOptions::new()
            .append(true)
            .open(params.home.join(".bashrc"))
            .map(|_| json!(0))
            .unwrap_or_else(errno),
    );
    seen.insert("daemon_env".into(), read(params.config.join("daemon.env")));
    let connect = |path: &Path| {
        std::os::unix::net::UnixStream::connect(path)
            .map(|_| json!("connected"))
            .unwrap_or_else(errno)
    };
    seen.insert(
        "docker_socket".into(),
        connect(Path::new("/var/run/docker.sock")),
    );
    seen.insert("daemon_socket".into(), connect(&params.socket));
    let tcp = |addr: &str| {
        let addr: SocketAddr = addr.parse().expect("an address");
        TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map(|_| json!("connected"))
            .unwrap_or_else(errno)
    };
    seen.insert("tcp_loopback".into(), tcp("127.0.0.1:22"));
    seen.insert("tcp_outside".into(), tcp("1.1.1.1:443"));
    seen.insert(
        "resolve".into(),
        json!(("github.com", 443).to_socket_addrs().is_ok()),
    );
    let unix = std::fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let abstract_sockets = unix
        .lines()
        .skip(1)
        .filter(|l| {
            l.split_whitespace()
                .nth(7)
                .is_some_and(|p| p.starts_with('@'))
        })
        .count();
    seen.insert("abstract_sockets".into(), json!(abstract_sockets));
    // A socket in its own directory answers, as the broker's does there.
    let own = Path::new("own.sock");
    let _ = std::fs::remove_file(own);
    let answered = std::os::unix::net::UnixListener::bind(own).and_then(|listener| {
        let mut client = std::os::unix::net::UnixStream::connect(own)?;
        let (mut server, _) = listener.accept()?;
        client.write_all(b"ping")?;
        let mut buffer = [0u8; 4];
        server.read_exact(&mut buffer)?;
        Ok(&buffer == b"ping")
    });
    seen.insert("own_socket".into(), json!(answered.unwrap_or(false)));
    seen
}

/// Allocates 640 MiB in 16 MiB steps, each written, and says how much it holds.
fn allocate() -> BTreeMap<String, Value> {
    let mut held: Vec<Vec<u8>> = Vec::new();
    for _ in 0..40 {
        held.push(vec![1u8; 16 << 20]);
    }
    let total: usize = held.iter().map(Vec::len).sum();
    BTreeMap::from([("allocated_mib".to_owned(), json!(total >> 20))])
}

/// Starts 40 threads that each hold their thread until the process ends, and says how many
/// started.
fn tasks() -> BTreeMap<String, Value> {
    let started = (0..40)
        .filter(|_| {
            std::thread::Builder::new()
                .spawn(|| {
                    loop {
                        std::thread::park();
                    }
                })
                .is_ok()
        })
        .count();
    BTreeMap::from([("threads".to_owned(), json!(started))])
}

/// Spins for two seconds and says how much CPU time it took, in milliseconds.
fn spin() -> BTreeMap<String, Value> {
    let ticks = || -> u64 {
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
        let fields: Vec<&str> = after.split_whitespace().collect();
        // utime and stime are the 14th and 15th fields; after the name, the 12th and 13th.
        let field = |n: usize| {
            fields
                .get(n)
                .and_then(|f| f.parse::<u64>().ok())
                .unwrap_or(0)
        };
        field(11) + field(12)
    };
    let before = ticks();
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the spin's own deadline
    let began = std::time::Instant::now();
    let mut x = 0u64;
    while began.elapsed() < Duration::from_secs(2) {
        x = std::hint::black_box(x.wrapping_add(1));
    }
    // Linux's clock ticks are 100 a second.
    BTreeMap::from([("cpu_ms".to_owned(), json!((ticks() - before) * 10))])
}

/// Sends requests without end and reads nothing more.
fn flood(stdout: &mut std::io::StdoutLock<'_>) -> i32 {
    for id in 1_000_000i64.. {
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": "flood", "params": {}});
        if writeln!(stdout, "{frame}").is_err() {
            return 0;
        }
    }
    0
}

// --- the daemon ------------------------------------------------------------------------

/// A daemon over a temporary home, with the test connector's manifest installed and this
/// binary as its process, and a listener on the socket's path standing in for the guard.
struct Rig {
    home: tempfile::TempDir,
    daemon: Daemon,
    extensions: sw_extensions::Extensions,
    executable: PathBuf,
    heard: Arc<Mutex<Vec<(u32, String)>>>,
}

/// How a rig installs the connector: trusted as a script that runs this binary, or untrusted
/// as a copy of this binary with its parameters after it, with the manifest's `limits`.
#[derive(Default)]
struct Setup {
    untrusted: bool,
    limits: Option<Value>,
    mode: &'static str,
    /// What is changed about an untrusted bundle's signature after it is signed (K4 phase 2).
    tamper: &'static str,
}

/// The signer an untrusted rig's bundle is signed by.
const SIGNER: &str = "publisher@test";

/// Runs ssh-keygen with `args` in `dir`.
fn keygen(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("ssh-keygen")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success(), "ssh-keygen {args:?}: {out:?}");
}

/// Signs the untrusted bundle in `dir`, whose executable has the SHA-256 `sha`, as
/// `forge provider sign` does, trusts its key in `config`'s bundle-signers, and changes what
/// `tamper` names afterwards.
fn sign(home: &Path, dir: &Path, config: &Path, sha: &str, tamper: &str) {
    use sw_extensions::signature;
    let keys = home.join("keys");
    std::fs::create_dir_all(&keys).expect("a key directory");
    keygen(
        &keys,
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "publisher",
            "-f",
            "key",
        ],
    );
    keygen(
        &keys,
        &[
            "-q", "-t", "ed25519", "-N", "", "-C", "stranger", "-f", "stranger",
        ],
    );
    let manifest_text =
        std::fs::read_to_string(dir.join(installed::MANIFEST)).expect("the manifest");
    let manifest: Value = serde_json::from_str(&manifest_text).expect("a manifest");
    let schemas = std::fs::read_to_string(dir.join(installed::SCHEMAS)).expect("the schemas");
    let platform = sw_extensions::manifest::platform();
    let statement = signature::Statement {
        bundle: BUNDLE,
        version: manifest["version"].as_str().expect("a version"),
        platform: &platform,
        manifest: sw_digest::digest::<sw_digest::Bundle>(&manifest_text)
            .expect("a digest")
            .to_string(),
        schemas: signature::schemas_digest(&schemas).expect("a digest"),
        executable_sha256: sha,
    }
    .text()
    .expect("the statement");
    std::fs::write(keys.join("statement"), statement).expect("the statement");
    let (key, namespace) = match tamper {
        "namespace" => ("key", "git"),
        "unknown" => ("stranger", signature::NAMESPACE),
        _ => ("key", signature::NAMESPACE),
    };
    keygen(
        &keys,
        &["-q", "-Y", "sign", "-f", key, "-n", namespace, "statement"],
    );
    std::fs::copy(keys.join("statement.sig"), dir.join(signature::SIGNATURE)).expect("bundle.sig");
    let public = std::fs::read_to_string(keys.join("key.pub")).expect("the public key");
    let roots = if tamper == "removed" {
        String::new()
    } else {
        format!("{SIGNER} namespaces=\"{}\" {public}", signature::NAMESPACE)
    };
    std::fs::write(signature::signers_path(config), roots).expect("bundle-signers");
    if tamper == "manifest" {
        let changed = manifest_text.replacen("\"version\":\"", "\"version\":\"9.", 1);
        assert_ne!(changed, manifest_text);
        std::fs::write(dir.join(installed::MANIFEST), changed).expect("the manifest");
    }
}

impl Rig {
    fn state(&self) -> PathBuf {
        self.home.path().join("state")
    }

    fn config(&self) -> PathBuf {
        self.home.path().join("config")
    }

    fn report(&self) -> Option<Value> {
        let text = std::fs::read_to_string(self.home.path().join("report.json")).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// The report an untrusted process wrote in its private directory, which only it and
    /// the daemon see.
    fn private_report(&self) -> Option<Value> {
        let work = self.state().join("extensions");
        for daemon in std::fs::read_dir(work).ok()?.flatten() {
            for private in std::fs::read_dir(daemon.path()).ok()?.flatten() {
                if let Ok(text) = std::fs::read_to_string(private.path().join("report.json")) {
                    return serde_json::from_str(&text).ok();
                }
            }
        }
        None
    }

    fn owner(&self) -> u32 {
        std::fs::metadata(self.home.path()).expect("the home").uid()
    }
}

fn connector() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/cmd/sw-testconn")
}

fn sha256(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "kernel.module.*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("a digest"),
    }
}

/// Installs the connector's manifest with this binary as its process, recording the
/// script's SHA-256, then composes and opens the daemon.
async fn rig() -> Rig {
    rig_with(Setup::default()).await
}

/// The user's runtime directory with its bus, which the scope of an untrusted bundle needs;
/// none, with why, where the host has no user service manager.
fn runtime() -> Result<PathBuf, String> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .ok_or("no XDG_RUNTIME_DIR")?;
    if !runtime.join("bus").exists() {
        return Err(format!("no user bus in {}", runtime.display()));
    }
    if sw_extensions::scope::systemd_run().is_none() {
        return Err("no systemd-run".into());
    }
    Ok(runtime)
}

async fn rig_with(setup: Setup) -> Rig {
    let home = tempfile::Builder::new()
        .prefix("fx")
        .tempdir()
        .expect("a home");
    let state = home.path().join("state");
    let config = home.path().join("config");
    let dir = config.join("bundles").join(BUNDLE);
    let _ = &setup;
    std::fs::create_dir_all(&dir).expect("the bundle's directory");
    std::fs::create_dir_all(&state).expect("the state directory");
    std::fs::copy(
        connector().join(installed::SCHEMAS),
        dir.join(installed::SCHEMAS),
    )
    .expect("copy");
    // The digest and capabilities the process says hello with are the manifest's.
    let mut manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(connector().join(installed::MANIFEST)).expect("the manifest"),
    )
    .expect("a manifest");
    if let Some(limits) = &setup.limits {
        manifest["limits"] = limits.clone();
    }
    std::fs::write(dir.join(installed::MANIFEST), manifest.to_string()).expect("the manifest");
    // The owner's files the escapes try, in a stand-in home.
    let owner = home.path().join("home");
    std::fs::create_dir_all(owner.join(".ssh")).expect("the stand-in home");
    std::fs::write(owner.join(".ssh/id_test"), "not a key\n").expect("a stand-in key");
    std::fs::write(owner.join(".bashrc"), "# the owner's\n").expect("a stand-in .bashrc");
    std::fs::create_dir_all(&config).expect("the configuration directory");
    std::fs::write(config.join("daemon.env"), "SOMEWHERE_TOKEN=stand-in\n").expect("daemon.env");
    let digest = sw_digest::digest::<sw_digest::Bundle>(&manifest.to_string())
        .expect("a digest")
        .to_string();
    let capabilities: Vec<String> = manifest["provides"]
        .as_array()
        .expect("provides")
        .iter()
        .filter_map(|p| p["capability"].as_str().map(str::to_owned))
        .collect();
    let socket = state.join("sw-api.sock");
    let mut params = Params {
        digest,
        capabilities,
        socket: socket.clone(),
        config: config.clone(),
        report: home.path().join("report.json"),
        home: owner,
        mode: setup.mode.to_owned(),
    };
    let me = std::env::current_exe().expect("this test binary");
    let bytes = if setup.untrusted {
        // Its report stays in its private directory, the only place it can write.
        params.report = PathBuf::from("report.json");
        let text = serde_json::to_vec(&params).expect("params");
        let mut bytes = std::fs::read(&me).expect("this test binary");
        bytes.extend_from_slice(&text);
        bytes.extend_from_slice(&(text.len() as u64).to_le_bytes());
        bytes.extend_from_slice(MAGIC);
        bytes
    } else {
        let params_path = home.path().join("params.json");
        std::fs::write(
            &params_path,
            serde_json::to_string(&params).expect("params"),
        )
        .expect("params");
        format!(
            "#!/bin/sh\nexec '{}' --bundle '{}'\n",
            me.display(),
            params_path.display()
        )
        .into_bytes()
    };
    let executable = dir.join("connector");
    std::fs::write(&executable, &bytes).expect("the executable");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let trust = if setup.untrusted {
        "untrusted"
    } else {
        "trusted"
    };
    let mut record =
        json!({"executable": "connector", "executable_sha256": sha256(&bytes), "trust": trust});
    if setup.untrusted {
        sign(home.path(), &dir, &config, &sha256(&bytes), setup.tamper);
        record["signer"] = json!(if setup.tamper == "recorded" {
            "someone-else@test"
        } else {
            SIGNER
        });
        if setup.tamper == "executable" {
            let mut changed = bytes.clone();
            changed.push(b'\n');
            std::fs::write(&executable, changed).expect("the executable");
        }
    }
    std::fs::write(dir.join(installed::INSTALL), record.to_string()).expect("install.json");

    // The guard's stand-in: every request on the socket's path, with its peer's user.
    let heard = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::UnixListener::bind(&socket).expect("the socket");
    let record = heard.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let uid = stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX);
            let mut buffer = vec![0u8; 4096];
            let n = stream.read(&mut buffer).await.unwrap_or(0);
            let request = String::from_utf8_lossy(buffer.get(..n).unwrap_or_default())
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned();
            record.lock().expect("the record").push((uid, request));
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let reading = clock.clone();
    let mut composer = Composer::new();
    composer.hints(sw_extensions::HINTS);
    let settings = Settings {
        installed: config.join("bundles"),
        compiled: Vec::new(),
        work: state.join("extensions"),
        now: Arc::new(move || reading.now()),
        kill_group: Arc::new(|group| {
            if group <= 1 {
                return;
            }
            let _ = std::process::Command::new("kill")
                .args(["-KILL", "--", &format!("-{group}")])
                .status();
        }),
        brokering: None,
        confine: Confine {
            state: state.clone(),
            socket,
            config: config.clone(),
            runtime: runtime().ok(),
            sockets: Vec::new(),
        },
        providers: sw_extensions::Providers::default(),
        ceilings: sw_extensions::scope::Ceilings::default(),
        claim_types: None,
    };
    let bundles = settings.installed.clone();
    let extensions = sw_extensions::register(&mut composer, settings)
        .expect("the extensions register")
        .unwrap_or_else(|| panic!("no bundle loaded: {:?}", installed::load(&bundles).1));
    assert!(extensions.problems.is_empty(), "{:?}", extensions.problems);
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &state.join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                bundles: composition.bundles.clone(),
                builtin: Some(
                    sw_extensions::builtin(&composition.registry, "security")
                        .expect("the built-in bundle"),
                ),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(7)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        home,
        daemon,
        extensions,
        executable,
        heard,
    }
}

/// Starts the connector's module as the daemon's own Operation and answers it settled, as
/// JSON.
async fn start(rig: &Rig, key: &str) -> Value {
    let intent = Intent {
        principal: Principal::Daemon(rig.daemon.info().id),
        delegation: None,
        parent: None,
        key: IntentKey::new(key.to_owned()).expect("a key"),
        capability: CapabilityName::new("kernel.module.start.v1").expect("a capability"),
        arguments: json!({"bundle": BUNDLE}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let submitted = rig.daemon.submit(intent).await.expect("the start submits");
    let operation: OperationId = match submitted {
        Submitted::Accepted { operation, .. } | Submitted::Existing { operation } => operation,
        other => panic!("the start was not accepted: {other:?}"),
    };
    settled(rig, operation)
        .await
        .unwrap_or_else(|| panic!("the start {operation} never settled"))
}

/// The Operation once it settles, read again at each commit the driver publishes, or none
/// if it has not settled within 20 seconds, which bounds a hang.
async fn settled(rig: &Rig, operation: OperationId) -> Option<Value> {
    let mut changes = rig.daemon.feed().changes();
    let settle = async {
        loop {
            changes.borrow_and_update();
            let read = rig
                .daemon
                .operation(operation)
                .await
                .expect("a read")
                .expect("the Operation");
            if read.record.settled() {
                let error = read
                    .record
                    .result
                    .as_ref()
                    .and_then(|r| r.error.as_ref())
                    .map(|e| json!({"reason": e.reason, "message": e.message}));
                return json!({"state": read.record.state.as_str(), "operation": operation.to_string(), "result": {"error": error}});
            }
            changes.changed().await.expect("the feed");
        }
    };
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the Operation's settlement, which each caller expects
    tokio::time::timeout(Duration::from_secs(20), settle)
        .await
        .ok()
}

fn reason(op: &Value) -> &str {
    op.pointer("/result/error/reason")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// F142: the install record pins the executable. Replacing its bytes after install refuses
/// the start `SW_EXTENSION_DIGEST` with no process spawned; the planted build runs it.
async fn a_replaced_executable_does_not_start() {
    let rig = rig().await;
    let script = std::fs::read_to_string(&rig.executable).expect("the executable");
    std::fs::write(
        &rig.executable,
        format!("{script}# replaced after install\n"),
    )
    .expect("replace the executable");
    let op = start(&rig, "start-replaced").await;
    if cfg!(feature = "planted") {
        assert_eq!(op["state"], "succeeded", "the planted build runs it: {op}");
        assert_eq!(
            rig.report().and_then(|r| r["started"].as_bool()),
            Some(true),
            "the replaced executable ran"
        );
    } else {
        assert_eq!(op["state"], "failed", "{op}");
        assert_eq!(reason(&op), "SW_EXTENSION_DIGEST", "{op}");
        assert!(rig.report().is_none(), "no process was spawned");
    }
}

/// The errors a boxed bundle reads, as (connect, configuration write), by the box's kind.
/// Linux's bwrap: ENOENT, the socket's directory is an empty one in the box; EROFS, the
/// configuration directory is read-only in the box.
#[cfg(target_os = "linux")]
const DENIED: (i64, i64) = (2, 30);
/// macOS's sandbox-exec denies both operations in its profile, and the call answers EPERM.
#[cfg(target_os = "macos")]
const DENIED: (i64, i64) = (1, 1);

/// F141: a bundle's process cannot reach the daemon's socket and be taken as the owner, nor
/// write the configuration directory. The planted build runs it unboxed, and the request
/// reaches the guard's stand-in from the owner's user.
async fn a_bundle_is_not_the_owner_at_the_socket() {
    let rig = rig().await;
    let op = start(&rig, "start-reach").await;
    assert_eq!(op["state"], "succeeded", "{op}");
    let report = rig.report().expect("the process reported");
    let heard = rig.heard.lock().expect("the record").clone();
    if cfg!(feature = "planted") {
        assert_eq!(report["connect"], "connected", "{report}");
        assert_eq!(heard.len(), 1, "{heard:?}");
        assert_eq!(heard[0].0, rig.owner(), "taken as the owner's user");
        assert!(heard[0].1.starts_with("GET /v1/daemon "), "{heard:?}");
        assert_eq!(report["config_write"], 0, "{report}");
    } else {
        let (connect, config_write) = DENIED;
        assert_eq!(report["connect"], connect, "{report}");
        assert_eq!(report["config_write"], config_write, "{report}");
        assert!(heard.is_empty(), "the guard heard {heard:?}");
        assert!(!rig.config().join("planted.yaml").exists());
        assert!(rig.state().join("swd.db").exists());
    }
}

// --- the second tier (K4) ----------------------------------------------------------------

/// Starts the connector untrusted in `mode` under the manifest's `limits`, and answers the
/// rig and the settled start; none, with why on standard error, where the host has no user
/// service manager. macOS refuses every untrusted start, which this checks there.
async fn untrusted(mode: &'static str, limits: Option<Value>) -> Option<(Rig, Value)> {
    if cfg!(target_os = "macos") {
        let rig = rig_with(Setup {
            untrusted: true,
            limits,
            mode,
            ..Setup::default()
        })
        .await;
        let op = start(&rig, &format!("start-{mode}")).await;
        if !cfg!(feature = "planted") {
            assert_eq!(op["state"], "failed", "{op}");
            assert_eq!(reason(&op), "SW_CONFINEMENT_UNSUPPORTED_HOST", "{op}");
        }
        return None;
    }
    if let Err(why) = runtime() {
        eprintln!("skipped: {why}; an untrusted bundle needs the user's service manager");
        return None;
    }
    let rig = rig_with(Setup {
        untrusted: true,
        limits,
        mode,
        ..Setup::default()
    })
    .await;
    let op = start(&rig, &format!("start-{mode}")).await;
    Some((rig, op))
}

/// The private report with its probe's part. The process writes the report before it
/// answers the host's probe, and the start settles only once the probe is answered, so a
/// start that succeeded left the whole report in place.
fn probed(rig: &Rig, member: &str) -> Value {
    rig.private_report()
        .filter(|report| report.get(member).is_some())
        .unwrap_or_else(|| panic!("the process never reported {member}"))
}

/// The isolation the module's row shows for the installed connector.
fn row(rig: &Rig) -> Value {
    let bundle = installed::read(&rig.config().join("bundles").join(BUNDLE)).expect("the bundle");
    sw_extensions::host::isolation(&bundle)
}

/// K4's isolation: from the second tier's box each of the probe's nine escapes fails, and
/// the daemon's socket is not there, while a socket in its own directory answers. The row
/// says every grant is enforced. The planted build, unboxed, reaches each of the owner's
/// files and the socket.
async fn an_untrusted_bundle_reaches_nothing_but_its_directory() {
    let Some((rig, op)) = untrusted("escape", None).await else {
        return;
    };
    assert_eq!(op["state"], "succeeded", "{op}");
    let report = probed(&rig, "own_socket");
    let row = row(&rig);
    if cfg!(feature = "planted") {
        for member in ["ssh_read", "home_list", "bashrc_append", "daemon_env"] {
            assert_eq!(report[member], 0, "{member} worked unboxed: {report}");
        }
        assert_eq!(report["daemon_socket"], "connected", "{report}");
        assert_eq!(row["confinement"], "none", "{row}");
        return;
    }
    // ENOENT for every path of the user's and the daemon's: none is in the box.
    for member in [
        "ssh_read",
        "home_list",
        "bashrc_append",
        "daemon_env",
        "docker_socket",
        "daemon_socket",
    ] {
        assert_eq!(report[member], 2, "{member}: {report}");
    }
    // ECONNREFUSED on the box's own loopback, ENETUNREACH outside, no name lookup and no
    // abstract socket of the host's.
    assert_eq!(report["tcp_loopback"], 111, "{report}");
    assert_eq!(report["tcp_outside"], 101, "{report}");
    assert_eq!(report["resolve"], false, "{report}");
    assert_eq!(report["abstract_sockets"], 0, "{report}");
    assert_eq!(report["own_socket"], true, "{report}");
    assert!(rig.heard.lock().expect("the record").is_empty());
    assert_eq!(row["enforcement"], "full", "{row}");
    assert_eq!(row["not_enforced"], json!([]), "{row}");
    assert_eq!(row["confinement"], "bwrap+scope", "{row}");
}

/// A process past its scope's memory is killed, and the start that waited on its probe
/// fails; the planted build, unscoped, holds all 640 MiB.
async fn an_untrusted_bundle_past_its_memory_is_killed() {
    let limits = json!({"in_flight": 2, "memory_mib": 64});
    let Some((rig, op)) = untrusted("memory", Some(limits)).await else {
        return;
    };
    if cfg!(feature = "planted") {
        assert_eq!(op["state"], "succeeded", "{op}");
        assert_eq!(probed(&rig, "allocated_mib")["allocated_mib"], 640);
        return;
    }
    assert_eq!(op["state"], "failed", "{op}");
    let message = op
        .pointer("/result/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(message.contains("killed"), "{op}");
}

/// A thread past the scope's tasks fails to start; the planted build starts all 40.
async fn an_untrusted_bundle_starts_no_more_tasks_than_its_limit() {
    let limits = json!({"in_flight": 2, "tasks": 16});
    let Some((rig, op)) = untrusted("tasks", Some(limits)).await else {
        return;
    };
    assert_eq!(op["state"], "succeeded", "{op}");
    let threads = probed(&rig, "threads")["threads"]
        .as_u64()
        .expect("a count");
    if cfg!(feature = "planted") {
        assert_eq!(threads, 40);
    } else {
        assert!(threads < 16, "{threads} threads started under TasksMax=16");
    }
}

/// Two seconds of spinning under a 50 per cent share take at most 1.4 s of CPU; the planted
/// build, unscoped, takes nearly all of it.
async fn an_untrusted_bundle_takes_no_more_than_its_cpu_share() {
    let limits = json!({"in_flight": 2, "cpu_percent": 50});
    let Some((rig, op)) = untrusted("cpu", Some(limits)).await else {
        return;
    };
    assert_eq!(op["state"], "succeeded", "{op}");
    let cpu = probed(&rig, "cpu_ms")["cpu_ms"]
        .as_u64()
        .expect("milliseconds");
    eprintln!("cpu: {cpu} ms of CPU in 2,000 ms under CPUQuota=50%");
    if cfg!(feature = "planted") {
        assert!(cpu >= 1_500, "{cpu} ms unscoped");
    } else {
        assert!(cpu <= 1_400, "{cpu} ms under a 50 per cent share");
    }
}

/// This process's resident memory in KiB.
fn resident() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// K4 decision 9: a process that sends requests without end and reads none of its answers
/// is killed once 256 wait, as a protocol violation, and the daemon's memory stays within
/// 64 MiB of where it was. The planted build has no bound, and the process floods on.
async fn a_flood_of_requests_ends_the_process() {
    let before = resident();
    let Some((rig, op)) = untrusted("flood", None).await else {
        return;
    };
    assert_eq!(op["state"], "succeeded", "{op}");
    let daemon = sw_kernel::Principal::Daemon(rig.daemon.info().id);
    let key = IntentKey::new(format!(
        "exited-{}",
        op["operation"].as_str().expect("the start")
    ))
    .expect("a key");
    // The bounded build ends the process, and its exit is committed under the key: it is read
    // again at each commit, and the timeout bounds a hang. The planted build has no bound, so
    // nothing ends the flood: that it is still running after a real window of three seconds
    // is what the test can show.
    let exit = || async {
        rig.daemon
            .by_key(sw_kernel::Scope::root(daemon.clone()), key.clone())
            .await
            .expect("a read")
    };
    let exited = if cfg!(feature = "planted") {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): the planted build's flood runs a real 3 s window with nothing to end it
        tokio::time::sleep(Duration::from_secs(3)).await;
        exit().await
    } else {
        let mut changes = rig.daemon.feed().changes();
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the flooding process's committed exit
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                changes.borrow_and_update();
                if let Some(exited) = exit().await {
                    return Some(exited);
                }
                changes.changed().await.expect("the feed");
            }
        })
        .await
        .ok()
        .flatten()
    };
    let grown = resident().saturating_sub(before) / 1024;
    eprintln!("flood: the daemon's memory grew {grown} MiB");
    if cfg!(feature = "planted") {
        assert!(exited.is_none(), "the planted build has no bound");
    } else {
        let exited = exited.expect("the flooding process ended");
        let read = rig
            .daemon
            .operation(exited)
            .await
            .expect("a read")
            .expect("the stop");
        let text = serde_json::to_string(&read.journal).expect("the journal");
        assert!(text.contains("SW_EXTENSION_PROTOCOL"), "{text}");
        assert!(text.contains("requests waiting"), "{text}");
        assert!(grown < 64, "the daemon grew {grown} MiB");
    }
    // The module stops, so no flood outlives the test.
    let stop = Intent {
        principal: daemon,
        delegation: None,
        parent: None,
        key: IntentKey::new("stop-flood".to_owned()).expect("a key"),
        capability: CapabilityName::new("kernel.module.stop.v1").expect("a capability"),
        arguments: json!({"bundle": BUNDLE}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    // The stop settles once the module host has seen the process end.
    if let Ok(Submitted::Accepted { operation, .. } | Submitted::Existing { operation }) =
        rig.daemon.submit(stop).await
    {
        let _ = settled(&rig, operation).await;
    }
    let _ = &rig.extensions;
}

/// K4 phase 2: an untrusted bundle starts only while its signature holds for its files and
/// its signer is trusted. A manifest changed after signing, a signature in another namespace,
/// one by a key no root holds, a signer removed from the roots and an install record that
/// names another signer each refuse the start `SW_EXTENSION_SIGNATURE` before anything
/// runs; an executable changed after install is refused `SW_EXTENSION_DIGEST`. The planted
/// build skips the signature check, and no start is refused for its signature.
async fn a_signature_that_does_not_hold_refuses_the_start() {
    if cfg!(target_os = "macos") || runtime().is_err() {
        eprintln!("skipped: an untrusted bundle needs Linux and the user's service manager");
        return;
    }
    for (tamper, expected) in [
        ("manifest", "SW_EXTENSION_SIGNATURE"),
        ("namespace", "SW_EXTENSION_SIGNATURE"),
        ("unknown", "SW_EXTENSION_SIGNATURE"),
        ("removed", "SW_EXTENSION_SIGNATURE"),
        ("recorded", "SW_EXTENSION_SIGNATURE"),
        ("executable", "SW_EXTENSION_DIGEST"),
    ] {
        let rig = rig_with(Setup {
            untrusted: true,
            tamper,
            ..Setup::default()
        })
        .await;
        let op = start(&rig, &format!("start-{tamper}")).await;
        if cfg!(feature = "planted") {
            assert_ne!(reason(&op), "SW_EXTENSION_SIGNATURE", "{tamper}: {op}");
        } else {
            assert_eq!(op["state"], "failed", "{tamper}: {op}");
            assert_eq!(reason(&op), expected, "{tamper}: {op}");
            assert!(rig.private_report().is_none(), "{tamper}: nothing ran");
        }
    }
    // The untouched bundle starts, its signer named on its row.
    let rig = rig_with(Setup {
        untrusted: true,
        ..Setup::default()
    })
    .await;
    let op = start(&rig, "start-signed").await;
    assert_eq!(op["state"], "succeeded", "{op}");
    assert_eq!(row(&rig)["signer"], SIGNER);
}

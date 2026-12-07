//! The client fixtures against a real socket (rust-r2.md, commit 7): the Rust `forged-harness`
//! as a subprocess, behind a proxy on the socket the core talks to. The proxy takes the
//! fixture's daemon faults a daemon cannot take itself, a lost answer, a request read and
//! never served and a partition, and counts what the fixture checks: root Intents posted
//! and key lookups per daemon ID, the Operations each answered as new, and requests without
//! the API header. The harness's control socket moves its clock and reads the provider
//! effects from the fake kind's truth ledger. A restart kills the process and starts it
//! again on the same store at the next epoch; a replace starts another harness on a new
//! store, so another daemon answers on the socket.
//!
//! The fixture names daemons and Operations by the samples' IDs; a real daemon makes its
//! own. Each fixture ID stands for the first real ID it is compared with, and for that one
//! only.
//!
//! The fake daemon keeps every Operation `accepted`; a real one settles a start at once. So
//! the harness holds the first start of the fixture's machine after its effect, as a slow
//! provider would, and the fixture's cancel finds it in flight.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};
use sw_client_core::fake::DaemonCounters;
use sw_client_core::fixture::{DaemonFault, ExpectedDaemon};

/// The line `forged-harness` writes to standard error once its store is open and its contract
/// socket bound (`swd::harness::READY`).
const READY: &str = "swd-harness: ready";

/// The failure deadline of every wait on the harness: its ready line, an answer, the ledger
/// reaching a count. The event ends each wait sooner.
const BOUND: Duration = Duration::from_secs(30);

/// Held while a harness process is spawned, and while a test drops a core and opens the next
/// on the same store. Between fork and exec a child holds a copy of every descriptor of this
/// test process, a store's lock among them, so a core opened then finds its store locked
/// (`SW_STORE_LOCKED`) by a child about to let it go. `Command::spawn` returns once the
/// child has exec'd, which closes the copies. Under nextest each test is a process of its
/// own; under `cargo test` the tests share one.
pub(crate) static FORKING: Mutex<()> = Mutex::new(());

/// Takes [`FORKING`].
pub(crate) fn forking() -> MutexGuard<'static, ()> {
    FORKING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The harness binary `make swd-rust` builds, or none: the test is then skipped,
/// unless `SOMEWHERE_GATES_REQUIRED=1`.
pub(crate) fn binary() -> Option<PathBuf> {
    match std::env::var_os("SOMEWHERE_SWD_HARNESS") {
        Some(path) => Some(PathBuf::from(path)),
        None if std::env::var("SOMEWHERE_GATES_REQUIRED").as_deref() == Ok("1") => {
            panic!("SOMEWHERE_SWD_HARNESS is unset and SOMEWHERE_GATES_REQUIRED=1")
        }
        None => None,
    }
}

/// A short private directory: a socket's path is at most 103 bytes.
pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(prefix: &str) -> Dir {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("a temporary directory");
        Dir(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One HTTP/1.1 exchange on a Unix socket: the status and the body.
fn exchange(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> Option<(u16, Value)> {
    let mut stream = UnixStream::connect(socket).ok()?;
    stream.set_read_timeout(Some(BOUND)).ok()?;
    let body = body.map(Value::to_string).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: forged\r\nX-Sw-API: 1\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).ok()?;
    let (status, body) = split(&answer)?;
    Some((status, serde_json::from_slice(body).unwrap_or(Value::Null)))
}

/// A whole response's status and body, a chunked body joined.
fn split(answer: &[u8]) -> Option<(u16, &[u8])> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, &answer[end + 4..]))
}

/// A child process killed and waited for when dropped, so a failing test leaves none.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One `forged-harness` process over its own home, store, socket and control socket.
struct Process {
    home: Dir,
    child: Reaped,
    id: String,
    epoch: i64,
}

impl Process {
    fn socket(home: &Path) -> PathBuf {
        home.join("forged.sock")
    }

    fn control(home: &Path) -> PathBuf {
        home.join("control.sock")
    }

    /// Starts the harness on `home`'s store at `clock`, waits for its ready line, then reads
    /// its daemon View, which it serves once its control socket is bound too. Its
    /// int-9313 is at the Generation the fixtures read, 14, so a write that names it is
    /// checked against the daemon's own fold and holds (F44).
    fn launch(binary: &Path, home: Dir, clock: &str) -> Process {
        let config = home.0.join("forge.yaml");
        if !config.exists() {
            std::fs::write(
                &config,
                "instances:\n  - id: apple\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313, generation: 14}\n        - {name: int-9299}\n",
            )
            .expect("forge.yaml");
            // The saved approvals forge daemon install writes: machines wake and sleep unasked.
            std::fs::write(
                home.0.join("saved-approvals.yaml"),
                "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n",
            )
            .expect("saved approvals");
        }
        let socket = Self::socket(&home.0);
        let control = Self::control(&home.0);
        let _ = std::fs::remove_file(&socket);
        let _ = std::fs::remove_file(&control);
        let forking = forking();
        let child = Reaped(
            Command::new(binary)
                .args(["--foreground", "--socket"])
                .arg(&socket)
                .arg("--store")
                .arg(home.0.join("swd.db"))
                .arg("--config")
                .arg(&config)
                .arg("--control")
                .arg(&control)
                .args(["--manual-clock", clock])
                .env("HOME", &home.0)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("forged-harness starts"),
        );
        drop(forking);
        let mut child = child;
        let pipe = child.0.stderr.take().expect("the stderr pipe");
        let stderr = Arc::new(Mutex::new(String::new()));
        let (ready, seen) = channel();
        let kept = stderr.clone();
        // The reader keeps the pipe drained for the process's life, so the daemon never
        // blocks on a full pipe, and ends at the pipe's end, when the process is killed.
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines() {
                let Ok(line) = line else { break };
                let is_ready = line == READY;
                {
                    let mut kept = kept.lock().expect("the stderr");
                    kept.push_str(&line);
                    kept.push('\n');
                }
                if is_ready {
                    let _ = ready.send(true);
                }
            }
            let _ = ready.send(false);
        });
        let said = || stderr.lock().expect("the stderr").clone();
        match seen.recv_timeout(BOUND) {
            Ok(true) => {}
            Ok(false) | Err(RecvTimeoutError::Disconnected) => {
                panic!("forged-harness ended before it was ready:\n{}", said())
            }
            Err(RecvTimeoutError::Timeout) => {
                panic!("forged-harness was not ready within {BOUND:?}:\n{}", said())
            }
        }
        let Some((200, view)) = exchange(&socket, "GET", "/v1/daemon", None) else {
            panic!("forged-harness did not answer GET /v1/daemon:\n{}", said());
        };
        let row = &view["rows"][0];
        let id = row["key"].as_str().expect("the daemon's ID").to_owned();
        let epoch = row["current"]["epoch"].as_i64().expect("the epoch");
        Process {
            home,
            child,
            id,
            epoch,
        }
    }

    fn control_do(&self, method: &str, path: &str, body: Option<&Value>) -> Value {
        match exchange(&Self::control(&self.home.0), method, path, body) {
            Some((200, value)) => value,
            other => panic!("the control socket answered {method} {path} with {other:?}"),
        }
    }

    /// The fake kind's performed starts and stops.
    fn effects(&self) -> u64 {
        self.effects_until(0)
    }

    /// The fake kind's performed starts and stops, once they reach `until`, or as they stand
    /// when the harness's bound on the wait runs out first.
    fn effects_until(&self, until: u64) -> u64 {
        let ledger = self.control_do(
            "GET",
            &format!("/ledger?instance=apple&of=start,stop&until={until}"),
            None,
        );
        ["start", "stop"]
            .iter()
            .map(|a| ledger["effects"][a].as_u64().unwrap_or(0))
            .sum()
    }

    fn now(&self) -> String {
        self.control_do("GET", "/clock", None)["now"]
            .as_str()
            .expect("the clock")
            .to_owned()
    }

    /// Kills the process, as a crash, and answers its home.
    fn kill(self) -> Dir {
        drop(self.child);
        self.home
    }
}

/// What the proxy counts for one daemon ID, across its restarts.
#[derive(Debug, Default, Clone)]
struct Counts {
    intents_posted: u64,
    lookups: u64,
    operations: u64,
    unguarded: u64,
    /// Effects of the processes of this ID that have ended.
    effects_before: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lose {
    None,
    AfterAccepted,
    BeforeAccepted,
}

struct State {
    backend: PathBuf,
    id: String,
    lose: Lose,
    counts: HashMap<String, Counts>,
}

/// The proxy on the core's socket, in front of the harness now answering.
struct Proxy {
    socket: PathBuf,
    state: Arc<Mutex<State>>,
    listening: Mutex<Option<(Arc<AtomicBool>, JoinHandle<()>)>>,
}

impl Proxy {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("the proxy's state")
    }

    fn listen(&self) {
        let _ = std::fs::remove_file(&self.socket);
        let listener = UnixListener::bind(&self.socket).expect("the proxy binds");
        let stop = Arc::new(AtomicBool::new(false));
        let state = self.state.clone();
        let stopping = stop.clone();
        let socket = self.socket.clone();
        // The accept blocks; a retire sets the flag, then connects once to wake it.
        let thread = std::thread::spawn(move || {
            for client in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                let Ok(client) = client else { break };
                let state = state.clone();
                std::thread::spawn(move || serve(client, &state));
            }
            drop(listener);
            let _ = std::fs::remove_file(&socket);
        });
        *self.listening.lock().expect("the listener") = Some((stop, thread));
    }

    /// The socket disappears: nothing connects until it returns.
    fn retire(&self) {
        if let Some((stop, thread)) = self.listening.lock().expect("the listener").take() {
            stop.store(true, Ordering::Release);
            let _ = UnixStream::connect(&self.socket);
            let _ = thread.join();
        }
    }
}

/// Reads one request from the core: its head and its body by `Content-Length`.
fn read_request(client: &mut UnixStream) -> Option<Vec<u8>> {
    client.set_read_timeout(Some(BOUND)).ok()?;
    let mut request = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            if request.len() >= end + 4 + length {
                return Some(request);
            }
        }
        let n = client.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        request.extend_from_slice(&buf[..n]);
    }
}

/// The request with `Connection: keep-alive` asked as `Connection: close`.
fn close_upstream(request: &[u8]) -> Vec<u8> {
    let (from, to) = (
        &b"\r\nConnection: keep-alive\r\n"[..],
        &b"\r\nConnection: close\r\n"[..],
    );
    match request.windows(from.len()).position(|w| w == from) {
        Some(at) => [&request[..at], to, &request[at + from.len()..]].concat(),
        None => request.to_vec(),
    }
}

/// Serves one connection: counts the request, applies a lost answer, and passes it to the
/// harness now answering.
fn serve(mut client: UnixStream, state: &Mutex<State>) {
    let Some(request) = read_request(&mut client) else {
        return;
    };
    let head = String::from_utf8_lossy(&request).to_string();
    let first = head.lines().next().unwrap_or_default().to_owned();
    let lower = head.to_ascii_lowercase();
    let guarded = lower.contains("\r\nx-sw-api: 1\r\n") && !lower.contains("\r\norigin:");
    let posted = first.starts_with("POST /v1/intents ");
    let lookup = first.starts_with("GET /v1/intents/");
    let (backend, id, lose) = {
        let mut s = state.lock().expect("the proxy's state");
        let id = s.id.clone();
        let counts = s.counts.entry(id.clone()).or_default();
        if !guarded {
            counts.unguarded += 1;
        }
        if posted {
            counts.intents_posted += 1;
        }
        if lookup {
            counts.lookups += 1;
        }
        let lose = if posted {
            std::mem::replace(&mut s.lose, Lose::None)
        } else {
            Lose::None
        };
        (s.backend.clone(), id, lose)
    };
    if lose == Lose::BeforeAccepted {
        // The request arrived and the daemon died before it read it.
        return;
    }
    let Ok(mut upstream) = UnixStream::connect(&backend) else {
        return;
    };
    // The proxy carries one request per connection and reads the answer to its end, so it
    // asks the daemon to close: the core's keep-alive then sees `Connection: close` too.
    let request = close_upstream(&request);
    if upstream.write_all(&request).is_err() {
        return;
    }
    if !posted {
        // Passed on as it arrives, so an event stream reaches the core frame by frame.
        let _ = std::io::copy(&mut upstream, &mut client);
        return;
    }
    let mut answer = Vec::new();
    if upstream.read_to_end(&mut answer).is_err() {
        return;
    }
    if posted && split(&answer).is_some_and(|(status, _)| status == 202) {
        let mut s = state.lock().expect("the proxy's state");
        s.counts.entry(id).or_default().operations += 1;
    }
    if lose == Lose::AfterAccepted {
        // Accepted, and the answer is lost on the way back.
        return;
    }
    let _ = client.write_all(&answer);
}

/// The daemons of one replay: the harness now answering and the proxy in front of it.
pub(crate) struct Live {
    binary: PathBuf,
    proxy: Proxy,
    now: Mutex<Option<Process>>,
    /// Fixture IDs and the real IDs they stand for.
    aliases: Mutex<HashMap<String, String>>,
}

impl Live {
    /// Starts the fixture's daemon on its clock behind a proxy on `socket`.
    pub(crate) fn start(
        binary: PathBuf,
        socket: PathBuf,
        fixture_daemon: &str,
        clock: &str,
    ) -> Live {
        let process = Process::launch(&binary, Dir::new("fh"), clock);
        // The first start of the fixture's machine is held after its effect.
        process.control_do(
            "POST",
            "/faults",
            Some(&json!({"instance": "apple", "kind": "hang_after", "action": "start", "resource": "int-9313"})),
        );
        let live = Live {
            binary,
            proxy: Proxy {
                socket,
                state: Arc::new(Mutex::new(State {
                    backend: Process::socket(&process.home.0),
                    id: process.id.clone(),
                    lose: Lose::None,
                    counts: HashMap::new(),
                })),
                listening: Mutex::new(None),
            },
            aliases: Mutex::new(HashMap::from([(
                fixture_daemon.to_owned(),
                process.id.clone(),
            )])),
            now: Mutex::new(Some(process)),
        };
        live.proxy.listen();
        live
    }

    fn process(&self) -> MutexGuard<'_, Option<Process>> {
        self.now.lock().expect("the process")
    }

    /// Moves the harness's clock with the client's.
    pub(crate) fn advance(&self, ms: u64) {
        if ms == 0 {
            return;
        }
        if let Some(p) = self.process().as_ref() {
            p.control_do(
                "POST",
                "/clock/advance",
                Some(&json!({"seconds": ms / 1000})),
            );
        }
    }

    /// Applies one of the fixture's daemon faults. A restart or replace whose epoch is not
    /// the fixture's is answered as a failure.
    pub(crate) fn apply(&self, fault: &DaemonFault) -> Result<(), String> {
        match fault {
            DaemonFault::DropAfterAccepted => self.proxy.state().lose = Lose::AfterAccepted,
            DaemonFault::DropBeforeAccepted => self.proxy.state().lose = Lose::BeforeAccepted,
            DaemonFault::Partition => self.proxy.retire(),
            DaemonFault::Heal => self.proxy.listen(),
            DaemonFault::Restart { epoch } => {
                let (home, clock) = self.end();
                let process = Process::launch(&self.binary, home, &clock);
                return self.answering(process, None, *epoch);
            }
            DaemonFault::Replace { id, epoch } => {
                let (_, clock) = self.end();
                let process = Process::launch(&self.binary, Dir::new("fh"), &clock);
                return self.answering(process, Some(id), *epoch);
            }
        }
        Ok(())
    }

    /// Ends the process answering now, carrying its effects, and answers its home and clock.
    fn end(&self) -> (Dir, String) {
        let process = self.process().take().expect("a harness answers");
        let effects = process.effects();
        let clock = process.now();
        self.proxy
            .state()
            .counts
            .entry(process.id.clone())
            .or_default()
            .effects_before += effects;
        (process.kill(), clock)
    }

    fn answering(
        &self,
        process: Process,
        named: Option<&String>,
        epoch: i64,
    ) -> Result<(), String> {
        {
            let mut s = self.proxy.state();
            s.backend = Process::socket(&process.home.0);
            s.id = process.id.clone();
            s.lose = Lose::None;
        }
        if let Some(named) = named {
            self.aliases
                .lock()
                .expect("the aliases")
                .insert(named.clone(), process.id.clone());
        }
        let got = process.epoch;
        *self.process() = Some(process);
        if got == epoch {
            Ok(())
        } else {
            Err(format!("the harness started at epoch {got}, not {epoch}"))
        }
    }

    /// What the daemon now answering has done. Effects run after the answer, so the effects
    /// the step expects are waited for: the harness's ledger read blocks until they are
    /// reached, woken by each effect, or answers them as they stand at its bound.
    pub(crate) fn counters(&self, want: &ExpectedDaemon) -> DaemonCounters {
        let process = self.process();
        let process = process.as_ref().expect("a harness answers");
        let counts = self
            .proxy
            .state()
            .counts
            .get(&process.id)
            .cloned()
            .unwrap_or_default();
        let until = want
            .effects
            .map_or(0, |w| w.saturating_sub(counts.effects_before));
        DaemonCounters {
            id: process.id.clone(),
            epoch: process.epoch,
            intents_posted: counts.intents_posted,
            lookups: counts.lookups,
            operations: counts.operations,
            effects: counts.effects_before + process.effects_until(until),
            unguarded: counts.unguarded,
            stream_afters: Vec::new(),
            give_ways: 0,
        }
    }

    /// Each daemon's counts, for the test's log: Intents posted, lookups, Operations and the
    /// effects of its ended processes.
    pub(crate) fn summary(&self) -> String {
        let state = self.proxy.state();
        let mut lines: Vec<String> = state
            .counts
            .iter()
            .map(|(id, c)| {
                format!(
                    "{id}: {} posted, {} lookups, {} Operations, {} effects before its last start",
                    c.intents_posted, c.lookups, c.operations, c.effects_before
                )
            })
            .collect();
        lines.sort();
        lines.join("; ")
    }

    /// Requests without the API header, or with an Origin, across every daemon.
    pub(crate) fn unguarded(&self) -> u64 {
        self.proxy
            .state()
            .counts
            .values()
            .map(|c| c.unguarded)
            .sum()
    }

    /// Whether `actual` is what the fixture's `named` stands for: the real ID bound to it,
    /// or, the first time it is compared, bound now.
    pub(crate) fn names(&self, named: &str, actual: &str) -> bool {
        let mut aliases = self.aliases.lock().expect("the aliases");
        let bound = aliases
            .entry(named.to_owned())
            .or_insert_with(|| actual.to_owned());
        bound == actual
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.proxy.retire();
        if let Some(process) = self.process().take() {
            process.kill();
        }
    }
}

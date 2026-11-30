//! The workspace worker: `sw-guestd --worker`, started by the root agent for one guest
//! user with that user's identity already applied. It serves protocol v2 calls that the agent
//! relays over the socket on its stdin, each on its own thread (at most [`MAX_CONCURRENT`]
//! running at once). A call past [`MAX_ADMITTED`] calls or [`MAX_ADMITTED_BYTES`] bytes in the
//! worker is refused as `busy` before any thread starts for it. A call cancelled before it runs
//! is not run, and a reply too large for one message becomes a `reply_too_large` failure. The
//! worker ends when the agent closes the socket. It refuses to run as root.

use crate::exec_warm::{self, Cancel, Login};
use crate::{fs_meta, fs_patch, fs_read, fs_search};
use std::collections::HashMap;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};
use sw_guest_protocol::jsonw::DecodeError;
use sw_guest_protocol::v2::{self, Assembler, CALL, CANCEL, FAILURE, Failure, MAX_MESSAGE, RESULT};
use sw_guest_protocol::wire::{
    ExecRequest, ListRequest, PatchRequest, Problem, ReadRequest, SearchRequest, StatRequest, Wire,
};

pub(crate) const MAX_CONCURRENT: usize = 16;
/// Calls the worker holds at once, running or waiting for a slot.
pub(crate) const MAX_ADMITTED: usize = 64;
/// Bytes of call messages the worker holds at once.
pub(crate) const MAX_ADMITTED_BYTES: usize = 64 << 20;

/// The worker's entry point; returns the process exit code.
pub(crate) fn run(bases: Vec<String>) -> i32 {
    let mut stderr = io::stderr();
    crate::path_guard::allow_bases(bases);
    if crate::fsys::euid() == 0 {
        let _ = stderr.write_all(b"the workspace worker never runs as root\n");
        return 2;
    }
    if crate::protect::protect().is_err() {
        let _ = stderr.write_all(b"the workspace worker could not disable process dumps\n");
        return 1;
    }
    let home = std::env::var("HOME").unwrap_or_default();
    if !home.starts_with('/') {
        let _ = stderr.write_all(b"the workspace worker needs an absolute HOME\n");
        return 2;
    }
    let login = Login::for_home(home, std::env::var("USER").unwrap_or_default());
    // The agent's end of the socket pair is on stdin; a close-on-exec duplicate keeps it out
    // of every command the worker starts.
    let socket = match io::stdin().as_fd().try_clone_to_owned() {
        Ok(fd) => UnixStream::from(fd),
        Err(_) => return 1,
    };
    serve(socket, login);
    0
}

/// Admission and a counting gate on concurrent calls.
#[derive(Debug, Default)]
struct Slots {
    state: Mutex<Counts>,
    freed: Condvar,
}

#[derive(Debug, Default)]
struct Counts {
    running: usize,
    admitted: usize,
    bytes: usize,
}

impl Slots {
    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Admits a call of `bytes`, or refuses it when the worker holds too much already.
    fn admit(&self, bytes: usize) -> bool {
        let mut counts = self.counts();
        if counts.admitted >= MAX_ADMITTED || counts.bytes + bytes > MAX_ADMITTED_BYTES {
            return false;
        }
        counts.admitted += 1;
        counts.bytes += bytes;
        true
    }

    fn release(&self, bytes: usize) {
        let mut counts = self.counts();
        counts.admitted -= 1;
        counts.bytes -= bytes;
    }

    fn take(&self) {
        let mut counts = self.counts();
        while counts.running >= MAX_CONCURRENT {
            counts = self.freed.wait(counts).unwrap_or_else(|e| e.into_inner());
        }
        counts.running += 1;
    }

    fn give(&self) {
        self.counts().running -= 1;
        self.freed.notify_one();
    }
}

struct Shared {
    login: Login,
    writer: Mutex<UnixStream>,
    calls: Mutex<HashMap<u32, Arc<Cancel>>>,
    slots: Slots,
}

impl Shared {
    /// Sends one message. One too large for the wire is never dropped silently: the call gets a
    /// small `reply_too_large` failure instead, as nothing of it was written.
    fn send(&self, stream: u32, kind: u8, data: &[u8]) {
        let write = |frame: &[u8]| {
            self.writer
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write_all(frame)
        };
        if data.len() > MAX_MESSAGE {
            let message = format!(
                "the reply is {} bytes, over the {MAX_MESSAGE}-byte message limit",
                data.len()
            );
            let failure = Failure::new("reply_too_large", message).encode();
            let _ = v2::for_each_frame(stream, FAILURE, &failure, write);
            return;
        }
        let _ = v2::for_each_frame(stream, kind, data, write);
    }

    fn forget(&self, stream: u32) {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&stream);
    }

    /// Runs one admitted call on its own thread's turn and replies.
    fn answer(&self, stream: u32, data: &[u8], cancel: &Cancel) {
        let reply = if cancel.cancelled() {
            Err(Problem::new(
                "cancelled",
                "the call was cancelled before it ran",
            ))
        } else {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                dispatch(&self.login, data, cancel)
            }))
            .unwrap_or_else(|_| Err(Problem::new("internal", "the worker failed this call")))
        };
        self.forget(stream);
        match reply {
            Ok(result) => self.send(stream, RESULT, &result),
            Err(problem) => self.send(
                stream,
                FAILURE,
                &Failure::new(&problem.code, problem.message).encode(),
            ),
        }
    }
}

/// Serves calls from `socket` until it closes, then cancels the calls still running.
pub(crate) fn serve(socket: UnixStream, login: Login) {
    let Ok(writer) = socket.try_clone() else {
        return;
    };
    let shared = Arc::new(Shared {
        login,
        writer: Mutex::new(writer),
        calls: Mutex::new(HashMap::new()),
        slots: Slots::default(),
    });
    let mut reader = socket;
    let mut assembler = Assembler::new();
    loop {
        let message = v2::read_frame(&mut reader).and_then(|(h, d)| assembler.push(h, d));
        let (stream, kind, data) = match message {
            Ok(Some(message)) => message,
            Ok(None) => continue,
            Err(_) => break,
        };
        match kind {
            CALL => start(&shared, stream, data),
            CANCEL => {
                let call = shared
                    .calls
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&stream)
                    .cloned();
                if let Some(cancel) = call {
                    cancel.cancel();
                }
            }
            _ => {}
        }
    }
    let running: Vec<Arc<Cancel>> = shared
        .calls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for cancel in running {
        cancel.cancel();
    }
}

fn start(shared: &Arc<Shared>, stream: u32, data: Vec<u8>) {
    let bytes = data.len();
    if !shared.slots.admit(bytes) {
        let busy = Failure::new("busy", "the worker holds too many calls; retry later");
        return shared.send(stream, FAILURE, &busy.encode());
    }
    let cancel = Arc::new(Cancel::default());
    shared
        .calls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(stream, Arc::clone(&cancel));
    let call = Arc::clone(shared);
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(spawn): one admitted call's thread, detached; it ends with its call"
    )]
    let spawned = std::thread::Builder::new().spawn(move || {
        // Waiting here, not in the reader, keeps cancels flowing while every slot is busy.
        call.slots.take();
        call.answer(stream, &data, &cancel);
        call.slots.give();
        call.slots.release(bytes);
    });
    if spawned.is_err() {
        shared.forget(stream);
        shared.slots.release(bytes);
        shared.send(
            stream,
            FAILURE,
            &Failure::new("busy", "the worker could not start a thread").encode(),
        );
    }
}

fn params<T: Wire>(value: sw_guest_protocol::json::Value) -> Result<T, Problem> {
    T::decode(value).map_err(|DecodeError(message)| Problem::new("invalid_params", message))
}

/// Runs one call: its JSON result, or why it failed as a whole.
pub(crate) fn dispatch(login: &Login, data: &[u8], cancel: &Cancel) -> Result<Vec<u8>, Problem> {
    let call = v2::decode_call(data).map_err(|e| Problem::new("invalid_call", e.0))?;
    let home = login.home.as_str();
    match call.method.as_str() {
        "fs.read" => {
            fs_read::handle(home, &params::<ReadRequest>(call.params)?).map(|r| r.encode())
        }
        "fs.patch" => fs_patch::handle(home, &params::<PatchRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        "fs.search" => fs_search::handle(
            home,
            &login.path,
            login.rg.as_deref(),
            &params::<SearchRequest>(call.params)?,
        )
        .map(|r| r.encode()),
        "fs.stat" => fs_meta::stat(home, &params::<StatRequest>(call.params)?).map(|r| r.encode()),
        "fs.list" => fs_meta::list(home, &params::<ListRequest>(call.params)?).map(|r| r.encode()),
        "exec.warm" => exec_warm::handle(login, &params::<ExecRequest>(call.params)?, cancel)
            .map(|r| r.encode()),
        other => Err(Problem::new(
            "unknown_method",
            format!("the worker does not serve {other:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use sw_guest_protocol::mux::{CallError, MuxClient};
    use sw_guest_protocol::request::Ready;
    use sw_guest_protocol::wire::{ExecResponse, ReadItem, ReadResponse};

    const WAIT: Option<Duration> = Some(Duration::from_secs(20));

    fn shared_pair() -> (Arc<Shared>, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let shared = Arc::new(Shared {
            login: Login {
                home: "/".into(),
                user: "tester".into(),
                path: "/usr/bin:/bin".into(),
                rg: None,
            },
            writer: Mutex::new(ours),
            calls: Mutex::new(HashMap::new()),
            slots: Slots::default(),
        });
        (shared, theirs)
    }

    fn reply(stream: &mut UnixStream) -> (u32, u8, Vec<u8>) {
        let mut assembler = Assembler::new();
        loop {
            let (header, data) = v2::read_frame(stream).unwrap();
            if let Some(message) = assembler.push(header, data).unwrap() {
                return message;
            }
        }
    }

    #[test]
    fn a_cancelled_call_is_not_run_and_an_oversized_reply_fails_typed() {
        let (shared, mut theirs) = shared_pair();
        let cancel = Cancel::default();
        cancel.cancel();
        let call = v2::encode_call("exec.warm", "", br#"{"argv":["touch","/tmp/x"]}"#);
        shared.answer(3, &call, &cancel);
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (3, FAILURE));
        assert_eq!(Failure::decode(&data).code, "cancelled");
        shared.send(5, RESULT, &vec![b' '; MAX_MESSAGE + 1]);
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (5, FAILURE));
        assert_eq!(Failure::decode(&data).code, "reply_too_large");
    }

    #[test]
    fn admission_is_bounded_before_a_thread_starts() {
        let slots = Slots::default();
        for _ in 0..MAX_ADMITTED {
            assert!(slots.admit(1));
        }
        assert!(!slots.admit(1), "past the call count");
        slots.release(1);
        assert!(!slots.admit(MAX_ADMITTED_BYTES), "past the byte count");
        assert!(slots.admit(1));
        let (shared, mut theirs) = shared_pair();
        for _ in 0..MAX_ADMITTED {
            assert!(shared.slots.admit(0));
        }
        start(&shared, 9, v2::encode_call("fs.read", "", b"{}"));
        let (stream, kind, data) = reply(&mut theirs);
        assert_eq!((stream, kind), (9, FAILURE));
        assert_eq!(Failure::decode(&data).code, "busy");
        assert!(shared.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn calls_multiplex_and_a_blocked_step_does_not_hold_up_reads() {
        let base = std::env::temp_dir().join(format!("forge-worker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(base.join("a.txt"), "alpha\n").unwrap();
        let fifo = base.join("gate");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let (host, guest) = UnixStream::pair().unwrap();
        let login = Login {
            home: base.to_str().unwrap().into(),
            user: "tester".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            rg: fs_search::find_rg("/usr/local/bin:/usr/bin:/bin"),
        };
        let server = std::thread::spawn(move || serve(guest, login));
        let closer = host.try_clone().unwrap();
        let client = MuxClient::from_parts(
            host.try_clone().unwrap(),
            host,
            Ready::default(),
            Some(Box::new(move || {
                let _ = closer.shutdown(std::net::Shutdown::Both);
            })),
        )
        .unwrap();
        // The step blocks until the test opens the FIFO, after every read has answered.
        let gated = ExecRequest::from_json(br#"{"root":"","argv":["cat","gate"]}"#).unwrap();
        let blocked = client.start("exec.warm", "", &gated.encode()).unwrap();
        let read = ReadRequest {
            items: vec![ReadItem {
                path: "a.txt".into(),
                ..ReadItem::default()
            }],
            ..ReadRequest::default()
        };
        let pending: Vec<_> = (0..24)
            .map(|_| client.start("fs.read", "", &read.encode()).unwrap())
            .collect();
        for call in pending {
            let reply = ReadResponse::from_json(&call.wait(WAIT).unwrap()).unwrap();
            assert_eq!(reply.items[0].content, "alpha\n");
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test: opening the FIFO releases the step"
        )]
        std::fs::write(&fifo, "released\n").unwrap();
        let done = ExecResponse::from_json(&blocked.wait(WAIT).unwrap()).unwrap();
        assert_eq!(
            (done.ok, done.steps[0].stdout.as_str()),
            (true, "released\n")
        );
        for (method, params, code) in [
            ("fs.rename", "{}", "unknown_method"),
            ("fs.read", r#"{"itemz":[]}"#, "invalid_params"),
            ("fs.read", r#"{"root":"../x","items":[]}"#, "escape_refused"),
        ] {
            match client.call(method, "", params.as_bytes(), WAIT) {
                Err(CallError::Failure(failure)) => assert_eq!(failure.code, code),
                other => panic!("{method}: {other:?}"),
            }
        }
        drop(client);
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_caches_rg_lookup_once_at_startup() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("forge-worker-rg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let bin = base.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        let fake_rg = bin.join("rg");
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture under the temporary directory"
        )]
        std::fs::write(&fake_rg, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&fake_rg, std::fs::Permissions::from_mode(0o755)).unwrap();

        let login = Login::for_home(base.to_str().unwrap().into(), "tester".into());
        assert_eq!(login.rg.as_deref(), Some(fake_rg.to_str().unwrap()));
        // Calling dispatch reuses the cached rg binary without rescanning PATH.
        let req = v2::encode_call(
            "fs.search",
            "",
            &SearchRequest {
                root: String::new(),
                pattern: "needle".into(),
                engine: Some("rg".into()),
                ..SearchRequest::default()
            }
            .encode(),
        );
        let reply = dispatch(&login, &req, &Cancel::default()).unwrap();
        let decoded = sw_guest_protocol::wire::SearchResponse::from_json(&reply).unwrap();
        assert_eq!(decoded.engine, "rg");
        let _ = std::fs::remove_dir_all(&base);
    }
}

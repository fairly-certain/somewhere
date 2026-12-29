use std::io::Cursor;
use std::sync::atomic::AtomicUsize;

use super::*;
use crate::bundle::{PERMITTED, embedded_manifest};

struct StaticTransport {
    status: u16,
    body: &'static [u8],
}

impl Transport for StaticTransport {
    fn get(&self, _req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
        Ok(HttpResponse {
            status: self.status,
            body: self.body.to_vec(),
        })
    }
}

struct RecordingTransport {
    calls: Arc<AtomicUsize>,
    last_timeout: Arc<Mutex<Option<Duration>>>,
}

impl Transport for RecordingTransport {
    fn get(&self, req: &HttpRequest<'_>) -> Result<HttpResponse, String> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.last_timeout.lock() {
            *guard = req.timeout;
        }
        Ok(HttpResponse {
            status: 200,
            body: b"ok".to_vec(),
        })
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| std::io::Error::other("poisoned"))?;
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn from_std_duration<T>(d: Duration, _witness: &T) -> T
where
    T: TryFrom<Duration>,
    T::Error: std::fmt::Debug,
{
    T::try_from(d).expect("signed duration")
}

fn deadline_after(delta: Duration) -> String {
    let now = now_utc();
    let zero = now.duration_since(now);
    now.checked_add(from_std_duration(delta, &zero))
        .expect("future deadline")
        .to_string()
}

struct ChanReader {
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for ChanReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos >= self.buf.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.buf = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

struct ChanWriter(std::sync::mpsc::Sender<Vec<u8>>);

impl Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .send(buf.to_vec())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn hello_probe_refusal_and_permitted_fetch() {
    let (manifest, digest) = embedded_manifest().expect("manifest");
    let probe_cap = manifest.provides[0].capability.clone();
    let deadline = deadline_after(Duration::from_secs(60));
    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"hello","params":{"protocol":{"min":1,"max":1}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"probe","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"invoke","params":{"operation":"op_1","capability":"unknown.cap.v1","arguments":{},"pinned":{},"deadline":deadline}}),
        json!({"jsonrpc":"2.0","id":4,"method":"invoke","params":{"operation":"op_2","capability":probe_cap,"arguments":{"url":"http://example.com/"},"pinned":{},"deadline":deadline}}),
        json!({"jsonrpc":"2.0","id":5,"method":"invoke","params":{"operation":"op_3","capability":probe_cap,"arguments":{"url":PERMITTED,"expect_status":200},"pinned":{},"deadline":deadline}}),
        json!({"jsonrpc":"2.0","id":6,"method":"bogus","params":{}}),
    ];
    let mut raw_in = String::new();
    for r in reqs {
        raw_in.push_str(&r.to_string());
        raw_in.push('\n');
    }
    let mut input = Cursor::new(raw_in.into_bytes());
    let out_buf = SharedBuf::default();
    let mut err_buf = Vec::new();
    run(
        &mut input,
        Box::new(out_buf.clone()),
        &mut err_buf,
        Config {
            manifest: manifest.clone(),
            digest: digest.to_string(),
            mode: Mode::Serve,
            transport: Some(Arc::new(StaticTransport {
                status: 200,
                body: b"<!doctype html>",
            })),
        },
    )
    .expect("run");

    let out_bytes = out_buf.0.lock().expect("lock").clone();
    let lines: Vec<Message> = out_bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("valid json-rpc"))
        .collect();
    let by_id = |id: i64| lines.iter().find(|m| m.id == Some(id)).expect("reply");

    let hello: HelloResult =
        serde_json::from_value(by_id(1).result.clone().expect("hello result")).expect("decode");
    assert_eq!(hello.protocol, VERSION);
    assert_eq!(hello.bundle, digest.to_string());
    assert_eq!(hello.capabilities.len(), 2);

    let probe: ProbeResult =
        serde_json::from_value(by_id(2).result.clone().expect("probe result")).expect("decode");
    assert!(probe.ready);

    let unk = by_id(3).error.as_ref().expect("unknown error");
    assert_eq!(unk.code, crate::protocol::CODE_FAILED);
    assert_eq!(
        unk.data.as_ref().map(|d| d.reason.as_str()),
        Some("TESTCONN_CAPABILITY")
    );

    let denied = by_id(4).error.as_ref().expect("not permitted");
    assert_eq!(
        denied.data.as_ref().map(|d| d.reason.as_str()),
        Some("TESTCONN_NOT_PERMITTED")
    );

    let ok_res: InvokeResult =
        serde_json::from_value(by_id(5).result.clone().expect("invoke result")).expect("decode");
    assert_eq!(ok_res.data["status"], 200);
    assert_eq!(ok_res.data["matched"], true);
    assert_eq!(
        ok_res
            .spill
            .as_ref()
            .and_then(|s| s.get("body"))
            .map(String::as_str),
        Some("<!doctype html>")
    );

    let bogus = by_id(6).error.as_ref().expect("method not found");
    assert_eq!(bogus.code, CODE_METHOD_NOT_FOUND);
}

#[test]
fn confirm_asks_host_and_aborts_when_cancelled() {
    let (manifest, digest) = embedded_manifest().expect("manifest");
    let confirm_cap = manifest.provides[1].capability.clone();
    let deadline = deadline_after(Duration::from_secs(60));
    let (host_to_proc_tx, host_to_proc_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (proc_to_host_tx, proc_to_host_rx) = std::sync::mpsc::channel::<Vec<u8>>();

    let mut reader = ChanReader {
        rx: host_to_proc_rx,
        buf: Vec::new(),
        pos: 0,
    };
    let mut err_buf = Vec::new();
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            run(
                &mut reader,
                Box::new(ChanWriter(proc_to_host_tx)),
                &mut err_buf,
                Config {
                    manifest: manifest.clone(),
                    digest: digest.to_string(),
                    mode: Mode::Serve,
                    transport: Some(Arc::new(StaticTransport {
                        status: 200,
                        body: b"should-not-fetch",
                    })),
                },
            )
        });

        let invoke = json!({
            "jsonrpc":"2.0","id":10,"method":"invoke",
            "params":{
                "operation":"op_confirm",
                "capability":confirm_cap,
                "arguments":{"url":PERMITTED},
                "pinned":{},
                "deadline":deadline
            }
        });
        host_to_proc_tx
            .send(format!("{invoke}\n").into_bytes())
            .expect("send invoke");

        let mut received = Vec::new();
        let ask_msg = 'find_ask: loop {
            let chunk = proc_to_host_rx.recv().expect("chunk");
            received.extend_from_slice(&chunk);
            while let Some(pos) = received.iter().position(|&b| b == b'\n') {
                let line: Message = serde_json::from_slice(&received[..pos]).expect("json");
                received.drain(..=pos);
                if line.method.as_deref() == Some(METHOD_ASK) {
                    break 'find_ask line;
                }
            }
        };
        let ask: AskParams =
            serde_json::from_value(ask_msg.params.expect("ask params")).expect("decode ask");
        assert_eq!(ask.operation, "op_confirm");
        assert_eq!(ask.kind, "confirm");
        assert_eq!(ask.place, "app");
        assert_eq!(ask.secret_path, "none");
        assert_eq!(ask.expiry_seconds, ASK_EXPIRY);
        assert!(ask.purpose.contains(PERMITTED));

        let reply = json!({
            "jsonrpc": "2.0",
            "id": ask_msg.id.expect("ask id"),
            "result": {
                "outcome": crate::protocol::ASK_CANCELLED,
                "attempt": "attempt-1"
            }
        });
        host_to_proc_tx
            .send(format!("{reply}\n").into_bytes())
            .expect("send ask reply");

        let invoke_reply = 'find_reply: loop {
            while let Some(pos) = received.iter().position(|&b| b == b'\n') {
                let line: Message = serde_json::from_slice(&received[..pos]).expect("json");
                received.drain(..=pos);
                if line.id == Some(10) {
                    break 'find_reply line;
                }
            }
            let chunk = proc_to_host_rx.recv().expect("reply chunk");
            received.extend_from_slice(&chunk);
        };
        let rpc_err = invoke_reply.error.expect("confirm error");
        assert_eq!(rpc_err.code, crate::protocol::CODE_FAILED);
        assert_eq!(
            rpc_err.data.as_ref().map(|d| d.reason.as_str()),
            Some("TESTCONN_NOT_CONFIRMED")
        );
        drop(host_to_proc_tx);
        server.join().expect("join").expect("clean exit");
    });
    assert!(String::from_utf8_lossy(&err_buf).contains("nothing was fetched"));
}

#[test]
fn expired_deadline_fails_promptly_without_http_or_ask() {
    let (manifest, digest) = embedded_manifest().expect("manifest");
    let probe_cap = manifest.provides[0].capability.clone();
    let confirm_cap = manifest.provides[1].capability.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let last_timeout = Arc::new(Mutex::new(None));
    let expired = "2000-01-01T00:00:00Z";

    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"invoke","params":{"operation":"op_exp_probe","capability":probe_cap,"arguments":{"url":PERMITTED},"pinned":{},"deadline":expired}}),
        json!({"jsonrpc":"2.0","id":2,"method":"invoke","params":{"operation":"op_exp_confirm","capability":confirm_cap,"arguments":{"url":PERMITTED},"pinned":{},"deadline":expired}}),
    ];
    let mut raw_in = String::new();
    for r in reqs {
        raw_in.push_str(&r.to_string());
        raw_in.push('\n');
    }
    let mut input = Cursor::new(raw_in.into_bytes());
    let out_buf = SharedBuf::default();
    let mut err_buf = Vec::new();
    let started = monotonic_elapsed();
    run(
        &mut input,
        Box::new(out_buf.clone()),
        &mut err_buf,
        Config {
            manifest,
            digest: digest.to_string(),
            mode: Mode::Serve,
            transport: Some(Arc::new(RecordingTransport {
                calls: Arc::clone(&calls),
                last_timeout: Arc::clone(&last_timeout),
            })),
        },
    )
    .expect("run");
    assert!(monotonic_elapsed().saturating_sub(started) < Duration::from_secs(1));
    assert_eq!(calls.load(Ordering::Acquire), 0);

    let out_bytes = out_buf.0.lock().expect("lock").clone();
    let lines: Vec<Message> = out_bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("valid json-rpc"))
        .collect();
    assert!(
        !lines
            .iter()
            .any(|m| m.method.as_deref() == Some(METHOD_ASK))
    );
    for id in [1, 2] {
        let err = lines
            .iter()
            .find(|m| m.id == Some(id))
            .expect("reply")
            .error
            .as_ref()
            .expect("deadline error");
        assert_eq!(
            err.data.as_ref().map(|d| d.reason.as_str()),
            Some("TESTCONN_CANCELLED")
        );
    }
}

#[test]
fn missing_confirmation_aborts_when_deadline_expires() {
    let (manifest, digest) = embedded_manifest().expect("manifest");
    let confirm_cap = manifest.provides[1].capability.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let last_timeout = Arc::new(Mutex::new(None));
    let deadline = deadline_after(Duration::from_millis(150));

    let (host_to_proc_tx, host_to_proc_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let (proc_to_host_tx, proc_to_host_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let mut reader = ChanReader {
        rx: host_to_proc_rx,
        buf: Vec::new(),
        pos: 0,
    };
    let mut err_buf = Vec::new();
    let started = monotonic_elapsed();
    std::thread::scope(|s| {
        let server = s.spawn(|| {
            run(
                &mut reader,
                Box::new(ChanWriter(proc_to_host_tx)),
                &mut err_buf,
                Config {
                    manifest,
                    digest: digest.to_string(),
                    mode: Mode::Serve,
                    transport: Some(Arc::new(RecordingTransport {
                        calls: Arc::clone(&calls),
                        last_timeout: Arc::clone(&last_timeout),
                    })),
                },
            )
        });
        let invoke = json!({
            "jsonrpc":"2.0","id":20,"method":"invoke",
            "params":{
                "operation":"op_ask_timeout",
                "capability":confirm_cap,
                "arguments":{"url":PERMITTED},
                "pinned":{},
                "deadline":deadline
            }
        });
        host_to_proc_tx
            .send(format!("{invoke}\n").into_bytes())
            .expect("send invoke");

        let mut received = Vec::new();
        let reply = 'find_reply: loop {
            while let Some(pos) = received.iter().position(|&b| b == b'\n') {
                let line: Message = serde_json::from_slice(&received[..pos]).expect("json");
                received.drain(..=pos);
                if line.id == Some(20) {
                    break 'find_reply line;
                }
            }
            let chunk = proc_to_host_rx.recv().expect("chunk");
            received.extend_from_slice(&chunk);
        };
        let err = reply.error.expect("ask deadline error");
        assert_eq!(
            err.data.as_ref().map(|d| d.reason.as_str()),
            Some("TESTCONN_ASK")
        );
        assert!(err.message.contains("deadline exceeded"));
        drop(host_to_proc_tx);
        server.join().expect("join").expect("clean exit");
    });
    assert!(monotonic_elapsed().saturating_sub(started) < Duration::from_secs(2));
    assert_eq!(calls.load(Ordering::Acquire), 0);
}

#[test]
fn remaining_deadline_is_forwarded_to_http_transport() {
    let (manifest, digest) = embedded_manifest().expect("manifest");
    let probe_cap = manifest.provides[0].capability.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let last_timeout = Arc::new(Mutex::new(None));
    let deadline = deadline_after(Duration::from_secs(3));
    let req = json!({
        "jsonrpc":"2.0","id":30,"method":"invoke",
        "params":{"operation":"op_rem","capability":probe_cap,"arguments":{"url":PERMITTED},"pinned":{},"deadline":deadline}
    });
    let mut input = Cursor::new(format!("{req}\n").into_bytes());
    let out_buf = SharedBuf::default();
    let mut err_buf = Vec::new();
    run(
        &mut input,
        Box::new(out_buf),
        &mut err_buf,
        Config {
            manifest,
            digest: digest.to_string(),
            mode: Mode::Serve,
            transport: Some(Arc::new(RecordingTransport {
                calls: Arc::clone(&calls),
                last_timeout: Arc::clone(&last_timeout),
            })),
        },
    )
    .expect("run");
    assert_eq!(calls.load(Ordering::Acquire), 1);
    let timeout = (*last_timeout.lock().expect("lock")).expect("timeout set");
    assert!(timeout > Duration::ZERO && timeout <= Duration::from_secs(3));
}

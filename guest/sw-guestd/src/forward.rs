//! Stream forwarders in the guest:
//! - Brokered egress (track D's D2): `127.0.0.1:7700` forwarded to the host broker's socket
//!   (`--forward-broker`), so tools such as git or npm reach
//!   `http://127.0.0.1:7700/<destination>/<path>` while credentials remain on the host.
//! - Host-initiated reverse loopback ingress (`--expose-local` / `--expose-local-unix`):
//!   accepts host-only vsock (or same-UID Unix in local test mode) connections and splices
//!   each stream strictly to `127.0.0.1:<local_port>` with bounded concurrency.

use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

/// Loopback port where the guest's tools reach the broker (`127.0.0.1:7700`).
pub(crate) const LISTEN_PORT: u16 = 7700;

/// Maximum concurrent streams admitted by the reverse loopback forwarder, bounding FD usage.
pub(crate) const MAX_EXPOSE_STREAMS: usize = 64;

/// Where the forwarder reaches the broker: a Unix socket, as a Docker machine's bind mount
/// gives it, or `vsock:<port>`, the host's vsock port, as a Firecracker guest reaches the
/// runtime's relay to the machine's channel (F181).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Unix(String),
    Vsock(u32),
}

impl Target {
    pub(crate) fn parse(text: &str) -> Option<Target> {
        match text.strip_prefix("vsock:") {
            Some(port) => port.parse().ok().filter(|p| *p > 0).map(Target::Vsock),
            None if !text.is_empty() => Some(Target::Unix(text.to_owned())),
            None => None,
        }
    }

    fn connect(&self) -> io::Result<UnixStream> {
        match self {
            Target::Unix(path) => UnixStream::connect(path),
            Target::Vsock(port) => crate::listener::connect_host(*port),
        }
    }
}

/// Where the reverse loopback forwarder accepts host connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExposeSource {
    /// Firecracker vsock port (admits only `VMADDR_CID_HOST`).
    Vsock(u32),
    /// Local test mode: private Unix socket (admits only same-UID peers).
    Unix(String),
}

/// Host-initiated reverse loopback forwarder configuration.
/// Accepted connections always dial `127.0.0.1:<local_port>` and never any remote host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Expose {
    pub(crate) source: ExposeSource,
    pub(crate) local_port: u16,
}

impl Expose {
    /// Parses `<vsock_port>:<local_port>` (both strictly non-zero integers).
    pub(crate) fn parse_vsock(text: &str) -> Option<Self> {
        let (vsock, local) = text.split_once(':')?;
        let vsock_port = vsock.parse::<u32>().ok().filter(|p| *p > 0)?;
        let local_port = local.parse::<u16>().ok().filter(|p| *p > 0)?;
        Some(Self {
            source: ExposeSource::Vsock(vsock_port),
            local_port,
        })
    }

    /// Parses `<socket_path>:<local_port>` where `<socket_path>` is an absolute path
    /// (preventing host overrides) and `<local_port>` is a non-zero `u16`.
    pub(crate) fn parse_unix(text: &str) -> Option<Self> {
        let (path, local) = text.split_once(':')?;
        if !path.starts_with('/') {
            return None;
        }
        let local_port = local.parse::<u16>().ok().filter(|p| *p > 0)?;
        Some(Self {
            source: ExposeSource::Unix(path.to_owned()),
            local_port,
        })
    }
}

/// Shutdown signal for the reverse loopback forwarder (SIGINT/SIGTERM or explicit trigger in tests).
enum Stop {
    Signals(OwnedFd),
    #[cfg(test)]
    Manual(AtomicBool, crate::sys::Wake),
}

impl Stop {
    #[cfg(test)]
    fn new() -> io::Result<Self> {
        Ok(Self::Manual(
            AtomicBool::new(false),
            crate::sys::Wake::new()?,
        ))
    }

    fn fd(&self) -> RawFd {
        match self {
            Self::Signals(fd) => fd.as_raw_fd(),
            #[cfg(test)]
            Self::Manual(_, wake) => wake.fd(),
        }
    }

    fn stopped(&self) -> bool {
        match self {
            Self::Signals(fd) => crate::listener::signal_pending(fd.as_raw_fd()),
            #[cfg(test)]
            Self::Manual(flag, _) => flag.load(Ordering::SeqCst),
        }
    }

    #[cfg(test)]
    fn trigger(&self) {
        if let Self::Manual(flag, wake) = self {
            flag.store(true, Ordering::SeqCst);
            wake.signal();
        }
    }
}

/// Accepts on `127.0.0.1:<port>` and forwards each connection to `target` until the listener fails.
pub(crate) fn serve(port: u16, target: &Target) -> io::Result<()> {
    let listener = crate::listener::listen_loopback(port)?;
    thread::scope(|scope| {
        loop {
            let Ok(peer) = crate::listener::accept_stream(&listener) else {
                continue;
            };
            let target = target.clone();
            scope.spawn(move || {
                if let Ok(unix) = target.connect() {
                    let _ = pipe(peer, unix);
                }
            });
        }
    })
}

/// Bounded concurrency gate for reverse-forwarded streams.
struct StreamSlots {
    max: usize,
    active: Mutex<usize>,
    changed: Condvar,
}

impl StreamSlots {
    fn new(max: usize) -> Self {
        Self {
            max,
            active: Mutex::new(0),
            changed: Condvar::new(),
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<StreamGuard> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if *active >= self.max {
            return None;
        }
        *active += 1;
        Some(StreamGuard {
            slots: Arc::clone(self),
        })
    }

    #[cfg(test)]
    fn wait_below(&self, limit: usize) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active >= limit {
            active = self.changed.wait(active).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct StreamGuard {
    slots: Arc<StreamSlots>,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut active = self.slots.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.slots.changed.notify_all();
    }
}

/// Listens on host-only vsock (or a private Unix socket in test mode) and splices each
/// admitted connection strictly to `127.0.0.1:<local_port>`, bounded to [`MAX_EXPOSE_STREAMS`].
pub(crate) fn serve_expose(expose: &Expose) -> io::Result<()> {
    // Install shutdown handling before exposing a listening socket.
    let stop = Stop::Signals(crate::listener::open_signals()?);
    let listener = match &expose.source {
        ExposeSource::Vsock(port) => {
            crate::protect::protect()?;
            crate::listener::listen_vsock(*port)?
        }
        ExposeSource::Unix(path) => crate::listener::listen_unix(path)?,
    };
    serve_expose_loop(
        listener,
        expose.local_port,
        Arc::new(StreamSlots::new(MAX_EXPOSE_STREAMS)),
        &stop,
    )
}

fn serve_expose_loop(
    listener: crate::listener::Listener,
    local_port: u16,
    slots: Arc<StreamSlots>,
    stop: &Stop,
) -> io::Result<()> {
    thread::scope(|scope| {
        let result = loop {
            if let Err(e) = crate::sys::wait(listener.fd(), libc::POLLIN, Some(stop.fd()), None) {
                break Err(e);
            }
            if stop.stopped() {
                break Ok(());
            }
            let fd = match listener.accept() {
                Ok(Some(fd)) => fd,
                Ok(None) => continue,
                Err(e) => break Err(e),
            };
            let Some(guard) = slots.try_acquire() else {
                // Concurrency cap reached: close immediately so a flood cannot exhaust FDs.
                drop(fd);
                continue;
            };
            let peer = UnixStream::from(fd);
            let spawned = thread::Builder::new().spawn_scoped(scope, move || {
                let _guard = guard;
                if let Ok(local) = crate::listener::connect_loopback(local_port) {
                    let _ = pipe(local, peer);
                }
            });
            if spawned.is_err() {
                // Guard and peer drop here, releasing the slot and descriptor.
            }
        };
        drop(listener);
        result
    })
}

/// Copies one half of a stream pair until EOF, then shuts down the destination write half.
fn copy_half(mut reader: UnixStream, mut writer: UnixStream) {
    let mut buf = [0u8; 16 << 10];
    while let Ok(n @ 1..) = reader.read(&mut buf) {
        if writer.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = writer.shutdown(Shutdown::Write);
}

/// Copies both ways until each side ends, closing each write half as its reader ends.
fn pipe(left: UnixStream, right: UnixStream) -> io::Result<()> {
    let (left_read, left_write) = (left.try_clone()?, left);
    let (right_read, right_write) = (right.try_clone()?, right);
    thread::scope(|scope| {
        scope.spawn(move || copy_half(left_read, right_write));
        copy_half(right_read, left_write);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn a_target_is_a_socket_path_or_the_hosts_vsock_port() {
        assert_eq!(
            Target::parse("/run/sw/broker.sock"),
            Some(Target::Unix("/run/sw/broker.sock".into()))
        );
        assert_eq!(Target::parse("vsock:7700"), Some(Target::Vsock(7700)));
        assert_eq!(Target::parse("vsock:0"), None);
        assert_eq!(Target::parse("vsock:x"), None);
        assert_eq!(Target::parse(""), None);
    }

    #[test]
    fn expose_specs_parse_and_reject_invalid_ports_or_host_overrides() {
        assert_eq!(
            Expose::parse_vsock("7710:3773"),
            Some(Expose {
                source: ExposeSource::Vsock(7710),
                local_port: 3773,
            })
        );
        assert_eq!(
            Expose::parse_vsock("1025:65535"),
            Some(Expose {
                source: ExposeSource::Vsock(1025),
                local_port: 65535,
            })
        );
        for bad in [
            "",
            "7710",
            ":3773",
            "7710:",
            "0:3773",
            "7710:0",
            "0:0",
            "7710:65536",
            "abc:3773",
            "7710:abc",
            "7710:127.0.0.1:3773",
            "7710:10.0.0.1:3773",
            "0.0.0.0:7710:3773",
            "localhost:3773",
        ] {
            assert_eq!(Expose::parse_vsock(bad), None, "vsock {bad:?}");
        }

        assert_eq!(
            Expose::parse_unix("/tmp/expose.sock:3773"),
            Some(Expose {
                source: ExposeSource::Unix("/tmp/expose.sock".into()),
                local_port: 3773,
            })
        );
        for bad in [
            "",
            "/tmp/expose.sock",
            ":3773",
            "/tmp/expose.sock:",
            "/tmp/expose.sock:0",
            "/tmp/expose.sock:65536",
            "/tmp/expose.sock:abc",
            "/tmp/expose.sock:10.0.0.1:3773",
            "127.0.0.1:3773",
            "localhost:3773",
            "relative.sock:3773",
        ] {
            assert_eq!(Expose::parse_unix(bad), None, "unix {bad:?}");
        }
    }

    #[test]
    fn a_connection_reaches_the_socket_and_comes_back() {
        let dir = std::env::temp_dir().join(format!("fgf-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let socket = dir.join("b.sock");
        let _ = std::fs::remove_file(&socket);
        let broker = UnixListener::bind(&socket).unwrap();
        let echo = thread::spawn(move || {
            let (mut stream, _) = broker.accept().unwrap();
            let mut asked = String::new();
            stream.read_to_string(&mut asked).unwrap();
            stream
                .write_all(format!("heard {asked}").as_bytes())
                .unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let path = socket.display().to_string();
        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            pipe(
                UnixStream::from(OwnedFd::from(tcp)),
                UnixStream::connect(&path).unwrap(),
            )
            .unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"GET /gitlab/").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).unwrap();
        echo.join().unwrap();
        assert_eq!(answer, "heard GET /gitlab/");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverse_forwarder_streams_bidirectionally_with_clean_half_close() {
        let dir = std::env::temp_dir().join(format!("fgf-rev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let expose_sock = dir.join("expose.sock");
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let local_port = backend.local_addr().unwrap().port();

        // Backend handles two connections: (1) half-close request/response,
        // (2) full-duplex multi-turn exchange before half-close.
        let server = thread::spawn(move || {
            let (mut first, peer) = backend.accept().unwrap();
            assert!(peer.ip().is_loopback());
            let mut body = String::new();
            first.read_to_string(&mut body).unwrap();
            first.write_all(format!("reply:{body}").as_bytes()).unwrap();
            first.shutdown(Shutdown::Write).unwrap();

            let (mut second, peer) = backend.accept().unwrap();
            assert!(peer.ip().is_loopback());
            let mut buf = [0u8; 4];
            second.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            second.write_all(b"pong").unwrap();
            let mut rest = String::new();
            second.read_to_string(&mut rest).unwrap();
            second.write_all(format!("done:{rest}").as_bytes()).unwrap();
            second.shutdown(Shutdown::Write).unwrap();
        });

        let listener = crate::listener::listen_unix(expose_sock.to_str().unwrap()).unwrap();
        let stop = Arc::new(Stop::new().unwrap());
        let s_stop = Arc::clone(&stop);
        let forwarder = thread::spawn(move || {
            serve_expose_loop(
                listener,
                local_port,
                Arc::new(StreamSlots::new(MAX_EXPOSE_STREAMS)),
                &s_stop,
            )
            .unwrap();
        });

        // 1. Half-close request/response.
        let mut c1 = UnixStream::connect(&expose_sock).unwrap();
        c1.write_all(b"hello-worker").unwrap();
        c1.shutdown(Shutdown::Write).unwrap();
        let mut out1 = String::new();
        c1.read_to_string(&mut out1).unwrap();
        assert_eq!(out1, "reply:hello-worker");
        drop(c1);

        // 2. Full-duplex interleaved ping/pong followed by half-close.
        let mut c2 = UnixStream::connect(&expose_sock).unwrap();
        c2.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c2.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
        c2.write_all(b"tail").unwrap();
        c2.shutdown(Shutdown::Write).unwrap();
        let mut out2 = String::new();
        c2.read_to_string(&mut out2).unwrap();
        assert_eq!(out2, "done:tail");
        drop(c2);

        stop.trigger();
        forwarder.join().unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverse_forwarder_enforces_concurrency_cap_and_releases_slots() {
        let dir = std::env::temp_dir().join(format!("fgf-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let expose_sock = dir.join("expose.sock");
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let local_port = backend.local_addr().unwrap().port();
        let (accepted_tx, accepted_rx) = mpsc::channel::<()>();

        // Backend accepts 3 total connections: 2 concurrent at cap, then 1 after a slot frees.
        let server = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = backend.accept().unwrap();
                accepted_tx.send(()).unwrap();
                handlers.push(thread::spawn(move || {
                    let mut data = String::new();
                    let _ = stream.read_to_string(&mut data);
                    let _ = stream.write_all(format!("ok:{data}").as_bytes());
                    let _ = stream.shutdown(Shutdown::Write);
                }));
            }
            for h in handlers {
                h.join().unwrap();
            }
        });

        let listener = crate::listener::listen_unix(expose_sock.to_str().unwrap()).unwrap();
        let slots = Arc::new(StreamSlots::new(2));
        let stop = Arc::new(Stop::new().unwrap());
        let (s_slots, s_stop) = (Arc::clone(&slots), Arc::clone(&stop));
        let forwarder = thread::spawn(move || {
            serve_expose_loop(listener, local_port, s_slots, &s_stop).unwrap();
        });

        // Hold 2 active connections (filling the cap of 2).
        let mut c1 = UnixStream::connect(&expose_sock).unwrap();
        accepted_rx.recv().unwrap();
        let mut c2 = UnixStream::connect(&expose_sock).unwrap();
        accepted_rx.recv().unwrap();

        // A 3rd connection past the cap is rejected immediately with EOF and never reaches backend.
        let mut overflow = UnixStream::connect(&expose_sock).unwrap();
        let mut rejected = Vec::new();
        overflow.read_to_end(&mut rejected).unwrap();
        assert!(rejected.is_empty(), "expected immediate EOF past cap");
        assert!(
            accepted_rx.try_recv().is_err(),
            "overflow connection must not dial the loopback backend"
        );
        drop(overflow);

        // Close c1 cleanly and wait on the slot condvar until its guard drops.
        c1.write_all(b"one").unwrap();
        c1.shutdown(Shutdown::Write).unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert_eq!(r1, "ok:one");
        drop(c1);
        slots.wait_below(2);

        // Now a new connection succeeds cleanly.
        let mut c3 = UnixStream::connect(&expose_sock).unwrap();
        c3.write_all(b"three").unwrap();
        c3.shutdown(Shutdown::Write).unwrap();
        let mut r3 = String::new();
        c3.read_to_string(&mut r3).unwrap();
        assert_eq!(r3, "ok:three");
        accepted_rx.recv().unwrap();
        drop(c3);

        // Finish c2 and shut down the forwarder cleanly.
        c2.write_all(b"two").unwrap();
        c2.shutdown(Shutdown::Write).unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert_eq!(r2, "ok:two");
        drop(c2);

        stop.trigger();
        forwarder.join().unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reverse_ingress_and_broker_egress_operate_concurrently() {
        let dir = std::env::temp_dir().join(format!("fgf-both-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let broker_sock = dir.join("broker.sock");
        let expose_sock = dir.join("expose.sock");

        // Simulated host forge-broker listening on broker.sock.
        let broker = UnixListener::bind(&broker_sock).unwrap();
        let broker_thread = thread::spawn(move || {
            let (mut stream, _) = broker.accept().unwrap();
            let mut req = String::new();
            stream.read_to_string(&mut req).unwrap();
            stream
                .write_all(format!("broker-authed:{req}").as_bytes())
                .unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
        });

        // Guest broker egress forwarder on an ephemeral loopback port.
        let broker_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let broker_addr = broker_tcp.local_addr().unwrap();
        let broker_path = broker_sock.display().to_string();
        let egress_thread = thread::spawn(move || {
            let (tcp, _) = broker_tcp.accept().unwrap();
            pipe(
                UnixStream::from(OwnedFd::from(tcp)),
                UnixStream::connect(&broker_path).unwrap(),
            )
            .unwrap();
        });

        // Simulated in-guest worker bound strictly to loopback: handles host ingress and calls
        // out through the broker egress forwarder.
        let worker_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker_port = worker_tcp.local_addr().unwrap().port();
        let worker_thread = thread::spawn(move || {
            let (mut inbound, _) = worker_tcp.accept().unwrap();
            let mut task = String::new();
            inbound.read_to_string(&mut task).unwrap();
            let mut egress = TcpStream::connect(broker_addr).unwrap();
            egress.write_all(task.as_bytes()).unwrap();
            egress.shutdown(Shutdown::Write).unwrap();
            let mut resp = String::new();
            egress.read_to_string(&mut resp).unwrap();
            inbound.write_all(resp.as_bytes()).unwrap();
            inbound.shutdown(Shutdown::Write).unwrap();
        });

        let listener = crate::listener::listen_unix(expose_sock.to_str().unwrap()).unwrap();
        let stop = Arc::new(Stop::new().unwrap());
        let s_stop = Arc::clone(&stop);
        let ingress_thread = thread::spawn(move || {
            serve_expose_loop(
                listener,
                worker_port,
                Arc::new(StreamSlots::new(MAX_EXPOSE_STREAMS)),
                &s_stop,
            )
            .unwrap();
        });

        let mut host_client = UnixStream::connect(&expose_sock).unwrap();
        host_client.write_all(b"GET /gitlab/api/v4/user").unwrap();
        host_client.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        host_client.read_to_string(&mut answer).unwrap();
        assert_eq!(answer, "broker-authed:GET /gitlab/api/v4/user");
        drop(host_client);

        stop.trigger();
        ingress_thread.join().unwrap();
        worker_thread.join().unwrap();
        egress_thread.join().unwrap();
        broker_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

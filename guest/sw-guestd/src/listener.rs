//! The accept loop: host vsock in service mode, a private Unix socket in
//! local test mode. There is no TCP listener. At most 128 operations run at
//! once; SIGINT or SIGTERM cancels every operation and ends the agent once
//! their commands are reaped, as `ServeAgent` does.

use crate::session::Session;
use crate::sys::{self, check};
use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

const CAPACITY: usize = 128;
const VMADDR_CID_HOST: u32 = 2;
/// `IOCTL_VM_SOCKETS_GET_LOCAL_CID`, `_IO(7, 0xb9)`.
const GET_LOCAL_CID: libc::c_ulong = 0x7b9;

pub(crate) enum Listener {
    /// Admits only the host context.
    Vsock(OwnedFd),
    /// Admits only peers with this process's effective user ID, and unlinks its socket file on
    /// clean shutdown.
    Unix { fd: OwnedFd, path: PathBuf },
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Listener::Unix { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The guest's own vsock context ID.
pub(crate) fn local_cid() -> io::Result<u32> {
    let fd =
        // SAFETY: the path is a NUL-terminated literal and the flags are valid for open.
        check(unsafe { libc::open(c"/dev/vsock".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut cid: u32 = 0;
    // SAFETY: the ioctl writes one u32, the context ID, into a live local.
    check(unsafe { libc::ioctl(fd.as_raw_fd(), GET_LOCAL_CID as _, &mut cid) })?;
    Ok(cid)
}

fn vsock_address(port: u32) -> libc::sockaddr_vm {
    // SAFETY: an all-zero sockaddr_vm is a valid value of this plain C struct.
    let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    address.svm_port = port;
    address.svm_cid = libc::VMADDR_CID_ANY;
    address
}

fn connect_addr(
    fd: &OwnedFd,
    address: *const libc::sockaddr,
    length: libc::socklen_t,
) -> io::Result<()> {
    loop {
        // SAFETY: the caller passes a valid live sockaddr pointer and its exact byte length.
        let result = unsafe { libc::connect(fd.as_raw_fd(), address, length) };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Connects to the host's vsock `port`, as the broker forwarder reaches the broker's
/// channel on a Firecracker guest (F181). The runtime relays the connection to the broker
/// socket in the machine's channel directory.
pub(crate) fn connect_host(port: u32) -> io::Result<std::os::unix::net::UnixStream> {
    // SAFETY: socket takes only integer arguments.
    let fd =
        check(unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: fd is a new descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address = vsock_address(port);
    address.svm_cid = VMADDR_CID_HOST;
    connect_addr(
        &fd,
        (&address as *const libc::sockaddr_vm).cast(),
        std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
    )?;
    // The forwarder reads, writes, clones and shuts down the stream, each a call on any
    // stream socket, so the vsock descriptor is carried as a Unix stream.
    Ok(std::os::unix::net::UnixStream::from(fd))
}

fn loopback_address(port: u16) -> libc::sockaddr_in {
    // SAFETY: an all-zero sockaddr_in is a valid value of this plain C struct.
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_port = port.to_be();
    address.sin_addr = libc::in_addr {
        s_addr: libc::INADDR_LOOPBACK.to_be(),
    };
    address
}

/// Connects strictly to IPv4 loopback (`127.0.0.1:<port>`) with `TCP_NODELAY`.
/// Used by `--expose-local` so remote hosts are structurally unreachable and no `std::net`
/// resolver or address parser is linked into the guest binary.
pub(crate) fn connect_loopback(port: u16) -> io::Result<std::os::unix::net::UnixStream> {
    // SAFETY: socket takes only integer arguments.
    let fd =
        check(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: fd is a new descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: `one` is a live c_int and the length is its exact size.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&one as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let address = loopback_address(port);
    connect_addr(
        &fd,
        (&address as *const libc::sockaddr_in).cast(),
        size_of::<libc::sockaddr_in>() as libc::socklen_t,
    )?;
    // Read, write, clone and shutdown work identically on any Linux stream socket.
    Ok(std::os::unix::net::UnixStream::from(fd))
}

/// Listens strictly on IPv4 loopback (`127.0.0.1:<port>`) with `SO_REUSEADDR`.
/// Used by `--forward-broker` without linking `std::net`'s address parser or musl's DNS resolver.
pub(crate) fn listen_loopback(port: u16) -> io::Result<OwnedFd> {
    // SAFETY: socket takes only integer arguments.
    let fd =
        check(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: fd is a new descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let one: libc::c_int = 1;
    // SAFETY: `one` is a live c_int and the length is its exact size.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    let address = loopback_address(port);
    // SAFETY: address is a live sockaddr_in and the length is its exact size.
    check(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    })?;
    // SAFETY: listen takes only integer arguments on a descriptor this function owns.
    check(unsafe { libc::listen(fd.as_raw_fd(), libc::SOMAXCONN) })?;
    Ok(fd)
}

/// Blocking accept returning a close-on-exec stream socket.
pub(crate) fn accept_stream(listener: &OwnedFd) -> io::Result<std::os::unix::net::UnixStream> {
    loop {
        // SAFETY: null peer pointers are allowed by accept4; listener is a live listening fd.
        let fd = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: accept4 succeeded, returning a new descriptor owned by nothing else.
            return Ok(std::os::unix::net::UnixStream::from(unsafe {
                OwnedFd::from_raw_fd(fd)
            }));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn listen_vsock(port: u32) -> io::Result<Listener> {
    // SAFETY: socket takes only integer arguments.
    let fd = check(unsafe {
        libc::socket(
            libc::AF_VSOCK,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    })?;
    // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let address = vsock_address(port);
    // SAFETY: the address is a live sockaddr_vm and the length is its size.
    check(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_vm).cast(),
            size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    })?;
    // SAFETY: listen takes only integer arguments on a descriptor this listener owns.
    check(unsafe { libc::listen(fd.as_raw_fd(), libc::SOMAXCONN) })?;
    Ok(Listener::Vsock(fd))
}

pub(crate) fn listen_unix(path: &str) -> io::Result<Listener> {
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    if let Err(err) =
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .and_then(|()| listener.set_nonblocking(true))
    {
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    Ok(Listener::Unix {
        fd: listener.into(),
        path: PathBuf::from(path),
    })
}

impl Listener {
    pub(crate) fn fd(&self) -> RawFd {
        match self {
            Listener::Vsock(fd) | Listener::Unix { fd, .. } => fd.as_raw_fd(),
        }
    }

    /// One admitted connection, `None` for a refused or vanished peer.
    pub(crate) fn accept(&self) -> io::Result<Option<OwnedFd>> {
        // SAFETY: an all-zero sockaddr_vm is a valid value of this plain C struct.
        let mut address: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        let mut length = size_of::<libc::sockaddr_vm>() as libc::socklen_t;
        let (pointer, length_pointer) = match self {
            Listener::Vsock(_) => (
                (&mut address as *mut libc::sockaddr_vm).cast(),
                &mut length as *mut libc::socklen_t,
            ),
            Listener::Unix { .. } => (std::ptr::null_mut(), std::ptr::null_mut()),
        };
        // SAFETY: the pointers are a live sockaddr_vm and its length, or both null, as accept4
        // allows.
        let fd = unsafe { libc::accept4(self.fd(), pointer, length_pointer, libc::SOCK_CLOEXEC) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EAGAIN | libc::EINTR | libc::ECONNABORTED) => Ok(None),
                _ => Err(error),
            };
        }
        // SAFETY: the descriptor was just returned by a successful call and nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let admitted = match self {
            Listener::Vsock(_) => address.svm_cid == VMADDR_CID_HOST,
            // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
            Listener::Unix { .. } => peer_uid(&fd) == Some(unsafe { libc::geteuid() }),
        };
        Ok(admitted.then_some(fd))
    }
}

fn peer_uid(fd: &OwnedFd) -> Option<libc::uid_t> {
    // SAFETY: an all-zero ucred is a valid value of this plain C struct.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the option buffer is a live ucred and the length is its size.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    (result == 0).then_some(credentials.uid)
}

/// A reusable pollable wake-up backed by Linux `eventfd`, used to wake `accept_loop`
/// when a session slot opens while at [`CAPACITY`].
struct EventWake(OwnedFd);

impl EventWake {
    fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes only integer arguments and creates a new descriptor.
        let fd = check(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })?;
        // SAFETY: fd was just returned by a successful eventfd call and nothing else owns it.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    fn notify(&self) {
        let value = 1u64;
        // SAFETY: value is a live u64 and self.0 is a valid eventfd owned by self.
        unsafe {
            libc::write(
                self.0.as_raw_fd(),
                (&value as *const u64).cast(),
                size_of::<u64>(),
            )
        };
    }

    fn drain(&self) {
        let mut value = 0u64;
        // SAFETY: value is a live u64 and self.0 is a valid non-blocking eventfd owned by self.
        unsafe {
            libc::read(
                self.0.as_raw_fd(),
                (&mut value as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
    }
}

struct Agent {
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    changed: Condvar,
    slot_freed: EventWake,
}

/// Blocks SIGINT and SIGTERM in every thread and returns a non-blocking `signalfd`
/// that becomes readable when either arrives. Commands start with an empty signal
/// mask, as std resets it in the child.
pub(crate) fn open_signals() -> io::Result<OwnedFd> {
    // SAFETY: an all-zero sigset_t is a valid value of this plain C struct.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: each call writes only the live signal set it is given.
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
    }
    // SAFETY: the set is initialised above and the old mask is not asked for.
    let result = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    // SAFETY: set is an initialised sigset_t and flags request a new non-blocking CLOEXEC fd.
    let fd = check(unsafe { libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC) })?;
    // SAFETY: fd was just returned by signalfd and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn signal_pending(fd: RawFd) -> bool {
    // SAFETY: an all-zero signalfd_siginfo is a valid value of this plain C struct.
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    // SAFETY: info is a live signalfd_siginfo and fd is our non-blocking signalfd.
    let n = unsafe {
        libc::read(
            fd,
            (&mut info as *mut libc::signalfd_siginfo).cast(),
            size_of::<libc::signalfd_siginfo>(),
        )
    };
    n > 0
}

pub(crate) fn serve(listener: Listener, version: &'static str) -> io::Result<()> {
    let agent = Arc::new(Agent {
        sessions: Mutex::new(HashMap::new()),
        changed: Condvar::new(),
        slot_freed: EventWake::new()?,
    });
    let signals = open_signals()?;
    thread::scope(|scope| {
        let result = accept_loop(scope, &agent, &listener, &signals, version);
        drop(listener);
        let active: Vec<Arc<Session>> = {
            let sessions = agent.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.values().cloned().collect()
        };
        for session in &active {
            session.begin_cancel();
        }
        // Close workspace worker sockets in parallel with session teardown so v2 steps start
        // their SIGTERM -> TERM_GRACE -> SIGKILL escalation immediately.
        let mut stopping_workers = crate::workers::begin_shutdown();
        let mut sessions = agent.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if !sessions.is_empty() {
            let (guard, _) = agent
                .changed
                .wait_timeout_while(sessions, crate::session::TERM_GRACE, |s| !s.is_empty())
                .unwrap_or_else(|e| e.into_inner());
            sessions = guard;
        }
        if !sessions.is_empty() {
            let stubborn: Vec<Arc<Session>> = sessions.values().cloned().collect();
            drop(sessions);
            for session in &stubborn {
                session.force_kill();
            }
            sessions = agent.sessions.lock().unwrap_or_else(|e| e.into_inner());
            while !sessions.is_empty() {
                sessions = agent
                    .changed
                    .wait(sessions)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
        drop(sessions);
        // Drain any worker started by a v2 session before it finished closing, then wait for
        // every worker to finish escalating and reaping its active steps.
        stopping_workers.extend(crate::workers::begin_shutdown());
        crate::workers::wait_shutdown(stopping_workers, crate::session::TERM_GRACE);
        result
    })
}

fn accept_loop<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    agent: &Arc<Agent>,
    listener: &Listener,
    signals: &OwnedFd,
    version: &'static str,
) -> io::Result<()> {
    let mut next: u64 = 0;
    loop {
        sys::wait(listener.fd(), libc::POLLIN, Some(signals.as_raw_fd()), None)?;
        if signal_pending(signals.as_raw_fd()) {
            return Ok(());
        }
        let Some(fd) = listener.accept()? else {
            continue;
        };
        let mut sessions = loop {
            let sessions = agent.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if sessions.len() < CAPACITY {
                break sessions;
            }
            drop(sessions);
            if signal_pending(signals.as_raw_fd()) {
                return Ok(());
            }
            sys::wait(
                agent.slot_freed.fd(),
                libc::POLLIN,
                Some(signals.as_raw_fd()),
                None,
            )?;
            agent.slot_freed.drain();
            if signal_pending(signals.as_raw_fd()) {
                return Ok(());
            }
        };
        let session = Session::new(fd);
        next += 1;
        let id = next;
        sessions.insert(id, Arc::clone(&session));
        drop(sessions);
        let registry = Arc::clone(agent);
        let spawned = thread::Builder::new().spawn_scoped(scope, move || {
            session.serve(version);
            registry.remove(id);
        });
        if spawned.is_err() {
            // The session closes with the dropped closure.
            agent.remove(id);
        }
    }
}

impl Agent {
    fn remove(&self, id: u64) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id);
        self.slot_freed.notify();
        self.changed.notify_all();
    }
}

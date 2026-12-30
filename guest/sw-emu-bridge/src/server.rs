use crate::control::{self, ControlSocket};
use crate::fence::{Fence, Guest};
use crate::protocol::{self, Display, Frame, Input, Request, Status};
use crate::relay::RouteRelay;
use crate::video::{Subscription, Video};
use crate::{ios, scrcpy};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::Duration;

pub(crate) struct Synthetic {
    pub log: File,
    pub input: File,
}

#[derive(Default)]
struct ActiveClients {
    next: u64,
    entries: BTreeMap<u64, (TcpStream, Arc<AtomicBool>)>,
}

pub(crate) struct Bridge<'s> {
    pub guest: Guest,
    pub synthetic: Option<Synthetic>,
    pub view_only: bool,
    pub video: Mutex<Weak<Video<'s>>>,
    pub relay: RouteRelay,
    clients: Mutex<ActiveClients>,
}

struct ClientGuard<'a, 's> {
    bridge: &'a Bridge<'s>,
    id: u64,
}

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for ClientGuard<'_, '_> {
    fn drop(&mut self) {
        lock_unpoison(&self.bridge.clients).entries.remove(&self.id);
    }
}

enum Sink {
    Device(scrcpy::Server),
    Simulator(ios::Session),
    Test(File),
}

// Field order matters. Close the private control socket before returning the
// agent's grant, even on failed writes, malformed frames or unexpected EOF.
struct Control {
    sink: Sink,
    fence: Fence,
}

impl Drop for Control {
    fn drop(&mut self) {
        if let Sink::Simulator(session) = &self.sink {
            session.close(&self.fence);
        }
    }
}

impl Control {
    fn send(&mut self, input: Input, display: Display) -> io::Result<()> {
        self.fence.valid()?;
        match &mut self.sink {
            Sink::Device(server) => server.send(&self.fence, input, display),
            Sink::Test(file) => scrcpy::inject(file, input, display),
            Sink::Simulator(session) => session.inject(&self.fence, input, display),
        }
    }
}

impl<'s> Bridge<'s> {
    pub(crate) fn revoke_viewers(&self) -> usize {
        let drained: Vec<_> = {
            let mut clients = lock_unpoison(&self.clients);
            std::mem::take(&mut clients.entries).into_values().collect()
        };
        let count = drained.len();
        for (socket, revoked) in drained {
            revoked.store(true, Ordering::Release);
            let _ = socket.shutdown(Shutdown::Both);
        }
        count
    }

    fn register_client(&self, socket: &TcpStream) -> io::Result<(u64, Arc<AtomicBool>)> {
        let clone = socket.try_clone()?;
        let revoked = Arc::new(AtomicBool::new(false));
        let mut clients = lock_unpoison(&self.clients);
        let id = clients.next;
        clients.next += 1;
        clients.entries.insert(id, (clone, Arc::clone(&revoked)));
        Ok((id, revoked))
    }

    fn control(&self, req: &Request, revoked: &AtomicBool) -> Result<Option<Control>, Status> {
        if !req.interactive {
            return Ok(None);
        }
        if revoked.load(Ordering::Acquire) {
            return Err(Status::Unavailable);
        }
        let fence = self.guest.acquire(req, revoked)?;
        if revoked.load(Ordering::Acquire) {
            return Err(Status::Unavailable);
        }
        let sink = if let Some(test) = &self.synthetic {
            Sink::Test(test.input.try_clone().map_err(|_| Status::Unavailable)?)
        } else if self.guest.platform == "ios" {
            Sink::Simulator(ios::Session::unbound())
        } else {
            Sink::Device(
                scrcpy::Server::start(&self.guest.serial, true, &req.boot)
                    .map_err(|_| Status::Unavailable)?,
            )
        };
        Ok(Some(Control { sink, fence }))
    }

    fn join(
        &self,
        req: &Request,
        socket: &TcpStream,
        scope: &'s thread::Scope<'s, '_>,
        revoked: &AtomicBool,
    ) -> Result<(Subscription<'s>, Option<Control>), Status> {
        let controller = self.guest.check(req)?;
        if req.interactive && self.view_only {
            return Err(Status::InputRefused);
        }
        if req.interactive && controller == "human" && !self.guest.has_dead_fence() {
            return Err(Status::Busy);
        }
        if self.synthetic.is_none() {
            let boot = if self.guest.platform == "ios" {
                if req.interactive && !ios::has_input() {
                    return Err(Status::InputRefused);
                }
                ios::check_boot(&self.guest, &req.boot)
            } else {
                scrcpy::check_boot(&self.guest.serial, &req.boot)
            };
            boot.map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    Status::BootMismatch
                } else {
                    Status::Unavailable
                }
            })?;
        }
        let video = {
            let mut slot = lock_unpoison(&self.video);
            if let Some(video) = slot.upgrade() {
                if video.boot != req.boot {
                    return Err(Status::BootMismatch);
                }
                video
            } else {
                let video = Arc::new(
                    Video::start(
                        scope,
                        &self.guest,
                        &req.boot,
                        self.synthetic.as_ref().map(|test| &test.log),
                    )
                    .map_err(|_| Status::Unavailable)?,
                );
                *slot = Arc::downgrade(&video);
                video
            }
        };
        let control = self.control(req, revoked)?;
        if revoked.load(Ordering::Acquire) {
            return Err(Status::Unavailable);
        }
        self.guest.check(req)?;
        // Starting the separate control process can take longer than a
        // subscriber's whole queue. Join only once that process is ready.
        let sub = video.subscribe(socket).map_err(|_| Status::Unavailable)?;
        if control.is_some() {
            video.state("human", Some(sub.id));
        }
        Ok((sub, control))
    }

    fn release(
        &self,
        control: &mut Option<Control>,
        req: &Request,
        video: &Video,
    ) -> io::Result<()> {
        if let Some(grant) = control.take() {
            drop(grant);
            let name = self.guest.check(req).map_err(|_| protocol::invalid())?;
            video.state(&name, None);
        }
        Ok(())
    }

    fn read_controls(
        &self,
        mut socket: impl io::Read,
        req: &Request,
        video: &Video,
        control: &mut Option<Control>,
        revoked: &AtomicBool,
    ) -> io::Result<()> {
        let mut parser = protocol::InputParser::default();
        loop {
            if revoked.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "revoked"));
            }
            match parser.next(&mut socket, control.is_some()) {
                Ok(Input::Release) => self.release(control, req, video)?,
                Ok(input) => control
                    .as_mut()
                    .ok_or_else(protocol::invalid)?
                    .send(input, video.display)?,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if revoked.load(Ordering::Acquire) {
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "revoked"));
                    }
                    if let Some(c) = control.as_ref() {
                        c.fence.valid()?;
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn client(&self, socket: TcpStream, scope: &'s thread::Scope<'s, '_>) -> io::Result<()> {
        let (client_id, revoked) = self.register_client(&socket)?;
        let _guard = ClientGuard {
            bridge: self,
            id: client_id,
        };
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.set_nodelay(true)?;
        let (mut reader, mut writer) = crate::ws::split(&socket)?;
        let req = protocol::request(&mut reader)?;
        if revoked.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "revoked"));
        }
        let (mut sub, mut control) = match self.join(&req, &socket, scope, &revoked) {
            Ok(session) => session,
            Err(status) => {
                return protocol::reply(
                    &mut writer,
                    status,
                    false,
                    Display {
                        codec: 1,
                        width: 0,
                        height: 0,
                    },
                );
            }
        };
        let video = sub.video.clone();
        let id = sub.id;
        let display = video.display;
        let result = (|| {
            if revoked.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "revoked"));
            }
            protocol::reply(&mut writer, Status::Ok, control.is_some(), display)?;
            let name = self.guest.check(&req).map_err(|_| protocol::invalid())?;
            Frame::state(display, &name).write(&mut writer)?;
            socket.set_read_timeout(Some(Duration::from_millis(250)))?;
            thread::scope(|scope| {
                scope.spawn(|| {
                    let _ = sub.write(&mut writer);
                    let _ = socket.shutdown(Shutdown::Both);
                });
                let result = self.read_controls(reader, &req, &video, &mut control, &revoked);
                let _ = socket.shutdown(Shutdown::Both);
                video.unsubscribe(id);
                result
            })
        })();
        self.release(&mut control, &req, &video)?;
        result
    }
}

pub(crate) fn serve(
    listener: TcpListener,
    mut control_socket: ControlSocket,
    guest: Guest,
    synthetic: Option<Synthetic>,
    view_only: bool,
) -> io::Result<()> {
    let ctrl_listener = control_socket
        .take_listener()
        .ok_or_else(|| io::Error::other("missing control socket listener"))?;
    let ctrl_path = control_socket.path().to_path_buf();
    let result = thread::scope(move |scope| {
        let bridge = Arc::new(Bridge {
            guest,
            synthetic,
            view_only,
            video: Mutex::default(),
            relay: RouteRelay::default(),
            clients: Mutex::default(),
        });
        let ctrl_shutdown = Arc::new(AtomicBool::new(false));
        let ctrl_bridge = bridge.clone();
        let ctrl_flag = ctrl_shutdown.clone();
        thread::Builder::new().spawn_scoped(scope, move || {
            control::serve(ctrl_listener, ctrl_bridge, scope, ctrl_flag);
        })?;
        let mut accept_err = Ok(());
        for socket in listener.incoming() {
            let socket = match socket {
                Ok(s) => s,
                Err(e) => {
                    accept_err = Err(e);
                    break;
                }
            };
            if Arc::strong_count(&bridge) > 66 {
                continue;
            }
            let server = bridge.clone();
            if let Err(e) = thread::Builder::new().spawn_scoped(scope, move || {
                let _ = server.client(socket, scope);
            }) {
                accept_err = Err(e);
                break;
            }
        }
        ctrl_shutdown.store(true, Ordering::Release);
        control::wake(&ctrl_path);
        let _ = bridge.relay.route_revoke_all();
        let _ = bridge.revoke_viewers();
        accept_err
    });
    drop(control_socket);
    result
}

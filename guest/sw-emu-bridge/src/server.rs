use crate::fence::{Fence, Guest};
use crate::protocol::{self, Display, Frame, Input, Request, Status};
use crate::video::{Subscription, Video};
use crate::{ios, scrcpy};
use std::fs::File;
use std::io::{self, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::Duration;

pub(crate) struct Synthetic {
    pub log: File,
    pub input: File,
}

struct Bridge<'s> {
    pub guest: Guest,
    pub synthetic: Option<Synthetic>,
    pub view_only: bool,
    pub video: Mutex<Weak<Video<'s>>>,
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
        let w: &mut dyn Write = match &mut self.sink {
            Sink::Device(server) => &mut server.socket,
            Sink::Test(file) => file,
            Sink::Simulator(session) => return session.inject(&self.fence, input, display),
        };
        scrcpy::inject(w, input, display)
    }
}

impl<'s> Bridge<'s> {
    fn control(&self, req: &Request) -> Result<Option<Control>, Status> {
        if !req.interactive {
            return Ok(None);
        }
        let fence = self.guest.acquire(req)?;
        let sink = if let Some(test) = &self.synthetic {
            Sink::Test(test.input.try_clone().map_err(|_| Status::Unavailable)?)
        } else if self.guest.platform == "ios" {
            Sink::Simulator(ios::Session::Unbound)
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
    ) -> Result<(Subscription<'s>, Option<Control>), Status> {
        let controller = self.guest.check(req)?;
        if req.interactive && self.view_only {
            return Err(Status::InputRefused);
        }
        if req.interactive && controller == "human" {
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
            let mut slot = self.video.lock().expect("encoder");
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
        let control = self.control(req)?;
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
    ) -> io::Result<()> {
        loop {
            match protocol::input(&mut socket, control.is_some())? {
                Input::Release => self.release(control, req, video)?,
                input => control
                    .as_mut()
                    .ok_or_else(protocol::invalid)?
                    .send(input, video.display)?,
            }
        }
    }

    fn client(&self, socket: TcpStream, scope: &'s thread::Scope<'s, '_>) -> io::Result<()> {
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.set_nodelay(true)?;
        let (mut reader, mut writer) = crate::ws::split(&socket)?;
        let req = protocol::request(&mut reader)?;
        let (mut sub, mut control) = match self.join(&req, &socket, scope) {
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
            protocol::reply(&mut writer, Status::Ok, control.is_some(), display)?;
            let name = self.guest.check(&req).map_err(|_| protocol::invalid())?;
            Frame::state(display, &name).write(&mut writer)?;
            socket.set_read_timeout(None)?;
            thread::scope(|scope| {
                scope.spawn(|| {
                    let _ = sub.write(&mut writer);
                    let _ = socket.shutdown(Shutdown::Both);
                });
                let result = self.read_controls(reader, &req, &video, &mut control);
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
    guest: Guest,
    synthetic: Option<Synthetic>,
    view_only: bool,
) -> io::Result<()> {
    thread::scope(move |scope| {
        let bridge = Arc::new(Bridge {
            guest,
            synthetic,
            view_only,
            video: Mutex::default(),
        });
        for socket in listener.incoming() {
            let socket = socket?;
            if Arc::strong_count(&bridge) > 64 {
                continue;
            }
            let server = bridge.clone();
            thread::Builder::new().spawn_scoped(scope, move || {
                let _ = server.client(socket, scope);
            })?;
        }
        Ok(())
    })
}

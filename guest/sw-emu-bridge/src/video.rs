//! One encoder per boot. Viewers never block the encoder or one another.
use crate::protocol::{Display, Frame, MAX_FRAME};
use crate::{annexb, fence::Guest, ios, scrcpy};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{
    Arc, Mutex, MutexGuard, PoisonError,
    mpsc::{self, Receiver, SyncSender},
};
use std::thread::{Scope, ScopedJoinHandle};
use std::time::Duration;

fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Broadcast {
    peers: BTreeMap<u64, (TcpStream, SyncSender<Frame>)>,
    next: u64,
    config: Option<Frame>,
    replay: Vec<Frame>,
    bytes: usize,
    stopped: bool,
}

impl Broadcast {
    fn send(&mut self, frame: Frame) {
        // A late join needs the codec configuration and the most recent
        // complete group of pictures. Bound both bytes and frame count.
        match frame.kind {
            1 => {
                self.config = Some(frame.clone());
                self.replay.clear();
            }
            2 => {
                self.bytes = frame.data.len();
                self.replay = vec![frame.clone()];
            }
            3 if !self.replay.is_empty() => {
                self.bytes += frame.data.len();
                if self.bytes > MAX_FRAME || self.replay.len() >= 180 {
                    self.replay.clear();
                } else {
                    self.replay.push(frame.clone());
                }
            }
            _ => {}
        }
        self.broadcast(frame, None);
    }

    fn broadcast(&mut self, frame: Frame, exclude: Option<u64>) {
        self.peers.retain(|id, (socket, tx)| {
            if Some(*id) == exclude || tx.try_send(frame.clone()).is_ok() {
                return true;
            }
            let _ = socket.shutdown(Shutdown::Both);
            false
        });
    }

    fn stop(&mut self) {
        self.stopped = true;
        for (socket, _) in self.peers.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.peers.clear();
    }
}

pub(crate) struct Video<'s> {
    pub display: Display,
    pub boot: String,
    bus: Arc<Mutex<Broadcast>>,
    server: Option<scrcpy::Server>,
    encoder: Option<ios::Encoder<'s>>,
    stop: mpsc::Sender<()>,
    reader: Option<ScopedJoinHandle<'s, ()>>,
}

impl<'s> Video<'s> {
    pub(crate) fn start(
        scope: &'s Scope<'s, '_>,
        guest: &Guest,
        boot: &str,
        synthetic: Option<&File>,
    ) -> io::Result<Self> {
        let bus = Arc::new(Mutex::new(Broadcast::default()));
        let target = Arc::clone(&bus);
        let (stop, rx) = mpsc::channel();
        let (display, server, encoder, reader) = if let Some(log) = synthetic {
            let mut log = log.try_clone()?;
            writeln!(log, "start")?;
            let reader = scope.spawn(move || {
                let mut n = 0u64;
                loop {
                    let kind = match n % 10 {
                        0 => 1,
                        1 => 2,
                        _ => 3,
                    };
                    lock_unpoison(&target).send(Frame {
                        kind,
                        pts: n * 33_333,
                        data: Arc::from([
                            0,
                            0,
                            0,
                            1,
                            [0, 0x67, 0x65, 0x41][kind as usize],
                            n as u8,
                        ]),
                    });
                    n += 1;
                    if rx.recv_timeout(Duration::from_millis(33)).is_ok() {
                        break;
                    }
                }
                let _ = writeln!(log, "stop");
            });
            (
                Display {
                    codec: 1,
                    width: 1080,
                    height: 1920,
                },
                None,
                None,
                reader,
            )
        } else if guest.platform == "ios" {
            let (encoder, display, out) = ios::Encoder::start(scope, guest, boot, rx)?;
            let reader = scope.spawn(move || {
                let _ = annexb::stream(out, display.codec, |frame| {
                    lock_unpoison(&target).send(frame);
                });
                lock_unpoison(&target).stop();
            });
            (display, None, Some(encoder), reader)
        } else {
            let mut server = scrcpy::Server::start(&guest.serial, false, boot)?;
            let display = scrcpy::header(&mut server.socket)?;
            let mut socket = server.socket.try_clone()?;
            socket.set_read_timeout(None)?;
            let guest = guest.clone();
            let boot = boot.to_owned();
            let reader = scope.spawn(move || {
                let mut frames = 0u64;
                while let Ok(frame) = scrcpy::packet(&mut socket) {
                    if (frame.kind == 2 || frames.is_multiple_of(30)) && !guest.boot_matches(&boot)
                    {
                        break;
                    }
                    frames = frames.wrapping_add(1);
                    lock_unpoison(&target).send(frame);
                }
                lock_unpoison(&target).stop();
            });
            (display, Some(server), None, reader)
        };
        Ok(Self {
            display,
            boot: boot.into(),
            bus,
            server,
            encoder,
            stop,
            reader: Some(reader),
        })
    }

    pub(crate) fn state(&self, controller: &str, exclude: Option<u64>) {
        lock_unpoison(&self.bus).broadcast(Frame::state(self.display, controller), exclude);
    }

    pub(crate) fn subscribe(self: &Arc<Self>, socket: &TcpStream) -> io::Result<Subscription<'s>> {
        let (tx, rx) = mpsc::sync_channel(32);
        let mut bus = lock_unpoison(&self.bus);
        if bus.stopped {
            return Err(io::Error::other("encoder exited"));
        }
        let id = bus.next;
        bus.next += 1;
        bus.peers.insert(id, (socket.try_clone()?, tx));
        Ok(Subscription {
            video: self.clone(),
            id,
            rx,
            initial: bus.config.iter().chain(&bus.replay).cloned().collect(),
        })
    }
}

impl Drop for Video<'_> {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        drop(self.server.take());
        drop(self.encoder.take());
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

pub(crate) struct Subscription<'s> {
    pub video: Arc<Video<'s>>,
    pub id: u64,
    initial: Vec<Frame>,
    rx: Receiver<Frame>,
}

impl Subscription<'_> {
    pub(crate) fn write(&mut self, mut socket: impl Write) -> io::Result<()> {
        for frame in &self.initial {
            frame.write(&mut socket)?;
        }
        loop {
            let frame = match self.rx.recv_timeout(Duration::from_secs(2)) {
                Ok(frame) => frame,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
                Err(mpsc::RecvTimeoutError::Timeout) => Frame {
                    kind: 5,
                    pts: 0,
                    data: Arc::from([]),
                },
            };
            frame.write(&mut socket)?;
        }
    }
}

impl Video<'_> {
    pub(crate) fn unsubscribe(&self, id: u64) {
        lock_unpoison(&self.bus).peers.remove(&id);
    }
}
impl Drop for Subscription<'_> {
    fn drop(&mut self) {
        self.video.unsubscribe(self.id);
    }
}

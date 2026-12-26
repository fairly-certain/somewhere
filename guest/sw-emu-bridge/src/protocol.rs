//! sw-emu-stream v1. Nothing on this socket is an ADB command.
use std::io::{self, IoSlice, Read, Write};
use std::sync::Arc;

pub(crate) const MAX_FRAME: usize = 4_194_304;
const MAGIC: &[u8; 5] = b"SWEM\x01";

#[derive(Debug)]
pub(crate) struct Request {
    pub interactive: bool,
    pub boot: String,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Status {
    Ok = 0,
    BootMismatch = 1,
    InputRefused = 2,
    Busy = 3,
    Unavailable = 4,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Display {
    pub codec: u8,
    pub width: u16,
    pub height: u16,
}

pub(crate) fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

pub(crate) fn read<const N: usize>(r: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    r.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn string(r: &mut impl Read, max: usize) -> io::Result<String> {
    let len = usize::from(u16::from_be_bytes(read(r)?));
    if len > max {
        return Err(invalid());
    }
    let mut buf = vec![0; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|_| invalid())
}

pub(crate) fn request(r: &mut impl Read) -> io::Result<Request> {
    if &read::<5>(r)? != MAGIC {
        return Err(invalid());
    }
    let interactive = match read(r)? {
        [0] => false,
        [1] => true,
        _ => return Err(invalid()),
    };
    Ok(Request {
        interactive,
        boot: string(r, 128)?,
    })
}

pub(crate) fn reply(
    w: &mut impl Write,
    status: Status,
    interactive: bool,
    display: Display,
) -> io::Result<()> {
    let mut bytes = *b"SWEM\x01\0\0\0\0\0\0\0";
    bytes[5] = status as u8;
    bytes[6] = u8::from(interactive && matches!(status, Status::Ok));
    bytes[7] = display.codec;
    bytes[8..10].copy_from_slice(&display.width.to_be_bytes());
    bytes[10..].copy_from_slice(&display.height.to_be_bytes());
    w.write_all(&bytes)
}

const MAX_PARTIAL_TIMEOUTS: u8 = 20;

#[derive(Debug)]
pub(crate) enum Input {
    Touch(u8, u16, u16),
    Key(u8, u32),
    Text(String),
    Release,
}

#[derive(Default)]
enum InputState {
    #[default]
    Opcode,
    Touch {
        buf: [u8; 5],
        filled: usize,
    },
    Key {
        buf: [u8; 5],
        filled: usize,
    },
    TextLen {
        buf: [u8; 2],
        filled: usize,
    },
    TextBody {
        buf: Vec<u8>,
        filled: usize,
    },
}

#[derive(Default)]
pub(crate) struct InputParser {
    state: InputState,
    partial_timeouts: u8,
}

fn fill_input(
    r: &mut impl Read,
    buf: &mut [u8],
    filled: &mut usize,
    partial_timeouts: &mut u8,
    idle_before: bool,
) -> io::Result<()> {
    while *filled < buf.len() {
        match r.read(&mut buf[*filled..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(n) => {
                *filled += n;
                *partial_timeouts = 0;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if idle_before && *filled == 0 {
                    *partial_timeouts = 0;
                    return Err(e);
                }
                *partial_timeouts = partial_timeouts.saturating_add(1);
                if *partial_timeouts > MAX_PARTIAL_TIMEOUTS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "partial input timeout",
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl InputParser {
    pub(crate) fn next(&mut self, r: &mut impl Read, interactive: bool) -> io::Result<Input> {
        loop {
            match &mut self.state {
                InputState::Opcode => {
                    let mut op = [0u8; 1];
                    let mut filled = 0;
                    fill_input(r, &mut op, &mut filled, &mut self.partial_timeouts, true)?;
                    // Check the grant before waiting for even one payload byte.
                    match op[0] {
                        0x13 => {
                            self.partial_timeouts = 0;
                            return Ok(Input::Release);
                        }
                        0x10 if interactive => {
                            self.state = InputState::Touch {
                                buf: [0; 5],
                                filled: 0,
                            };
                        }
                        0x11 if interactive => {
                            self.state = InputState::Key {
                                buf: [0; 5],
                                filled: 0,
                            };
                        }
                        0x12 if interactive => {
                            self.state = InputState::TextLen {
                                buf: [0; 2],
                                filled: 0,
                            };
                        }
                        _ => return Err(invalid()),
                    }
                }
                InputState::Touch { buf, filled } => {
                    if !interactive {
                        return Err(invalid());
                    }
                    fill_input(r, buf, filled, &mut self.partial_timeouts, false)?;
                    let [action, x0, x1, y0, y1] = *buf;
                    if action > 2 {
                        return Err(invalid());
                    }
                    self.state = InputState::Opcode;
                    self.partial_timeouts = 0;
                    return Ok(Input::Touch(
                        action,
                        u16::from_be_bytes([x0, x1]),
                        u16::from_be_bytes([y0, y1]),
                    ));
                }
                InputState::Key { buf, filled } => {
                    if !interactive {
                        return Err(invalid());
                    }
                    fill_input(r, buf, filled, &mut self.partial_timeouts, false)?;
                    let [action, k0, k1, k2, k3] = *buf;
                    if action > 1 {
                        return Err(invalid());
                    }
                    self.state = InputState::Opcode;
                    self.partial_timeouts = 0;
                    return Ok(Input::Key(action, u32::from_be_bytes([k0, k1, k2, k3])));
                }
                InputState::TextLen { buf, filled } => {
                    if !interactive {
                        return Err(invalid());
                    }
                    fill_input(r, buf, filled, &mut self.partial_timeouts, false)?;
                    let len = usize::from(u16::from_be_bytes(*buf));
                    if len > 1024 {
                        return Err(invalid());
                    }
                    if len == 0 {
                        self.state = InputState::Opcode;
                        self.partial_timeouts = 0;
                        return Ok(Input::Text(String::new()));
                    }
                    self.state = InputState::TextBody {
                        buf: vec![0; len],
                        filled: 0,
                    };
                }
                InputState::TextBody { buf, filled } => {
                    if !interactive {
                        return Err(invalid());
                    }
                    fill_input(r, buf, filled, &mut self.partial_timeouts, false)?;
                    let bytes = std::mem::take(buf);
                    self.state = InputState::Opcode;
                    self.partial_timeouts = 0;
                    return String::from_utf8(bytes)
                        .map(Input::Text)
                        .map_err(|_| invalid());
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn input(r: &mut impl Read, interactive: bool) -> io::Result<Input> {
    InputParser::default().next(r, interactive)
}

#[derive(Clone, Debug)]
pub(crate) struct Frame {
    pub kind: u8,
    pub pts: u64,
    pub data: Arc<[u8]>,
}

impl Frame {
    pub(crate) fn state(display: Display, controller: &str) -> Self {
        let data = serde_json::json!({"controller":controller,"width":display.width,"height":display.height});
        Self {
            kind: 4,
            pts: 0,
            data: data.to_string().into_bytes().into(),
        }
    }

    pub(crate) fn write(&self, w: &mut impl Write) -> io::Result<()> {
        if self.data.len() > MAX_FRAME {
            return Err(invalid());
        }
        let mut header = [self.kind; 13];
        header[1..9].copy_from_slice(&self.pts.to_be_bytes());
        header[9..].copy_from_slice(&(self.data.len() as u32).to_be_bytes());
        let total = header.len() + self.data.len();
        let mut written = 0usize;
        while written < total {
            let n = if written < header.len() {
                w.write_vectored(&[IoSlice::new(&header[written..]), IoSlice::new(&self.data)])
            } else {
                w.write(&self.data[written - header.len()..])
            };
            match n {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write frame",
                    ));
                }
                Ok(k) => written += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_lengths_modes_and_actions() {
        for bytes in [
            b"SWEM\x01\x01\0\x81".as_slice(),
            b"SWEM\x01\x02\0\0",
            b"SWEM\x01\0\0\x01\xff",
        ] {
            assert!(request(&mut &bytes[..]).is_err());
        }
        for bytes in [
            b"\x12\x04\x01".as_slice(),
            b"\x12\0\x01\xff",
            b"\x10\x03\0\0\0\0",
            b"\x11\x02\0\0\0\0",
        ] {
            assert!(input(&mut &bytes[..], true).is_err());
        }
    }

    #[test]
    fn input_parser_resumes_across_timeouts_and_caps_stalled_partials() {
        use std::collections::VecDeque;

        struct ScriptedRead(VecDeque<io::Result<Vec<u8>>>);
        impl Read for ScriptedRead {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.pop_front() {
                    Some(Ok(chunk)) => {
                        let n = chunk.len().min(buf.len());
                        buf[..n].copy_from_slice(&chunk[..n]);
                        if n < chunk.len() {
                            self.0.push_front(Ok(chunk[n..].to_vec()));
                        }
                        Ok(n)
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(0),
                }
            }
        }

        // Valid Touch message split across two WouldBlock/TimedOut pauses.
        let mut parser = InputParser::default();
        let mut r = ScriptedRead(VecDeque::from([
            Ok(vec![0x10, 0x00, 0x01]),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Ok(vec![0x02, 0x03]),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(vec![0x04]),
        ]));
        assert_eq!(
            parser.next(&mut r, true).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            parser.next(&mut r, true).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        match parser.next(&mut r, true).unwrap() {
            Input::Touch(0, 0x0102, 0x0304) => {}
            other => panic!("unexpected input: {other:?}"),
        }

        // Idle boundary survives > 20 timeouts.
        let mut idle_r = ScriptedRead(
            (0..25)
                .map(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
                .chain(std::iter::once(Ok(vec![0x13])))
                .collect(),
        );
        for _ in 0..25 {
            assert_eq!(
                parser.next(&mut idle_r, true).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert!(matches!(
            parser.next(&mut idle_r, true).unwrap(),
            Input::Release
        ));

        // Stalled partial message fails closed after > 20 consecutive idle ticks.
        let mut stall_r = ScriptedRead(
            std::iter::once(Ok(vec![0x10, 0x00]))
                .chain((0..21).map(|_| Err(io::Error::from(io::ErrorKind::TimedOut))))
                .collect(),
        );
        for _ in 0..20 {
            assert_eq!(
                parser.next(&mut stall_r, true).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert_eq!(
            parser.next(&mut stall_r, true).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Non-interactive grant is rejected immediately without waiting for payload bytes.
        let mut non_interactive = ScriptedRead(VecDeque::from([Ok(vec![0x10])]));
        assert_eq!(
            InputParser::default()
                .next(&mut non_interactive, false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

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

#[derive(Debug)]
pub(crate) enum Input {
    Touch(u8, u16, u16),
    Key(u8, u32),
    Text(String),
    Release,
}

pub(crate) fn input(r: &mut impl Read, interactive: bool) -> io::Result<Input> {
    // Check the grant before waiting for even one payload byte.
    match read(r)? {
        [0x13] => Ok(Input::Release),
        [0x10] if interactive => {
            let [action @ 0..=2] = read(r)? else {
                return Err(invalid());
            };
            Ok(Input::Touch(
                action,
                u16::from_be_bytes(read(r)?),
                u16::from_be_bytes(read(r)?),
            ))
        }
        [0x11] if interactive => {
            let [action @ 0..=1] = read(r)? else {
                return Err(invalid());
            };
            Ok(Input::Key(action, u32::from_be_bytes(read(r)?)))
        }
        [0x12] if interactive => Ok(Input::Text(string(r, 1024)?)),
        _ => Err(invalid()),
    }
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
}

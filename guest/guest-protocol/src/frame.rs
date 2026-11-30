//! Framing for guest control protocol v1 (`cli/internal/guestcontrol/protocol.go`): a
//! one-byte kind tag, a four-byte big-endian payload length and at most 64 KiB of payload.

use std::io::{self, Read, Write};

pub const MAX_FRAME: usize = 64 << 10;
pub const REQUEST: u8 = 1;
pub const INPUT: u8 = 2;
pub const INPUT_END: u8 = 3;
pub const OUTPUT: u8 = 4;
pub const ERROR_OUTPUT: u8 = 5;
pub const EXIT: u8 = 6;
pub const READY: u8 = 7;
pub const FAILURE: u8 = 8;
pub const RESIZE: u8 = 9;
pub const SIGNAL: u8 = 10;

/// Encodes a 5-byte frame header after validating that `len <= MAX_FRAME`.
pub fn encode_header(kind: u8, len: usize) -> io::Result<[u8; 5]> {
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest control frame exceeds the size limit",
        ));
    }
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(header)
}

/// Decodes a 5-byte frame header, validating `len <= MAX_FRAME`.
pub fn decode_header(header: [u8; 5]) -> io::Result<(u8, usize)> {
    let size = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "guest control frame exceeds the size limit",
        ));
    }
    Ok((header[0], size))
}

/// Writes a single frame to `writer`.
pub fn write_frame<W: Write>(writer: &mut W, kind: u8, data: &[u8]) -> io::Result<()> {
    let header = encode_header(kind, data.len())?;
    let mut wire = Vec::with_capacity(5 + data.len());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(data);
    writer.write_all(&wire)
}

/// Writes `data` as consecutive frames of at most [`MAX_FRAME`] bytes each.
pub fn stream_frames<W: Write>(writer: &mut W, kind: u8, data: &[u8]) -> io::Result<()> {
    for chunk in data.chunks(MAX_FRAME) {
        write_frame(writer, kind, chunk)?;
    }
    Ok(())
}

/// Reads a single frame from `reader`.
pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header)?;
    let (kind, size) = decode_header(header)?;
    let mut data = vec![0u8; size];
    reader.read_exact(&mut data)?;
    Ok((kind, data))
}

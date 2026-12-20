//! Carry the same SWEM byte stream over raw TCP or binary WebSocket frames.
mod accept;

use crate::protocol::{invalid, read};
use std::io::{self, BufReader, IoSlice, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

const MAX_FRAME: u64 = 5 * 1024 * 1024;

fn upgrade(headers: &[u8]) -> Result<String, &'static str> {
    const BAD: &str = "400 Bad Request";
    let mut lines = std::str::from_utf8(headers).map_err(|_| BAD)?.split("\r\n");
    let (path, version) = lines.next().and_then(|l| l.split_once(' ')).ok_or(BAD)?;
    // Authenticated preview proxies append a generation pin to this path.
    let path = match path.split_once("?_generation=") {
        Some((route, pin)) if !pin.is_empty() && !pin.contains(['&', '#', '?']) => route,
        _ => path,
    };
    if path != "/sw-emu-stream" {
        return Err("404 Not Found");
    }
    if version != "HTTP/1.1" {
        return Err(BAD);
    }
    let mut connection = false;
    let (mut upgrade, mut version, mut key) = (None, None, None);
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(BAD)?;
        let value = value.trim_matches([' ', '\t']);
        let field = match name.to_ascii_lowercase().as_str() {
            "connection" => {
                connection |= value
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("upgrade"));
                continue;
            }
            "upgrade" => &mut upgrade,
            "sec-websocket-version" => &mut version,
            "sec-websocket-key" => &mut key,
            _ => continue,
        };
        if field.replace(value).is_some() {
            return Err(BAD);
        }
    }
    if !connection
        || !upgrade.is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        || version != Some("13")
    {
        return Err(BAD);
    }
    accept::accept(key.ok_or(BAD)?.as_bytes()).ok_or(BAD)
}

pub(crate) fn split(mut socket: &TcpStream) -> io::Result<(Box<dyn Read + '_>, impl Write + '_)> {
    let mut output = Writer { socket, lock: None };
    match &read::<4>(&mut socket)? {
        b"SWEM" => return Ok((Box::new(b"SWEM".as_slice().chain(socket)), output)),
        b"GET " => (),
        _ => return Err(invalid()),
    }
    // Preserve any first frames already buffered alongside the HTTP headers.
    let mut input = BufReader::new(socket);
    let mut headers = Vec::new();
    while headers.len() < 8192 - 4 && !headers.ends_with(b"\r\n\r\n") {
        headers.push(read::<1>(&mut input)?[0]);
    }
    let result = if headers.ends_with(b"\r\n\r\n") {
        upgrade(&headers)
    } else {
        Err("400 Bad Request")
    };
    let accept = result.map_err(|status| {
        let _ = write!(
            socket,
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        invalid()
    })?;
    write!(
        socket,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )?;
    output.lock = Some(Arc::default());
    let reader = Reader {
        input,
        output: output.clone(),
        fragmented: false,
        left: 0,
        mask: [0; 4],
    };
    Ok((Box::new(reader), output))
}

#[derive(Clone)]
struct Writer<'a> {
    socket: &'a TcpStream,
    lock: Option<Arc<Mutex<()>>>,
}

fn write_all_slices(mut writer: impl Write, slices: &mut [IoSlice<'_>]) -> io::Result<()> {
    let mut s = slices;
    loop {
        while s.first().is_some_and(|b| b.is_empty()) {
            s = &mut s[1..];
        }
        if s.is_empty() {
            return Ok(());
        }
        let mut written = match writer.write_vectored(s) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        while let Some(first) = s.first() {
            if written < first.len() {
                let rest = &first[written..];
                writer.write_all(rest)?;
                s = &mut s[1..];
                break;
            }
            written -= first.len();
            s = &mut s[1..];
        }
    }
}

fn ws_header(opcode: u8, len: usize) -> ([u8; 10], usize) {
    let fin = 0x80 | opcode;
    let mut hdr = [0u8; 10];
    hdr[0] = fin;
    match len {
        0..=125 => {
            hdr[1] = len as u8;
            (hdr, 2)
        }
        126..=65535 => {
            hdr[1] = 126;
            hdr[2] = (len >> 8) as u8;
            hdr[3] = len as u8;
            (hdr, 4)
        }
        _ => {
            hdr[1] = 127;
            hdr[2..10].copy_from_slice(&(len as u64).to_be_bytes());
            (hdr, 10)
        }
    }
}

impl Writer<'_> {
    fn frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let _guard = self.lock.as_ref().map(|l| l.lock().expect("frame writer"));
        let (hdr, hlen) = ws_header(opcode, data.len());
        let mut slices = [IoSlice::new(&hdr[..hlen]), IoSlice::new(data)];
        write_all_slices(&mut &*self.socket, &mut slices)
    }

    fn frame_parts(&mut self, opcode: u8, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let _guard = self.lock.as_ref().map(|l| l.lock().expect("frame writer"));
        let total: usize = bufs.iter().map(|b| b.len()).sum();
        let (hdr, hlen) = ws_header(opcode, total);
        let mut slices = Vec::with_capacity(1 + bufs.len());
        slices.push(IoSlice::new(&hdr[..hlen]));
        slices.extend(bufs.iter().map(|b| IoSlice::new(b)));
        write_all_slices(&mut &*self.socket, &mut slices)?;
        Ok(total)
    }
}

impl Write for Writer<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.lock.is_none() {
            return self.socket.write(data);
        }
        self.frame(2, data)?;
        Ok(data.len())
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.lock.is_none() {
            return self.socket.write_vectored(bufs);
        }
        self.frame_parts(2, bufs)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

struct Reader<'a> {
    input: BufReader<&'a TcpStream>,
    output: Writer<'a>,
    fragmented: bool,
    left: usize,
    mask: [u8; 4],
}

impl Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.left == 0 {
            let [tag, size] = read(&mut self.input)?;
            let fin = tag & 128 != 0;
            let opcode = tag & 15;
            if tag & 0x70 != 0 || size & 128 == 0 || (opcode >= 8 && (!fin || size & 127 > 125)) {
                return Err(invalid());
            }
            let len = match size & 127 {
                126 => u64::from(u16::from_be_bytes(read(&mut self.input)?)),
                127 => u64::from_be_bytes(read(&mut self.input)?),
                n => u64::from(n),
            };
            if len > MAX_FRAME || (size == 254 && len < 126) || (size == 255 && len <= 65535) {
                return Err(invalid());
            }
            self.mask = read(&mut self.input)?;
            match opcode {
                2 if !self.fragmented => self.fragmented = !fin,
                0 if self.fragmented => self.fragmented = !fin,
                8..=10 => {
                    let mut data = [0; 125];
                    let data = &mut data[..len as usize];
                    self.input.read_exact(data)?;
                    unmask(data, &mut self.mask);
                    match opcode {
                        8 => {
                            if data.len() == 1 {
                                return Err(invalid());
                            }
                            let _ = self.output.frame(8, data);
                            return Ok(0);
                        }
                        9 => self.output.frame(10, data)?,
                        _ => (),
                    }
                    continue;
                }
                _ => return Err(invalid()),
            }
            self.left = len as usize;
        }
        let limit = self.left.min(buf.len());
        let n = self.input.read(&mut buf[..limit])?;
        unmask(&mut buf[..n], &mut self.mask);
        self.left -= n;
        Ok(n)
    }
}

fn unmask(bytes: &mut [u8], mask: &mut [u8; 4]) {
    let mask64 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let (chunks, rem) = bytes.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ mask64).to_ne_bytes();
    }
    for (i, byte) in rem.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    mask.rotate_left(bytes.len() % 4);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmask_chunks_match_byte_wise_across_lengths_and_rotations() {
        for len in [0, 1, 3, 4, 7, 8, 9, 15, 16, 17, 100, 1025] {
            let original: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let mut fast = original.clone();
            let mut slow = original;
            let mut m_fast = [0xDE, 0xAD, 0xBE, 0xEF];
            let mut m_slow = m_fast;
            unmask(&mut fast, &mut m_fast);
            for (i, b) in slow.iter_mut().enumerate() {
                *b ^= m_slow[i % 4];
            }
            m_slow.rotate_left(slow.len() % 4);
            assert_eq!(fast, slow, "len={len}");
            assert_eq!(m_fast, m_slow, "mask rotation len={len}");
        }
    }

    #[test]
    fn ws_header_encodes_short_medium_and_extended_lengths() {
        let (h1, l1) = ws_header(2, 125);
        assert_eq!(&h1[..l1], &[0x82, 125]);
        let (h2, l2) = ws_header(2, 126);
        assert_eq!(&h2[..l2], &[0x82, 126, 0, 126]);
        let (h3, l3) = ws_header(2, 70_000);
        assert_eq!(l3, 10);
        assert_eq!(&h3[..2], &[0x82, 127]);
        assert_eq!(&h3[2..10], &(70_000u64).to_be_bytes());
    }

    #[test]
    fn write_all_slices_skips_empty_slices_under_partial_vectored_writes() {
        struct OneByteVectored {
            out: Vec<u8>,
            calls: usize,
        }
        impl Write for OneByteVectored {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if buf.is_empty() {
                    return Ok(0);
                }
                self.out.push(buf[0]);
                Ok(1)
            }
            fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                self.calls += 1;
                let Some(first) = bufs.first() else {
                    return Ok(0);
                };
                if first.is_empty() {
                    return Ok(0);
                }
                self.out.push(first[0]);
                Ok(1)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Empty control frame (2-byte header + empty payload slice) under 1-byte writes.
        let (hdr, hlen) = ws_header(9, 0);
        let mut writer = OneByteVectored {
            out: Vec::new(),
            calls: 0,
        };
        let mut slices = [IoSlice::new(&hdr[..hlen]), IoSlice::new(&[])];
        write_all_slices(&mut writer, &mut slices).unwrap();
        assert_eq!(writer.out, &hdr[..hlen]);
        assert_eq!(writer.calls, 1);

        // Leading, interior, and trailing empty slices mixed with non-empty chunks.
        let mut writer2 = OneByteVectored {
            out: Vec::new(),
            calls: 0,
        };
        let mut slices2 = [
            IoSlice::new(&[]),
            IoSlice::new(b"ab"),
            IoSlice::new(&[]),
            IoSlice::new(b"cde"),
            IoSlice::new(&[]),
        ];
        write_all_slices(&mut writer2, &mut slices2).unwrap();
        assert_eq!(writer2.out, b"abcde");
    }
}

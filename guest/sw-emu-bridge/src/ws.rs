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
    let reader = Reader::new(input, output.clone());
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
        let _guard = self
            .lock
            .as_ref()
            .map(|l| {
                l.lock()
                    .map_err(|_| io::Error::other("frame writer lock poisoned"))
            })
            .transpose()?;
        let (hdr, hlen) = ws_header(opcode, data.len());
        let mut slices = [IoSlice::new(&hdr[..hlen]), IoSlice::new(data)];
        write_all_slices(&mut &*self.socket, &mut slices)
    }

    fn frame_parts(&mut self, opcode: u8, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let _guard = self
            .lock
            .as_ref()
            .map(|l| {
                l.lock()
                    .map_err(|_| io::Error::other("frame writer lock poisoned"))
            })
            .transpose()?;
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

const MAX_PARTIAL_TIMEOUTS: u8 = 20;

trait FrameOut {
    fn send_frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()>;
}

impl FrameOut for Writer<'_> {
    fn send_frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        self.frame(opcode, data)
    }
}

enum FrameState {
    Header {
        buf: [u8; 2],
        filled: usize,
    },
    ExtLen {
        opcode: u8,
        fin: bool,
        size_code: u8,
        buf: [u8; 8],
        filled: usize,
        need: usize,
    },
    Mask {
        opcode: u8,
        fin: bool,
        len: usize,
        buf: [u8; 4],
        filled: usize,
    },
    Control {
        opcode: u8,
        mask: [u8; 4],
        buf: [u8; 125],
        filled: usize,
        need: usize,
    },
    Data {
        left: usize,
        mask: [u8; 4],
    },
}

struct Reader<R, O> {
    input: R,
    output: O,
    fragmented: bool,
    state: FrameState,
    partial_timeouts: u8,
}

impl<R, O> Reader<R, O> {
    fn new(input: R, output: O) -> Self {
        Self {
            input,
            output,
            fragmented: false,
            state: FrameState::Header {
                buf: [0; 2],
                filled: 0,
            },
            partial_timeouts: 0,
        }
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn fill_frame(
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
            Err(e) if is_timeout(&e) => {
                if idle_before && *filled == 0 {
                    *partial_timeouts = 0;
                    return Err(e);
                }
                *partial_timeouts = partial_timeouts.saturating_add(1);
                if *partial_timeouts > MAX_PARTIAL_TIMEOUTS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "partial frame timeout",
                    ));
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl<R: Read, O: FrameOut> Read for Reader<R, O> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            match &mut self.state {
                FrameState::Header { buf, filled } => {
                    fill_frame(
                        &mut self.input,
                        buf,
                        filled,
                        &mut self.partial_timeouts,
                        !self.fragmented,
                    )?;
                    let [tag, size] = *buf;
                    let fin = tag & 128 != 0;
                    let opcode = tag & 15;
                    let size_code = size & 127;
                    if tag & 0x70 != 0
                        || size & 128 == 0
                        || (opcode >= 8 && (!fin || size_code > 125))
                    {
                        return Err(invalid());
                    }
                    let valid_opcode = match opcode {
                        2 => !self.fragmented,
                        0 => self.fragmented,
                        8..=10 => true,
                        _ => false,
                    };
                    if !valid_opcode {
                        return Err(invalid());
                    }
                    self.state = match size_code {
                        126 => FrameState::ExtLen {
                            opcode,
                            fin,
                            size_code,
                            buf: [0; 8],
                            filled: 0,
                            need: 2,
                        },
                        127 => FrameState::ExtLen {
                            opcode,
                            fin,
                            size_code,
                            buf: [0; 8],
                            filled: 0,
                            need: 8,
                        },
                        n => FrameState::Mask {
                            opcode,
                            fin,
                            len: usize::from(n),
                            buf: [0; 4],
                            filled: 0,
                        },
                    };
                }
                FrameState::ExtLen {
                    opcode,
                    fin,
                    size_code,
                    buf,
                    filled,
                    need,
                } => {
                    fill_frame(
                        &mut self.input,
                        &mut buf[..*need],
                        filled,
                        &mut self.partial_timeouts,
                        false,
                    )?;
                    let len = match *need {
                        2 => u64::from(u16::from_be_bytes([buf[0], buf[1]])),
                        _ => u64::from_be_bytes(*buf),
                    };
                    if len > MAX_FRAME
                        || (*size_code == 126 && len < 126)
                        || (*size_code == 127 && len <= 65535)
                    {
                        return Err(invalid());
                    }
                    self.state = FrameState::Mask {
                        opcode: *opcode,
                        fin: *fin,
                        len: len as usize,
                        buf: [0; 4],
                        filled: 0,
                    };
                }
                FrameState::Mask {
                    opcode,
                    fin,
                    len,
                    buf,
                    filled,
                } => {
                    fill_frame(
                        &mut self.input,
                        buf,
                        filled,
                        &mut self.partial_timeouts,
                        false,
                    )?;
                    let mask = *buf;
                    let opcode = *opcode;
                    let fin = *fin;
                    let len = *len;
                    match opcode {
                        2 | 0 => {
                            self.fragmented = !fin;
                            if len == 0 {
                                self.state = FrameState::Header {
                                    buf: [0; 2],
                                    filled: 0,
                                };
                                self.partial_timeouts = 0;
                            } else {
                                self.state = FrameState::Data { left: len, mask };
                            }
                        }
                        8..=10 => {
                            self.state = FrameState::Control {
                                opcode,
                                mask,
                                buf: [0; 125],
                                filled: 0,
                                need: len,
                            };
                        }
                        _ => return Err(invalid()),
                    }
                }
                FrameState::Control {
                    opcode,
                    mask,
                    buf,
                    filled,
                    need,
                } => {
                    fill_frame(
                        &mut self.input,
                        &mut buf[..*need],
                        filled,
                        &mut self.partial_timeouts,
                        false,
                    )?;
                    let opcode = *opcode;
                    let mut mask = *mask;
                    let need = *need;
                    let mut data = [0u8; 125];
                    data[..need].copy_from_slice(&buf[..need]);
                    unmask(&mut data[..need], &mut mask);
                    self.state = FrameState::Header {
                        buf: [0; 2],
                        filled: 0,
                    };
                    self.partial_timeouts = 0;
                    match opcode {
                        8 => {
                            if need == 1 {
                                return Err(invalid());
                            }
                            let _ = self.output.send_frame(8, &data[..need]);
                            return Ok(0);
                        }
                        9 => self.output.send_frame(10, &data[..need])?,
                        _ => (),
                    }
                }
                FrameState::Data { left, mask } => {
                    let limit = (*left).min(out.len());
                    match self.input.read(&mut out[..limit]) {
                        Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                        Ok(n) => {
                            unmask(&mut out[..n], mask);
                            *left -= n;
                            self.partial_timeouts = 0;
                            if *left == 0 {
                                self.state = FrameState::Header {
                                    buf: [0; 2],
                                    filled: 0,
                                };
                            }
                            return Ok(n);
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if is_timeout(&e) => {
                            self.partial_timeouts = self.partial_timeouts.saturating_add(1);
                            if self.partial_timeouts > MAX_PARTIAL_TIMEOUTS {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "partial frame timeout",
                                ));
                            }
                            return Err(e);
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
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

    #[test]
    fn reader_resumes_partial_frames_and_fails_stalled_frames() {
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

        #[derive(Default)]
        struct CaptureOut(Vec<(u8, Vec<u8>)>);
        impl FrameOut for CaptureOut {
            fn send_frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
                self.0.push((opcode, data.to_vec()));
                Ok(())
            }
        }

        fn mask_frame(fin: bool, opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut out = vec![
                if fin { 0x80 } else { 0 } | opcode,
                0x80 | payload.len() as u8,
            ];
            out.extend_from_slice(&mask);
            for (i, b) in payload.iter().enumerate() {
                out.push(b ^ mask[i % 4]);
            }
            out
        }

        // Single frame split mid-header, mid-mask, and mid-payload across timeouts.
        let frame = mask_frame(true, 2, [0x11, 0x22, 0x33, 0x44], b"abcdef");
        let input = ScriptedRead(VecDeque::from([
            Ok(frame[..1].to_vec()),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Ok(frame[1..4].to_vec()),
            Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Ok(frame[4..8].to_vec()),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Ok(frame[8..].to_vec()),
        ]));
        let mut reader = Reader::new(input, CaptureOut::default());
        let mut out = [0u8; 6];
        let mut got = 0;
        let mut timeouts = 0;
        while got < out.len() {
            match reader.read(&mut out[got..]) {
                Ok(n) => got += n,
                Err(e) if is_timeout(&e) => timeouts += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(&out, b"abcdef");
        assert_eq!(timeouts, 3);

        // Fragmented message (FIN=0, pause, FIN=1) resumes cleanly.
        let f1 = mask_frame(false, 2, [1, 2, 3, 4], b"xy");
        let f2 = mask_frame(true, 0, [5, 6, 7, 8], b"zw");
        let mut frag_reader = Reader::new(
            ScriptedRead(VecDeque::from([
                Ok(f1),
                Err(io::Error::from(io::ErrorKind::TimedOut)),
                Ok(f2),
            ])),
            CaptureOut::default(),
        );
        let mut buf = [0u8; 4];
        assert_eq!(frag_reader.read(&mut buf).unwrap(), 2);
        assert_eq!(
            frag_reader.read(&mut buf[2..]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(frag_reader.read(&mut buf[2..]).unwrap(), 2);
        assert_eq!(&buf, b"xyzw");

        // Clean idle frame boundary survives > 20 timeouts.
        let ping = mask_frame(true, 9, [9, 8, 7, 6], b"hi");
        let mut idle_reader = Reader::new(
            ScriptedRead(
                (0..25)
                    .map(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
                    .chain(std::iter::once(Ok(ping)))
                    .collect(),
            ),
            CaptureOut::default(),
        );
        for _ in 0..25 {
            assert_eq!(
                idle_reader.read(&mut [0u8; 4]).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert_eq!(
            idle_reader.read(&mut [0u8; 4]).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(idle_reader.output.0, vec![(10, b"hi".to_vec())]);

        // Stalled partial frame fails closed after > 20 consecutive idle ticks.
        let mut stall_reader = Reader::new(
            ScriptedRead(
                std::iter::once(Ok(vec![0x82]))
                    .chain((0..21).map(|_| Err(io::Error::from(io::ErrorKind::TimedOut))))
                    .collect(),
            ),
            CaptureOut::default(),
        );
        for _ in 0..20 {
            assert_eq!(
                stall_reader.read(&mut [0u8; 4]).unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }
        assert_eq!(
            stall_reader.read(&mut [0u8; 4]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

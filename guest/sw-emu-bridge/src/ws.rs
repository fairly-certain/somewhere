//! Carry the same SWEM byte stream over raw TCP or binary WebSocket frames.
mod accept;

use crate::protocol::{invalid, read};
use std::io::{self, BufReader, Read, Write};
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

impl Writer<'_> {
    fn frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let _guard = self.lock.as_ref().map(|l| l.lock().expect("frame writer"));
        let fin = 0x80 | opcode;
        match data.len() {
            n @ 0..=125 => self.socket.write_all(&[fin, n as u8])?,
            n @ 126..=65535 => self
                .socket
                .write_all(&[fin, 126, (n >> 8) as u8, n as u8])?,
            n => {
                self.socket.write_all(&[fin, 127])?;
                self.socket.write_all(&(n as u64).to_be_bytes())?;
            }
        }
        self.socket.write_all(data)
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
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }
    mask.rotate_left(bytes.len() % 4);
}

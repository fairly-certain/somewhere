//! Interactive guest-control protocol v1 session over `sw-machined`'s chunked Unix
//! socket stream (Phase P4 of `provisioning-on-verbs.md`): streams `OUTPUT`/`ERROR_OUTPUT`
//! frames incrementally while exposing a thread-safe writer for `INPUT`, `RESIZE`, and
//! `INPUT_END` frames.

use std::io::{BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::PROTOCOL_VERSION;
use crate::client::{
    ChunkedReader, ChunkedWriter, ClientError, GUEST_STREAM_TYPE, RUNTIME_PROTOCOL_HEADER,
    RUNTIME_PROTOCOL_VERSION, connect_with_deadline, read_http_response_head, remaining,
    valid_machine_id,
};
use crate::frame::{
    self, ERROR_OUTPUT, EXIT, FAILURE, INPUT, INPUT_END, OUTPUT, READY, REQUEST, RESIZE,
};
use crate::request::{
    Ready, Request, Window, decode_exit_code, decode_ready, encode_request, encode_window,
};

/// One streamed event from a running interactive guest command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

/// Thread-safe control handle for sending `INPUT`, `RESIZE`, and `INPUT_END` frames.
#[derive(Debug, Clone)]
pub struct InteractiveWriter {
    writer: Arc<Mutex<Option<ChunkedWriter<UnixStream>>>>,
    shutdown: Arc<UnixStream>,
}

impl InteractiveWriter {
    /// Closes the underlying guest-control socket so any blocked reader or writer wakes and exits.
    pub fn abort(&self) {
        if let Ok(mut guard) = self.writer.lock() {
            *guard = None;
        }
        let _ = self.shutdown.shutdown(Shutdown::Both);
    }

    pub fn write_stdin(&self, bytes: &[u8]) -> Result<(), ClientError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let mut guard = self.writer.lock().map_err(|_| ClientError::Protocol {
            message: "guest control writer lock poisoned".into(),
        })?;
        let Some(writer) = guard.as_mut() else {
            return Err(ClientError::Protocol {
                message: "guest control stdin is already closed".into(),
            });
        };
        frame::stream_frames(writer, INPUT, bytes)?;
        writer.flush()?;
        Ok(())
    }

    pub fn resize(&self, window: Window) -> Result<(), ClientError> {
        let mut guard = self.writer.lock().map_err(|_| ClientError::Protocol {
            message: "guest control writer lock poisoned".into(),
        })?;
        let Some(writer) = guard.as_mut() else {
            return Ok(());
        };
        let payload = encode_window(window);
        frame::write_frame(writer, RESIZE, &payload)?;
        writer.flush()?;
        Ok(())
    }

    pub fn close_stdin(&self) -> Result<(), ClientError> {
        let mut guard = self.writer.lock().map_err(|_| ClientError::Protocol {
            message: "guest control writer lock poisoned".into(),
        })?;
        let Some(writer) = guard.as_mut() else {
            return Ok(());
        };
        frame::write_frame(writer, INPUT_END, &[])?;
        writer.flush()?;
        Ok(())
    }
}

#[derive(Debug)]
enum BodyReader {
    Chunked(ChunkedReader<BufReader<UnixStream>>),
    Plain(BufReader<UnixStream>),
}

impl Read for BodyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            BodyReader::Chunked(r) => r.read(buf),
            BodyReader::Plain(r) => r.read(buf),
        }
    }
}

/// Incremental reader of guest output frames until `EXIT` or `FAILURE`.
#[derive(Debug)]
pub struct InteractiveReader {
    reader: BodyReader,
    shutdown: Arc<UnixStream>,
    writer: Arc<Mutex<Option<ChunkedWriter<UnixStream>>>>,
    done: bool,
}

impl InteractiveReader {
    /// Reads the next output or exit event, or `None` once the command has exited.
    pub fn next_event(&mut self) -> Result<Option<Event>, ClientError> {
        if self.done {
            return Ok(None);
        }
        loop {
            let (kind, data) = match frame::read_frame(&mut self.reader) {
                Ok(pair) => pair,
                Err(err) => {
                    self.finish();
                    return Err(ClientError::from(err));
                }
            };
            match kind {
                OUTPUT => return Ok(Some(Event::Stdout(data))),
                ERROR_OUTPUT => return Ok(Some(Event::Stderr(data))),
                EXIT => {
                    self.finish();
                    let Some(code) = decode_exit_code(&data) else {
                        return Err(ClientError::Protocol {
                            message: "invalid guest exit status".into(),
                        });
                    };
                    return Ok(Some(Event::Exit(code)));
                }
                FAILURE => {
                    self.finish();
                    return Err(ClientError::Runtime {
                        message: format!("guest control: {}", String::from_utf8_lossy(&data)),
                    });
                }
                _ => continue,
            }
        }
    }

    fn finish(&mut self) {
        self.done = true;
        if let Ok(mut guard) = self.writer.lock() {
            *guard = None;
        }
        let _ = self.shutdown.shutdown(Shutdown::Both);
    }
}

/// Opens a live interactive guest-control session to `sw-machined` at `socket`.
pub fn open_via_runtime(
    socket: &Path,
    machine_id: &str,
    mut request: Request,
    timeout: Duration,
) -> Result<(Ready, InteractiveReader, InteractiveWriter), ClientError> {
    if !valid_machine_id(machine_id) {
        return Err(ClientError::Runtime {
            message: format!("invalid runtime machine ID {machine_id:?}"),
        });
    }
    let (stream, deadline) = connect_with_deadline(socket, timeout)?;

    let endpoint = format!("/v1/machines/{machine_id}/guest-control");
    let mut writer_conn = stream.try_clone()?;
    let shutdown_conn = stream.try_clone()?;
    write!(
        writer_conn,
        "POST {endpoint} HTTP/1.1\r\nHost: forge\r\nContent-Type: {GUEST_STREAM_TYPE}\r\n{RUNTIME_PROTOCOL_HEADER}: {RUNTIME_PROTOCOL_VERSION}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    )?;
    writer_conn.flush()?;

    let mut reader = BufReader::new(stream);
    let (status, proto, content_type, is_chunked) = read_http_response_head(&mut reader)?;
    if proto.as_deref() != Some(RUNTIME_PROTOCOL_VERSION) {
        return Err(ClientError::Protocol {
            message: "guest stream runtime protocol differs".into(),
        });
    }
    if status != 200 {
        let mut body = Vec::new();
        let _ = reader.by_ref().take(8192).read_to_end(&mut body);
        let text = String::from_utf8_lossy(&body).trim().to_owned();
        return Err(ClientError::Runtime {
            message: if text.is_empty() {
                format!("guest stream returned HTTP {status}")
            } else {
                format!("host runtime HTTP {status}: {text}")
            },
        });
    }
    if content_type.as_deref() != Some(GUEST_STREAM_TYPE) {
        return Err(ClientError::Protocol {
            message: "unexpected guest stream content type".into(),
        });
    }

    let op_wait = remaining(deadline)?;
    reader.get_ref().set_read_timeout(Some(op_wait))?;
    writer_conn.set_write_timeout(Some(op_wait))?;

    request.protocol = PROTOCOL_VERSION;
    let mut chunk_writer = ChunkedWriter::new(writer_conn);
    frame::write_frame(&mut chunk_writer, REQUEST, &encode_request(&request))?;
    chunk_writer.flush()?;

    let mut body = if is_chunked {
        BodyReader::Chunked(ChunkedReader::new(reader))
    } else {
        BodyReader::Plain(reader)
    };

    let (kind, data) = frame::read_frame(&mut body)?;
    if kind == FAILURE {
        let _ = shutdown_conn.shutdown(Shutdown::Both);
        return Err(ClientError::Runtime {
            message: format!("guest control: {}", String::from_utf8_lossy(&data)),
        });
    }
    let ready = if kind == READY {
        decode_ready(&data).filter(|r| {
            r.protocol == PROTOCOL_VERSION && !r.boot_id.is_empty() && !r.version.is_empty()
        })
    } else {
        None
    }
    .ok_or_else(|| {
        let _ = shutdown_conn.shutdown(Shutdown::Both);
        ClientError::Protocol {
            message: "guest control readiness or protocol mismatch".into(),
        }
    })?;

    let shared_writer = Arc::new(Mutex::new(Some(chunk_writer)));
    let shared_shutdown = Arc::new(shutdown_conn);
    let interactive_reader = InteractiveReader {
        reader: body,
        shutdown: Arc::clone(&shared_shutdown),
        writer: Arc::clone(&shared_writer),
        done: false,
    };
    let interactive_writer = InteractiveWriter {
        writer: shared_writer,
        shutdown: shared_shutdown,
    };
    Ok((ready, interactive_reader, interactive_writer))
}

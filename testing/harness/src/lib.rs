//! The daemon-wiring harness (development-loop-plan.md, phase 7, item G). A wiring row proves
//! that a flag, a configuration key or a route reaches the code behind it, so it runs the
//! real binary with real flags over a real socket, as the Go gates in `cli/internal/gates`
//! did. This crate holds what a row needs that is not a process: the home a start lays out
//! ([`Home`]), the flags and files of a start ([`Config`]), and a client over the real socket
//! ([`Client`]) through `forge-client-core`, as decision 5 asks.
//!
//! The rows and the process itself are in `daemon/swd/tests/harness`: an integration test
//! of `forged` is the one place Cargo builds `forged` and `forged-harness` for a test and
//! names them in `CARGO_BIN_EXE_*`, so a row always runs the binaries of the source it tests.
//! A row waits for the daemon's own signal, the line `forged-harness` writes to standard
//! error once its store is open and its contract socket bound, then for an answer on each
//! socket. Every wait on a process or an Operation there is bounded, and a bound that runs
//! out fails the row naming what did not happen.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
/// The client core, for a row that reads a stream itself.
pub use sw_client_core as client_core;
use sw_client_core::{Core, CoreError, default_config};

/// The saved approval `forge daemon install` writes: the person wakes and sleeps machines
/// without being asked.
pub const INSTALLED_APPROVALS: &str =
    "- {principal: \"*@*\", action: \"machine.*\", resources: [\"*\"], scope: user}\n";

/// One fake instance holding two stopped machines, `fake/int-9313` and `fake/int-9299`.
pub const FAKE_INSTANCE: &str = "instances:\n  - id: fake\n    kind: fake\n    configuration:\n      resources:\n        - {name: int-9313}\n        - {name: int-9299}\n";

/// How long one request may take before the row fails, on a loaded host.
pub const REQUEST: Duration = Duration::from_secs(30);

/// What one start is given: `forge.yaml`, the record of the builds that wrote it, the saved
/// approvals and a manual clock.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// `forge.yaml`'s text.
    pub forge_yaml: String,
    /// `forge.yaml.writer.json`'s text; none writes no record.
    pub writer: Option<String>,
    /// `saved-approvals.yaml`'s text; none writes [`INSTALLED_APPROVALS`].
    pub approvals: Option<String>,
    /// Starts the daemon on a manual clock at this RFC 3339 instant.
    pub manual_clock: Option<String>,
    /// Starts the daemon at this soft limit on open files, as macOS's launchd and a login
    /// shell start it at 256.
    pub open_files: Option<u64>,
    /// `harness-world.json`'s text; none writes no world.
    pub world: Option<String>,
}

impl Config {
    /// A start over `forge_yaml`.
    pub fn new(forge_yaml: impl Into<String>) -> Config {
        Config {
            forge_yaml: forge_yaml.into(),
            ..Config::default()
        }
    }

    /// The record of the builds that wrote `forge.yaml`.
    #[must_use]
    pub fn writer(mut self, writer: impl Into<String>) -> Config {
        self.writer = Some(writer.into());
        self
    }

    /// `saved-approvals.yaml`'s text in place of the installed approval.
    #[must_use]
    pub fn approvals(mut self, approvals: impl Into<String>) -> Config {
        self.approvals = Some(approvals.into());
        self
    }

    /// A manual clock starting at `instant`.
    #[must_use]
    pub fn manual_clock(mut self, instant: impl Into<String>) -> Config {
        self.manual_clock = Some(instant.into());
        self
    }

    /// `harness-world.json`'s text: the world `forged-harness` simulates.
    #[must_use]
    pub fn world(mut self, world: impl Into<String>) -> Config {
        self.world = Some(world.into());
        self
    }

    /// A soft limit of `limit` open files at the start.
    #[must_use]
    pub fn open_files(mut self, limit: u64) -> Config {
        self.open_files = Some(limit);
        self
    }
}

/// Where one daemon keeps its files under its home, laid out as `forge daemon install` lays
/// them out. `HOME` is the root for the daemon and its client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    pub root: PathBuf,
    pub state: PathBuf,
    pub socket: PathBuf,
    pub store: PathBuf,
    pub config: PathBuf,
    pub control: PathBuf,
    pub log: PathBuf,
}

impl Home {
    /// The layout under `root`. A Unix socket's path is at most 103 bytes, so `root` is short.
    pub fn at(root: &Path) -> Home {
        let state = root.join(".local/state/somewhere");
        Home {
            root: root.to_path_buf(),
            socket: state.join("sw-api.sock"),
            store: state.join("swd.db"),
            log: state.join("swd.log"),
            state,
            config: root.join(".config/somewhere/forge.yaml"),
            control: root.join("harness.sock"),
        }
    }

    /// The files a start writes before the daemon runs, each with its text.
    pub fn files(&self, config: &Config) -> Vec<(PathBuf, String)> {
        let mut files = vec![
            (self.config.clone(), config.forge_yaml.clone()),
            (
                self.config.with_file_name("saved-approvals.yaml"),
                config
                    .approvals
                    .clone()
                    .unwrap_or_else(|| INSTALLED_APPROVALS.to_owned()),
            ),
        ];
        if let Some(writer) = &config.writer {
            files.push((
                self.config.with_file_name("forge.yaml.writer.json"),
                writer.clone(),
            ));
        }
        if let Some(world) = &config.world {
            files.push((
                self.config.with_file_name("harness-world.json"),
                world.clone(),
            ));
        }
        files
    }

    /// The flags of a start in the foreground over this home: `forged-harness` with its
    /// control socket. A row of the shipped `forged` passes [`Home::shipped_flags`].
    pub fn flags(&self, config: &Config) -> Vec<OsString> {
        let mut flags = self.shipped_flags();
        flags.extend(["--control".into(), self.control.clone().into_os_string()]);
        if let Some(clock) = &config.manual_clock {
            flags.extend(["--manual-clock".into(), clock.into()]);
        }
        flags
    }

    /// The flags every build takes: the foreground, the socket, the store and `forge.yaml`.
    pub fn shipped_flags(&self) -> Vec<OsString> {
        vec![
            "--foreground".into(),
            "--socket".into(),
            self.socket.clone().into_os_string(),
            "--store".into(),
            self.store.clone().into_os_string(),
            "--config".into(),
            self.config.clone().into_os_string(),
        ]
    }

    /// A plain client of the contract's socket.
    pub fn client(&self) -> Client {
        Client {
            socket: self.socket.clone(),
        }
    }

    /// A plain client of the harness's control socket.
    pub fn control(&self) -> Client {
        Client {
            socket: self.control.clone(),
        }
    }

    /// The client core over the contract's socket, with its own store under the home, as
    /// the Mac app runs it.
    pub fn core(&self) -> Result<Arc<Core>, Box<CoreError>> {
        Core::new(default_config(
            self.socket.display().to_string(),
            self.root.join("client.db").display().to_string(),
            "harness".into(),
        ))
        .map_err(Box::new)
    }
}

/// One answer: the status, the body as JSON (null when it is not JSON) and as text.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub json: Value,
    pub text: String,
}

/// Requests over one Unix socket, each on its own connection, through the client core's
/// HTTP client, which sends the local API's header.
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

impl Client {
    /// One request with an optional JSON body.
    pub fn send(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Answer, String> {
        let body = body.map(Value::to_string);
        let response = sw_client_core::http::request(
            &self.socket,
            method,
            path,
            body.as_deref().map(str::as_bytes),
            REQUEST,
        )
        .map_err(|e| format!("{method} {path}: {e}"))?;
        let text = String::from_utf8_lossy(&response.body).into_owned();
        Ok(Answer {
            status: response.status,
            json: serde_json::from_str(&text).unwrap_or(Value::Null),
            text,
        })
    }

    /// One request with `headers` beside the local API's, for a route that reads its own: the
    /// MCP export refuses a call whose `Mcp-Method` and `Mcp-Name` do not mirror its body.
    /// The client core's request takes no headers, so the head is written here and the answer
    /// read by the core's own reader.
    pub fn send_with(
        &self,
        method: &str,
        path: &str,
        body: &Value,
        headers: &[(&str, &str)],
    ) -> Result<Answer, String> {
        use std::io::{BufReader, Read as _, Write as _};
        use std::os::unix::net::UnixStream;
        let failed = |e: &dyn std::fmt::Display| format!("{method} {path}: {e}");
        let body = body.to_string();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: forged\r\n{}: 1\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n",
            sw_client_core::http::API_HEADER,
            body.len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut stream = UnixStream::connect(&self.socket).map_err(|e| failed(&e))?;
        stream
            .set_read_timeout(Some(REQUEST))
            .and_then(|()| stream.set_write_timeout(Some(REQUEST)))
            .and_then(|()| stream.write_all(format!("{head}{body}").as_bytes()))
            .map_err(|e| failed(&e))?;
        let mut reader = BufReader::new(stream);
        let (status, answered) =
            sw_client_core::http::read_response_head(&mut reader).map_err(|e| failed(&e))?;
        let mut text = String::new();
        sw_client_core::http::body_reader(reader, &answered)
            .read_to_string(&mut text)
            .map_err(|e| failed(&e))?;
        Ok(Answer {
            status,
            json: serde_json::from_str(&text).unwrap_or(Value::Null),
            text,
        })
    }

    /// `GET path`.
    pub fn get(&self, path: &str) -> Result<Answer, String> {
        self.send("GET", path, None)
    }

    /// `POST path` with `body`.
    pub fn post(&self, path: &str, body: &Value) -> Result<Answer, String> {
        self.send("POST", path, Some(body))
    }

    /// `DELETE path`.
    pub fn delete(&self, path: &str) -> Result<Answer, String> {
        self.send("DELETE", path, None)
    }

    /// The daemon View's one row: the daemon's ID and its current epoch.
    pub fn daemon(&self) -> Result<(String, u64), String> {
        let view = self.get("/v1/daemon")?;
        let row = view
            .json
            .pointer("/rows/0")
            .filter(|_| view.status == 200)
            .ok_or_else(|| format!("the daemon View: {} {}", view.status, view.text))?;
        let id = row["key"].as_str().unwrap_or_default().to_owned();
        let epoch = row
            .pointer("/current/epoch")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        Ok((id, epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_home_lays_out_the_installed_paths_and_a_short_socket() {
        let home = Home::at(Path::new("/var/tmp/fh1"));
        assert_eq!(
            home.socket,
            Path::new("/var/tmp/fh1/.local/state/somewhere/sw-api.sock")
        );
        assert_eq!(
            home.config,
            Path::new("/var/tmp/fh1/.config/somewhere/forge.yaml")
        );
        let flags = home.flags(&Config::new("").manual_clock("2026-11-07T09:00:00Z"));
        let flags: Vec<_> = flags.iter().map(|f| f.to_string_lossy()).collect();
        assert_eq!(flags[0], "--foreground");
        assert!(
            flags
                .windows(2)
                .any(|w| w[0] == "--control" && w[1].ends_with("harness.sock"))
        );
        assert!(flags.ends_with(&["--manual-clock".into(), "2026-11-07T09:00:00Z".into()]));
        assert!(!home.shipped_flags().iter().any(|f| f == "--control"));
    }

    #[test]
    fn a_start_writes_the_installed_approval_unless_told_otherwise() {
        let home = Home::at(Path::new("/h"));
        let files = home.files(&Config::new("fleet: {}\n"));
        assert_eq!(files.len(), 2);
        assert_eq!(files[1].1, INSTALLED_APPROVALS);
        let files = home.files(&Config::new("").approvals("").writer("{}"));
        assert_eq!(files[1].1, "");
        assert!(files[2].0.ends_with("forge.yaml.writer.json"));
    }
}

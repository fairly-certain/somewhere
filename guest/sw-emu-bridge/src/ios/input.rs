//! One lazily selected agent-device session per interactive control grant.
use crate::fence::Fence;
use crate::process::{command, output, status, status_timeout};
use crate::protocol::{Display, Input};
use serde_json::Value;
use std::io::{self, Read};
use std::time::Duration;

// Cold XCTest runner launch on iOS Simulator can exceed the 8 s simctl probe budget.
const INPUT_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_IOS_TARGET: &str = "com.apple.springboard";

enum Binding {
    Unbound,
    Borrowed(String),
    Owned(String),
}

pub(crate) struct Session {
    binding: Binding,
    scale: u16,
}

fn address(row: &Value) -> Option<&str> {
    // Implicit workspace sessions can share the display name "default".
    row.get("address")
        .unwrap_or(&row["name"])
        .as_str()
        .filter(|s| !s.is_empty() && !s.starts_with('-') && s.trim() == *s && !s.contains('\0'))
}

fn on_simulator(row: &Value, serial: &str) -> bool {
    let device = &row["device"];
    let platform = row.get("platform").or_else(|| device.get("platform"));
    if platform.is_some_and(|p| p != "ios") {
        return false;
    }
    // 0.21.44 emits both device_udid and id. Never accept conflicting selectors.
    let mut ids = [
        row.get("device_udid"),
        row.get("udid"),
        row.get("id"),
        device.get("udid"),
        device.get("id"),
    ]
    .into_iter()
    .flatten()
    .peekable();
    ids.peek().is_some() && ids.all(|id| id == serial)
}

fn sessions(json: &Value) -> Option<&Vec<Value>> {
    if json["success"] == false {
        return None;
    }
    let data = json.get("data").unwrap_or(json);
    data.get("sessions").unwrap_or(data).as_array()
}

impl Session {
    pub(crate) fn unbound() -> Self {
        Self {
            binding: Binding::Unbound,
            scale: 0,
        }
    }

    fn bind(&mut self, fence: &Fence) -> io::Result<()> {
        let serial = fence.check_ios_boot()?;
        if self.scale == 0 {
            self.scale = super::screen_scale(serial);
        }
        let list = output(command("agent-device").args(["session", "list", "--json"]))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let rows = list.as_ref().and_then(sessions);
        if let Binding::Owned(name) = &self.binding {
            // Never replay an ambiguous tap or text entry. Require affirmative
            // evidence that the old session disappeared before trying again.
            if rows.is_none_or(|rows| rows.iter().any(|row| address(row) == Some(name.as_str()))) {
                return Err(io::Error::other("could not confirm lost input session"));
            }
            self.binding = Binding::Unbound;
        }
        if let Some(name) = rows
            .into_iter()
            .flatten()
            .filter(|row| on_simulator(row, serial))
            .find_map(address)
        {
            self.binding = Binding::Borrowed(name.to_owned());
            return Ok(());
        }
        // A fresh, unpredictable name also protects sessions hidden by a
        // failed or malformed list. Never claim ownership until open succeeds.
        // Passing an explicit bundle id avoids XCTest trying to foreground its
        // blank runner host app when no session exists yet.
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let name = format!("sw-human-{:032x}", u128::from_ne_bytes(nonce));
        let target = fence
            .app_package()
            .unwrap_or_else(|| DEFAULT_IOS_TARGET.to_owned());
        let serial = fence.check_ios_boot()?;
        if !status_timeout(
            command("agent-device").args([
                "open",
                &target,
                "--session",
                &name,
                "--platform",
                "ios",
                "--udid",
                serial,
                "--no-record",
            ]),
            INPUT_TIMEOUT,
        )?
        .success()
        {
            return Err(io::Error::other("could not open input session"));
        }
        self.binding = Binding::Owned(name);
        Ok(())
    }

    pub(crate) fn close(&self, fence: &Fence) {
        if let Binding::Owned(name) = &self.binding
            && fence.check_ios_boot().is_ok()
        {
            let _ = status(command("agent-device").args(["close", "--session", name]));
        }
    }

    fn send(&mut self, fence: &Fence, args: &[&str]) -> io::Result<()> {
        if matches!(self.binding, Binding::Unbound) {
            self.bind(fence)?;
        }
        if self.invoke(fence, args)? {
            return Ok(());
        }
        if matches!(self.binding, Binding::Owned(_)) {
            self.bind(fence)?;
            if self.invoke(fence, args)? {
                return Ok(());
            }
        }
        Err(io::Error::other("simulator input failed"))
    }

    fn invoke(&self, fence: &Fence, args: &[&str]) -> io::Result<bool> {
        let (Binding::Owned(name) | Binding::Borrowed(name)) = &self.binding else {
            return Err(io::Error::other("missing input session"));
        };
        let serial = fence.check_ios_boot()?;
        Ok(status_timeout(
            command("agent-device")
                .args(["--session", name, "--platform", "ios", "--udid", serial])
                .args(args),
            INPUT_TIMEOUT,
        )?
        .success())
    }

    pub(crate) fn inject(
        &mut self,
        fence: &Fence,
        input: Input,
        display: Display,
    ) -> io::Result<()> {
        match input {
            Input::Touch(0, x, y) => {
                if matches!(self.binding, Binding::Unbound) {
                    self.bind(fence)?;
                }
                let scale = u32::from(self.scale.max(1));
                let point = |v: u16, size: u16| {
                    let logical = (u32::from(size) / scale).max(1);
                    (u32::from(v) * (logical - 1) / 65535).to_string()
                };
                self.send(
                    fence,
                    &["press", &point(x, display.width), &point(y, display.height)],
                )
            }
            Input::Key(0, 3) => self.send(fence, &["home"]),
            Input::Key(0, 4 | 111) => self.send(fence, &["keyboard", "dismiss"]),
            Input::Key(0, 66) => self.send(fence, &["keyboard", "enter"]),
            Input::Key(0, 67) => self.send(fence, &["type", "\u{8}"]),
            // Keep leading dashes in the payload, never in the tool's options.
            Input::Text(text) => self.send(fence, &["type", "--", &text]),
            // A press includes release. Ignore moves, key-up and unmapped keys.
            _ => Ok(()),
        }
    }
}

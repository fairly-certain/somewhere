//! One lazily selected agent-device session per interactive control grant.
use crate::fence::Fence;
use crate::process::{command, output, status};
use crate::protocol::{Display, Input};
use serde_json::Value;
use std::io::{self, Read};

pub(crate) enum Session {
    Unbound,
    Borrowed(String),
    Owned(String),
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
    fn bind(&mut self, fence: &Fence) -> io::Result<()> {
        let serial = fence.check_ios_boot()?;
        let list = output(command("agent-device").args(["session", "list", "--json"]))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let rows = list.as_ref().and_then(sessions);
        if let Self::Owned(name) = self {
            // Never replay an ambiguous tap or text entry. Require affirmative
            // evidence that the old session disappeared before trying again.
            if rows.is_none_or(|rows| rows.iter().any(|row| address(row) == Some(name.as_str()))) {
                return Err(io::Error::other("could not confirm lost input session"));
            }
            *self = Self::Unbound;
        }
        if let Some(name) = rows
            .into_iter()
            .flatten()
            .filter(|row| on_simulator(row, serial))
            .find_map(address)
        {
            *self = Self::Borrowed(name.to_owned());
            return Ok(());
        }
        // A fresh, unpredictable name also protects sessions hidden by a
        // failed or malformed list. Never claim ownership until open succeeds.
        let mut nonce = [0; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        let name = format!("sw-human-{:032x}", u128::from_ne_bytes(nonce));
        let serial = fence.check_ios_boot()?;
        if !status(command("agent-device").args([
            "open",
            "--session",
            &name,
            "--platform",
            "ios",
            "--udid",
            serial,
            "--no-record",
        ]))?
        .success()
        {
            return Err(io::Error::other("could not open input session"));
        }
        *self = Self::Owned(name);
        Ok(())
    }

    pub(crate) fn close(&self, fence: &Fence) {
        if let Self::Owned(name) = self
            && fence.check_ios_boot().is_ok()
        {
            let _ = status(command("agent-device").args(["close", "--session", name]));
        }
    }

    fn send(&mut self, fence: &Fence, args: &[&str]) -> io::Result<()> {
        if matches!(self, Self::Unbound) {
            self.bind(fence)?;
        }
        if self.invoke(fence, args)? {
            return Ok(());
        }
        if matches!(self, Self::Owned(_)) {
            self.bind(fence)?;
            if self.invoke(fence, args)? {
                return Ok(());
            }
        }
        Err(io::Error::other("simulator input failed"))
    }

    fn invoke(&self, fence: &Fence, args: &[&str]) -> io::Result<bool> {
        let (Self::Owned(name) | Self::Borrowed(name)) = self else {
            return Err(io::Error::other("missing input session"));
        };
        let serial = fence.check_ios_boot()?;
        Ok(status(
            command("agent-device")
                .args(["--session", name, "--platform", "ios", "--udid", serial])
                .args(args),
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
                let pixel =
                    |v: u16, size: u16| (u32::from(v) * u32::from(size - 1) / 65535).to_string();
                self.send(
                    fence,
                    &["press", &pixel(x, display.width), &pixel(y, display.height)],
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

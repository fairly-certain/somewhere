//! Human-readable terminal table renderer with ANSI-safe width calculation, narrow-terminal
//! fallback, and state colouring.

use std::io::Write;

use unicode_width::UnicodeWidthStr as _;

/// Renders aligned terminal tables (or key/value detail cards on narrow terminals `< 60` cols).
#[derive(Debug)]
pub struct HumanTable {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    color: bool,
    width: usize,
    details: bool,
}

impl HumanTable {
    /// Creates a new table with `headers`. Colour is automatically disabled when `no_color`
    /// is set, `NO_COLOR` is non-empty, or `TERM=dumb`.
    pub fn new<I, S>(no_color: bool, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let color = !no_color
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
            && std::env::var("TERM").ok().as_deref() != Some("dumb");
        Self {
            headers: headers.into_iter().map(Into::into).collect(),
            rows: Vec::new(),
            color,
            width: detect_terminal_width(),
            details: false,
        }
    }

    /// Enables narrow-terminal key-value detail rendering (`width < 60`).
    pub fn with_details(mut self) -> Self {
        self.details = true;
        self
    }

    /// Overrides the detected terminal width (for tests).
    pub fn with_width(mut self, width: usize) -> Self {
        self.width = width;
        self
    }

    /// Appends a row of cells.
    pub fn add_row<I, S>(&mut self, cells: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rows.push(cells.into_iter().map(Into::into).collect());
    }

    /// Renders the table to `out`.
    pub fn render(&self, out: &mut dyn Write) -> std::io::Result<()> {
        if self.headers.is_empty() {
            return Ok(());
        }
        if self.details && self.width > 0 && self.width < 60 {
            return self.render_details(out);
        }
        let cols = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| visible_width(h)).collect();
        for row in &self.rows {
            for (idx, cell) in row.iter().take(cols).enumerate() {
                widths[idx] = widths[idx].max(visible_width(cell));
            }
        }
        for (idx, header) in self.headers.iter().enumerate() {
            if idx > 0 {
                write!(out, "  ")?;
            }
            let text = if self.color {
                format!("\x1b[1m{header}\x1b[0m")
            } else {
                header.clone()
            };
            write!(out, "{text}")?;
            if idx + 1 < cols {
                let pad = widths[idx].saturating_sub(visible_width(header));
                write!(out, "{}", " ".repeat(pad))?;
            }
        }
        writeln!(out)?;
        for row in &self.rows {
            for idx in 0..cols {
                if idx > 0 {
                    write!(out, "  ")?;
                }
                let raw = row.get(idx).map(String::as_str).unwrap_or("");
                let styled = if self.color && is_state_header(&self.headers[idx]) {
                    colour_state(raw)
                } else {
                    raw.to_owned()
                };
                write!(out, "{styled}")?;
                if idx + 1 < cols {
                    let pad = widths[idx].saturating_sub(visible_width(raw));
                    write!(out, "{}", " ".repeat(pad))?;
                }
            }
            writeln!(out)?;
        }
        Ok(())
    }

    fn render_details(&self, out: &mut dyn Write) -> std::io::Result<()> {
        for (row_idx, row) in self.rows.iter().enumerate() {
            if row_idx > 0 {
                writeln!(out)?;
            }
            for (idx, header) in self.headers.iter().enumerate() {
                let raw = row.get(idx).map(String::as_str).unwrap_or("");
                if raw.is_empty() {
                    continue;
                }
                writeln!(out, "{header}: {raw}")?;
            }
        }
        Ok(())
    }
}

fn is_state_header(header: &str) -> bool {
    matches!(
        header.trim().to_ascii_uppercase().as_str(),
        "STATE" | "STATUS" | "HEALTH" | "READINESS" | "RESULT" | "VERDICT"
    )
}

fn colour_state(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "running" | "ready" | "ok" | "healthy" | "pass" | "passed" | "active" | "connected" => {
            format!("\x1b[32m{value}\x1b[0m")
        }
        "starting" | "stopping" | "pending" | "degraded" | "warning" | "waiting" | "paused" => {
            format!("\x1b[33m{value}\x1b[0m")
        }
        "failed" | "error" | "unhealthy" | "blocked" | "refused" | "disconnected" => {
            format!("\x1b[31m{value}\x1b[0m")
        }
        "stopped" | "idle" | "inactive" | "offline" => format!("\x1b[2m{value}\x1b[0m"),
        _ => value.to_owned(),
    }
}

/// Computes display width ignoring ANSI CSI escape sequences.
pub fn visible_width(s: &str) -> usize {
    let mut stripped = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            stripped.push(c);
        }
    }
    stripped.width()
}

fn detect_terminal_width() -> usize {
    if let Ok(cols) = std::env::var("COLUMNS")
        && let Ok(n) = cols.trim().parse::<usize>()
        && n > 0
    {
        return n;
    }
    #[cfg(unix)]
    {
        if let Ok(ws) = rustix::termios::tcgetwinsize(std::io::stdout())
            && ws.ws_col > 0
        {
            return usize::from(ws.ws_col);
        }
    }
    120
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_aligns_columns_and_strips_ansi_width() {
        assert_eq!(visible_width("\x1b[32mrunning\x1b[0m"), 7);
        let mut table = HumanTable::new(true, ["NAME", "STATE"]).with_width(100);
        table.add_row(["alpha", "running"]);
        table.add_row(["long-name", "stopped"]);
        let mut out = Vec::new();
        table.render(&mut out).expect("render");
        let text = String::from_utf8(out).expect("utf8");
        assert_eq!(
            text,
            "NAME       STATE\nalpha      running\nlong-name  stopped\n"
        );
    }
}

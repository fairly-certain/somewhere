//! Conformance check for PTY `RunRequest`s (Phase P4 of `provisioning-on-verbs.md`).

use jiff::SignedDuration;
use sw_compute::{ProviderError, RunRequest, Terminal, TerminalSize, reason};

use crate::{Outcome, Part, Ran, Suite, fail, outcome};

impl Suite {
    pub(crate) fn run_request(machine: &str, script: &str) -> RunRequest {
        RunRequest::home(machine, ["sh", "-c", script], SignedDuration::from_secs(30))
    }

    pub(crate) fn run_command_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![
            ("exit_is_an_answer", outcome(self.exit_is_an_answer())),
            (
                "not_running_starts_nothing",
                outcome(self.not_running_starts_nothing()),
            ),
            ("lookup_is_honest", outcome(self.lookup_is_honest())),
            ("terminal_window", outcome(self.terminal_window())),
            ("binary_output", outcome(self.binary_output_preserved())),
        ]
    }

    /// A command requesting a terminal window either runs cleanly with status 0 or refuses
    /// explicitly with `SW_PROVIDER_ACTION_UNSUPPORTED` before any effect.
    pub(crate) fn terminal_window(&mut self) -> Part {
        let verbs = self.run_verbs("terminal")?;
        let checked = self.run_start(&verbs, "run-terminal-start").and_then(|()| {
            let request = Self::run_request(&verbs.machine, "exit 0").with_terminal(Terminal {
                size: TerminalSize { cols: 80, rows: 24 },
                term: Some("xterm-256color".into()),
            });
            match self.run(&verbs.executor, "run-terminal", request)? {
                Ok(Ran::Output(output)) if output.status == 0 => Ok(()),
                Err(ProviderError::Refused(refusal))
                    if refusal.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED =>
                {
                    Ok(())
                }
                other => Err(fail(format!(
                    "a terminal command in a running machine: want exit 0 or action-unsupported refusal, got {other:?}"
                ))),
            }
        });
        self.run_done(&verbs, "terminal")?;
        checked
    }
}

//! The table of a family's verdicts, one for each registered verb, and its printed report.

use std::fmt::Write as _;

use sw_kernel_types::{CapabilityDecl, EffectClass};

use super::{Row, Verdict, World, check};

/// A family's verdicts, one for each registered verb, and its printed table.
#[derive(Debug)]
pub struct Table {
    family: &'static str,
    /// The verbs with a row, each to be checked once.
    expected: std::collections::BTreeSet<String>,
    rows: Vec<(String, EffectClass, Verdict)>,
    problems: Vec<String>,
}

impl Table {
    /// The table of `family`, which must give a row to exactly the verbs `registered` names.
    pub fn new<'a>(
        family: &'static str,
        registered: impl IntoIterator<Item = &'a str>,
        rows: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let registered: std::collections::BTreeSet<&str> = registered.into_iter().collect();
        let rows: std::collections::BTreeSet<&str> = rows.into_iter().collect();
        let mut problems = Vec::new();
        for verb in registered.difference(&rows) {
            problems.push(format!(
                "{verb} is registered and has no row: give it its law inputs"
            ));
        }
        for verb in rows.difference(&registered) {
            problems.push(format!("{verb} has a row and is not registered"));
        }
        Self {
            family,
            expected: rows.iter().map(|r| (*r).to_owned()).collect(),
            rows: Vec::new(),
            problems,
        }
    }

    /// Checks `decl` against `row` in `world` and keeps the verdict.
    pub async fn check(&mut self, world: &impl World, decl: &CapabilityDecl, row: &Row) {
        let verdict = check(world, decl, row).await;
        match &verdict {
            Verdict::Breach(b) => self.problems.push(b.to_string()),
            Verdict::Unfit(why) => self.problems.push(why.clone()),
            Verdict::Holds { .. }
            | Verdict::Traceless { .. }
            | Verdict::CompileTime
            | Verdict::Known { .. } => {}
        }
        self.rows
            .push((decl.name.to_string(), decl.class(), verdict));
    }

    /// Adds `text` to the printed line of `verb`'s verdict, such as what its row changed in
    /// the inputs it shipped.
    pub fn note(&mut self, verb: &str, text: &str) {
        for (name, _, verdict) in &mut self.rows {
            if name == verb {
                match verdict {
                    Verdict::Holds { note, .. } => {
                        let said = note
                            .take()
                            .map_or_else(|| text.to_owned(), |n| format!("{n}; {text}"));
                        *note = Some(said);
                    }
                    Verdict::Traceless { reason, .. } => reason.push_str(&format!("; {text}")),
                    Verdict::Known { .. }
                    | Verdict::CompileTime
                    | Verdict::Breach(_)
                    | Verdict::Unfit(_) => {}
                }
            }
        }
    }

    /// The table as text: one line for each verb, then the counts by class and verdict.
    pub fn report(&self) -> String {
        let mut text = format!("class laws of {}:\n", self.family);
        let mut by_class = std::collections::BTreeMap::<&str, usize>::new();
        let (mut held, mut compile, mut traceless, mut known) = (0, 0, 0, 0);
        for (verb, class, verdict) in &self.rows {
            *by_class.entry(class.as_str()).or_default() += 1;
            let said = match verdict {
                Verdict::Holds { runs, note } => {
                    held += 1;
                    match note {
                        Some(note) => format!("holds with teeth over {runs} runs; {note}"),
                        None => format!("holds with teeth over {runs} runs"),
                    }
                }
                Verdict::Traceless { runs, reason } => {
                    traceless += 1;
                    format!("TRACELESS over {runs} runs, the law has no teeth: {reason}")
                }
                Verdict::CompileTime => {
                    compile += 1;
                    "compile-time: never run again".to_owned()
                }
                Verdict::Known { finding, saw } => {
                    known += 1;
                    format!("KNOWN BREACH: {finding}; the law saw {saw}")
                }
                Verdict::Breach(b) => format!("BREACH: {}", b.what),
                Verdict::Unfit(why) => format!("UNFIT: {why}"),
            };
            let _ = writeln!(text, "  {verb} ({}): {said}", class.as_str());
        }
        let _ = writeln!(
            text,
            "{} registered {by_class:?}: {held} hold with teeth, {compile} compile-time, \
             {traceless} traceless, {known} known breaches",
            self.rows.len()
        );
        text
    }

    /// The report, or a failure naming every problem.
    pub fn finish(mut self) -> Result<String, String> {
        for verb in &self.expected {
            let checked = self.rows.iter().filter(|(v, ..)| v == verb).count();
            if checked != 1 {
                self.problems.push(format!(
                    "{verb}'s row was checked {checked} times, not once"
                ));
            }
        }
        let report = self.report();
        if self.problems.is_empty() {
            Ok(report)
        } else {
            Err(format!("{}\n{report}", self.problems.join("\n")))
        }
    }
}

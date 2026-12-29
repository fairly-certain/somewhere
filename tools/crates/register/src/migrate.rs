//! Exact migration and `--prepare` repair for unmigrated register indexes.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use sw_tools_core::atomic::{ensure_dir, write_atomic};

use crate::RegisterError;
use crate::markdown::{join_row, rewrite_links, slug, split_row, to_entry};
use crate::types::{Entry, KINDS, Kind, ROWS_MARKER, TEMPLATE, clip, finding_number};

fn log_date_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$").expect("valid regex"))
}

struct ParsedRow {
    line: usize,
    group: String,
    cells: Vec<String>,
    ok: bool,
}

impl ParsedRow {
    fn label(&self) -> String {
        let Some(first) = self.cells.first() else {
            return format!("line {}", self.line);
        };
        let mut s = format!("line {} ({first}", self.line);
        if let Some(second) = self.cells.get(1)
            && log_date_re().is_match(first)
        {
            s.push_str(", ");
            s.push_str(&clip(second));
        }
        s.push(')');
        s
    }
}

struct Parsed {
    template: String,
    rows: Vec<ParsedRow>,
    groups: Vec<String>,
}

/// Summary of one migrated register.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Migrated {
    /// Register definition.
    pub kind: Kind,
    /// Number of table rows parsed.
    pub rows: usize,
    /// Number of entry files written.
    pub entries: usize,
}

impl Kind {
    fn parse_index(&self, text: &str) -> Result<Parsed, RegisterError> {
        let lines: Vec<&str> = text.split('\n').collect();
        let cols: Vec<String> = self.columns.iter().map(|s| (*s).to_owned()).collect();
        let header = join_row(&cols);
        let dashes: Vec<String> = self.columns.iter().map(|_| "---".to_owned()).collect();
        let separator = join_row(&dashes);

        let mut parsed = Parsed {
            template: String::new(),
            rows: Vec::new(),
            groups: Vec::new(),
        };
        let mut out = Vec::new();
        let mut group = String::new();
        let mut i = 0usize;
        while i < lines.len() {
            let line = lines[i];
            out.push(line.to_owned());
            if self.grouped
                && let Some(heading) = line.strip_prefix("## ")
            {
                group = slug(heading, 0);
            }
            if line != header || i + 1 >= lines.len() || lines[i + 1] != separator {
                i += 1;
                continue;
            }
            if !self.grouped && !parsed.groups.is_empty() {
                return Err(RegisterError::Message(format!(
                    "{}: a second table at line {}; the {} has one",
                    self.index,
                    i + 1,
                    self.name
                )));
            }
            if parsed.groups.contains(&group) {
                return Err(RegisterError::Message(format!(
                    "{}: a second table under the section {group:?} at line {}",
                    self.index,
                    i + 1
                )));
            }
            parsed.groups.push(group.clone());
            out.push(separator.clone());
            let marker = format!("{ROWS_MARKER} {group}").trim().to_owned();
            out.push(format!("{marker} -->"));
            i += 2;
            while i < lines.len() && lines[i].starts_with('|') {
                let (cells, ok) = split_row(lines[i]);
                parsed.rows.push(ParsedRow {
                    line: i + 1,
                    group: group.clone(),
                    cells,
                    ok,
                });
                i += 1;
            }
        }
        if parsed.groups.is_empty() {
            return Err(RegisterError::Message(format!(
                "{}: no table with the columns {}",
                self.index,
                self.columns.join(", ")
            )));
        }
        parsed.template = out.join("\n");
        Ok(parsed)
    }

    fn row_problems(&self, parsed: &Parsed) -> (Vec<String>, bool) {
        let mut list = Vec::new();
        let mut repairable = true;
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let mut last: BTreeMap<String, &ParsedRow> = BTreeMap::new();
        for row in &parsed.rows {
            if !row.ok {
                list.push(format!(
                    "{}: the row does not read back byte for byte: each cell needs one space on each side of its pipes",
                    row.label()
                ));
                repairable = false;
                continue;
            }
            if row.cells.len() != self.columns.len() {
                list.push(format!(
                    "{}: {} cells where the table has {}",
                    row.label(),
                    row.cells.len(),
                    self.columns.len()
                ));
                continue;
            }
            for (i, cell) in row.cells.iter().enumerate() {
                if let Some(link) = crate::markdown::unsafe_link(cell) {
                    list.push(format!(
                        "{}: the {} cell holds {link}, a link the entry and the index cannot both resolve; make it a plain relative link first",
                        row.label(),
                        self.columns[i]
                    ));
                    repairable = false;
                }
            }
            let id = &row.cells[0];
            if self.grouped {
                let num = finding_number(id);
                if num == 0 {
                    list.push(format!("{}: {id:?} is not a finding's ID", row.label()));
                    repairable = false;
                    continue;
                }
                if let Some(&prev_line) = seen.get(id) {
                    list.push(format!("{}: {id} is also at line {prev_line}", row.label()));
                    repairable = false;
                }
                seen.insert(id.clone(), row.line);
                if let Some(prev) = last.get(&row.group)
                    && finding_number(&prev.cells[0]) > num
                {
                    list.push(format!(
                        "{}: out of numeric order in the section {:?}, after {}",
                        row.label(),
                        row.group,
                        prev.cells[0]
                    ));
                }
                last.insert(row.group.clone(), row);
                continue;
            }
            if !log_date_re().is_match(id) {
                list.push(format!("{}: {id:?} is not a date", row.label()));
                repairable = false;
                continue;
            }
            if let Some(prev) = last.get("")
                && prev.cells[0] > *id
            {
                list.push(format!(
                    "{}: dated before the row above it, {}",
                    row.label(),
                    prev.cells[0]
                ));
                repairable = false;
            }
            last.insert(String::new(), row);
        }
        (list, repairable)
    }

    fn build_entries(&self, parsed: &Parsed) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut ordinal: BTreeMap<String, usize> = BTreeMap::new();
        for row in &parsed.rows {
            let mut text = BTreeMap::new();
            let id = if self.grouped {
                text.insert(self.sections[0].to_owned(), row.group.clone());
                for (i, cell) in row.cells[1..].iter().enumerate() {
                    text.insert(
                        self.sections[i + 1].to_owned(),
                        rewrite_links(cell, to_entry),
                    );
                }
                row.cells[0].clone()
            } else {
                let date = &row.cells[0];
                let n = ordinal.entry(date.clone()).or_insert(0);
                *n += 1;
                for (i, cell) in row.cells.iter().enumerate() {
                    text.insert(self.sections[i].to_owned(), rewrite_links(cell, to_entry));
                }
                format!(
                    "{date}-{n:04}-{}",
                    slug(&row.cells[1], crate::markdown::MAX_SLUG)
                )
            };
            let entry = Entry {
                id: id.clone(),
                text,
            };
            files.insert(format!("{id}.md"), self.format_entry(&entry));
        }
        files
    }

    fn prepare_text(&self, text: &str) -> Result<(String, Vec<String>), RegisterError> {
        let mut parsed = self.parse_index(text)?;
        let (list, repairable) = self.row_problems(&parsed);
        if !repairable {
            return Err(RegisterError::Message(format!(
                "{}: rows migrate --prepare cannot repair:\n  {}",
                self.index,
                list.join("\n  ")
            )));
        }
        let mut lines: Vec<String> = text.split('\n').map(ToOwned::to_owned).collect();
        let mut said = Vec::new();
        let width = self.columns.len();
        for row in &mut parsed.rows {
            let mut cells = row.cells.clone();
            if cells.len() < width {
                let missing = &self.columns[cells.len()..];
                said.push(format!(
                    "{}: {}, {} cells: added {} empty cells, {}",
                    self.index,
                    row.label(),
                    cells.len(),
                    width - cells.len(),
                    missing.join(", ")
                ));
                cells.resize(width, String::new());
            } else if cells.len() > width {
                let surplus = cells.len() - width;
                let at = self.overflow;
                let first_join = joiner(&cells[at]);
                let mut joined = cells[at].clone();
                for extra in &cells[at + 1..at + 1 + surplus] {
                    joined.push_str(joiner(&joined));
                    joined.push_str(extra);
                }
                said.push(format!(
                    "{}: {}, {} cells: joined cells {} to {} into {}, with {first_join:?} after cell {}",
                    self.index,
                    row.label(),
                    cells.len(),
                    at + 1,
                    at + 1 + surplus,
                    self.columns[at],
                    at + 1
                ));
                let mut next_cells = cells[..at].to_vec();
                next_cells.push(joined);
                next_cells.extend_from_slice(&cells[at + 1 + surplus..]);
                cells = next_cells;
            }
            row.cells = cells.clone();
            lines[row.line - 1] = join_row(&cells);
        }
        if self.grouped {
            said.extend(self.reorder_rows(&parsed.rows, &mut lines));
        }
        Ok((lines.join("\n"), said))
    }

    fn reorder_rows(&self, rows: &[ParsedRow], lines: &mut [String]) -> Vec<String> {
        let mut said = Vec::new();
        let mut start = 0;
        while start < rows.len() {
            let mut end = start;
            while end < rows.len() && rows[end].group == rows[start].group {
                end += 1;
            }
            let section = &rows[start..end];
            let mut sorted: Vec<&ParsedRow> = section.iter().collect();
            sorted.sort_by_key(|r| finding_number(&r.cells[0]));
            for (i, r) in sorted.iter().enumerate() {
                lines[section[i].line - 1] = join_row(&r.cells);
                if r.line > section[i].line {
                    said.push(format!(
                        "{}: moved {} up from line {} to line {}, its numeric place in the section {:?}",
                        self.index, r.cells[0], r.line, section[i].line, r.group
                    ));
                }
            }
            start = end;
        }
        said
    }
}

fn joiner(text: &str) -> &'static str {
    if text.ends_with('.') || text.ends_with(';') || text.ends_with(':') {
        " "
    } else {
        ". "
    }
}

/// Turns each unmigrated register index under `root` into its folder of entries.
pub fn migrate(root: &Path) -> Result<Vec<Migrated>, RegisterError> {
    struct Plan {
        kind: Kind,
        template: Vec<u8>,
        files: BTreeMap<String, Vec<u8>>,
        index: Vec<u8>,
        rows: usize,
    }
    let mut plans = Vec::new();
    let mut failures = Vec::new();
    let mut need_prepare = false;

    for &kind in KINDS {
        let folder_path = root.join(kind.folder);
        if folder_path.exists() {
            return Err(RegisterError::Message(format!(
                "{} already exists: the {} is migrated",
                folder_path.display(),
                kind.name
            )));
        }
        let original = fs::read(root.join(kind.index)).map_err(|e| {
            RegisterError::Message(format!("{}: {e}", root.join(kind.index).display()))
        })?;
        let orig_str = std::str::from_utf8(&original)
            .map_err(|e| RegisterError::Message(format!("{}: invalid UTF-8: {e}", kind.index)))?;
        let parsed = kind.parse_index(orig_str)?;
        let (list, repairable) = kind.row_problems(&parsed);
        if !list.is_empty() {
            need_prepare = need_prepare || repairable;
            failures.push(format!(
                "{}: {} rows cannot become entries as they stand:\n  {}",
                kind.index,
                list.len(),
                list.join("\n  ")
            ));
            continue;
        }
        let files = kind.build_entries(&parsed);
        let template = rewrite_links(&parsed.template, to_entry).into_bytes();
        let index = kind
            .render(&template, &files)
            .map_err(|e| RegisterError::Message(format!("{}: {e}", kind.index)))?;
        same_but_generated(kind, &original, &index)?;
        plans.push(Plan {
            kind,
            template,
            files,
            index,
            rows: parsed.rows.len(),
        });
    }
    if !failures.is_empty() {
        let mut msg = failures.join("\n");
        if need_prepare {
            msg.push_str(
                "\nforge-register migrate --prepare repairs the order and the cell counts in the indexes, as a change of its own to review and commit first",
            );
        }
        return Err(RegisterError::Message(msg));
    }
    let mut out = Vec::with_capacity(plans.len());
    for plan in plans {
        let dir = root.join(plan.kind.folder);
        ensure_dir(&dir, 0o755)?;
        write_atomic(&dir.join(TEMPLATE), &plan.template, 0o644, 0o755)?;
        for (name, bytes) in &plan.files {
            write_atomic(&dir.join(name), bytes, 0o644, 0o755)?;
        }
        write_atomic(&root.join(plan.kind.index), &plan.index, 0o644, 0o755)?;
        out.push(Migrated {
            kind: plan.kind,
            rows: plan.rows,
            entries: plan.files.len(),
        });
    }
    Ok(out)
}

fn same_but_generated(kind: Kind, original: &[u8], generated: &[u8]) -> Result<(), RegisterError> {
    let orig_s = std::str::from_utf8(original)
        .map_err(|e| RegisterError::Message(format!("{}: invalid UTF-8: {e}", kind.index)))?;
    let gen_s = std::str::from_utf8(generated)
        .map_err(|e| RegisterError::Message(format!("{}: invalid UTF-8: {e}", kind.index)))?;
    let want: Vec<&str> = orig_s.split('\n').collect();
    let mut got: Vec<&str> = gen_s.split('\n').collect();
    let gen_line = kind.generated_line();
    if got.get(1).copied() == Some(gen_line.as_str()) {
        got.remove(1);
    }
    let limit = want.len().max(got.len());
    for i in 0..limit {
        let w = want.get(i).copied().unwrap_or("");
        let g = got.get(i).copied().unwrap_or("");
        if w != g || i >= want.len() || i >= got.len() {
            return Err(RegisterError::Message(format!(
                "{}: the entries do not generate the original at line {}:\n  original:  {}\n  generated: {}",
                kind.index,
                i + 1,
                clip(w),
                clip(g)
            )));
        }
    }
    Ok(())
}

/// Repairs unmigrated register indexes so that [`migrate`] can run.
pub fn prepare(root: &Path) -> Result<Vec<String>, RegisterError> {
    let mut changes = Vec::new();
    let mut writes: BTreeMap<std::path::PathBuf, Vec<u8>> = BTreeMap::new();
    for &kind in KINDS {
        let folder_path = root.join(kind.folder);
        if folder_path.exists() {
            return Err(RegisterError::Message(format!(
                "{} already exists: the {} is migrated",
                folder_path.display(),
                kind.name
            )));
        }
        let path = root.join(kind.index);
        let original = fs::read_to_string(&path)
            .map_err(|e| RegisterError::Message(format!("{}: {e}", path.display())))?;
        let (repaired, said) = kind.prepare_text(&original)?;
        if !said.is_empty() {
            writes.insert(path, repaired.into_bytes());
            changes.extend(said);
        }
    }
    for (path, bytes) in writes {
        write_atomic(&path, &bytes, 0o644, 0o755)?;
    }
    Ok(changes)
}

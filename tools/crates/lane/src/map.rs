//! Strict TOML subset parser and path-ownership matcher for `lanes.toml`.

/// Canonical repository path of `lanes.toml`.
pub const MAP_FILE: &str = "tools/internal/lane/lanes.toml";

/// The known builder lane names in plan order.
pub const LANES: &[&str] = &[
    "core",
    "checks",
    "families",
    "providers",
    "interfaces",
    "scenarios",
];

/// Non-lane shared owner name.
pub const SHARED: &str = "shared";

/// Non-lane orchestrator owner name.
pub const ORCHESTRATOR: &str = "orchestrator";

const EMBEDDED_LANES_TOML: &str = include_str!("../../../internal/lane/lanes.toml");

/// Resolves the lane name from a branch (`lane/<lane>/<name>`).
///
/// A builder lane's branch is checked as that lane whatever its worktree's lane file says;
/// `lane/orchestrator/...` and names not under `lane/` are the orchestrator's.
pub fn branch_lane(branch: &str) -> Option<&str> {
    let trimmed = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let rest = trimmed.strip_prefix("lane/")?;
    let name = rest.split('/').next().unwrap_or("");
    Some(name)
}

/// Returns whether `owner` is a known builder lane, `shared`, or `orchestrator`.
pub fn known_owner(owner: &str) -> bool {
    owner == SHARED || owner == ORCHESTRATOR || LANES.contains(&owner)
}

/// One pattern and the owner it gives a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Original pattern string from `lanes.toml` or an exception glob.
    pub pattern: String,
    /// Owner name (`core`, `shared`, `orchestrator`, etc.).
    pub owner: String,
    /// 1-based line number in `lanes.toml`, when loaded by [`parse`].
    pub line: usize,
    pub(crate) dir: bool,
    pub(crate) elements: Vec<String>,
}

impl Rule {
    /// Parses a pattern: a folder ending in `/`, or one path, each element of which may use
    /// `*` and `?`. Refuses empty elements, `.`, `..`, a leading `/`, and `[]\`.
    pub fn new(pattern: &str, owner: &str) -> Result<Self, crate::LaneError> {
        let dir = pattern.ends_with('/');
        let trimmed = pattern.strip_suffix('/').unwrap_or(pattern);
        if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains(['[', ']', '\\']) {
            return Err(crate::LaneError::Message(format!(
                "pattern {pattern:?}: want a relative path or folder/ with only * and ? as wildcards"
            )));
        }
        let elements: Vec<String> = trimmed.split('/').map(ToOwned::to_owned).collect();
        for element in &elements {
            if element.is_empty() || element == "." || element == ".." {
                return Err(crate::LaneError::Message(format!(
                    "pattern {pattern:?} has an empty, . or .. element"
                )));
            }
        }
        Ok(Self {
            pattern: pattern.to_owned(),
            owner: owner.to_owned(),
            line: 0,
            dir,
            elements,
        })
    }

    /// Specificity orders rules: the count of characters that are not wildcards.
    ///
    /// Matches Go's `len(r.Pattern) - count("*") - count("?")` (UTF-8 byte length).
    pub fn specificity(&self) -> usize {
        let wildcards = self
            .pattern
            .bytes()
            .filter(|b| *b == b'*' || *b == b'?')
            .count();
        self.pattern.len().saturating_sub(wildcards)
    }

    /// Answers whether this rule covers the slash-separated path `path`.
    pub fn matches(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() < self.elements.len() || (!self.dir && parts.len() != self.elements.len()) {
            return false;
        }
        for (element, part) in self.elements.iter().zip(parts.iter()) {
            if !match_element(element, part) {
                return false;
            }
        }
        true
    }
}

/// Matches a single path element against a pattern supporting `*` and `?` (no `/`).
fn match_element(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = name.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_pos = 0usize;

    while si < s.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            match_pos = si;
            pi += 1;
        } else if let Some(star_idx) = star {
            pi = star_idx + 1;
            match_pos += 1;
            si = match_pos;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parsed ownership map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Map {
    /// Rules in declaration order.
    pub rules: Vec<Rule>,
}

/// Returns the map built into this binary (`tools/internal/lane/lanes.toml`).
pub fn embedded() -> Result<Map, crate::LaneError> {
    parse(EMBEDDED_LANES_TOML.as_bytes())
}

/// Parses the strict TOML subset of `lanes.toml`.
pub fn parse(data: &[u8]) -> Result<Map, crate::LaneError> {
    let text = std::str::from_utf8(data)
        .map_err(|e| crate::LaneError::Message(format!("lanes.toml: invalid UTF-8: {e}")))?;
    let mut map = Map::default();
    let mut owner = String::new();
    let mut in_array = false;
    let mut seen_tables = std::collections::BTreeSet::new();
    let mut seen_patterns = std::collections::BTreeMap::<String, String>::new();

    for (idx, raw) in text.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw).trim();
        let where_ = format!("lanes.toml:{line_no}");
        if line.is_empty() {
            continue;
        }
        if in_array && line == "]" {
            in_array = false;
            continue;
        }
        if in_array {
            let trimmed = line.strip_suffix(',').unwrap_or(line);
            map.add_line(trimmed, &owner, &where_, line_no, &mut seen_patterns)?;
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let next_owner = if let Some(lane_name) = inner.strip_prefix("lanes.") {
                if LANES.contains(&lane_name) {
                    lane_name
                } else {
                    return Err(crate::LaneError::Message(format!(
                        "{where_}: unknown table [{inner}]; the lanes are {}",
                        LANES.join(", ")
                    )));
                }
            } else if inner == SHARED || inner == ORCHESTRATOR {
                inner
            } else {
                return Err(crate::LaneError::Message(format!(
                    "{where_}: unknown table [{inner}]; the lanes are {}",
                    LANES.join(", ")
                )));
            };
            if !seen_tables.insert(next_owner.to_owned()) {
                return Err(crate::LaneError::Message(format!(
                    "{where_}: table [{inner}] is given twice"
                )));
            }
            owner = next_owner.to_owned();
            continue;
        }
        if !owner.is_empty()
            && let Some(rest) = line.strip_prefix("paths = [")
        {
            let (items, closed) = match rest.strip_suffix(']') {
                Some(inner) => (inner, true),
                None => (rest, false),
            };
            in_array = !closed;
            let trimmed = items.strip_suffix(',').unwrap_or(items);
            map.add_line(trimmed, &owner, &where_, line_no, &mut seen_patterns)?;
            continue;
        }
        return Err(crate::LaneError::Message(format!(
            "{where_}: want a table header, `paths = [` or a quoted pattern, got {line:?}"
        )));
    }
    if in_array {
        return Err(crate::LaneError::Message(
            "lanes.toml: a paths array is not closed".into(),
        ));
    }
    for name in LANES.iter().copied().chain([SHARED, ORCHESTRATOR]) {
        if !seen_tables.contains(name) {
            return Err(crate::LaneError::Message(format!(
                "lanes.toml: no table for {name}"
            )));
        }
    }
    Ok(map)
}

impl Map {
    fn add_line(
        &mut self,
        items: &str,
        owner: &str,
        where_: &str,
        line_no: usize,
        seen: &mut std::collections::BTreeMap<String, String>,
    ) -> Result<(), crate::LaneError> {
        if items.trim().is_empty() {
            return Ok(());
        }
        for raw_item in items.split(',') {
            let item = raw_item.trim();
            let pattern = unquote_double(item).ok_or_else(|| {
                crate::LaneError::Message(format!(
                    "{where_}: want a double-quoted pattern, got {item}"
                ))
            })?;
            if let Some(other) = seen.get(&pattern) {
                return Err(crate::LaneError::Message(format!(
                    "{where_}: pattern {pattern:?} is given twice (also in {other})"
                )));
            }
            seen.insert(pattern.clone(), owner.to_owned());
            let mut rule = Rule::new(&pattern, owner)
                .map_err(|e| crate::LaneError::Message(format!("{where_}: {e}")))?;
            rule.line = line_no;
            self.rules.push(rule);
        }
        Ok(())
    }

    /// Returns the owner of `path` by its most specific matching rule, and that rule.
    pub fn owner(&self, path: &str) -> Result<(&str, &Rule), crate::LaneError> {
        let mut best: Vec<&Rule> = Vec::new();
        for rule in &self.rules {
            if !rule.matches(path) {
                continue;
            }
            match best.first() {
                None => best.push(rule),
                Some(first) if rule.specificity() > first.specificity() => {
                    best.clear();
                    best.push(rule);
                }
                Some(first) if rule.specificity() == first.specificity() => {
                    best.push(rule);
                }
                Some(_) => {}
            }
        }
        let Some(first) = best.first().copied() else {
            return Err(crate::LaneError::NoOwner(path.to_owned()));
        };
        for other in &best[1..] {
            if other.owner != first.owner {
                return Err(crate::LaneError::Message(format!(
                    "{path}: two owners of the same specificity, {} ({}) and {} ({})",
                    first.owner, first.pattern, other.owner, other.pattern
                )));
            }
        }
        Ok((first.owner.as_str(), first))
    }

    /// Returns all patterns assigned to `owner`.
    pub fn paths(&self, owner: &str) -> Vec<&str> {
        self.rules
            .iter()
            .filter(|r| r.owner == owner)
            .map(|r| r.pattern.as_str())
            .collect()
    }
}

/// Drops a `#` comment outside a double-quoted string.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quoted = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            quoted = !quoted;
        } else if b == b'#' && !quoted {
            return &line[..i];
        }
    }
    line
}

/// Unquotes a double-quoted TOML/Go-style string literal.
fn unquote_double(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return None;
        }
        if c != '\\' {
            out.push(c);
            continue;
        }
        let esc = chars.next()?;
        match esc {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => out.push(parse_unicode_escape(&mut chars, 4)?),
            'U' => out.push(parse_unicode_escape(&mut chars, 8)?),
            'x' => {
                let code = parse_hex_digits(&mut chars, 2)?;
                out.push(char::from_u32(code)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn parse_unicode_escape(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    char::from_u32(parse_hex_digits(chars, digits)?)
}

fn parse_hex_digits(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<u32> {
    let mut val = 0u32;
    for _ in 0..digits {
        let d = chars.next()?.to_digit(16)?;
        val = val.checked_mul(16)?.checked_add(d)?;
    }
    Some(val)
}

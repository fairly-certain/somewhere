//! Rule files and saved approvals as data (fixtures `policy-rules.yaml`). A file is read
//! strictly: an unknown member, a duplicate key, a second document or an invalid statement
//! refuses the whole file, so a typo never becomes a silently ignored statement.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use jiff::SignedDuration;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sw_digest::{Digest, Policy};

use sw_kernel_types::context::{ContextId, ContextIdError};
use sw_kernel_types::principal::Principal;
use sw_kernel_types::reason;
use sw_kernel_types::state::Reply;

use super::Effect;
use crate::lend::Lend;

/// Why a rule file or saved approvals file is refused. Its reason is `SW_POLICY_FILE`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{source_name}: {detail}")]
pub struct PolicyError {
    pub source_name: String,
    pub detail: String,
}

impl PolicyError {
    pub fn reason(&self) -> sw_kernel_types::Reason {
        reason::SW_POLICY_FILE
    }

    fn new(source: &str, detail: impl fmt::Display) -> Self {
        Self {
            source_name: source.to_owned(),
            detail: detail.to_string(),
        }
    }
}

/// Which layer a file or a trace row is. The rule-file layers are default, organisation,
/// user, workspace and ceiling; module facts and saved approvals are layers of the trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerName {
    Default,
    Organisation,
    User,
    Workspace,
    Module,
    Saved,
    Ceiling,
}

impl LayerName {
    /// The rank saved approvals compare: `default < organisation < user < workspace`.
    pub(crate) fn rank(self) -> Option<u8> {
        match self {
            LayerName::Default => Some(0),
            LayerName::Organisation => Some(1),
            LayerName::User => Some(2),
            LayerName::Workspace => Some(3),
            LayerName::Module | LayerName::Saved | LayerName::Ceiling => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            LayerName::Default => "default",
            LayerName::Organisation => "organisation",
            LayerName::User => "user",
            LayerName::Workspace => "workspace",
            LayerName::Module => "module",
            LayerName::Saved => "saved",
            LayerName::Ceiling => "ceiling",
        }
    }
}

impl fmt::Display for LayerName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A selector value: one glob or a list of globs, kept in the form it was written so the
/// trace shows what matched as the file says it. `*` is the only wildcard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patterns {
    globs: Vec<String>,
    list: bool,
}

impl Patterns {
    pub fn one(glob: impl Into<String>) -> Self {
        Self {
            globs: vec![glob.into()],
            list: false,
        }
    }

    pub fn many(globs: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            globs: globs.into_iter().map(Into::into).collect(),
            list: true,
        }
    }

    /// Whether any glob matches any of `values`.
    pub(crate) fn matches<'a>(&self, values: impl IntoIterator<Item = &'a str>) -> bool {
        values
            .into_iter()
            .any(|v| self.globs.iter().any(|g| glob(g, v)))
    }

    /// Whether a principal glob matches: a plain glob matches the principal, and one written
    /// `login:<glob>` matches the tailnet login a proxy carried for the person, and nothing
    /// else (fixtures decision 39), so `*@gmail.com` never matches a login.
    pub(crate) fn matches_principal(&self, principal: &str, login: Option<&str>) -> bool {
        self.globs
            .iter()
            .any(|g| principal_glob(g, principal, login))
    }

    /// The globs as written.
    pub(crate) fn globs(&self) -> &[String] {
        &self.globs
    }

    pub(crate) fn single(&self) -> Option<&str> {
        match self.globs.as_slice() {
            [one] if !self.list => Some(one),
            _ => None,
        }
    }
}

impl Serialize for Patterns {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.single() {
            Some(one) => serializer.serialize_str(one),
            None => self.globs.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Patterns {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Form {
            One(String),
            Many(Vec<String>),
        }
        match Form::deserialize(deserializer)? {
            Form::One(glob) => Ok(Patterns::one(glob)),
            Form::Many(globs) if globs.is_empty() => Err(serde::de::Error::custom(
                "an empty list matches nothing; leave the key out instead",
            )),
            Form::Many(globs) => Ok(Patterns::many(globs)),
        }
    }
}

/// The prefix of a principal glob that names a person by the tailnet login a proxy carried.
pub const LOGIN_PREFIX: &str = "login:";

/// One principal glob against a principal and the login a proxy carried, as
/// [`Patterns::matches_principal`] reads it.
pub(crate) fn principal_glob(pattern: &str, principal: &str, login: Option<&str>) -> bool {
    match pattern.strip_prefix(LOGIN_PREFIX) {
        Some(rest) => login.is_some_and(|l| glob(rest, l)),
        None => glob(pattern, principal),
    }
}

/// `*` matches any run of characters, including none; every other character matches
/// itself.
pub(crate) fn glob(pattern: &str, value: &str) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let (mut pi, mut vi) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while let Some(&vb) = v.get(vi) {
        match p.get(pi) {
            Some(b'*') => {
                star = Some((pi, vi));
                pi += 1;
            }
            Some(&c) if c == vb => {
                pi += 1;
                vi += 1;
            }
            _ => match star {
                Some((sp, sv)) => {
                    pi = sp + 1;
                    vi = sv + 1;
                    star = Some((sp, sv + 1));
                }
                None => return false,
            },
        }
    }
    p.iter().skip(pi).all(|&c| c == b'*')
}

/// What a statement matches: every key present must match; an absent key matches anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Patterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Patterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_class: Option<Patterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Patterns>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination: Option<Patterns>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub facts: BTreeMap<String, Patterns>,
}

/// What happens when an ask's deadline passes. It is never a silent allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnExpiry {
    Escalate,
    Deny,
    Fail,
}

/// An ask statement's request to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRule {
    pub replies: Vec<Reply>,
    #[serde(serialize_with = "write_duration", deserialize_with = "read_duration")]
    pub deadline: SignedDuration,
    pub on_expiry: OnExpiry,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_to: Option<Principal>,
}

fn write_duration<S: Serializer>(d: &SignedDuration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{}s", d.as_secs()))
}

fn read_duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SignedDuration, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_duration(&text).ok_or_else(|| {
        serde::de::Error::custom(format!(
            "{text:?} is not a duration such as 90s, 20m, 1h or 1h30m"
        ))
    })
}

/// A duration written as whole numbers with units, such as `20m`, `1h` or `1h30m`.
pub(crate) fn parse_duration(text: &str) -> Option<SignedDuration> {
    let mut total: i64 = 0;
    let mut rest = text;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        if digits == 0 {
            return None;
        }
        let n: i64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit_len] {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86_400,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(seconds)?)?;
        rest = &rest[unit_len..];
    }
    Some(SignedDuration::from_secs(total))
}

/// One statement of a rule file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    pub id: String,
    #[serde(default)]
    pub when: Selector,
    pub effect: Effect,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<AskRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// An organisation statement no saved approval satisfies.
    #[serde(default, rename = "final", skip_serializing_if = "std::ops::Not::not")]
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a property of the statement, alone
    pub is_final: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFileText {
    layer: LayerName,
    version: u32,
    #[serde(default)]
    statements: Vec<Statement>,
    #[serde(default)]
    lends: Vec<Lend>,
}

const RULE_VERSION: u32 = 1;

/// One rule-file layer: its statements, where it was read and its Generation, the digest
/// of the file's content under RFC 8785.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    name: LayerName,
    source: String,
    generation: Digest<Policy>,
    statements: Vec<Statement>,
    lends: Vec<Lend>,
}

/// The shipped default layer.
const DEFAULT_LAYER: &str = include_str!("../policy/default.yaml");

impl Layer {
    /// A rule file read from `source`, validated as a whole.
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Layer, PolicyError> {
        let source = source.into();
        let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
        let content: Value = serde_saphyr::from_str_with_options(text, options)
            .map_err(|e| PolicyError::new(&source, e))?;
        let file: RuleFileText =
            serde_json::from_value(content.clone()).map_err(|e| PolicyError::new(&source, e))?;
        validate(&file).map_err(|e| PolicyError::new(&source, e))?;
        let generation = sw_digest::digest::<Policy>(&content.to_string())
            .map_err(|e| PolicyError::new(&source, e))?;
        Ok(Layer {
            name: file.layer,
            source,
            generation,
            statements: file.statements,
            lends: file.lends,
        })
    }

    /// The default layer shipped with this build, read as `builtin@<build>`.
    pub fn shipped(build: &str) -> Result<Layer, PolicyError> {
        let layer = Layer::parse(format!("builtin@{build}"), DEFAULT_LAYER)?;
        if layer.name != LayerName::Default {
            return Err(PolicyError::new(
                &layer.source,
                format!("the shipped layer is {}", layer.name),
            ));
        }
        Ok(layer)
    }

    /// The same layer with the Generation recorded elsewhere, such as the digest a managed
    /// policy server publishes for the organisation layer.
    pub fn with_generation(mut self, generation: Digest<Policy>) -> Layer {
        self.generation = generation;
        self
    }

    /// A refresh of this layer from a new read. A read or a parse that fails, or a file of
    /// another layer, keeps this snapshot and says why: managed policy never fails open.
    pub fn refresh(&self, read: Result<String, std::io::Error>) -> (Layer, Option<PolicyError>) {
        let fresh = read
            .map_err(|e| PolicyError::new(&self.source, format!("refresh: {e}")))
            .and_then(|text| Layer::parse(self.source.clone(), &text))
            .and_then(|fresh| {
                if fresh.name == self.name {
                    Ok(fresh)
                } else {
                    Err(PolicyError::new(
                        &self.source,
                        format!("refresh read layer {}, not {}", fresh.name, self.name),
                    ))
                }
            });
        match fresh {
            Ok(fresh) => (fresh, None),
            Err(error) => (self.clone(), Some(error)),
        }
    }

    pub fn name(&self) -> LayerName {
        self.name
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn generation(&self) -> Digest<Policy> {
        self.generation
    }

    pub fn statements(&self) -> &[Statement] {
        &self.statements
    }

    /// The approvals this layer lends from a parent Operation to its children (`crate::lend`).
    pub fn lends(&self) -> &[Lend] {
        &self.lends
    }
}

fn validate(file: &RuleFileText) -> Result<(), String> {
    match file.layer {
        LayerName::Default
        | LayerName::Organisation
        | LayerName::User
        | LayerName::Workspace
        | LayerName::Ceiling => {}
        LayerName::Module | LayerName::Saved => {
            return Err(format!("{} is not a rule-file layer", file.layer));
        }
    }
    if file.version != RULE_VERSION {
        return Err(format!("version {}, want {RULE_VERSION}", file.version));
    }
    let mut seen = BTreeSet::new();
    for s in &file.statements {
        if s.id.is_empty() {
            return Err("a statement has no id".into());
        }
        if !seen.insert(s.id.as_str()) {
            return Err(format!("statement {} appears twice", s.id));
        }
        statement(file.layer, s).map_err(|e| format!("statement {}: {e}", s.id))?;
    }
    crate::lend::validate(file.layer, &file.lends)
}

fn statement(layer: LayerName, s: &Statement) -> Result<(), String> {
    if s.effect == Effect::None {
        return Err("effect none is the lattice's bottom, not a statement".into());
    }
    if s.is_final && layer != LayerName::Organisation {
        return Err("final is allowed only in the organisation layer".into());
    }
    let Some(ask) = &s.ask else {
        return match s.effect {
            Effect::Ask => Err("an ask statement needs an ask block".into()),
            Effect::None | Effect::Allow | Effect::Deny => Ok(()),
        };
    };
    if s.effect != Effect::Ask {
        return Err(format!("an {} statement has no ask", s.effect));
    }
    if ask.replies.is_empty() {
        return Err("an ask offers at least one reply".into());
    }
    let mut replies = BTreeSet::new();
    for reply in &ask.replies {
        if *reply == Reply::Always && s.is_final {
            return Err(
                "a final statement cannot offer always: no saved approval satisfies it".into(),
            );
        }
        if !replies.insert(format!("{reply:?}")) {
            return Err(format!("reply {reply:?} appears twice"));
        }
    }
    if ask.deadline <= SignedDuration::ZERO {
        return Err("an ask needs a positive deadline".into());
    }
    match (ask.on_expiry, &ask.escalate_to) {
        (OnExpiry::Escalate, None) => Err("on_expiry escalate needs escalate_to".into()),
        (OnExpiry::Deny | OnExpiry::Fail, Some(_)) => {
            Err("escalate_to needs on_expiry escalate".into())
        }
        _ => Ok(()),
    }
}

/// Which Contexts a [`SavedPattern`] covers: either one exact [`ContextId`] (the default
/// when `context` is omitted, `"default"`) or the wildcard `"*"` covering every Context.
///
/// An `--always` reply still saves [`SavedContext::Exact`] for the Context it was answered
/// in, while installed defaults (`sw daemon install`) may write `context: "*"` so a person's
/// local machine and workspace approvals apply in named Contexts as well.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SavedContext {
    Exact(ContextId),
    Any,
}

impl SavedContext {
    /// The wildcard Context spelling in `saved-approvals.yaml`.
    pub const ANY_STR: &'static str = "*";

    /// Returns `true` when this is the default Context (`"default"`).
    pub fn is_default(&self) -> bool {
        match self {
            Self::Exact(id) => id.is_default(),
            Self::Any => false,
        }
    }

    /// Returns `true` when this covers every Context (`"*"`).
    pub fn is_any(&self) -> bool {
        match self {
            Self::Exact(_) => false,
            Self::Any => true,
        }
    }

    /// Returns the wire/YAML spelling: `"*"` or the exact Context identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Exact(id) => id.as_str(),
            Self::Any => Self::ANY_STR,
        }
    }

    /// Whether this saved Context covers `context`.
    pub fn matches(&self, context: &ContextId) -> bool {
        match self {
            Self::Exact(id) => id == context,
            Self::Any => true,
        }
    }
}

impl Default for SavedContext {
    fn default() -> Self {
        Self::Exact(ContextId::default())
    }
}

impl From<ContextId> for SavedContext {
    fn from(id: ContextId) -> Self {
        Self::Exact(id)
    }
}

impl PartialEq<ContextId> for SavedContext {
    fn eq(&self, other: &ContextId) -> bool {
        match self {
            Self::Exact(id) => id == other,
            Self::Any => false,
        }
    }
}

impl fmt::Display for SavedContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SavedContext {
    type Err = ContextIdError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        if raw == Self::ANY_STR {
            Ok(Self::Any)
        } else {
            ContextId::from_str(raw).map(Self::Exact)
        }
    }
}

impl Serialize for SavedContext {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SavedContext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// A saved approval: what an "always" reply stored. It covers a question when its context,
/// action and principal globs match and every resource of the question matches one of its
/// resource globs; a pattern with no resources covers only a question with none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPattern {
    pub scope: LayerName,
    pub principal: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<String>,
    #[serde(default, skip_serializing_if = "SavedContext::is_default")]
    pub context: SavedContext,
}

impl fmt::Display for SavedPattern {
    /// As a person reads it: `machine.delete.* for agent:claude/* on apple/int-9299`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} for {}", self.action, self.principal)?;
        if !self.resources.is_empty() {
            write!(f, " on {}", self.resources.join(", "))?;
        }
        if !self.context.is_default() {
            write!(f, " in {}", self.context)?;
        }
        Ok(())
    }
}

/// The saved approvals file: its patterns, where it was read and its Generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    source: String,
    generation: Digest<Policy>,
    patterns: Vec<SavedPattern>,
}

impl Saved {
    /// A saved approvals file: a YAML list of patterns, each scoped to default,
    /// organisation, user or workspace.
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Saved, PolicyError> {
        let source = source.into();
        let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
        let patterns: Option<Vec<SavedPattern>> =
            serde_saphyr::from_str_with_options(text, options)
                .map_err(|e| PolicyError::new(&source, e))?;
        Saved::new(source, patterns.unwrap_or_default())
    }

    /// Saved approvals from their patterns.
    pub fn new(
        source: impl Into<String>,
        patterns: Vec<SavedPattern>,
    ) -> Result<Saved, PolicyError> {
        let source = source.into();
        for (i, p) in patterns.iter().enumerate() {
            if p.scope.rank().is_none() {
                return Err(PolicyError::new(
                    &source,
                    format!(
                        "approval {}: scope {} is not default, organisation, user or workspace",
                        i + 1,
                        p.scope
                    ),
                ));
            }
            if p.action.is_empty() || p.principal.is_empty() {
                return Err(PolicyError::new(
                    &source,
                    format!("approval {} names no action or principal", i + 1),
                ));
            }
        }
        let text = serde_json::to_string(&patterns).map_err(|e| PolicyError::new(&source, e))?;
        let generation =
            sw_digest::digest::<Policy>(&text).map_err(|e| PolicyError::new(&source, e))?;
        Ok(Saved {
            source,
            generation,
            patterns,
        })
    }

    /// The same file with the Generation recorded elsewhere.
    pub fn with_generation(mut self, generation: Digest<Policy>) -> Saved {
        self.generation = generation;
        self
    }

    /// A copy with `pattern` added, as an "always" reply saves it.
    pub fn with(&self, pattern: SavedPattern) -> Result<Saved, PolicyError> {
        let mut patterns = self.patterns.clone();
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
        Saved::new(self.source.clone(), patterns)
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn generation(&self) -> Digest<Policy> {
        self.generation
    }

    pub fn patterns(&self) -> &[SavedPattern] {
        &self.patterns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str =
        include_str!("../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");

    #[test]
    fn the_fixture_rule_file_and_the_shipped_layer_load() {
        let user = Layer::parse("~/.config/somewhere/policy.yaml", RULES).unwrap();
        assert_eq!(user.name(), LayerName::User);
        let ids: Vec<&str> = user.statements().iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "agents-ask-before-delete",
                "agents-never-touch-base",
                "no-secrets-to-model-providers",
                "reads-are-free"
            ]
        );
        let ask = user.statements()[0].ask.as_ref().unwrap();
        assert_eq!(ask.deadline, SignedDuration::from_mins(20));
        let shipped = Layer::shipped("0.32.0").unwrap();
        assert_eq!(shipped.source(), "builtin@0.32.0");
        assert_eq!(shipped.statements().len(), 15);
    }

    #[test]
    fn a_reformatted_file_has_the_same_generation() {
        let a = Layer::parse("a", RULES).unwrap();
        let compact = "layer: user\nversion: 1\nstatements:\n  - {id: reads-are-free, when: {effect_class: repeatable_read}, effect: allow}\n";
        let b = Layer::parse("b", compact).unwrap();
        assert_ne!(a.generation(), b.generation());
        let c = Layer::parse("c", &format!("# a comment\n{compact}")).unwrap();
        assert_eq!(b.generation(), c.generation());
    }

    #[test]
    fn a_file_is_refused_whole_for_one_bad_statement() {
        for (text, why) in [
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: allow, colour: red}\n",
                "unknown member",
            ),
            ("layer: user\nversion: 2\nstatements: []\n", "version"),
            ("layer: saved\nversion: 1\n", "not a rule-file layer"),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: none}\n",
                "none",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: allow}\n  - {id: a, effect: deny}\n",
                "twice",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: deny, final: true}\n",
                "final",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: ask}\n",
                "ask block",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: allow, when: {action: []}}\n",
                "empty list",
            ),
            (
                "layer: organisation\nversion: 1\nstatements:\n  - {id: a, effect: ask, final: true, ask: {replies: [always], deadline: 1h, on_expiry: deny}}\n",
                "always",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: a, effect: ask, ask: {replies: [once], deadline: soon, on_expiry: deny}}\n",
                "duration",
            ),
            (
                "layer: user\nversion: 1\nlayer: workspace\n",
                "duplicate key",
            ),
            (
                "layer: user\nversion: 1\n---\nlayer: user\nversion: 1\n",
                "second document",
            ),
            (
                "layer: user\nversion: 1\nstatements:\n  - {id: !include other.yaml, effect: allow}\n",
                "a tag that refers to a file",
            ),
        ] {
            assert!(Layer::parse("t", text).is_err(), "{why}");
        }
    }

    #[test]
    fn a_failed_refresh_keeps_the_last_snapshot() {
        let managed = Layer::parse(
            "managed",
            "layer: organisation\nversion: 1\nstatements:\n  - {id: no-deletes, effect: deny, when: {action: 'machine.delete.*'}}\n",
        )
        .unwrap();
        let (kept, error) = managed.refresh(Err(std::io::Error::other("server down")));
        assert_eq!(kept, managed);
        assert!(error.is_some());
        let (kept, error) = managed.refresh(Ok(
            "layer: organisation\nversion: 1\nstatements: [{id: x}]\n".into(),
        ));
        assert_eq!(
            kept, managed,
            "a file that does not parse keeps the snapshot"
        );
        assert!(error.is_some());
        let (kept, error) = managed.refresh(Ok("layer: user\nversion: 1\n".into()));
        assert_eq!(kept, managed, "another layer keeps the snapshot");
        assert!(error.is_some());
        let (fresh, error) = managed.refresh(Ok("layer: organisation\nversion: 1\n".into()));
        assert!(error.is_none());
        assert!(fresh.statements().is_empty());
    }

    #[test]
    fn globs_match_as_the_selector_semantics_say() {
        for (pattern, value, want) in [
            ("machine.delete.*", "machine.delete.v1", true),
            ("machine.*", "machine.delete.v1", true),
            ("agent:*", "agent:claude/session-3f9a", true),
            ("*@*", "example@mac", true),
            ("*@*", "agent:claude/x", false),
            ("apple/int-91*", "apple/int-9299", false),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "aXbY", false),
            ("", "", true),
            ("*", "", true),
        ] {
            assert_eq!(glob(pattern, value), want, "{pattern} {value}");
        }
        assert_eq!(parse_duration("1h30m"), Some(SignedDuration::from_mins(90)));
        assert_eq!(parse_duration("20"), None);
        assert_eq!(parse_duration("m"), None);
    }

    #[test]
    fn saved_patterns_read_strictly_and_print_as_a_person_reads_them() {
        let saved = Saved::parse(
            "approvals",
            "- {scope: user, principal: 'agent:claude/*', action: 'machine.delete.*', resources: ['apple/int-91*']}\n",
        )
        .unwrap();
        assert_eq!(
            saved.patterns()[0].to_string(),
            "machine.delete.* for agent:claude/* on apple/int-91*"
        );
        assert!(Saved::parse("a", "- {scope: module, principal: p, action: a}\n").is_err());
        assert!(Saved::parse("a", "- {scope: user, principal: p, action: a, extra: 1}\n").is_err());
        assert_eq!(Saved::parse("a", "").unwrap().patterns().len(), 0);
    }

    #[test]
    fn saved_always_approval_is_strictly_scoped_to_its_context() {
        use crate::{Policy, Question, TraceRows, evaluate};
        use jiff::Timestamp;
        use sw_kernel_types::id::DecisionId;
        use sw_kernel_types::state::EffectClass;

        let acme: ContextId = "acme".parse().unwrap();
        let personal: ContextId = "personal".parse().unwrap();
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let dec_id: DecisionId = "dec_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap();
        let mut policy = Policy {
            layers: vec![
                Layer::parse(
                    "user",
                    "layer: user\nversion: 1\nstatements:\n  - id: ask-delete\n    when: {action: 'machine.delete.*'}\n    effect: ask\n    ask: {replies: [once, always, reject], deadline: 20m, on_expiry: deny}\n",
                )
                .unwrap(),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("approvals", Vec::new()).unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        let mut q = Question {
            principal: "example@mac".parse().unwrap(),
            delegation: None,
            action: "machine.delete.v1".into(),
            effect_class: Some(EffectClass::ReconcilableWrite),
            resources: Vec::new(),
            destination: None,
            facts: BTreeMap::new(),
            intent: None,
            context: acme.clone(),
        };
        let asked = evaluate(&q, &[], &policy, dec_id, now);
        assert_eq!(asked.outcome, Effect::Ask);
        let offered = asked.ask.unwrap().offered.unwrap();
        assert_eq!(offered.context, acme);
        assert!(offered.to_string().ends_with(" in acme"), "{offered}");

        policy.saved = policy.saved.with(offered).unwrap();
        assert_eq!(
            evaluate(&q, &[], &policy, dec_id, now).outcome,
            Effect::Allow
        );

        q.context = personal;
        let asked_personal = evaluate(&q, &[], &policy, dec_id, now);
        assert_eq!(asked_personal.outcome, Effect::Ask);
        let TraceRows::Saved { candidates } = &asked_personal.trace.layers.last().unwrap().rows
        else {
            panic!("expected saved layer");
        };
        assert!(
            candidates
                .iter()
                .any(|c| !c.covers && c.failed_on == Some("context")),
            "expected context mismatch in saved candidates: {candidates:?}"
        );

        q.context = ContextId::default();
        assert_eq!(evaluate(&q, &[], &policy, dec_id, now).outcome, Effect::Ask);
    }

    #[test]
    fn saved_wildcard_context_covers_every_context_while_default_stays_scoped() {
        use crate::{Policy, Question, evaluate};
        use jiff::Timestamp;
        use sw_kernel_types::id::DecisionId;
        use sw_kernel_types::state::EffectClass;

        let vsware: ContextId = "vsware".parse().unwrap();
        let acme: ContextId = "acme".parse().unwrap();
        let now: Timestamp = "2026-11-03T15:00:00Z".parse().unwrap();
        let dec_id: DecisionId = "dec_01M6FYH37WM416B4G08RYAJBBG".parse().unwrap();
        let layers = vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - id: ask-machine\n    when: {action: 'machine.*'}\n    effect: ask\n    ask: {replies: [once, always, reject], deadline: 20m, on_expiry: deny}\n",
            )
            .unwrap(),
        ];

        // Omitting context still scopes strictly to "default".
        let default_only = Policy {
            layers: layers.clone(),
            ceilings: BTreeMap::new(),
            saved: Saved::parse(
                "approvals",
                "- {scope: user, principal: 'example@mac', action: 'machine.*', resources: ['*']}\n",
            )
            .unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        let mut q = Question {
            principal: "example@mac".parse().unwrap(),
            delegation: None,
            action: "machine.create.v1".into(),
            effect_class: Some(EffectClass::IdempotentWrite),
            resources: vec!["firecracker/int-9739".into()],
            destination: None,
            facts: BTreeMap::new(),
            intent: None,
            context: vsware.clone(),
        };
        assert_eq!(
            evaluate(&q, &[], &default_only, dec_id, now).outcome,
            Effect::Ask
        );

        // Explicit `context: "*"` covers default and every named context.
        let wildcard = Policy {
            layers,
            ceilings: BTreeMap::new(),
            saved: Saved::parse(
                "approvals",
                "- {scope: user, principal: 'example@mac', action: 'machine.*', resources: ['*'], context: '*'}\n",
            )
            .unwrap(),
            evaluator: sw_digest::digest("{}").unwrap(),
        };
        assert!(wildcard.saved.patterns()[0].context.is_any());
        assert_eq!(
            wildcard.saved.patterns()[0].to_string(),
            "machine.* for example@mac on * in *"
        );
        for ctx in [ContextId::default(), vsware, acme] {
            q.context = ctx;
            assert_eq!(
                evaluate(&q, &[], &wildcard, dec_id, now).outcome,
                Effect::Allow
            );
        }
    }
}

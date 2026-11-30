//! One change of the gateway's hostname rules: `vpn.rule.change.v1` adds or removes a name
//! sent through the work VPN, or keeps one direct as an exception or ends the exception. It
//! changes the gateway at once and so the routing of every device that uses it, so it is a
//! person's write that the shipped default layer asks about, and the daemon never submits
//! one itself. It holds the `vpn-rules` workflow Lease, which the upgrade shares, since
//! `sw-vpnd` reconfigures the gateway for each.
//!
//! A change's lifecycle is explicit. The arguments parse into a [`RuleChange`] or are
//! refused before anything is read. A read of the rules places the change at a
//! [`ChangeAt`]: `Holds`, when the rules already show it, or `Pending`. A run makes a
//! pending change and reads the rules it answers; how it ended is [`Changed`]: `Already`,
//! `Made`, or refused by the gateway. It is a reconcilable write whose receipt is the rules
//! read back: recovery reads them, and a change they show is `Completed`, one they do not is
//! `Absent` with the read as its proof, so the kernel runs it again under the same attempt.

use std::sync::Arc;

use serde_json::{Value, json};
use sw_kernel_types::{DispositionKind, EffectCall, Observation, ProviderClass};
use sw_verb::{
    AfterEffect, Described, Plain, Ran, ReconcilableWrite, Reconcile, Reconciled, Recovery,
    Unreadable, Verb,
};

use crate::failure::VpnFailure;
use crate::input::RuleArguments;
use crate::output::Machine;
use crate::protocol::Rules;
use crate::{ADAPTER, Family};

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleAction {
    Add,
    Remove,
    Exclude,
    Unexclude,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleAction::Add => "add",
            RuleAction::Remove => "remove",
            RuleAction::Exclude => "exclude",
            RuleAction::Unexclude => "unexclude",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            RuleAction::Add,
            RuleAction::Remove,
            RuleAction::Exclude,
            RuleAction::Unexclude,
        ]
        .into_iter()
        .find(|a| a.as_str() == text)
    }
}

/// The refusal of arguments that do not name an action and a name as text.
pub(crate) fn shape() -> String {
    r#"the arguments are {"action": add|remove|exclude|unexclude, "name": NAME}"#.to_owned()
}

/// One change: an action on a lower-case DNS name, as `sw-vpnd` keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleChange {
    action: RuleAction,
    name: String,
}

/// Whether `name` is a lower-case DNS name with a dot, such as example.com.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 253
        && name.contains('.')
        && !name.contains("..")
        && bytes.first().copied().is_some_and(edge)
        && bytes.last().copied().is_some_and(edge)
        && bytes.iter().all(|&b| edge(b) || b == b'.' || b == b'-')
}

impl RuleChange {
    /// The arguments, `{"action": add|remove|exclude|unexclude, "name": NAME}`.
    pub fn parse(arguments: &Value) -> Result<Self, String> {
        let arguments: RuleArguments =
            serde_json::from_value(arguments.clone()).map_err(|_| shape())?;
        Self::of(arguments)
    }

    /// The change the arguments name, or why the action or the name is refused.
    pub(crate) fn of(arguments: RuleArguments) -> Result<Self, String> {
        let RuleArguments { action, name } = arguments;
        let action = RuleAction::parse(&action).ok_or_else(|| {
            format!("the action {action:?} is not add, remove, exclude or unexclude")
        })?;
        if !valid_name(&name) {
            return Err(format!(
                "{name:?} is not a lower-case DNS name such as example.com"
            ));
        }
        Ok(Self { action, name })
    }

    pub fn action(&self) -> RuleAction {
        self.action
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The gateway's arguments for the change.
    pub fn args(&self) -> [&str; 2] {
        [self.action.as_str(), &self.name]
    }

    /// Whether `rules` already show the change made.
    pub fn holds(&self, rules: &Rules) -> bool {
        let named = |list: &[String]| list.iter().any(|n| n == &self.name);
        match self.action {
            RuleAction::Add => named(&rules.proxy_domains),
            RuleAction::Remove => !named(&rules.proxy_domains),
            RuleAction::Exclude => named(&rules.direct_domains),
            RuleAction::Unexclude => !named(&rules.direct_domains),
        }
    }
}

/// Where a change stands against a read of the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeAt {
    Holds,
    Pending,
}

impl ChangeAt {
    pub fn of(change: &RuleChange, rules: &Rules) -> Self {
        if change.holds(rules) {
            ChangeAt::Holds
        } else {
            ChangeAt::Pending
        }
    }
}

/// How a run that reached the gateway ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Changed {
    /// The rules already showed the change; nothing was sent.
    Already,
    /// The gateway made it.
    Made,
}

/// What every change's summary says of the checked-in rules file.
const FILE_UNCHANGED: &str = "This changes the gateway only: your configured vpn.rules_file is unchanged, and sw vpn rules sync makes the gateway match that file.";

fn sentence(change: &RuleChange, changed: Changed) -> String {
    let name = &change.name;
    match (changed, change.action) {
        (Changed::Made, RuleAction::Add) => {
            format!("Added {name} to the gateway's hostname rules.")
        }
        (Changed::Made, RuleAction::Remove) => {
            format!("Removed {name} from the gateway's hostname rules.")
        }
        (Changed::Made, RuleAction::Exclude) => format!("Kept {name} direct as an exception."),
        (Changed::Made, RuleAction::Unexclude) => format!("Removed the exception for {name}."),
        (Changed::Already, RuleAction::Add) => {
            format!("The gateway already sends {name} through the work VPN; nothing changed.")
        }
        (Changed::Already, RuleAction::Remove) => {
            format!("The gateway has no hostname rule {name}; nothing changed.")
        }
        (Changed::Already, RuleAction::Exclude) => {
            format!("The gateway already keeps {name} direct; nothing changed.")
        }
        (Changed::Already, RuleAction::Unexclude) => {
            format!("The gateway has no exception {name}; nothing changed.")
        }
    }
}

/// `vpn.rule.change.v1`.
pub(crate) struct ChangeRule {
    pub(crate) family: Arc<Family>,
}

impl ChangeRule {
    fn ran(&self, change: &RuleChange, rules: &Rules, changed: Changed) -> Ran<Machine> {
        let reach = &self.family.reach;
        let mut machine = rules.contract(reach.contract_version);
        if change.action == RuleAction::Add && !rules.dns_address.is_empty() {
            machine["next_step"] = json!(format!(
                "Check that Tailscale DNS sends {} to {} as a restricted nameserver, then run sw vpn client guard.",
                change.name, rules.dns_address
            ));
        }
        Ran::new(
            Machine { machine },
            json!({
                "action": change.action.as_str(),
                "name": change.name,
                "changed": changed == Changed::Made,
            }),
            format!("{} {FILE_UNCHANGED}", sentence(change, changed)),
        )
    }
}

impl Verb for ChangeRule {
    const NAME: &'static str = "vpn.rule.change.v1";
    type Input = RuleArguments;
    type Output = Machine;
    type Class = ReconcilableWrite;
    type Failure = VpnFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Add or remove a hostname rule or direct exception on the gateway, for every device.",
            "The person asked to send a name through the work VPN, keep one direct, or undo either.",
        )
        .avoid_when(
            "The person has not approved it, or the gateway should match rules.yaml: they run sw vpn rules sync.",
        )
        .prerequisite(
            "the rules are read",
            Some(
                "sw://views/rules shows what the gateway sends through the VPN and keeps direct now.",
            ),
        )
        .example(json!({"action": "add", "name": "example.com"}))
        .arguments(&[
            (
                "action",
                "add sends the name and its subdomains through the VPN, exclude keeps it direct; remove and unexclude undo them.",
            ),
            (
                "name",
                "The hostname the rule names, such as example.com; its subdomains follow it.",
            ),
        ])
    }

    /// Arguments that do not name an action and a name as text, refused in the old parser's
    /// words.
    fn unreadable(_: Unreadable) -> VpnFailure {
        VpnFailure::RuleArguments(shape())
    }

    async fn run(
        &self,
        input: RuleArguments,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Machine>, VpnFailure> {
        let change = RuleChange::of(input).map_err(VpnFailure::RuleArguments)?;
        let Some(gateway) = &self.family.reach.gateway else {
            return Err(VpnFailure::NoGateway(
                "this placement has no gateway whose rules Forge can change".into(),
            ));
        };
        let rules = gateway.rules(None).await.map_err(VpnFailure::RulesUnread)?;
        match ChangeAt::of(&change, &rules) {
            ChangeAt::Holds => Ok(self.ran(&change, &rules, Changed::Already)),
            ChangeAt::Pending => {
                let after = gateway.rules(Some(&change)).await.map_err(|error| {
                    VpnFailure::RuleRefused {
                        action: change.action.as_str(),
                        name: change.name.clone(),
                        error,
                    }
                })?;
                match ChangeAt::of(&change, &after) {
                    ChangeAt::Holds => Ok(self.ran(&change, &after, Changed::Made)),
                    ChangeAt::Pending => Err(VpnFailure::RuleNotMade(change.name.clone())),
                }
            }
        }
    }
}

impl Reconcile for ChangeRule {
    async fn reconcile(
        &self,
        input: RuleArguments,
        _call: EffectCall<'_>,
    ) -> Result<Reconciled<Machine>, VpnFailure> {
        let change = RuleChange::of(input).map_err(VpnFailure::RuleArguments)?;
        let reach = &self.family.reach;
        let Some(gateway) = &reach.gateway else {
            return Err(VpnFailure::NoGateway(
                "this placement has no gateway whose rules Forge can read".into(),
            ));
        };
        let rules = gateway.rules(None).await.map_err(VpnFailure::Gateway)?;
        // The observation names the family's adapter, as it always has: the rules were read
        // from the gateway it reaches.
        let observation = Observation {
            provider: ADAPTER.into(),
            native: json!({"proxy_domains": rules.proxy_domains, "direct_domains": rules.direct_domains}),
        };
        // Recovery asks only about a run whose effect began, so a change the rules show
        // is taken as that run's.
        Ok(match ChangeAt::of(&change, &rules) {
            ChangeAt::Holds => Reconciled::Completed {
                ran: self.ran(&change, &rules, Changed::Made),
                observation,
            },
            ChangeAt::Pending => Reconciled::absent_from_state(
                observation,
                format!(
                    "the rules read at {} do not show {} {}",
                    reach.clock.now(),
                    change.action.as_str(),
                    change.name
                ),
            ),
        })
    }

    /// The default class every reconcilable write had before it was typed, which every
    /// recovery revision in flight pinned.
    fn provider_class(&self, _arguments: &Value) -> ProviderClass {
        ProviderClass::EvidenceOnly
    }
}

/// The interrupted histories it ships (durability design, "Preserve meaning through an
/// upgrade"): a rule added while the gateway's rules do not show it reads as absent, so
/// recovery applies it again, which converges. Once the gateway's rules show it, it reads as
/// completed, and recovery takes that outcome. Semantic revision 0, the one it has always had.
pub(crate) fn recovery() -> Recovery<ChangeRule> {
    let added = RuleArguments {
        action: "add".into(),
        name: "issues.example.test".into(),
    };
    Recovery::new(
        0,
        &added,
        DispositionKind::Absent,
        AfterEffect::Ran(added.clone()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_parses_or_is_refused_and_holds_by_its_list() {
        assert!(RuleChange::parse(&json!({"action": "add", "name": "example.com"})).is_ok());
        for bad in [
            json!({"action": "add"}),
            json!({"action": "drop", "name": "example.com"}),
            json!({"action": "add", "name": "Example.com"}),
            json!({"action": "add", "name": "localhost"}),
            json!({"action": "add", "name": "a..b.com"}),
            json!({"action": "add", "name": "-a.com"}),
        ] {
            assert!(RuleChange::parse(&bad).is_err(), "{bad}");
        }
        let rules = Rules {
            proxy_domains: vec!["corp.example.com".into()],
            direct_domains: vec!["www.corp.example.com".into()],
            ..Rules::default()
        };
        let at = |action: &str, name: &str| {
            ChangeAt::of(
                &RuleChange::parse(&json!({"action": action, "name": name})).expect("parses"),
                &rules,
            )
        };
        assert_eq!(at("add", "corp.example.com"), ChangeAt::Holds);
        assert_eq!(at("add", "example.com"), ChangeAt::Pending);
        assert_eq!(at("remove", "example.com"), ChangeAt::Holds);
        assert_eq!(at("exclude", "www.corp.example.com"), ChangeAt::Holds);
        assert_eq!(at("unexclude", "www.corp.example.com"), ChangeAt::Pending);
    }
}

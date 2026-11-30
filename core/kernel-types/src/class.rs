//! Provider classes (ownership design, decision 3): the promise a provider makes about its
//! answers to a reconcilable write's lookup. A provider kind declares the strongest class it
//! may claim, an instance may narrow it and never widen it, and the kernel reads every
//! lookup's answer by the class of the provider that gave it ([`crate::reconcile::Recovery`]).
//!
//! - **Authoritative.** The provider answers every attempt as completed, pending or absent,
//!   and each supervisor in its chain adopts what it runs by a stable identity after a
//!   restart. An unknown answer is a broken promise: the kernel reads it as pending and
//!   gives the provider the recovery budget to answer properly, then faults the Operation
//!   `SW_PROVIDER_CLASS_BROKEN`. A failed lookup is an unreachable link, not a lying
//!   one: pending within the budget, then `outcome_unknown`.
//! - **Evidence only.** The provider's answers are evidence. An unknown answer or a failed
//!   lookup ends the Operation `outcome_unknown` with the resource kept.
//!
//! A kind is evidence only until a live gate proves its chain, as O6 will for Firecracker.

use std::fmt;

/// The supervisors between the daemon and the process a provider runs, each of which
/// adopts what it runs by a stable identity when it restarts. It is never empty and no
/// link is unnamed, so an authoritative class always names what it rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain(Vec<String>);

/// A chain with no link, or a link with no name, which supports no promise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an authoritative provider's chain names no supervisor, or names one with no name")]
pub struct EmptyChain;

impl Chain {
    /// The chain of `links`, from the daemon outwards.
    pub fn new<I, S>(links: I) -> Result<Chain, EmptyChain>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let links: Vec<String> = links.into_iter().map(Into::into).collect();
        if links.is_empty() || links.iter().any(|l| l.trim().is_empty()) {
            return Err(EmptyChain);
        }
        Ok(Chain(links))
    }

    pub fn links(&self) -> &[String] {
        &self.0
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join(" -> "))
    }
}

/// What a provider promises about its lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderClass {
    /// Every lookup answers completed, pending or absent; the chain adopts on restart.
    Authoritative { chain: Chain },
    /// Lookups are evidence: unknown is an answer.
    EvidenceOnly,
}

impl ProviderClass {
    /// The class's name, as a registry row and the providers View show it.
    pub fn name(&self) -> &'static str {
        match self {
            ProviderClass::Authoritative { .. } => "authoritative",
            ProviderClass::EvidenceOnly => "evidence_only",
        }
    }

    /// Whether an instance of a kind that declares `self` may claim `claimed`: as strong
    /// or weaker, never stronger. An authoritative instance's chain is its own.
    pub fn allows(&self, claimed: &ProviderClass) -> bool {
        match (self, claimed) {
            (_, ProviderClass::EvidenceOnly) => true,
            (ProviderClass::Authoritative { .. }, ProviderClass::Authoritative { .. }) => true,
            (ProviderClass::EvidenceOnly, ProviderClass::Authoritative { .. }) => false,
        }
    }

    pub fn is_authoritative(&self) -> bool {
        matches!(self, ProviderClass::Authoritative { .. })
    }
}

impl fmt::Display for ProviderClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderClass::Authoritative { chain } => write!(f, "authoritative ({chain})"),
            ProviderClass::EvidenceOnly => f.write_str("evidence only"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_names_every_link() {
        assert_eq!(Chain::new(Vec::<String>::new()), Err(EmptyChain));
        assert_eq!(Chain::new(["swd", " "]), Err(EmptyChain));
        let chain = Chain::new(["sw-machined", "firecracker"]).unwrap();
        assert_eq!(chain.to_string(), "sw-machined -> firecracker");
    }

    #[test]
    fn an_instance_narrows_its_kinds_class_and_never_widens_it() {
        let authoritative = ProviderClass::Authoritative {
            chain: Chain::new(["fake"]).unwrap(),
        };
        assert!(authoritative.allows(&ProviderClass::EvidenceOnly));
        assert!(authoritative.allows(&authoritative));
        assert!(ProviderClass::EvidenceOnly.allows(&ProviderClass::EvidenceOnly));
        assert!(!ProviderClass::EvidenceOnly.allows(&authoritative));
        assert_eq!(authoritative.name(), "authoritative");
    }
}

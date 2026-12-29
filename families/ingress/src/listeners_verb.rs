//! On-demand local listening TCP port discovery verb: `ingress.listeners.observe.v1`.

use std::sync::Arc;

use jiff::SignedDuration;
use serde::Serialize;
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::EffectCall;
use sw_kernel_types::describe::CliHint;
use sw_verb::schema::{array, open, string};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb, complete, declare};

use crate::binding_types::LocalListener;
use crate::binding_verbs::NoArguments;
use crate::failure::IngressError;
use crate::types::IngressRuntime;
use crate::{ADAPTER, RegisterError};

#[derive(Debug, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = open)]
pub(crate) struct ObservedListeners {
    #[schemars(schema_with = "string")]
    pub(crate) authority: String,
    #[schemars(schema_with = "array")]
    pub(crate) listeners: Vec<LocalListener>,
}

/// `ingress.listeners.observe.v1`.
pub(crate) struct ObserveListeners {
    pub(crate) runtime: Arc<dyn IngressRuntime>,
}

impl Verb for ObserveListeners {
    const NAME: &'static str = "ingress.listeners.observe.v1";
    type Input = NoArguments;
    type Output = ObservedListeners;
    type Class = RepeatableRead;
    type Failure = IngressError;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Scan local loopback and wildcard listening TCP ports (>= 1024) on demand without reading process argv or environment variables.",
            "Discover running local services to inspect or attach via ingress.attach.v1.",
        )
        .prerequisite(
            "local swd daemon running",
            Some("Check sw://views/daemon on the local host."),
        )
        .example(json!({}))
        .cli(CliHint {
            path: Some(vec!["ingress".into(), "listeners".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        _args: Self::Input,
        _call: EffectCall<'_>,
    ) -> Result<Ran<Self::Output>, Self::Failure> {
        let snap = self.runtime.observe_listeners().await?;
        let summary = format!("{} local listening port(s)", snap.listeners.len());
        let native = json!({
            "authority": snap.authority,
            "count": snap.listeners.len(),
        });
        Ok(Ran::new(
            ObservedListeners {
                authority: snap.authority,
                listeners: snap.listeners,
            },
            native,
            summary,
        ))
    }
}

pub(crate) fn register_listeners(
    composer: &mut Composer,
    runtime: Arc<dyn IngressRuntime>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(ObserveListeners { runtime }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_secs(15);
            o.publishes = vec!["operation".into()];
        }),
    )?);
    Ok(())
}

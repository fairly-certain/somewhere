//! The accounts family registered over a world that answers nothing, for the snapshots that
//! read only the registry: no handler runs.

use std::sync::Arc;

use sw_compute::{ManualClock, ProcessError, ProcessOutput, ProcessRequest, ProcessRunner};
use sw_core::{Composer, Composition};
use sw_family_accounts::store::{self, StoreChoice};
use sw_family_accounts::values::Environment;
use sw_family_accounts::web::{Web, WebError, WebRequest, WebResponse};
use sw_family_accounts::{AwsSource, Family, Reach, Settings, register};
use sw_kernel::EffectFuture;

#[derive(Debug)]
struct Nothing;

impl ProcessRunner for Nothing {
    fn run(
        &self,
        request: ProcessRequest,
    ) -> EffectFuture<'_, Result<ProcessOutput, ProcessError>> {
        let program = request.program.display().to_string();
        Box::pin(async move {
            Err(ProcessError::Spawn {
                program,
                message: "idle".into(),
            })
        })
    }
}

impl Web for Nothing {
    fn send(&self, request: WebRequest) -> EffectFuture<'_, Result<WebResponse, WebError>> {
        let host = request.host();
        Box::pin(async move {
            Err(WebError::Unreachable {
                host,
                message: "idle".into(),
            })
        })
    }
}

impl Environment for Nothing {
    fn var(&self, _name: &str) -> Option<String> {
        None
    }

    fn dotenv(&self, _name: &str) -> Option<String> {
        None
    }
}

/// The family's composition, with both recurring reads followed, as forged composes it
/// when a profile is configured.
pub(crate) fn composition() -> Composition {
    let runner: Arc<dyn ProcessRunner> = Arc::new(Nothing);
    let reach = Reach {
        store: store::open(
            &StoreChoice::OnePassword {
                vault: "vault".into(),
            },
            runner.clone(),
        ),
        environment: Arc::new(Nothing),
        web: Arc::new(Nothing),
        runner,
        clock: Arc::new(ManualClock::new(
            "2026-11-17T09:00:00Z".parse().expect("an instant"),
        )),
        aws: AwsSource {
            profile: Some("idle".into()),
            region: "eu-west-1".into(),
            ssh: None,
            file: "~/.aws/credentials".into(),
            login_command: vec!["true".into()],
        },
        gcloud_account: None,
        contract_version: 1,
    };
    let mut composer = Composer::new();
    register(
        &mut composer,
        Settings {
            observe_accounts_at_start: true,
            follow_aws_session: true,
        },
        Family { reach },
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

/// Whether `name` is one of the family's capabilities.
pub(crate) fn ours(name: &str) -> bool {
    ["accounts.", "aws.", "gcloud.", "secrets."]
        .iter()
        .any(|p| name.starts_with(p))
}

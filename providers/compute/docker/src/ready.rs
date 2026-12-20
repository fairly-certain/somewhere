//! The kind's readiness checklist: whether the engine answers an API version within this build's
//! supported range (`1.44..=1.56`), and whether the configured image is on it.

use sw_compute::{ProviderError, ReadinessReading};

use crate::engine::EngineError;
use crate::instance::Docker;

/// The readiness steps.
pub const STEP_ENGINE: &str = "docker-engine";
pub const STEP_IMAGE: &str = "docker-image";

impl Docker {
    /// Reads one readiness step.
    pub(crate) async fn checked(&self, step: &str) -> Result<ReadinessReading, ProviderError> {
        {
            Ok(match step {
                STEP_ENGINE => match self.engine.known_live(None).await {
                    Ok(version) => ReadinessReading {
                        holds: true,
                        detail: format!(
                            "the Docker engine {} answers API {} (using API {})",
                            version.version,
                            version.api_version,
                            self.engine.api_version()
                        ),
                        fix: None,
                    },
                    Err(error @ EngineError::Unrecorded { .. }) => ReadinessReading {
                        holds: false,
                        detail: error.to_string(),
                        fix: None,
                    },
                    Err(error) => ReadinessReading {
                        holds: false,
                        detail: format!("the Docker engine does not answer: {error}"),
                        fix: Some("sudo systemctl start docker".into()),
                    },
                },
                STEP_IMAGE => match self.engine.known_live(None).await {
                    Err(error @ EngineError::Unrecorded { .. }) => ReadinessReading {
                        holds: false,
                        detail: error.to_string(),
                        fix: None,
                    },
                    Err(error) => ReadinessReading {
                        holds: false,
                        detail: format!("the image could not be read: {error}"),
                        fix: None,
                    },
                    Ok(_) => match self.engine.image(&self.image, None).await {
                        Ok(Some(_)) => ReadinessReading {
                            holds: true,
                            detail: format!("the image {} is on the engine", self.image),
                            fix: None,
                        },
                        Ok(None) => ReadinessReading {
                            holds: false,
                            detail: format!("the image {} is not on the engine", self.image),
                            fix: Some(format!("docker pull {}", self.image)),
                        },
                        Err(error) => ReadinessReading {
                            holds: false,
                            detail: format!("the image could not be read: {error}"),
                            fix: None,
                        },
                    },
                },
                other => ReadinessReading {
                    holds: false,
                    detail: format!("the docker kind has no step {other}"),
                    fix: None,
                },
            })
        }
    }
}

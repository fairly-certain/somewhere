//! Bounded-TTL API version negotiation cache for [`super::Engine`].

use std::path::PathBuf;
use std::sync::PoisonError;

use jiff::{SignedDuration, Timestamp};

use super::{Engine, EngineError};
use crate::wire::{API_VERSION, Version};

/// How long a cached `GET /version` negotiation remains valid before re-probing Docker.
pub(super) const KNOWN_CACHE_TTL: SignedDuration = SignedDuration::from_secs(30);

/// Negotiated API version and cached `GET /version` reply held under one lock.
pub(super) struct NegotiatedState {
    pub(super) api_version: String,
    pub(super) cached: Option<(PathBuf, Timestamp, Version)>,
}

impl Default for NegotiatedState {
    fn default() -> Self {
        Self {
            api_version: API_VERSION.to_owned(),
            cached: None,
        }
    }
}

impl Engine {
    /// The API version currently negotiated for versioned paths, defaulting to [`API_VERSION`].
    pub fn api_version(&self) -> String {
        self.negotiated
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .api_version
            .clone()
    }

    pub(crate) fn versioned(&self, path: &str) -> String {
        let state = self
            .negotiated
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        format!("/v{}{path}", state.api_version)
    }

    pub(super) fn invalidate_known(&self) {
        self.negotiated
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .cached = None;
    }

    /// The version, negotiated against this build's supported API range (`1.44..=1.56`).
    /// Cached per socket path for [`KNOWN_CACHE_TTL`] and invalidated on transport or version
    /// errors so repeated calls skip `GET /version` while recovering promptly from daemon restarts.
    pub async fn known(&self, deadline: Option<Timestamp>) -> Result<Version, EngineError> {
        let sock = self.socket();
        let now = self.clock.now();
        let hit = {
            let state = self
                .negotiated
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            state
                .cached
                .as_ref()
                .filter(|(s, at, _)| *s == sock && now.duration_since(*at) < KNOWN_CACHE_TTL)
                .map(|(_, _, v)| v.clone())
        };
        if let Some(version) = hit {
            return Ok(version);
        }
        self.known_live_for(sock, deadline).await
    }

    /// Always contacts Docker live via `GET /version`, negotiates the API version, and updates
    /// (or invalidates on error) the cached entry. Used by readiness checks.
    pub async fn known_live(&self, deadline: Option<Timestamp>) -> Result<Version, EngineError> {
        let sock = self.socket();
        self.known_live_for(sock, deadline).await
    }

    async fn known_live_for(
        &self,
        sock: PathBuf,
        deadline: Option<Timestamp>,
    ) -> Result<Version, EngineError> {
        let version = match self.version(deadline).await {
            Ok(version) => version,
            Err(err) => {
                self.invalidate_known();
                return Err(err);
            }
        };
        let Some(negotiated) = version.negotiated_api() else {
            self.invalidate_known();
            let min_api = if version.min_api_version.is_empty() {
                "unspecified".to_owned()
            } else {
                version.min_api_version
            };
            return Err(EngineError::Unrecorded {
                version: version.version,
                api: version.api_version,
                min_api,
            });
        };
        let mut state = self
            .negotiated
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        state.api_version = negotiated;
        state.cached = Some((sock, self.clock.now(), version.clone()));
        Ok(version)
    }
}

//! Pools as the composition root reads them (track D's D3): `pools.yaml` beside
//! `forge.yaml` names each pool, the instance its members live on, the machine they are made
//! from and how many it keeps. A missing file configures none, and the family then follows no
//! read.

use std::path::Path;

use serde::Deserialize;
use sw_family_pools::{Pool, Pools};

use crate::SwdError;

/// The file beside `forge.yaml` that configures pools.
pub const FILE: &str = "pools.yaml";

/// `pools.yaml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolsFile {
    #[serde(default)]
    pools: Vec<Pool>,
}

/// Reads `pools.yaml` beside the configuration, refusing a pool on an instance
/// `instances` does not name.
pub fn load(config: &Path, instances: &[String]) -> Result<Pools, SwdError> {
    let path = config.parent().unwrap_or(Path::new(".")).join(FILE);
    let failed = |message: String| SwdError::Config {
        reason: "SW_CONFIG_VALIDATION_FAILED",
        message: format!("{}: {message}", path.display()),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Pools::default()),
        Err(e) => return Err(failed(e.to_string())),
    };
    let file: PoolsFile = if text.trim().is_empty() {
        PoolsFile::default()
    } else {
        serde_saphyr::from_str(&text).map_err(|e| failed(e.to_string()))?
    };
    Pools::new(file.pools, &|id| instances.iter().any(|i| i == id))
        .map_err(|e| failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pools_yaml_beside_forge_yaml_configures_the_pools() {
        let dir = tempfile::tempdir().expect("a directory");
        let config = dir.path().join("forge.yaml");
        let instances = vec!["docker".to_owned()];
        assert!(load(&config, &instances).expect("no file").is_empty());
        std::fs::write(
            dir.path().join(FILE),
            "pools:\n  - {name: eval, instance: docker, source: docker/seed, size: 2}\n",
        )
        .expect("written");
        let pools = load(&config, &instances).expect("the pools");
        assert_eq!(pools.get("eval").map(|p| p.size), Some(2));
        std::fs::write(
            dir.path().join(FILE),
            "pools:\n  - {name: eval, instance: elsewhere, source: docker/seed, size: 2}\n",
        )
        .expect("written");
        assert!(load(&config, &instances).is_err());
    }
}

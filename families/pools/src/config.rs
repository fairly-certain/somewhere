//! The pools `pools.yaml` beside `forge.yaml` configures: each names its instance, the
//! machine its members are made from, the seal of that machine they are made from, and how
//! many members it keeps.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The most members a pool keeps: the most copies one `machine.fork.v1` makes.
pub const MAX_SIZE: u32 = 16;

/// One pool as configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    /// The pool's name, which each member's name begins with: `<pool>-<n>`.
    pub name: String,
    /// The provider instance its members live on.
    pub instance: String,
    /// The machine the members are made from, as the machines View names it.
    pub source: String,
    /// The seal of `source` the members are made from. Without it a fill takes a checkpoint
    /// of the stopped source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    /// How many members the pool keeps.
    pub size: u32,
}

/// Why a pools file is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PoolError {
    #[error("a pool's name is 1 to 40 lower-case letters, digits and hyphens, not {0:?}")]
    Name(String),
    #[error("the pool {0} is configured twice")]
    Duplicate(String),
    #[error("the pool {pool} keeps {size} members; a pool keeps 1 to {MAX_SIZE}")]
    Size { pool: String, size: u32 },
    #[error("the pool {pool} names the instance {instance}, which config.toml does not configure")]
    Instance { pool: String, instance: String },
    #[error("the pool {0} names no source machine")]
    Source(String),
}

/// Every configured pool, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pools(BTreeMap<String, Pool>);

fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

impl Pools {
    /// The pools, refused when one is named badly or twice, keeps no member or too many, or
    /// names an instance `known` does not hold.
    pub fn new(pools: Vec<Pool>, known: &dyn Fn(&str) -> bool) -> Result<Self, PoolError> {
        let mut by_name = BTreeMap::new();
        for pool in pools {
            if !plain(&pool.name) {
                return Err(PoolError::Name(pool.name));
            }
            if pool.size == 0 || pool.size > MAX_SIZE {
                return Err(PoolError::Size {
                    pool: pool.name,
                    size: pool.size,
                });
            }
            if !known(&pool.instance) {
                return Err(PoolError::Instance {
                    pool: pool.name,
                    instance: pool.instance,
                });
            }
            if pool.source.trim().is_empty() {
                return Err(PoolError::Source(pool.name));
            }
            if by_name.contains_key(&pool.name) {
                return Err(PoolError::Duplicate(pool.name));
            }
            by_name.insert(pool.name.clone(), pool);
        }
        Ok(Self(by_name))
    }

    pub fn get(&self, name: &str) -> Option<&Pool> {
        self.0.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Pool> {
        self.0.values()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The names, for a message.
    pub fn names(&self) -> String {
        if self.0.is_empty() {
            return "none".into();
        }
        self.0.keys().cloned().collect::<Vec<_>>().join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(name: &str, size: u32) -> Pool {
        Pool {
            name: name.into(),
            instance: "docker".into(),
            source: "docker/seed".into(),
            checkpoint: None,
            size,
        }
    }

    #[test]
    fn a_pool_is_refused_when_named_badly_twice_empty_too_large_or_elsewhere() {
        let known = |i: &str| i == "docker";
        assert!(Pools::new(vec![pool("eval", 2)], &known).is_ok());
        for (pools, refused) in [
            (vec![pool("Eval", 1)], "name"),
            (vec![pool("eval", 1), pool("eval", 2)], "twice"),
            (vec![pool("eval", 0)], "size"),
            (vec![pool("eval", MAX_SIZE + 1)], "size"),
        ] {
            assert!(Pools::new(pools, &known).is_err(), "{refused}");
        }
        let mut elsewhere = pool("eval", 1);
        elsewhere.instance = "firecracker".into();
        assert_eq!(
            Pools::new(vec![elsewhere], &known),
            Err(PoolError::Instance {
                pool: "eval".into(),
                instance: "firecracker".into()
            })
        );
    }
}

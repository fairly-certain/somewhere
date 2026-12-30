//! The five ingress catalogue Views (`endpoints`, `shares`, `grants`, `personas`, and
//! `bindings`) folded by every daemon participating in a cluster.

use sw_kernel_types::{FoldSpec, ViewDecl, ViewUpdate};

use crate::{
    ATTACH, BIND, BINDINGS_OBSERVE, BINDINGS_SWEEP, BINDINGS_VIEW, DETACH, GRANT, GRANT_REVOKE,
    GRANTS_SWEEP, GRANTS_VIEW, OBSERVE, PERSONA_CLEAR, PERSONA_SET, PERSONAS_OBSERVE,
    PERSONAS_VIEW, POLL, REVOKE, RegisterError, SHARE, SHARES_SWEEP, SHARES_VIEW, UNBIND, VIEW,
    name,
};

/// Returns the five ingress catalogue Views (`endpoints`, `shares`, `grants`, `personas`, and
/// `bindings`) folded by every daemon participating in a cluster.
pub fn views() -> Result<Vec<ViewDecl>, RegisterError> {
    let endpoints = ViewDecl {
        fold: FoldSpec {
            view: VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(OBSERVE)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(POLL)?, "/rows"),
            ViewUpdate::whole(name(ATTACH)?, "/endpoints"),
            ViewUpdate::whole(name(DETACH)?, "/endpoints"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let shares = ViewDecl {
        fold: FoldSpec {
            view: SHARES_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(SHARES_SWEEP)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(SHARE)?, "/rows"),
            ViewUpdate::whole(name(REVOKE)?, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let grants = ViewDecl {
        fold: FoldSpec {
            view: GRANTS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(GRANTS_SWEEP)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(GRANT)?, "/rows"),
            ViewUpdate::whole(name(GRANT_REVOKE)?, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let personas = ViewDecl {
        fold: FoldSpec {
            view: PERSONAS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(300),
            unavailable_seconds: Some(900),
        },
        capability: name(PERSONAS_OBSERVE)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(PERSONA_SET)?, "/rows"),
            ViewUpdate::whole(name(PERSONA_CLEAR)?, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    let bindings = ViewDecl {
        fold: FoldSpec {
            view: BINDINGS_VIEW.into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: Some(90),
            unavailable_seconds: Some(300),
        },
        capability: name(BINDINGS_OBSERVE)?,
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::whole(name(BINDINGS_SWEEP)?, "/rows"),
            ViewUpdate::whole(name(BIND)?, "/rows"),
            ViewUpdate::whole(name(UNBIND)?, "/rows"),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    };
    Ok(vec![endpoints, shares, grants, personas, bindings])
}

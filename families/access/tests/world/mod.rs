//! The fake world the access family's failures table and class laws run in: the broker's
//! destinations and a secret store in memory that holds what they name.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use sw_compute::{ProcessError, SecretReader};
use sw_family_access::{Credential, Destination, Destinations};
use sw_kernel::EffectFuture;

/// The secrets the table's destinations name. Once `sealed`, every read fails, so a grant or
/// a request that succeeds after it used a secret already held.
#[derive(Debug, Default)]
pub(crate) struct Secrets {
    pub(crate) sealed: std::sync::atomic::AtomicBool,
}

impl SecretReader for Secrets {
    fn secret<'a>(&'a self, name: &'a str) -> EffectFuture<'a, Result<Vec<u8>, ProcessError>> {
        let sealed = self.sealed.load(std::sync::atomic::Ordering::SeqCst);
        let answer = match name {
            other if sealed => Err(ProcessError::Spawn {
                program: other.to_owned(),
                message: "the secrets are sealed".into(),
            }),
            "GITLAB_TOKEN" => Ok(b"glpat-failures-secret\n".to_vec()),
            "MODEL_KEY" => Ok(b"sk-failures-model".to_vec()),
            "BINARY_KEY" => Ok(vec![0xff, 0xfe, 0x00]),
            "BLANK_KEY" => Ok(b"  \n".to_vec()),
            other => Err(ProcessError::Spawn {
                program: other.to_owned(),
                message: "no such secret".into(),
            }),
        };
        Box::pin(async move { answer })
    }
}

pub(crate) fn destination(
    name: &str,
    account: &str,
    methods: &[&str],
    paths: &[&str],
) -> Destination {
    Destination {
        name: name.into(),
        base: format!("https://{name}.example.com"),
        account: account.into(),
        credential: Credential::Header("PRIVATE-TOKEN".into()),
        methods: methods.iter().map(|m| (*m).to_owned()).collect(),
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        allowed_hosts: Vec::new(),
        configurable_base: false,
    }
}

pub(crate) fn destinations() -> Destinations {
    Destinations::new(vec![
        destination(
            "gitlab",
            "GITLAB_TOKEN",
            &["GET", "POST"],
            &["/api/v4/", "/group/"],
        ),
        destination("proget", "PROGET_KEY", &["GET"], &["/"]),
        destination("binary", "BINARY_KEY", &["GET"], &["/"]),
        destination("blank", "BLANK_KEY", &["GET"], &["/"]),
    ])
    .expect("the destinations")
}

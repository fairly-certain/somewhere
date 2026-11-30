//! Signed bundles (provider-kinds-k4.md, decision 4): a third party's bundle arrives with
//! `bundle.sig`, an OpenSSH signature in the namespace `forge-bundle` over a statement of
//! its Generation:
//!
//! ```json
//! {"bundle": "acme-cloud", "executable_sha256": "<hex>", "manifest": "<manifest digest>",
//!  "platform": "linux/amd64", "schemas": "<schemas digest>", "version": "0.3.1"}
//! ```
//!
//! in its RFC 8785 form. The statement is never read as text: the verifier rebuilds it from the
//! installed files, so a signature holds only for the files it was made over. `sw provider
//! sign` writes it with `ssh-keygen -Y sign`, so a key in an SSH agent works.
//!
//! The trust roots are `bundle-signers` beside `forge.yaml`, in OpenSSH's `allowed_signers`
//! format: `<principals> [namespaces="sw-bundle"] <key type> <key> [comment]`. A line whose
//! `namespaces` option leaves out `forge-bundle`, or a certificate authority's line, signs no
//! bundle. The configuration directory is outside the second tier's box and read-only in the
//! first, so no bundle can add a root. The daemon checks the signature at every start, beside
//! the executable's digest; the signature says who built the bundle, and the operator's trust
//! says what it may do.

use std::path::{Path, PathBuf};

use serde_json::json;

/// The signature's file in a bundle's directory.
pub const SIGNATURE: &str = "bundle.sig";

/// The namespace a bundle's signature is made in.
pub const NAMESPACE: &str = "sw-bundle";

/// The namespace a bundle's CI conformance report signature is made in.
pub const CONFORMANCE_NAMESPACE: &str = "sw-conformance";

/// The conformance signature file beside `conformance.json`.
pub const CONFORMANCE_SIGNATURE: &str = "conformance.sig";

/// The trust roots' file in the configuration directory.
pub const SIGNERS: &str = "bundle-signers";

/// The reason a start takes when a signature does not hold.
pub const REASON: sw_kernel::Reason = sw_kernel::Reason::new("SW_EXTENSION_SIGNATURE");

/// Why a bundle's signature does not hold.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("it has no {SIGNATURE}: {0}")]
    Missing(String),
    #[error("its {SIGNATURE} does not read as an OpenSSH signature: {0}")]
    Unreadable(String),
    #[error("its signature is in the namespace {0:?}, not {NAMESPACE:?}")]
    Namespace(String),
    #[error("no signer in {0} holds the key it was signed with")]
    UnknownSigner(String),
    #[error("it was signed by {verified}, and its install record names {recorded}")]
    NotTheRecordedSigner { verified: String, recorded: String },
    #[error("its signature does not hold for its files: {0}")]
    Invalid(String),
    #[error("its statement cannot be rebuilt: {0}")]
    Statement(String),
}

/// One trust root: the principals a key signs as.
#[derive(Debug, Clone)]
pub struct Signer {
    pub principals: Vec<String>,
    pub key: ssh_key::PublicKey,
}

/// The trust roots' path in the configuration directory `config`.
pub fn signers_path(config: &Path) -> PathBuf {
    config.join(SIGNERS)
}

/// The signers in the `allowed_signers` text `text` that may sign a bundle. A line that
/// does not read is left out, as `ssh-keygen` leaves it out.
pub fn signers(text: &str) -> Vec<Signer> {
    signers_for(text, &[NAMESPACE])
}

/// The signers in `text` allowed for any namespace in `namespaces`.
pub fn signers_for(text: &str, namespaces: &[&str]) -> Vec<Signer> {
    text.lines()
        .filter_map(|line| signer_for(line, namespaces))
        .collect()
}

/// One `allowed_signers` line, when it may sign in one of `namespaces`.
fn signer_for(line: &str, namespaces: &[&str]) -> Option<Signer> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (principals, rest) = line.split_once(char::is_whitespace)?;
    let mut rest = rest.trim_start();
    // Options come before the key: a comma-separated list, each a word or word="value".
    if !rest.starts_with("ssh-") && !rest.starts_with("ecdsa-") && !rest.starts_with("sk-") {
        let (options, after) = split_options(rest)?;
        for option in options {
            let (name, value) = option.split_once('=').unwrap_or((option.as_str(), ""));
            match name.to_ascii_lowercase().as_str() {
                "cert-authority" => return None,
                "namespaces" => {
                    let value = value.trim_matches('"');
                    if !value.split(',').any(|n| namespaces.contains(&n.trim())) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        rest = after;
    }
    let key = ssh_key::PublicKey::from_openssh(rest).ok()?;
    Some(Signer {
        principals: principals.split(',').map(str::to_owned).collect(),
        key,
    })
}

/// The options at the start of `text` and what follows them, honouring quotes.
fn split_options(text: &str) -> Option<(Vec<String>, &str)> {
    let mut options = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for (at, c) in text.char_indices() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ',' if !quoted => options.push(std::mem::take(&mut current)),
            c if c.is_whitespace() && !quoted => {
                options.push(current);
                return Some((options, text.get(at..)?.trim_start()));
            }
            c => current.push(c),
        }
    }
    None
}

/// What a bundle's statement is built from.
#[derive(Debug, Clone)]
pub struct Statement<'a> {
    pub bundle: &'a str,
    pub version: &'a str,
    pub platform: &'a str,
    pub manifest: String,
    pub schemas: String,
    pub executable_sha256: &'a str,
}

impl Statement<'_> {
    /// The statement in its RFC 8785 form: the bytes the signature is over.
    pub fn text(&self) -> Result<String, SignatureError> {
        let value = json!({
            "bundle": self.bundle,
            "version": self.version,
            "platform": self.platform,
            "manifest": self.manifest,
            "schemas": self.schemas,
            "executable_sha256": self.executable_sha256,
        });
        sw_digest::canonicalize(&value.to_string())
            .map_err(|e| SignatureError::Statement(e.to_string()))
    }
}

/// The digest of a bundle's `schemas.json` text, as its statement names it.
pub fn schemas_digest(text: &str) -> Result<String, SignatureError> {
    sw_digest::digest::<sw_digest::Payload>(text)
        .map(|d| d.to_string())
        .map_err(|e| SignatureError::Statement(format!("schemas.json: {e}")))
}

/// Checks the signature of the installed bundle `installed` against the trust roots in the
/// configuration directory `config`, rebuilding its statement from its files, and answers the
/// principal that signed it. Its install record's signer must be among the principals of the
/// key that verified, so a signer removed from the roots stops the bundle.
pub fn check(
    installed: &crate::installed::Installed,
    config: &Path,
) -> Result<String, SignatureError> {
    let roots = signers_path(config);
    let signature = std::fs::read_to_string(installed.dir.join(SIGNATURE))
        .map_err(|e| SignatureError::Missing(e.to_string()))?;
    let schemas = std::fs::read_to_string(installed.dir.join(crate::installed::SCHEMAS))
        .map_err(|e| SignatureError::Statement(format!("schemas.json: {e}")))?;
    let platform = crate::manifest::platform();
    let statement = Statement {
        bundle: installed.manifest.id(),
        version: &installed.manifest.manifest.version,
        platform: &platform,
        manifest: installed.manifest.digest.to_string(),
        schemas: schemas_digest(&schemas)?,
        executable_sha256: &installed.executable_sha256,
    }
    .text()?;
    let trusted = signers(&std::fs::read_to_string(&roots).unwrap_or_default());
    let principals = verify(statement.as_bytes(), &signature, &trusted, &roots)?;
    match &installed.signer {
        Some(recorded) if !principals.contains(recorded) => {
            Err(SignatureError::NotTheRecordedSigner {
                verified: principals.join(","),
                recorded: recorded.clone(),
            })
        }
        Some(recorded) => Ok(recorded.clone()),
        None => Ok(principals.first().cloned().unwrap_or_default()),
    }
}

/// Checks the signature `signature` (the text of `bundle.sig`) over `statement` against
/// `signers`, and answers the principals of the line whose key made it.
pub fn verify(
    statement: &[u8],
    signature: &str,
    signers: &[Signer],
    roots: &Path,
) -> Result<Vec<String>, SignatureError> {
    verify_namespaces(statement, signature, signers, roots, &[NAMESPACE])
}

/// Checks an OpenSSH signature over `statement` against `signers` in any allowed namespace
/// in `namespaces`.
pub fn verify_namespaces(
    statement: &[u8],
    signature: &str,
    signers: &[Signer],
    roots: &Path,
    namespaces: &[&str],
) -> Result<Vec<String>, SignatureError> {
    let signature = ssh_key::SshSig::from_pem(signature)
        .map_err(|e| SignatureError::Unreadable(e.to_string()))?;
    let ns = signature.namespace();
    if !namespaces.contains(&ns) {
        return Err(SignatureError::Namespace(ns.to_owned()));
    }
    let signer = signers
        .iter()
        .find(|s| s.key.key_data() == signature.public_key())
        .ok_or_else(|| SignatureError::UnknownSigner(roots.display().to_string()))?;
    signer
        .key
        .verify(ns, statement, &signature)
        .map_err(|e| SignatureError::Invalid(e.to_string()))?;
    Ok(signer.principals.clone())
}

/// Verifies `conformance.sig` over `report_bytes` against `bundle-signers` in `config`
/// accepting `forge-conformance` or `forge-bundle` namespaces.
pub fn verify_conformance(
    report_bytes: &[u8],
    signature: &str,
    config: &Path,
) -> Result<Vec<String>, SignatureError> {
    let roots = signers_path(config);
    let trusted = signers_for(
        &std::fs::read_to_string(&roots).unwrap_or_default(),
        &[CONFORMANCE_NAMESPACE, NAMESPACE],
    );
    verify_namespaces(
        report_bytes,
        signature,
        &trusted,
        &roots,
        &[CONFORMANCE_NAMESPACE, NAMESPACE],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOBxSXHzJ0sJpY8rf0Lq9ZQ3wG0yk1oQ5zM0tOqkqUu5 publisher";

    #[test]
    fn only_a_line_for_the_bundle_namespace_signs_a_bundle() {
        let text = format!(
            "# a comment\n\
             acme@example.com namespaces=\"sw-bundle\" {KEY}\n\
             git@example.com namespaces=\"git\" {KEY}\n\
             both@example.com,other@example.com namespaces=\"git,sw-bundle\" {KEY}\n\
             ca@example.com cert-authority {KEY}\n\
             any@example.com {KEY}\n\
             broken@example.com ssh-ed25519 not-base64\n"
        );
        let principals: Vec<Vec<String>> =
            signers(&text).into_iter().map(|s| s.principals).collect();
        assert_eq!(
            principals,
            [
                vec!["acme@example.com".to_owned()],
                vec![
                    "both@example.com".to_owned(),
                    "other@example.com".to_owned()
                ],
                vec!["any@example.com".to_owned()],
            ]
        );
    }

    /// Runs ssh-keygen with `args` in `dir`; false when it is not installed.
    fn keygen(dir: &Path, args: &[&str]) -> bool {
        match std::process::Command::new("ssh-keygen")
            .args(args)
            .current_dir(dir)
            .output()
        {
            Ok(out) => {
                assert!(out.status.success(), "ssh-keygen {args:?}: {out:?}");
                true
            }
            Err(_) => false,
        }
    }

    #[test]
    fn a_signature_from_ssh_keygen_holds_only_for_its_statement_and_namespace() {
        let dir = tempfile::tempdir().expect("a directory");
        let d = dir.path();
        if !keygen(
            d,
            &[
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "publisher",
                "-f",
                "key",
            ],
        ) {
            eprintln!("skipped: no ssh-keygen");
            return;
        }
        let statement = Statement {
            bundle: "acme-cloud",
            version: "0.3.1",
            platform: "linux/amd64",
            manifest: format!("sha256:{}", "1".repeat(64)),
            schemas: format!("sha256:{}", "2".repeat(64)),
            executable_sha256: &"3".repeat(64),
        }
        .text()
        .expect("a statement");
        assert!(statement.starts_with("{\"bundle\":\"acme-cloud\",\"executable_sha256\":"));
        std::fs::write(d.join("statement"), &statement).expect("write");
        std::fs::copy(d.join("statement"), d.join("other")).expect("copy");
        assert!(keygen(
            d,
            &[
                "-q",
                "-Y",
                "sign",
                "-f",
                "key",
                "-n",
                NAMESPACE,
                "statement"
            ]
        ));
        assert!(keygen(
            d,
            &["-q", "-Y", "sign", "-f", "key", "-n", "git", "other"]
        ));
        let public = std::fs::read_to_string(d.join("key.pub")).expect("the public key");
        let roots = signers(&format!(
            "acme@example.com namespaces=\"{NAMESPACE}\" {public}"
        ));
        let signature = std::fs::read_to_string(d.join("statement.sig")).expect("the signature");
        assert_eq!(
            verify(statement.as_bytes(), &signature, &roots, d).expect("it holds"),
            ["acme@example.com"]
        );
        // A changed statement, another namespace and an unknown key are each refused.
        let changed = statement.replace("0.3.1", "0.3.2");
        assert!(matches!(
            verify(changed.as_bytes(), &signature, &roots, d),
            Err(SignatureError::Invalid(_))
        ));
        let git = std::fs::read_to_string(d.join("other.sig")).expect("the signature");
        assert!(matches!(
            verify(statement.as_bytes(), &git, &roots, d),
            Err(SignatureError::Namespace(_))
        ));
        assert!(matches!(
            verify(
                statement.as_bytes(),
                &signature,
                &signers(&format!("acme@example.com {KEY}")),
                d
            ),
            Err(SignatureError::UnknownSigner(_))
        ));
    }
}

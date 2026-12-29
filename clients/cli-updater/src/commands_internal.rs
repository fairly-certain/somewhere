//! Hidden `internal` release, manifest, and suite-catalog CLI subcommands.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use clap::{Arg, ArgAction, ArgMatches, Command};
use sw_client_cli_core::error::{CliError, CliResult};

use crate::commands::opt_str;
use crate::manifest::{PromoteOptions, VersionRange, WriteManifestOptions};
use crate::manifest_verify::{
    promote_release_manifest, verify_release_binary, verify_release_guest_agent,
    verify_release_manifest, write_release_manifest,
};
use crate::suite_catalog::{
    PromoteSuiteCatalogOptions, SuiteComponentRelease, WriteSuiteCatalogOptions,
    promote_suite_catalog, verify_suite_catalog, write_suite_catalog,
};
use crate::trust_roots::VerifyManifestOptions;

/// Returns all hidden `internal` release/manifest/catalog verification, write, and promote subcommands.
pub fn internal_updater_commands() -> Vec<Command> {
    vec![
        Command::new("verify-release-binary")
            .hide(true)
            .arg(Arg::new("path").required(true))
            .arg(Arg::new("platform").long("platform").required(true)),
        Command::new("verify-release-guest-agent")
            .hide(true)
            .arg(Arg::new("path").required(true))
            .arg(Arg::new("platform").long("platform").required(true)),
        Command::new("write-release-manifest")
            .hide(true)
            .arg(Arg::new("dir").long("dir").required(true))
            .arg(Arg::new("layout").long("layout").required(true))
            .arg(Arg::new("version").long("version").required(true))
            .arg(Arg::new("channel").long("channel").required(true))
            .arg(Arg::new("commit").long("commit").required(true))
            .arg(Arg::new("dirty").long("dirty").action(ArgAction::SetTrue))
            .arg(Arg::new("build-date").long("build-date").required(true))
            .arg(Arg::new("out").long("out").required(true))
            .arg(Arg::new("mac-app").long("mac-app").default_value(""))
            .arg(
                Arg::new("mac-appcast")
                    .long("mac-appcast")
                    .default_value(""),
            ),
        Command::new("verify-release-manifest")
            .hide(true)
            .arg(Arg::new("manifest").long("manifest").required(true))
            .arg(Arg::new("sig").long("sig").required(true))
            .arg(Arg::new("signers").long("signers").default_value("")),
        Command::new("promote-release-manifest")
            .hide(true)
            .arg(Arg::new("in").long("in").required(true))
            .arg(Arg::new("dir").long("dir").required(true))
            .arg(Arg::new("version").long("version").required(true))
            .arg(Arg::new("channel").long("channel").required(true))
            .arg(Arg::new("out").long("out").required(true)),
        Command::new("write-suite-catalog")
            .hide(true)
            .arg(Arg::new("channel").long("channel").required(true))
            .arg(Arg::new("version").long("version").required(true))
            .arg(
                Arg::new("published-at")
                    .long("published-at")
                    .default_value(""),
            )
            .arg(Arg::new("manifest").long("manifest").default_value(""))
            .arg(
                Arg::new("repo")
                    .long("repo")
                    .default_value("fairly-certain/somewhere"),
            )
            .arg(
                Arg::new("manifest-url")
                    .long("manifest-url")
                    .default_value(""),
            )
            .arg(
                Arg::new("signature-url")
                    .long("signature-url")
                    .default_value(""),
            )
            .arg(
                Arg::new("components-json")
                    .long("components-json")
                    .default_value(""),
            )
            .arg(
                Arg::new("seat-protocol-min")
                    .long("seat-protocol-min")
                    .default_value("2"),
            )
            .arg(
                Arg::new("seat-protocol-max")
                    .long("seat-protocol-max")
                    .default_value("2"),
            )
            .arg(Arg::new("out").long("out").required(true)),
        Command::new("verify-suite-catalog")
            .hide(true)
            .arg(Arg::new("catalog").long("catalog").required(true))
            .arg(Arg::new("sig").long("sig").required(true))
            .arg(Arg::new("signers").long("signers").default_value("")),
        Command::new("promote-suite-catalog")
            .hide(true)
            .arg(Arg::new("in").long("in").required(true))
            .arg(Arg::new("channel").long("channel").required(true))
            .arg(Arg::new("version").long("version").required(true))
            .arg(
                Arg::new("published-at")
                    .long("published-at")
                    .default_value(""),
            )
            .arg(
                Arg::new("source-manifest")
                    .long("source-manifest")
                    .required(true),
            )
            .arg(
                Arg::new("somewhere-manifest")
                    .long("somewhere-manifest")
                    .required(true),
            )
            .arg(Arg::new("repo").long("repo").default_value(""))
            .arg(
                Arg::new("somewhere-manifest-url")
                    .long("somewhere-manifest-url")
                    .default_value(""),
            )
            .arg(
                Arg::new("somewhere-sig-url")
                    .long("somewhere-sig-url")
                    .default_value(""),
            )
            .arg(Arg::new("out").long("out").required(true)),
    ]
}

/// Dispatches any subcommand returned by [`internal_updater_commands`].
pub fn run_internal_updater(
    name: &str,
    matches: &ArgMatches,
    home_dir: &Path,
    out: &mut dyn Write,
) -> CliResult<bool> {
    match name {
        "verify-release-binary" => {
            verify_release_binary(
                Path::new(&opt_str(matches, "path")),
                &opt_str(matches, "platform"),
            )?;
            Ok(true)
        }
        "verify-release-guest-agent" => {
            verify_release_guest_agent(
                Path::new(&opt_str(matches, "path")),
                &opt_str(matches, "platform"),
            )?;
            Ok(true)
        }
        "write-release-manifest" => {
            let (_, digest) = write_release_manifest(&WriteManifestOptions {
                dir: opt_str(matches, "dir"),
                layout: opt_str(matches, "layout"),
                version: opt_str(matches, "version"),
                channel: opt_str(matches, "channel"),
                commit: opt_str(matches, "commit"),
                dirty: matches.get_flag("dirty"),
                build_date: opt_str(matches, "build-date"),
                out: opt_str(matches, "out"),
                mac_app: opt_str(matches, "mac-app"),
                mac_appcast: opt_str(matches, "mac-appcast"),
            })?;
            let _ = writeln!(out, "{digest}");
            Ok(true)
        }
        "verify-release-manifest" => {
            let signers = opt_str(matches, "signers");
            let v = verify_release_manifest(
                Path::new(&opt_str(matches, "manifest")),
                Path::new(&opt_str(matches, "sig")),
                &VerifyManifestOptions {
                    home_dir: Some(home_dir),
                    signers_path: (!signers.is_empty()).then(|| Path::new(&signers)),
                    trust_roots: None,
                    allow_dev_signers: &[],
                    clock: None,
                },
            )?;
            let _ = writeln!(out, "{} {}", v.signer_principal, v.digest);
            Ok(true)
        }
        "promote-release-manifest" => {
            let (_, digest) = promote_release_manifest(&PromoteOptions {
                input: opt_str(matches, "in"),
                dir: opt_str(matches, "dir"),
                version: opt_str(matches, "version"),
                channel: opt_str(matches, "channel"),
                out: opt_str(matches, "out"),
            })?;
            let _ = writeln!(out, "{digest}");
            Ok(true)
        }
        "write-suite-catalog" => {
            let comp_path = opt_str(matches, "components-json");
            let components: BTreeMap<String, SuiteComponentRelease> = if comp_path.is_empty() {
                BTreeMap::new()
            } else {
                let raw = fs::read(&comp_path).map_err(|e| {
                    CliError::new(
                        "SW_UPDATE_SUITE_CATALOG_INVALID",
                        format!("cannot read {comp_path}"),
                    )
                    .with_cause(e)
                })?;
                serde_json::from_slice(&raw).map_err(|e| {
                    CliError::new(
                        "SW_UPDATE_SUITE_CATALOG_INVALID",
                        format!("cannot parse {comp_path}"),
                    )
                    .with_cause(e)
                })?
            };
            let min = opt_str(matches, "seat-protocol-min")
                .parse::<i32>()
                .unwrap_or(2);
            let max = opt_str(matches, "seat-protocol-max")
                .parse::<i32>()
                .unwrap_or(2);
            let (_, digest) = write_suite_catalog(&WriteSuiteCatalogOptions {
                channel: opt_str(matches, "channel"),
                version: opt_str(matches, "version"),
                published_at: opt_str(matches, "published-at"),
                somewhere_manifest: opt_str(matches, "manifest"),
                repo: opt_str(matches, "repo"),
                manifest_url: opt_str(matches, "manifest-url"),
                signature_url: opt_str(matches, "signature-url"),
                seat_wire_protocol: Some(VersionRange { min, max }),
                components,
                out: opt_str(matches, "out"),
            })?;
            let _ = writeln!(out, "{digest}");
            Ok(true)
        }
        "verify-suite-catalog" => {
            let cat_raw = fs::read(opt_str(matches, "catalog")).map_err(|e| {
                CliError::new(
                    "SW_UPDATE_SUITE_CATALOG_MISSING",
                    "cannot read suite catalog",
                )
                .with_cause(e)
            })?;
            let sig_raw = fs::read(opt_str(matches, "sig")).map_err(|e| {
                CliError::new(
                    "SW_UPDATE_SIGNATURE_MISSING",
                    "cannot read suite catalog signature",
                )
                .with_cause(e)
            })?;
            let signers = opt_str(matches, "signers");
            let v = verify_suite_catalog(
                &cat_raw,
                &sig_raw,
                &VerifyManifestOptions {
                    home_dir: Some(home_dir),
                    signers_path: (!signers.is_empty()).then(|| Path::new(&signers)),
                    trust_roots: None,
                    allow_dev_signers: &[],
                    clock: None,
                },
            )?;
            let _ = writeln!(out, "{} {}", v.signer_principal, v.digest);
            Ok(true)
        }
        "promote-suite-catalog" => {
            let (_, digest) = promote_suite_catalog(&PromoteSuiteCatalogOptions {
                input: opt_str(matches, "in"),
                channel: opt_str(matches, "channel"),
                version: opt_str(matches, "version"),
                published_at: opt_str(matches, "published-at"),
                source_somewhere_manifest: opt_str(matches, "source-manifest"),
                promoted_somewhere_manifest: opt_str(matches, "somewhere-manifest"),
                somewhere_repo: opt_str(matches, "repo"),
                somewhere_manifest_url: opt_str(matches, "somewhere-manifest-url"),
                somewhere_signature_url: opt_str(matches, "somewhere-sig-url"),
                out: opt_str(matches, "out"),
            })?;
            let _ = writeln!(out, "{digest}");
            Ok(true)
        }
        _ => Ok(false),
    }
}

//! Dispatch for application bases, builder seals, base generations, verifications,
//! inspections, probes, campaigns, and public base build/data commands.

use anyhow::Result;
use clap::ArgMatches;

use crate::cli::{Ctx, get_and_print, post_and_print, read_json_body, socket_of};
use crate::dispatch_runtime::required_arg;

/// Handles base, sealing, verification, and public base subcommands.
pub(crate) fn try_dispatch(name: &str, m: &ArgMatches, ctx: &mut Ctx<'_>) -> Result<bool> {
    match name {
        "application-base" => get_and_print(socket_of(m), "/v1/application-base", ctx)?,
        "application-bases" => get_and_print(socket_of(m), "/v1/application-bases", ctx)?,
        "publish-application-base" => post_body(m, ctx, "/v1/application-bases")?,
        "clone-application-base" => id_post(m, ctx, "application-bases", "clones")?,
        "builder-seals" => get_and_print(socket_of(m), "/v1/builder-seal-reservations", ctx)?,
        "reserve-builder-seal" => id_post(m, ctx, "base-builders", "seal-reservations")?,
        "abandon-builder-seal" => id_post(m, ctx, "builder-seal-reservations", "abandon")?,
        "prepare-builder-seal" => id_post(m, ctx, "builder-seal-reservations", "prepare")?,
        "prepare-application-builder-seal" => {
            id_post(m, ctx, "builder-seal-reservations", "prepare-application")?;
        }
        "builder-seal-captures" => get_and_print(socket_of(m), "/v1/builder-seal-captures", ctx)?,
        "capture-builder-seal" => id_post(m, ctx, "builder-seal-reservations", "capture")?,
        "base-generations" => get_and_print(socket_of(m), "/v1/base-generations", ctx)?,
        "admit-base-generation" => post_body(m, ctx, "/v1/base-generations")?,
        "create-verification-clone" => {
            id_post(m, ctx, "base-generations", "verification-clones")?;
        }
        "base-verifications" => get_and_print(socket_of(m), "/v1/base-verifications", ctx)?,
        "plan-base-verification" => post_body(m, ctx, "/v1/base-verifications")?,
        "abandon-base-verification" => id_post(m, ctx, "base-verifications", "abandon")?,
        "base-verification-boots" => {
            get_and_print(socket_of(m), "/v1/base-verification-boots", ctx)?;
        }
        "boot-base-verification" => id_post(m, ctx, "base-verifications", "boots")?,
        "abandon-base-verification-boot" => {
            id_post(m, ctx, "base-verification-boots", "abandon")?;
        }
        "base-inspections" => get_and_print(socket_of(m), "/v1/base-inspections", ctx)?,
        "inspect-base-verification-boot" => {
            id_post(m, ctx, "base-verification-boots", "inspect")?;
        }
        "base-probes" => get_and_print(socket_of(m), "/v1/base-probes", ctx)?,
        "base-probe-challenges" => get_and_print(socket_of(m), "/v1/base-probe-challenges", ctx)?,
        "base-verification-releases" => {
            get_and_print(socket_of(m), "/v1/base-verification-releases", ctx)?;
        }
        "probe-base-verification-boot" => id_post(m, ctx, "base-verification-boots", "probe")?,
        "release-base-verification-boot" => {
            id_post(m, ctx, "base-verification-boots", "release")?;
        }
        "base-campaigns" => get_and_print(socket_of(m), "/v1/base-campaigns", ctx)?,
        "certify-base-campaign" => post_body(m, ctx, "/v1/base-campaigns")?,
        "prepare-base-build" | "prepare-public-base-build" => {
            post_body(m, ctx, "/v1/public-base-builds")?;
        }
        "provision-base-build" | "provision-public-base-build" => {
            post_body(m, ctx, "/v1/public-base-builds")?;
        }
        "review-base-build" => get_and_print(socket_of(m), "/v1/public-base-builds", ctx)?,
        "public-base-builds" => get_and_print(socket_of(m), "/v1/public-base-builds", ctx)?,
        "prepare-public-base-data" | "provision-public-base-data" | "provision-base-data" => {
            post_body(m, ctx, "/v1/public-base-data")?;
        }
        "public-base-data" => get_and_print(socket_of(m), "/v1/public-base-data", ctx)?,
        "prepare-public-base-seal-inputs" => post_body(m, ctx, "/v1/builder-seal-preparations")?,
        "refresh-application-base" => post_body(m, ctx, "/v1/application-bases")?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn post_body(m: &ArgMatches, ctx: &mut Ctx<'_>, endpoint: &str) -> Result<()> {
    let body = read_json_body(m, ctx.stdin)?;
    post_and_print(socket_of(m), endpoint, &body, ctx)
}

fn id_post(m: &ArgMatches, ctx: &mut Ctx<'_>, collection: &str, suffix: &str) -> Result<()> {
    let id = required_arg(m, "id")?;
    let body = read_json_body(m, ctx.stdin)?;
    post_and_print(
        socket_of(m),
        &format!("/v1/{collection}/{id}/{suffix}"),
        &body,
        ctx,
    )
}

//! Base, sealing, verification, campaign, and public-base entries for [`crate::verbs`].

use crate::verbs::{Verb, body, body_get, id_post, list};

/// Declarative HTTP-backed verbs for application bases, sealing, verification, and public builds.
pub(crate) const BASE_VERBS: &[Verb] = &[
    list(
        "application-base",
        "Read current application base",
        "/v1/application-base",
    ),
    list(
        "application-bases",
        "List application bases",
        "/v1/application-bases",
    ),
    body(
        "publish-application-base",
        "Publish an application base",
        "/v1/application-bases",
    ),
    id_post(
        "clone-application-base",
        "Clone a published application base",
        "application-bases",
        "clones",
    ),
    list(
        "builder-seals",
        "List builder seal reservations",
        "/v1/builder-seal-reservations",
    ),
    id_post(
        "reserve-builder-seal",
        "Reserve a builder seal",
        "base-builders",
        "seal-reservations",
    ),
    id_post(
        "abandon-builder-seal",
        "Abandon a builder seal reservation",
        "builder-seal-reservations",
        "abandon",
    ),
    id_post(
        "prepare-builder-seal",
        "Prepare a builder seal",
        "builder-seal-reservations",
        "prepare",
    ),
    id_post(
        "prepare-application-builder-seal",
        "Prepare an application builder seal",
        "builder-seal-reservations",
        "prepare-application",
    ),
    list(
        "builder-seal-captures",
        "List builder seal captures",
        "/v1/builder-seal-captures",
    ),
    id_post(
        "capture-builder-seal",
        "Capture a builder seal",
        "builder-seal-reservations",
        "capture",
    ),
    list(
        "base-generations",
        "List base generations",
        "/v1/base-generations",
    ),
    body(
        "admit-base-generation",
        "Admit a base generation",
        "/v1/base-generations",
    ),
    id_post(
        "create-verification-clone",
        "Create a verification clone for a base generation",
        "base-generations",
        "verification-clones",
    ),
    list(
        "base-verifications",
        "List base verifications",
        "/v1/base-verifications",
    ),
    body(
        "plan-base-verification",
        "Plan a base verification",
        "/v1/base-verifications",
    ),
    id_post(
        "abandon-base-verification",
        "Abandon a base verification",
        "base-verifications",
        "abandon",
    ),
    list(
        "base-verification-boots",
        "List base verification boots",
        "/v1/base-verification-boots",
    ),
    id_post(
        "boot-base-verification",
        "Boot a base verification",
        "base-verifications",
        "boots",
    ),
    id_post(
        "abandon-base-verification-boot",
        "Abandon a base verification boot",
        "base-verification-boots",
        "abandon",
    ),
    list(
        "base-inspections",
        "List base inspections",
        "/v1/base-inspections",
    ),
    id_post(
        "inspect-base-verification-boot",
        "Inspect a base verification boot",
        "base-verification-boots",
        "inspect",
    ),
    list("base-probes", "List base probes", "/v1/base-probes"),
    list(
        "base-probe-challenges",
        "List base probe challenges",
        "/v1/base-probe-challenges",
    ),
    list(
        "base-verification-releases",
        "List base verification releases",
        "/v1/base-verification-releases",
    ),
    id_post(
        "probe-base-verification-boot",
        "Probe a base verification boot",
        "base-verification-boots",
        "probe",
    ),
    id_post(
        "release-base-verification-boot",
        "Release a base verification boot",
        "base-verification-boots",
        "release",
    ),
    list(
        "base-campaigns",
        "List base campaigns",
        "/v1/base-campaigns",
    ),
    body(
        "certify-base-campaign",
        "Certify a base campaign",
        "/v1/base-campaigns",
    ),
    body(
        "prepare-base-build",
        "Prepare base build",
        "/v1/public-base-builds",
    ),
    body(
        "provision-base-build",
        "Provision base build",
        "/v1/public-base-builds",
    ),
    body_get(
        "review-base-build",
        "Review base build",
        "/v1/public-base-builds",
    ),
    body(
        "prepare-public-base-build",
        "Prepare public base build",
        "/v1/public-base-builds",
    ),
    body(
        "provision-public-base-build",
        "Provision public base build",
        "/v1/public-base-builds",
    ),
    list(
        "public-base-builds",
        "List public base builds",
        "/v1/public-base-builds",
    ),
    body(
        "prepare-public-base-data",
        "Prepare public base data",
        "/v1/public-base-data",
    ),
    body(
        "provision-public-base-data",
        "Provision public base data",
        "/v1/public-base-data",
    ),
    list(
        "public-base-data",
        "List public base data",
        "/v1/public-base-data",
    ),
    body_get(
        "prepare-public-base-seal-inputs",
        "Prepare public base seal inputs",
        "/v1/builder-seal-preparations",
    ),
    body(
        "provision-base-data",
        "Provision base data",
        "/v1/public-base-data",
    ),
    body(
        "refresh-application-base",
        "Refresh application base",
        "/v1/application-bases",
    ),
    id_post(
        "inspect-builder",
        "Inspect a reusable builder machine",
        "reusable-builders",
        "inspect",
    ),
];

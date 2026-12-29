# Local configuration, builds and services

Read this guide for common configuration and build diagnosis.

## Private local configuration

Keep machine-specific overrides under `~/stack/config/`, outside tracked repositories.
Do not copy local overrides into tracked service defaults. Record redirected URLs and keep a private backup for recovery.

## Bounded builds

Read the failure log before retrying a build. Unmanaged background processes can compete for memory in smaller VMs.
Stop and restore services deliberately if a build needs room, or resize the machine on the host rather than bypassing capacity limits.

## Toolchains

Inspect installed tool versions first. Use the provisioning pins rather than unversioned global upgrades.

## Proving local behaviour

Check migrations, authenticated requests, caller routing and dependency recovery for the changed service.
A health endpoint alone does not prove an end-to-end workflow.

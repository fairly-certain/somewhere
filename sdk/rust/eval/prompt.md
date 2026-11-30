Write a Forge provider kind for the cloud that API.md describes, in this directory.

- GUIDE.md is the guide to forge-sdk, the one crate the kind depends on. Its source and
  rustdoc are in Cargo's git checkout of the forge-sdk dependency, under
  ~/.cargo/git/checkouts/. Read GUIDE.md first.
- src/main.rs and conform.yaml are the scaffold `forge provider new` wrote. Change them as
  you need.
- The cloud runs at {{BASE}}. Its root certificate is {{CA}}. Its bearer token is in the
  environment variable SOMEWHERE_TESTCLOUD_TOKEN. Never write the token in a file: conform.yaml
  names the variable, and `forge provider conform` reads it and gives it to the broker.
- Declare and implement every verb the cloud supports.
- Use only `cargo` and `forge provider conform .` as commands. Read and change only files in
  this directory, and read the SDK's source in Cargo's checkout.

Finish when `forge provider conform .` passes: no part failed and no part skipped.

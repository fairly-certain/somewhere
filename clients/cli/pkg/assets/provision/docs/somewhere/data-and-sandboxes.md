# Local data and sandboxes

Read this guide for this task. Read `/workspace/AGENTS.md` for shared rules.

## Local databases and prepared base data

Normal provisioning validates local data inherited from `base` without contacting remote environments.
Refresh shared base data explicitly on the host with `somewhere machine refresh base --refresh-db` when needed.
`somewhere machine create ... --refresh-db` and `somewhere machine provision ... --refresh-db` replace the local database slice;
they destroy local test-data changes and should only be used when explicitly requested.

Application-specific database commands, local service scripts, and sandbox helpers are provided by the installed workload pack rather than built-in CLI subcommands.

## AWS sessions in guests

On the host, configure `aws.profile` with a local or SSH authentication source and its login command.
Run `somewhere aws login` on the host for interactive authentication, then `somewhere aws sync --all`
to merge that selected temporary profile into running guests at mode 0600, preserving
other profiles. Configured provisioning also syncs it. Stopped guests are skipped;
wake one and run `somewhere aws sync <machine>` before using it. Host `somewhere doctor` checks the source
and running guests. A network gateway does not itself supply AWS authentication.
Never print credentials, copy production profiles, or put AWS credentials in the base/seed.

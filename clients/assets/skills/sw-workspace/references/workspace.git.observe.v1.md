# workspace.git.observe.v1

Observe Git clones, worktrees, branches, dirty counts, and upstream state on running machines once and publish into the claims View.

- Effect: repeatable_read.
- Use when: Use to verify live Git cleanliness (dirty count, checked-out branch, ahead/behind) on a running machine before teardown or after edits without starting a background schedule.
- Prerequisite, running machine.
- Arguments:
  - `machine`: Optional machine name (`provider/name`) or resource ID; observes every running machine when omitted.
  - `roots`: Optional list of guest workspace root directories to scan (defaults to $HOME/workspace, $HOME/stack, and $HOME/projects).

```sh
sw mcp call workspace.git.observe.v1 '{}' --key <key>
```

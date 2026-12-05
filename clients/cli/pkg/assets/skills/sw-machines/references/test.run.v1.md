# test.run.v1

Run one package.json script in a machine's repository and bind the inputs it tested.

- Effect: idempotent_write; holds a resource Lease.
- Use when: A repository's tests or another script must run in a running machine.
- Avoid when: Editing files or installing dependencies, which is workspace.edit.v1.
- Prerequisite, the machine is running: A stopped machine is reported stopped and left stopped; start it first if the person allows.
- Arguments:
  - `machine` string, required
  - `repository` string, required: The repository's path under the guest's ~/stack, such as services/api or frontend.
  - `script` string, required: The package.json script to run through the package manager its lock file names.
  - `args` array: Arguments passed to the script, such as ["--run"].
  - `instance` string
  - `omit_stderr_on_success` boolean: True by default: drop the stderr of a run that exits 0, keeping its stdout, so warnings from a passing run do not crowd the answer.
  - `strip_ansi` boolean: True by default: strip ANSI escape codes and carriage-return progress redraws from stdout and stderr.

```sh
sw mcp call test.run.v1 '{"machine":"apple/int-9313","repository":"frontend","script":"test"}' --key <key>
```

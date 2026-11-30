# Somewhere package-script runner

Somewhere discovers scripts from a repository's `package.json` inside the selected guest and runs the selected script inside that machine.

## Command forms

Run a declared script inside a machine (or the active workspace machine):

```sh
sw run test
sw run demo-app frontend dev
```

Repository references may be a complete manifest path or a unique basename such as `trigger-service`. Somewhere rejects ambiguous basenames and asks for the complete path.

## Discovering scripts

Omit the script to open a fuzzy Bubble Tea picker:

```sh
sw run demo-app frontend
```

Use the line-oriented picker when required:

```sh
sw run demo-app frontend --plain
```

List scripts without executing anything:

```sh
sw run demo-app frontend --list --output json
```

The inventory includes the resolved machine and repository, package manager, dependency readiness, script name, and the package command.

## Script arguments

Place arguments after `--` so Somewhere flags and package-script arguments remain distinct:

```sh
sw run demo-app frontend dev -- --host 0.0.0.0
sw run demo-app frontend test -- --project chromium
```

Somewhere validates the script name against `package.json`. It passes arguments positionally through a fixed machine bootstrap and never interpolates them into shell program text. The package manager still executes the repository's declared script using its normal lifecycle semantics, including `pre<name>` and `post<name>` scripts.

## Dependencies

Somewhere detects pnpm, npm, yarn, and Bun using `packageManager` and lockfiles. It reports dependencies as:

- `ready`: `node_modules` is present and newer than the package manifest and lockfile;
- `missing`: `node_modules` is absent;
- `stale`: `package.json` or the selected lockfile is newer than `node_modules`.

Somewhere does not install dependencies implicitly. Opt in when running a script:

```sh
sw run demo-app frontend dev --install-if-needed
```

The install uses the detected manager's locked/frozen mode. A failed install prevents the requested script from starting.

## Output and cancellation

Script output is streamed normally. With JSON, YAML, or quiet output, script output is redirected to stderr so the result on stdout remains parseable. Ctrl-C is propagated through the selected provider and returns a failed/cancelled script result without leaving the picker or terminal in raw mode. Cancelling the picker (Escape with no filter, `q` or Ctrl-C) prints nothing and exits with status 130.

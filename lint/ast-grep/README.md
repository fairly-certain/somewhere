# Structural lint rules

Each `.yml` file here is one ast-grep rule. `make ast-grep` runs them all from the
repository root with `--error=unused-suppression`, so a suppression that no longer matches fails.

Each rule has planted cases in `../ast-grep-tests/<rule-id>-test.yml`: `valid` code it must
not report and `invalid` code it must. `make ast-grep` runs them with `ast-grep test`.

Suppress one site on the line above it, with a reason:

```text
// ast-grep-ignore: <rule-id> -- debt(<class>): <why>
```

A timeout rule's site takes `bound(timeout)` in place of `debt(timeout)` when the timeout is a
failure deadline on an event, not a wait the test expects to run out.

The [development loop plan](../../docs/contributing/gates.md) says which
classes exist and how the marks are counted.

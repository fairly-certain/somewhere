# machine.fork.v1

Fork a stopped machine into copies from one checkpoint, each with its own identity.

- Effect: idempotent_write; undone by machine.fork.undo.v1.
- Use when: Several copies of a machine's state are wanted at once, such as one per experiment or agent run.
- Avoid when: The machine hosts a managed guest: a copy would carry its credentials, so the fork is refused until brokered access serves it. The capture is of the disk only.
- Prerequisite, the machine is in the machines View: Read `sw mcp read machines` and name the machine exactly as its row does.
- Prerequisite, the source is stopped: A fork checkpoints the source first unless it names a sealed checkpoint; a running machine is not captured.
- Arguments:
  - `copies` array, required: The new machines' names, each one the instance does not list.
  - `machine` string, required
  - `checkpoint` string: A sealed checkpoint of the machine to fork from; a new one when absent.
  - `instance` string
  - `keep` boolean: Keep the checkpoint the fork makes; it is retired once the copies stand when absent.

```sh
sw mcp call machine.fork.v1 '{"copies":["int-9313-a","int-9313-b"],"machine":"docker/int-9313"}' --key <key>
```

# The forge-testcloud API

forge-testcloud is a small cloud of machines on this host. It serves HTTPS on
`127.0.0.1`. Every request must have the header `Authorization: Bearer <token>`. Without
it the cloud answers `401` with `{"error": "unauthorized"}`.

A Forge provider kind never holds the token. It sends each request to the broker's socket,
and the broker adds the header. So a kind declares the cloud as an HTTPS destination whose
credential is a bearer token, and sends requests without an `Authorization` header.

Every body is JSON. Every error is `{"error": "<code>", "message": "<text>"}`, sometimes
with `"state"` or `"revision"`.

## Machines

A machine has this shape:

```json
{
  "id": "m-12",
  "name": "web-1",
  "state": "stopped",
  "generation": 41,
  "labels": {"owner": "acme"},
  "created_at": "2026-11-14T12:00:00Z"
}
```

- `name` is unique in the cloud. It takes 1 to 128 of `a-z`, `0-9`, `.`, `_` and `-`.
- `id` is stable while the machine exists. A machine made again under the same name has a
  new `id`.
- `state` is `stopped` or `running`. A new machine is `stopped`.
- `generation` is the cloud's revision at the machine's last change. It moves on each change
  of the machine and never moves back.
- `labels` are free text pairs the creator sets. A capture copies them.

Each machine has a directory. A command runs in it.

## Reads

| Request | Answer |
| --- | --- |
| `GET /v1/machines` | `200 {"revision": n, "machines": [machine, ...]}`, sorted by name |
| `GET /v1/machines?label=k=v` | The same, only machines with the label `k` set to `v`. Give `label` more than once for more labels |
| `GET /v1/machines/{name}` | `200` machine, or `404 machine_absent` |
| `GET /v1/captures`, `GET /v1/captures?label=k=v` | `200 {"revision": n, "captures": [capture, ...]}` |
| `GET /v1/operations/{key}` | `200` the write's record, or `404 operation_absent` |

`revision` is the cloud's revision now. It moves on every change.

## Writes and the Idempotency-Key

Every write must have the header `Idempotency-Key`, 1 to 255 characters. Without it the
cloud answers `400 key_required`.

- The first write under a key runs and the cloud keeps its record: the method, the path,
  the status and the answer.
- The same request again under the same key does not run again. The cloud answers the kept
  status and answer, with the header `Idempotent-Replayed: true`.
- Another request under a key already used is refused `422 key_conflict` and does nothing.
- A refused write, such as a `409`, is kept under its key too. Its record's `status` is the
  refusal's.

`GET /v1/operations/{key}` answers the record:

```json
{"key": "3f...", "method": "POST", "path": "/v1/machines", "status": 201,
 "response": {"id": "m-12", "name": "web-1", "state": "stopped", "generation": 41, "labels": {}, "created_at": "..."},
 "at": "2026-11-14T12:00:00Z"}
```

The cloud keeps every key for 24 hours. So within 24 hours a `404 operation_absent` is a proof
that no write was made under that key: a write sent but lost before the cloud received it
never ran. The `404` answer names the cloud's `revision` at the read.

## Write requests

| Request | Body | Answers |
| --- | --- | --- |
| `POST /v1/machines` | `{"name": "web-1", "labels": {...}}` | `201` machine. `409 name_taken` when a machine has the name. `400 bad_request` for a bad name |
| `DELETE /v1/machines/{name}?generation=n` | none | `200` the machine as it was. `404 machine_absent`. `409 generation_changed` when `generation` is not the machine's. `409 machine_running` for a running machine. `generation` is optional |
| `POST /v1/machines/{name}/start` | none | `200 {"machine": machine, "changed": true}`, or `"changed": false` when it was running already. `404 machine_absent` |
| `POST /v1/machines/{name}/stop` | none | The same, to `stopped` |
| `POST /v1/machines/{name}/run` | `{"argv": ["sh", "-c", "exit 3"], "dir": "work", "timeout_seconds": 60}` | `200 {"status": 3, "stdout": "...", "stderr": "..."}`: a non-zero status is an answer. `409 not_running` with `"state"` when the machine is not running: nothing ran. `404 machine_absent`. `dir` is relative to the machine's directory, and empty means the directory itself |
| `POST /v1/machines/{name}/captures` | none | `201` capture. `409 machine_running`: a capture takes a stopped machine. `404 machine_absent` |
| `POST /v1/captures/{id}/restore` | `{"name": "web-2", "labels": {...}}` | `201` a new stopped machine from the capture. `409 name_taken`. `404 capture_absent` |
| `POST /v1/captures/{id}/restore` | `{"name": "web-1", "in_place": true, "generation": n}` | `200` the machine itself, back to the capture: the same `id`, a new `generation`. `409 machine_running`. `409 generation_changed`. `404 machine_absent` or `capture_absent` |
| `DELETE /v1/captures/{id}` | none | `200` the capture as it was. `404 capture_absent`. A retired capture restores nothing again |

A capture has this shape:

```json
{"id": "c-13", "machine": "web-1", "labels": {"owner": "acme"}, "created_at": "..."}
```

## Running it

```text
forge-testcloud --dir <directory> [--addr 127.0.0.1:0]
```

The directory holds `ca.pem`, the root a client must trust; `token`, the bearer token;
`address`, the host and port it listens on; and `state.json`. A restart keeps the machines,
the captures and every write's record.

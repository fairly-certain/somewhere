# Bundle Protocol 2 (BP2) Wire Specification

This document is the normative wire specification for the `contract/bp2/` data-only corpus.
External provider repositories (such as `somewhere-providers`) pin this directory verbatim by
the canonical SHA-256 digest published in `index.json`.

## 1. Corpus Digest Formula

`index.json.digest` pins the exact bytes of `frames.json`, `manifest.json`, `metadata.json`,
`reasons.json`, and `wire.md`:

1. For each filename in sorted order, compute `sha256:<lower-hex>` of the file's raw bytes.
2. Encode the map `{filename: "sha256:<lower-hex>"}` as canonical JSON (sorted keys, no extra
   whitespace).
3. Compute `sha256:<lower-hex>` of that UTF-8 JSON string.

`sw-contract-guard` rule `P2` recomputes this digest on every run and fails on any mismatch.

## 2. NDJSON Framing

Every message between `swd` (host) and a supervised bundle subprocess travels over stdio as
one JSON-RPC 2.0 object terminated by a single LF (`\n`):

- Canonical serialization MUST contain no raw `\n` or `\r`.
- Total frame length including the trailing LF MUST be `<= 4 MiB` (`4194304` bytes).
- `jsonrpc` MUST equal `"2.0"`.
- **Request:** has `id` (integer) and `method` (string), and neither `result` nor `error`.
- **Response:** has `id` (integer) and **exactly one** of `result` or `error`, and no `method`.
- **Notification:** has `method` (string), and none of `id`, `result`, or `error`.

## 3. Version Negotiation

Hosts advertise `protocol: { "min": 1, "max": 2 }` in `hello`. Bundles reply with the selected
integer `protocol` (`1` for legacy capability bundles, `2` for provider and role bundles).
Manifests declare `host_protocol: { "min": 1, "max": 2 }` (or `{ "min": 2, "max": 2 }` for
BP2-only bundles).

## 4. Method Breakdown (`Method::ALL`, 50 variants)

- **14 mandatory compute methods:** `hello`, `probe`, `instance.configure`,
  `inventory.observe`, `allocator.apply`, `lifecycle.transition`, `lifecycle.adopt`,
  `executor.run`, `lookup`, `ready.check`, `economics.observe`, `cancel`, `ask`, `deps.http`.
- **1 stream primitive:** `stream.chunk` (carries `executor.run` stdout/stderr, stdin, and
  `deps.http` response bodies; `eof: true` marks termination).
- **3 optional compute families (9 methods):** `captures.{apply,export,import}`,
  `transfer.{stat,download_range,stage_write_range,commit_staged,abort_staged}`, and
  `preview.resolve`.
- **Legacy Protocol 1 (1 method):** `invoke` (capability bundles only).
- **Role methods (21 methods):** `ticket.*` (5), `code.*` (6), `registry.*` (5 including
  `registry.publish.part`), `ingress.*` (5).
- **Host callbacks (4 methods):** `host.view`, `host.invoke`, `host.cursor.read`,
  `host.cursor.ack`.

## 5. Error `Detail` Shape (Aligned with `ErrorDetail`)

Typed failures return JSON-RPC error code `-32000` with `error.data` matching
`contract/openapi.yaml`'s `ErrorDetail`:

- Required: `code` (a value from `contract/openapi.yaml`'s `ErrorCode` enum, such as
  `"outcome-unknown"` or `"failed"`, or the documented BP2 extension code `"refused"`),
  `reason` (closed set in `reasons.json`), and `message`.
- Documented BP2 `ErrorDetail.code` extensions: `"refused"`.
- Optional: `hint`, `retryable`, `next_action`, and nested
  `provider: { action?, resource?, constraint? }`.
- Flat top-level `action`, `resource`, and `constraint` fields are forbidden on `error.data`.

## 6. Uniform Fencing

Effect verbs (`allocator.apply`, `lifecycle.transition`, `captures.apply`, and `transfer.*`)
carry `op: WireOp` with uniform idempotent `key` (attempt key) and optional
`expected_generation` fence. Providers MUST verify `op.expected_generation` matches the target
resource generation when both are present, and MUST derive and compare `op.key` from
`op.attempt`.

## 7. `IngressActuator` Separation

Compute provider bundles (those declaring a `provider` manifest member) MUST NOT declare the
`ingress_actuator` capability in `caps`. Actuating public or tailnet ingress listeners belongs
exclusively to dedicated `ingress_role` bundles carrying `caps: ["stdio", "ingress_actuator"]`.

## 8. Metadata Keys

Resource metadata uses the closed `sw.*` set in `metadata.json`. Bare `sw.ttl` is forbidden;
use `sw.ttl_seconds`. Legacy `forge.owner`, `forge.ttl`, and `forge.ttl_seconds` are
provider-written compatibility keys never read as authority by the daemon.

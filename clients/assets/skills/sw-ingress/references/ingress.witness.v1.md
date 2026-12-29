# ingress.witness.v1

Probe a bound or addressed service with a fresh nonce and produce an epistemic witness distinguishing Declared, Observed, IndependentlyConfirmed, and Unknown.

- Effect: repeatable_read.
- Use when: Verify which backend incarnation and revision actually answered a request, including shared fan-in and recent redacted tap summaries.
- Prerequisite, active binding or running target service: Check `sw mcp read bindings` or `sw mcp read endpoints` for the target.
- Arguments:
  - `binding_id`: Active binding ID to witness (or supply both machine and service).
  - `expected_revision`: Optional revision identifier to compare against the responding service.
  - `fixture_ref`: Optional fixture reference identifier to verify against the response.
  - `machine`: Target machine name (managed or observed) when binding_id is omitted.
  - `probe`: Whether to send a live nonce probe request (default true).
  - `probe_path`: Optional HTTP path to probe on the target (default "/").
  - `service`: Target service label when binding_id is omitted.
  - `wiretap_session_id`: Optional external wiretap session identifier.

```sh
sw mcp call ingress.witness.v1 '{"binding_id":"bnd_1","expected_revision":"rev-abc","probe_path":"/healthz"}' --key <key>
```

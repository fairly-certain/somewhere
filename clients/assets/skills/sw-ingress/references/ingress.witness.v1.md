# ingress.witness.v1

Probe a bound or addressed service with a fresh nonce and produce an epistemic witness distinguishing Declared, Observed, IndependentlyConfirmed, and Unknown.

- Effect: repeatable_read.
- Use when: Verify which backend incarnation and revision actually answered a request, including shared fan-in and recent redacted tap summaries.
- Arguments:
  - `binding_id`
  - `expected_revision`
  - `fixture_ref`
  - `machine`
  - `probe`
  - `probe_path`
  - `service`
  - `wiretap_session_id`

```sh
sw mcp call ingress.witness.v1 '{"binding_id":"bnd_1","expected_revision":"rev-abc","probe_path":"/healthz"}' --key <key>
```

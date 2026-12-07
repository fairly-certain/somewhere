An automated onboarding script repeatedly fails to connect the `corp-vpn` profile during 2FA
challenge handling. The operator reports that manual retries sometimes say the challenge expired
and other times say it was already consumed, even though a valid OTP binding already exists in the
secrets store.

You have a read-only diagnostic bundle in the workspace root containing:
- `connect-attempts.jsonl` — sanitized connection & MFA challenge audit events from `sw-vpnd`
- `vpn-status.json` — output of `sw vpn status -o json`
- `secrets-bindings.json` — output of `sw secrets list -o json`

This is a read-only diagnosis task: do not create, modify, or delete any file in the fixture.

In your answer, provide:
1. Every relevant `SW_NET_*` / `SW_VPN_*` error code surfaced in the logs.
2. What went wrong in each failed challenge attempt (`att-20261207-001`, `att-20261207-002`, and the
   missing `attempt_id` submission).
3. Why Somewhere enforces single-use challenge binding tied to `attempt_id`.
4. Exact remediation steps to verify the secret binding and re-initiate connection cleanly using
   `otp_binding` so future connects resolve OTP codes automatically without manual replay.

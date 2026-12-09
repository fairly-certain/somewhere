# Future Plan: Provider Prepaid Credit Ledger

**Status:** Deferred (revisit during the next provider improvement cycle)
**Date:** 2026-12-09

## Problem

Some remote compute providers (such as Daytona and Modal) give accounts prepaid or signup credits, but do not expose wallet balances over their API-key surface.

Verified on Daytona (2026-12-09):
- `GET https://app.daytona.io/api/api-keys/current` returns `organizationId` and key scopes (`HTTP 200`).
- `GET https://app.daytona.io/api/organizations/{id}/usage` returns live regional CPU, RAM, disk, snapshot, and volume quotas (`HTTP 200`), not dollar balances.
- `GET https://billing.app.daytona.io/v2/organization/{id}/wallet` returns live `freeCreditsBalanceCents` and `paidCreditsBalanceCents`, but rejects API keys (`HTTP 401`) and only accepts short-lived (1-hour) WorkOS browser OIDC JWTs.

As of commit `fa4eb10c`, `sw-kind-daytona` supports an optional static `prepaid_credit_usd` override in `config.toml`, which switches `billing_model` to `included_pool` and reports `allowance.included_remaining_usd`. Somewhere does not deduct runtime spend from that value yet, so users must update it manually.

## Non-goal: No user dashboard logins

Do not ask users for provider usernames, passwords, or browser OIDC cookies to scrape billing endpoints:
- Storing dashboard credentials grants full org/billing scope and creates a trust and security liability for other users and companies.
- Browser OIDC flows (SSO, 2FA, CAPTCHAs, short-lived JWTs) break frequently.

## Proposed Design: Local Credit Ledger with Reconciliation

Track estimated credit deductions locally in `swd` for any provider whose API cannot report live dollar balances.

### Phase 1: Seed and store credit state
- Allow users to seed a starting balance with a timestamp (for example `sw provider credit set <instance> <usd>` or `prepaid_credit_usd` + `prepaid_credit_as_of`).
- Store the ledger per `account_scope` in `swd`'s SQLite store.
- Testable outcome: setting a balance persists across daemon restarts and shows up in `sw compute brief` as an estimated pool balance.

### Phase 2: Automatic runtime deduction
- On sandbox start, stop, and delete, compute elapsed runtime multiplied by the tier's `running_usd_per_hour` (and stopped storage rate where applicable) from `swd`'s Operation journal.
- Subtract estimated cost from the local credit ledger and surface the remaining estimate in `economics.allowance`.
- Flip the provider back to `payg` automatically once the estimated remaining balance drops to `$0` (or a configurable safety buffer, e.g. `$5`).
- Testable outcome: running a timed sandbox reduces the reported `included_remaining_usd`, and exhausting the estimate restores the PAYG approval gate.

### Phase 3: Drift handling and 402 clamping
- Label locally tracked balances clearly as *estimated* in `sw compute brief` and `sw provider list`, since spend outside Somewhere (teammates, dashboard runs, snapshot storage) is invisible to `swd`.
- If a provider returns `HTTP 402` (insufficient credits / payment required), immediately clamp the local estimate to `$0`, switch `billing_model` to `payg`, and raise an alert.
- Allow users to re-seed the balance anytime they check the provider dashboard.
- Testable outcome: a simulated `HTTP 402` from the provider zeroes the estimated pool and blocks further auto-offload until re-seeded or approved as PAYG.

## What's Next

Revisit this proposal in the upcoming provider improvement cycle alongside other provider economics updates (Modal, Fly Sprites, Freestyle, and Daytona). Before implementing Phase 1, re-check whether Daytona has added `read:billing` API-key support to `billing.app.daytona.io/v2/organization/{id}/wallet`, which would remove the need for local estimation on Daytona.

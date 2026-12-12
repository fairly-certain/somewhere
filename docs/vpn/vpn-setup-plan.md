# Guided VPN setup and recovery

## Phase 1. Cancellation
Interrupt a pending connect, including a code prompt. Stop only that attempt's pending tunnel. A retry or an already connected profile must survive late cleanup.

## Phase 2. Stale routes
Reproduce the macOS UDP source-address failure with a fake network probe. Recover using a validated local address for the affected OpenVPN connection. Leave the host route table alone.

## Phase 3. CLI setup
Guide a user through profile import, manual codes, 1Password desktop approval or a service account, verification and an optional first connection. Keep secrets out of arguments and logs.

## Phase 4. Desktop setup
Offer the same choices in the VPN editor. Let users link and verify a vault item without leaving the profile. Preserve existing profiles and manual entry.

## What's Next
Run focused regression tests and repository gates. Verify a new connection and cancellation on a test Mac before rolling out the updated helper, daemon and clients.

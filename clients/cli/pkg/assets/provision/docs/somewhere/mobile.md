# Mobile devices and forwarding

Read this guide for this task. Read `~/stack/AGENTS.md` for shared rules.

There are no emulators in this machine (no KVM). Devices run on the Mac: ask the user to start an
emulator and `adb -a nodaemon server` there. `ANDROID_ADB_SERVER_ADDRESS=host.orb.internal` is
preset, so `adb devices` and `maestro test flow.yaml` here talk to the Mac's devices. Metro for the
Expo app runs in this machine (`cd ~/stack/frontends/mobile && pnpm start`) and is reachable from the
Mac and from phones on the LAN at the guest's configured host address on port 8081.

For mobile clients that expect Mac-local service URLs, use the host repository's
`docs/development/mobile-vm-forwarding.md` runbook.
The opt-in Mac tmux session `mobile-vm-forward` uses SSH to forward loopback ports 8080 and 30000 to
one explicitly selected `<machine>.forge-apple`; its window name records the target. Check port ownership
before starting, stop that session before switching VMs, and reload/authenticate the mobile app after
switching. Keep Metro separate unless its forwarding is explicitly needed. Never infer the target
from a working localhost URL, hard-code a VM IP, or kill unrelated mobile processes to free the ports.
Android clients expecting device localhost need explicit `adb -s <serial> reverse` mappings on the Mac.

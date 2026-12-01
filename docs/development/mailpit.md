# Mailpit in Somewhere VMs

The canonical, provisioned runbook is
[Local email capture with Mailpit](../../clients/cli/pkg/assets/provision/docs/mailpit.md).
Somewhere installs it as `~/stack/docs/MAILPIT.md` and links agents to it from the machine brief.

Inbox: `http://<machine>.sw.localhost:8025/` once the machine's routes file declares `mailpit 8025`, or `http://<VM-address>:8025`. SMTP: `127.0.0.1:1025` inside the VM.
Mailpit starts at boot; application email routing remains explicitly opt-in.

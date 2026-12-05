# Local email capture with Mailpit

Somewhere provisions Mailpit in every new VM and enables `forge-mailpit.service` at
boot. It is a local SMTP sink with a browser inbox, not an email delivery service.
No relay/forwarding provider or real credentials are configured. Existing VMs need
the updated provisioning bundle; updating host Somewhere alone does not install it.

## Open the inbox

- From the host: add `mailpit 8025` to the machine's `~/.config/somewhere/routes` and open
  `http://<machine>.sw.localhost:8025/`. On Firecracker, `http://<machine>.forge.test:8025` also works.
- From inside the VM: `http://127.0.0.1:8025`.
- SMTP: **127.0.0.1:1025 inside the VM**, without authentication, SSL or STARTTLS.
  SMTP is deliberately not exposed on the VM's external interface.

The inbox/API listen on all VM interfaces without authentication. Use only on a
trusted development network; never expose port 8025 publicly or through a public
tunnel. People able to reach it can read/delete captured messages. Use fabricated
addresses and content; avoid real personal data, password resets or login tokens.
External images/links in messages can still contact remote sites when opened.

## Wire up a local sender

Starting Mailpit does **not** reroute MIS or any service. Find the component that
actually sends the email: MIS may enqueue a message for a separate email or
communication service. Run that worker locally with local queues before testing;
never redirect a shared QA worker or publish the test to a QA email queue.

For a Spring Boot SMTP sender, put this in its private local configuration:

```yaml
spring:
  mail:
    host: 127.0.0.1
    port: 1025
    properties:
      mail.smtp.auth: false
      mail.smtp.starttls.enable: false
      mail.smtp.starttls.required: false
      mail.smtp.ssl.enable: false
```

Remove/override inherited SMTP credentials and custom SSL/socket-factory settings.
For JavaMail, the equivalent properties are `mail.smtp.host`, `mail.smtp.port`,
`mail.smtp.auth=false`, `mail.smtp.starttls.enable=false`, and `mail.smtp.ssl.enable=false`.
Check the application's actual configuration keys rather than assuming all MIS
services use `spring.mail`. Restart only the local sender after changing it, and
confirm a uniquely labelled fabricated message appears in this VM's inbox.

If the sender uses the **AWS SES HTTP API** or another provider's HTTP API, changing
SMTP settings will not intercept it. Use an explicitly supported local SMTP mode
or a separate provider emulator; Mailpit is not an SES API replacement. Containers
cannot reach the VM's loopback SMTP port through their own localhost: a containerized
sender needs a separately reviewed private networking arrangement. Do not casually
expose SMTP or substitute a real provider to bypass a failed local connection.

Keep overrides outside tracked production configuration. Record previous values
privately, restore them deliberately, and review the destination before restarting.
Never enable Mailpit SMTP relay/forwarding or supply production credentials.

## Check and manage it

Run inside the selected VM (from the host, prefix with `sw exec <machine> --`):

```sh
~/stack/mailpit.sh status
curl -fsS http://127.0.0.1:8025/readyz
curl -fsS http://127.0.0.1:8025/api/v1/messages
~/stack/mailpit.sh logs
~/stack/mailpit.sh stop
~/stack/mailpit.sh start
```

The API can expose message contents and tokens: do not dump real messages into
agent logs. Health proves Mailpit is running, not that the application uses it.
Verify the complete local sender/queue path separately. The UI provides HTML/text
previews, headers, recipients and attachments. Interactive API docs are at `/api/v1/`.

The pinned v1.31.1 container supports amd64 and arm64, with 256 MiB/1 CPU limits,
a 10 MB per-message limit and retention capped at 500 messages. The temporary
database is cleared when Mailpit exits/restarts; oldest messages are automatically
removed when the retention limit is exceeded. Export anything needed before stopping
it. Do not populate base with test messages or credentials before taking snapshots.

`~/stack/mailpit.sh install` is the idempotent provisioning entry point: it pulls the
pinned image, creates a missing managed container and enables the boot service.
It refuses unrelated containers or an unexpected existing image rather than deleting
them. It does not reset an already running inbox. Port conflicts fail setup instead
of stopping another service. `stop` lasts until a later start/VM boot; to keep it off
across boots use `sudo systemctl disable --now forge-mailpit.service` (re-provisioning
enables the default again).

Upstream documentation: https://mailpit.axllent.org/docs/.

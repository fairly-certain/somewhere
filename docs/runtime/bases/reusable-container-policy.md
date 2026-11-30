# Reusable base container policy

Source schema 65 adds `empty-container-stores-v2` to complete application preparations made with the new selected companion. It extends the system-only rule introduced in schema 60. It does not complete the content policy or enable application-base publication.

The selected application review names the policy and includes it in the recipe digest. The runtime copies the name into the guest preparation binding. The guest acknowledgement and immutable complete capture retain that binding. A passive candidate reader rejects a policy mismatch between the review, acknowledgement and capture. It also rejects replacing a captured version-2 policy with version 1. Earlier records keep their original bytes and policy, including an empty policy or `empty-system-container-stores-v1`. They do not gain a newer proof through an upgrade. Incomplete preparations keep their original pinned companion and recipe.

The fixed guest recipe checks `/var/lib/docker`, `/var/lib/containerd`, `/var/lib/containers` and `/var/lib/buildkit` after guest writers stop. Missing stores stay absent. Existing stores must contain only an empty `lost+found` and, for an attached builder container volume, its exact `.sw-builder-volume.json`. The marker must match the builder, layout digest and filesystem. Its bytes, type, owner, mode and link count must match. Directory symlinks, writable parents, retained metadata, images, layers, volumes, extra files and pending publication files refuse sealing. The existing complete mount contract checks mount ownership and excludes unexpected mounts separately.

Version 2 also checks both `/root` and `/home/<guest-user>`:

| Paths below each home | Requirement |
| --- | --- |
| `.docker` | Absent or empty |
| `.local/share/docker`, `.local/share/containers`, `.local/share/buildkit`, `.local/share/containerd`, `.local/share/nerdctl` | Absent or empty |
| `.config/docker`, `.config/containers`, `.config/buildkit`, `.config/containerd`, `.config/nerdctl` | Absent or empty |

The fixed paths include the default [Docker rootless data directory](https://docs.docker.com/engine/security/rootless/tips/) and [Podman rootless storage and configuration](https://docs.podman.io/en/stable/markdown/podman.1.html). Configuration can redirect storage, so version 2 refuses retained configuration as well as data. It walks every component without following symlinks. Existing home paths must belong to root or the expected login UID and must not allow group or other writes. User stores have no marker or `lost+found` exception. Missing paths remain absent.

The policy never prunes or removes container data. A refusal retains the sealing reservation, stopped database evidence and source files for inspection. Every preparation retry rechecks the stores before identity cleanup or returning a receipt. Builders must keep these container stores and user configurations pristine. Starting container services or building images can make a builder ineligible under this policy.

Schema 60 changes the meaning of JSON bindings without adding tables. It still creates a standalone schema-59 backup before upgrade. The version prevents an older writer from silently dropping the new policy fields. Historical root-only and complete preparation/capture records remain readable.

Schema 65 adds the version-2 policy without changing tables or rewriting historical records. It retains the normal standalone upgrade backup. Earlier writers refuse schema 65. Passive reads do not run the current recipe or relabel retained version-1 evidence.

The [complete campaign](complete-campaigns.md) certificate survives release of the verification plan, checked clone destruction and registry reopen. That retained certificate is still required for future publication. It grants no publication authority on its own.

## Verification and remaining work

Source tests run the shipped Python checks on actual private directories and files. They cover retained content in both homes, configuration, exact system markers, parent and leaf links, modes, FIFO files and refusal before a preparation acknowledgement or completed replay. Guest path/UID mapping, SQL and quiescence inputs are declared component inputs. Unix/SQLite tests check policy bindings through the retained candidate graph. These tests do not qualify actual guest container services, KVM/ZFS isolation or application/database independence.

Reusable publication still needs complete admission rules for homes, ignored files, private configuration and trusted image inputs. This path policy does not detect arbitrary container data stored through custom command flags or environment paths. Known credential locations remain checked by the existing preparation recipe. This rule does not establish exhaustive credential absence. Conversion must continue to preserve private ticket state, including container stores and configuration.

Expected-head publication, published-generation ticket cloning, native complete-layout qualification, normal Somewhere workflows and all conversion/retirement/Apple gates remain required. The installed schema-43 service and protected reboot fixtures remain pinned. No existing VM is converted by this source change.

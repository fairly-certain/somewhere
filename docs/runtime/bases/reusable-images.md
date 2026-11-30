# Reusable builder image admission

Source schema 66 adds `reusable-image-admission`. A new reusable builder must select an imported image with the canonical closed bootstrap recipe. The runtime checks this before creating its machine definition or allocating disks. Ordinary image imports and machines retain their existing integrity rules.

## Image trust and recipe checks

The operator must build the image through `sw-machined host runtime build-image` and approve the resulting manifest digest during [artifact import](../artifacts.md). That approved digest and the imported, frozen artifact bytes are the trust foundation. Recipe metadata alone does not prove that the producer ran or that arbitrary filesystem contents lack credentials.

The image producer and runtime share one closed file catalogue. The producer copies only its listed recipe files into the Docker context. The runtime compares their exact hashes, the rendered Containerfile, the canonical guest service unit and the selected Ubuntu and archive pins. Declared Somewhere, guest-agent and certificate hashes must agree with the manifest. Extra context files, omitted recipes, changed scripts, changed units and other pins refuse reusable admission.

The existing importer owns artifact hashing and executable checks. Launch and disk preparation still check the selected bytes independently. The new recipe review does not replace those checks, qualify a native boot or authorise base publication. The build command also checks recipe correspondence before reporting its output.

## Immutable creation and retries

The runtime retains the exact approved manifest bytes in the builder record. It selects `sw-bootstrap-recipe-v1` in the immutable creation request. The existing indexed request digest binds that selection before any allocation. A caller cannot supply an image approval or remove both the review and policy to reinterpret the builder as historical.

An omitted request policy selects the original operation's policy on retry. For a new reusable request, it selects the first image policy. An explicit policy must match. A lost acknowledgement therefore reuses the same builder and disks. Completed replay needs neither the original artifact file nor today's recipe assets.

New public-build reservations require this admitted image ancestry. The CLI checks the service capability before requesting new reusable creation or build work. A recipe refusal directs the operator to rebuild, check and import the image.

The upgrade does not add tables or rewrite historical records. It creates the normal standalone schema-65 backup, and older writers refuse schema 66. Historical builders retain their original empty image policy. Their existing requests and public work remain inspectable and replayable. They cannot acquire new image approval through an upgrade or request a new public build. Their original execution and credential restrictions remain in force.

## Evidence and remaining gates

The shipped Python producer runs its actual context selection in a temporary directory during tests. The Go admission check accepts the resulting recipe hashes. Synthetic private files beside the recipe stay outside the context. Docker, certificate downloads and filesystem packing are separate requirements.

Unix/SQLite tests reject noncanonical image metadata before definitions, disk operations or guest contact. They cover lost acknowledgements, immutable binding corruption, passive refusal and completed replay after manager restart and artifact removal. These tests use declared components for image imports, physical disks and guest formatting. They do not qualify native image builds, KVM/ZFS or application behaviour.

On 31 October 2026, a local amd64 run exercised checked source `255cd7c`. The actual Docker build produced two identical 8 GiB filesystem packs. Filesystem checks, embedded-binary comparisons and final artifact verification passed. Existing Docker containers, image tags and networks stayed unchanged. The image remained outside the runtime, and no guest boot or SQL/application qualification ran.

Schema 67 adds [atomic application-base publication](application-publication.md) in source. It composes the original admitted image, restricted input channels, actual public build and data work, version-2 sealing, complete capture and clone campaign. Approved source scripts and operator-selected image bytes remain trust inputs. Native complete-volume publication and real application qualification remain required.

The installed schema-43 service and protected reboot fixtures remain pinned. Existing machines are not converted by this change. Conversion must preserve private homes, ignored files, containers and configuration. It must never apply reusable-base cleanup to ticket machines.

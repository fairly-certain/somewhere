# Somewhere runtime firewall

The Linux runtime now has a journalled path for Somewhere NAT, source guards and
scoped IPv4 firewall hooks. This is source support awaiting native qualification.
Bootstrap canaries can explicitly attach a NIC after checking this policy.
Native guest networking qualification remains outstanding. This does not permit
source conversion or retirement. See the replacement plan.

## Review and prepare

The installed management service must advertise `network-firewall`.
Use a session with active `sw-admin` membership and prepare the
[owned bridge and leases](network.md) first.

```sh
sw-machined host runtime network firewall --output json
sw-machined host runtime network firewall --apply
sw-machined host runtime network status --output json
```

The default command derives a review from retained reservations without reading
or changing host firewall rules. It shows the exact desired nftables JSON,
IPv4 chain and scoped hooks. The API accepts no rules, executable, host path or
interface name from a client. The applying command checks host state and journals
its desired policy before effects.

The native driver requires `/usr/sbin/nft`, `/usr/sbin/iptables-nft-save`,
`/usr/sbin/iptables-nft-restore` and `/usr/sbin/sysctl`. Host IPv4 forwarding must
already be enabled. This driver leaves global forwarding settings unchanged.
Complete host setup must still own enabling forwarding alongside the host's
forwarding policy. Legacy iptables, additional nftables policies and VPN-specific
filtering still need qualification on the intended host.

## Owned policy

Each network has separate `bridge` and `ip` nftables tables. Their names derive
from its retained ID, and each table carries the full ownership ID in its comment.
The bridge prerouting hook selects only `swbr0`. Per-TAP guards check the
registered guest MAC and IPv4 source. They allow initial DHCP broadcasts from
`0.0.0.0`, plus ARP from the reserved address and address-probe requests.
ARP sender hardware addresses must also match the guest MAC. The guards drop
other sources, unknown bridge ports, IPv6 and other Ethernet protocols.
This implements the initial IPv4-only guest policy without changing host IPv6.

The IPv4 forwarding hook drops new outside connections into the Somewhere bridge.
It retains related and established return traffic. Host-originated connections
and traffic between Somewhere guests do not use that outside-forwarding rule.
The NAT hook masquerades only packets entering from the Somewhere bridge with its
reserved source prefix and leaving through another interface. It selects no
fixed uplink, allowing routing to choose the company VPN or another approved
route. There is no private-address destination block.

One immutable IPv4 chain permits Somewhere host, DHCP and forwarding traffic.
Bridge-scoped hooks precede existing IPv4 INPUT, OUTPUT and FORWARD rules.
This lets Somewhere traffic reach its checked policy before Docker's forwarding DROP
policy. It changes no built-in policy or Docker chain. Later nftables base chains
can still drop packets that an earlier chain accepted. See
[Docker's firewall documentation](https://docs.docker.com/engine/network/firewall-nftables/).
The native driver checks the selected nft backend only. It does not establish
that every other host firewall permits the complete application workload.

## Ownership and recovery

Registry schema 11 adds append-only desired policy generations and the active
network firewall record. Every generation derives from retained topology and
leases. The active record references its desired generation through a foreign
key. A setup failure preserves desired state and the last verified policy hash.
Upgrades create a private, standalone registry backup before changing schema.

The driver compares existing Somewhere nftables tables with retained generations.
An unexpected owner, rule, set or other object causes refusal. Matching old
generations can advance through one transaction that replaces only the two owned
tables. Kernel handles do not form part of the policy content check.
Unrelated tables remain outside the transaction.

The driver creates its IPv4 chain once. An existing chain must match its
immutable rules. It never flushes or deletes that chain. It moves only exact,
scoped hooks when another service inserts rules ahead of them.
Unexpected references to the reserved chain or ownership marker cause refusal.
Quoted comments remain values when the save-format parser checks ownership.
Normalised flag ordering does not trigger a rewrite. Extra matches still fail.

Both candidate batches pass native check mode before either applies.
Bridge guards and NAT apply before IPv4 ACCEPT hooks. The restore command uses
`--noflush`, with no declaration or policy change for unrelated chains.
After applying, the driver reads both layers again. It records `ready` only when
the expected policy matches readback. That stage proves configuration readback,
not packet traversal, application access or full host firewall compatibility.

Once explicitly enabled, the policy follows new address reservations before
DHCP/DNS refresh. A failed refresh retains the lease and policy history for retry.
Manager exit leaves kernel rules in place. Repeat the applying command after a
host reboot or a firewall reload. Automatic host boot restoration, continuous
firewall reconciliation and exact retirement cleanup remain outstanding.

## Verification status

Isolated tests use the actual SQLite journal and protected Unix API. They cover
failed journal writes, lost readback, service reopening, new lease refresh,
wrong policy acknowledgements and schema 10 recovery backups.
Native boundary tests use simulated kernel replies to check effect ordering,
foreign-rule refusal, handle normalisation and readback requirements.
The installed `iptables-restore-translate` tool accepts the generated IPv4 batch
without accessing or changing the host firewall.

Native nftables validation, packet injection for MAC/IP/ARP spoofing, DHCP traffic,
Docker restart, VPN reconnect, outbound services and reboot recovery remain
required before networked guest admission. No privileged firewall command ran
as part of the isolated checks. Full MIS/frontend parity also remains outstanding.

The first native lease update exposed nftables canonicalisation: readback omits
redundant EtherType matches and places the ARP operation before its address
matches. The renderer now emits that same representation. Exact ownership and
rule comparison remain unchanged. A fixture containing only the owned tables,
with synthetic identities, preserves the native readback contract.

The opt-in isolated kernel check now exercises the actual firewall driver through
empty policy, first lease, unchanged retry and read-only inspection. It then
checks DNS through the resolver and stub in the same isolated guest. Its minimal
environment includes the host protocol databases used by nftables for symbolic
output. These checks do not change shared-host firewall policy or qualify guest
packet traversal, spoof rejection, Docker/VPN coexistence or application access.

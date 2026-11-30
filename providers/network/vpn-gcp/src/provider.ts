/**
 * Forge `network_role` bundle for the GCP work VPN gateway (`kind: "vpn-gcp"`).
 *
 * Orchestrates the full GCP gateway stack over `gcp_bearer` broker auth and
 * `ForgeAlchemyStateStore`:
 *   - Dedicated custom-mode VPC (`forge-work-vpn`)
 *   - Regional subnet (`172.31.254.0/28`)
 *   - Strict ingress-deny firewall (`forge-work-vpn-deny-ingress`, priority 1000, 0.0.0.0/0)
 *   - Retained 10 GB `pd-standard` boot disk (`forge-work-vpn-boot`, autoDelete=false)
 *   - `e2-micro` VM (`canIpForward=true`, zero service accounts, Secure Boot)
 *
 * Enforces all five F2 network invariants:
 *   1. Valid offers with closed condition types.
 *   2. Refuses protocols outside `carries` before any GCP API call.
 *   3. Idempotent `establish` per `attempt_key` via GCE live labels + RFC 4122 `?requestId=`.
 *   4. `verify` always executes probes inside the guest via `GuestRunner`.
 *   5. `release` preserves the retained boot disk, VPC, subnet, firewall, and any VM
 *      owned by another attempt, touching ONLY resources owned by its own `attempt_key`.
 */
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  checkCarries,
  CONDITION_TYPES,
  DEFAULT_SCOPE,
  defineNetworkProvider,
  ForgeAlchemyStateStore,
  NetError,
  NETWORK_VERBS_ALL,
  reachClauses,
  Reason,
  Refusal,
  verifyFromGuest,
  type GuestRunner,
  type HttpResponse,
  type JsonValue,
  type Net,
  type NetworkDescribe,
  type NetworkEstablishRequest,
  type NetworkInstance,
  type NetworkLookupResult,
  type NetworkProviderApp,
  type NetworkReleaseRequest,
  type NetworkVerifyRequest,
  type OwnedResource,
  type VerifyRow,
} from "../../../../sdk/ts/provider-sdk/src/index.ts";

export const DEFAULT_GCP_BASE = "https://compute.googleapis.com";
const DESTINATION = "gcp-compute";

export const DEFAULT_NETWORK = "forge-work-vpn";
export const DEFAULT_SUBNET = "forge-work-vpn";
export const DEFAULT_SUBNET_CIDR = "172.31.254.0/28";
export const DEFAULT_FIREWALL = "forge-work-vpn-deny-ingress";
export const DEFAULT_INSTANCE = "forge-work-vpn";
export const DEFAULT_DISK = "forge-work-vpn-boot";
export const DEFAULT_MACHINE_TYPE = "e2-micro";
export const DEFAULT_DISK_TYPE = "pd-standard";
export const DEFAULT_DISK_SIZE_GB = 10;
export const DEFAULT_SOURCE_IMAGE =
  "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64";
export const OWNERSHIP_DESCRIPTION = "forge-work-vpn-v1";

const LABEL_MANAGED_BY = "managed-by";
const LABEL_COMPONENT = "forge-component";
const LABEL_ATTEMPT = "forge-attempt-key";
const META_OWNER_ATTEMPT = "forge-owner-attempt";

export interface VpnGcpConfig {
  project: string;
  zone: string;
  network?: string;
  subnet?: string;
  subnet_cidr?: string;
  firewall?: string;
  instance_name?: string;
  disk_name?: string;
  machine_type?: string;
  disk_type?: string;
  source_image?: string;
  state_dir?: string;
}

interface GceNetwork {
  id?: string;
  name: string;
  selfLink?: string;
  autoCreateSubnetworks?: boolean;
  description?: string;
}

interface GceSubnetwork {
  id?: string;
  name: string;
  selfLink?: string;
  ipCidrRange?: string;
  network?: string;
  description?: string;
}

interface GceFirewall {
  id?: string;
  name: string;
  selfLink?: string;
  direction?: string;
  priority?: number;
  denied?: Array<{ IPProtocol: string }>;
  sourceRanges?: string[];
  targetTags?: string[];
  description?: string;
}

interface GceDisk {
  id?: string;
  name: string;
  selfLink?: string;
  sizeGb?: string;
  status?: string;
  users?: string[];
  labels?: Record<string, string>;
}

interface GceInstanceDisk {
  source?: string;
  deviceName?: string;
  boot?: boolean;
  autoDelete?: boolean;
}

interface GceMetadataItem {
  key: string;
  value: string;
}

interface GceInstance {
  id?: string;
  name: string;
  selfLink?: string;
  status?: string;
  canIpForward?: boolean;
  disks?: GceInstanceDisk[];
  labels?: Record<string, string>;
  metadata?: {
    items?: GceMetadataItem[];
  };
  tags?: { items?: string[] };
  serviceAccounts?: unknown[];
}

interface GceOperation {
  name: string;
  status?: "PENDING" | "RUNNING" | "DONE";
  error?: { errors?: Array<{ code?: string; message?: string }> };
}

export function vpnGcpDescribe(instance = "vpn-gcp"): NetworkDescribe {
  const carries = {
    protocols: ["tcp", "https", "ssh"],
    dns: ["private"],
  };
  return {
    kind: "vpn-gcp",
    verbs: [...NETWORK_VERBS_ALL],
    class: "evidence_only",
    uses: ["gcp-compute", "work-vpn"],
    carries,
    owns: ["gcp-gateway-vm"],
    offers: [
      {
        offer: "vpn-gcp.work-access.v1",
        instance,
        scope: DEFAULT_SCOPE,
        uses: ["gcp-compute", "work-vpn"],
        inputs: {
          guest: "machine",
          services: "service[]",
        },
        requires: [
          {
            type: CONDITION_TYPES.EXEC_V1,
            arguments: { machine: "$guest" },
          },
          {
            type: CONDITION_TYPES.ACCESS_V1,
            arguments: {
              principal: "machine:$guest",
              destination: "gcp:work-vpn",
            },
          },
        ],
        establishes: reachClauses(carries.protocols, "private"),
        carries,
        owns: ["gcp-gateway-vm"],
        touches_unowned: [],
        effects: ["establish", "verify", "release"],
      },
    ],
  };
}

function zoneToRegion(zone: string): string {
  const idx = zone.lastIndexOf("-");
  return idx > 0 ? zone.slice(0, idx) : zone;
}

function sanitizeLabel(value: string): string {
  const clean = value.toLowerCase().replace(/[^a-z0-9_-]/g, "-");
  return clean.slice(0, 63).replace(/^-+|-+$/g, "") || "v";
}

function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 8);
}

/** Deterministic RFC 4122 UUIDv4 for GCE `?requestId=` idempotency. */
export function deterministicRequestId(seed: string): string {
  const hash = createHash("sha256").update(seed).digest();
  hash[6] = (hash[6]! & 0x0f) | 0x40;
  hash[8] = (hash[8]! & 0x3f) | 0x80;
  const hex = hash.subarray(0, 16).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function getMetadata(inst: GceInstance, key: string): string | undefined {
  return inst.metadata?.items?.find((i) => i.key === key)?.value;
}

function ownerAttemptOf(inst: GceInstance): string | undefined {
  return getMetadata(inst, META_OWNER_ATTEMPT) ?? inst.labels?.[LABEL_ATTEMPT];
}

function isManagedGatewayVm(inst: GceInstance): boolean {
  return (
    inst.labels?.[LABEL_MANAGED_BY] === "forge" &&
    inst.labels?.[LABEL_COMPONENT] === "work-vpn"
  );
}

function parseJson<T>(resp: HttpResponse): T {
  const text = Buffer.from(resp.body).toString("utf8");
  if (!text.trim()) return {} as T;
  return JSON.parse(text) as T;
}

function apiErrorMessage(resp: HttpResponse): string {
  try {
    const body = parseJson<{ error?: { message?: string } }>(resp);
    if (body.error?.message) return body.error.message;
  } catch {
    // fall through
  }
  return Buffer.from(resp.body).toString("utf8").trim() || `HTTP ${resp.status}`;
}

export class VpnGcpInstance implements NetworkInstance {
  private readonly cfg: Required<
    Pick<
      VpnGcpConfig,
      | "project"
      | "zone"
      | "network"
      | "subnet"
      | "subnet_cidr"
      | "firewall"
      | "instance_name"
      | "disk_name"
      | "machine_type"
      | "disk_type"
      | "source_image"
    >
  >;
  private readonly region: string;
  private readonly net: Net;
  private readonly store: ForgeAlchemyStateStore;
  private readonly desc: NetworkDescribe;

  constructor(instanceId: string, config: VpnGcpConfig, net: Net) {
    this.cfg = {
      project: config.project,
      zone: config.zone,
      network: config.network ?? DEFAULT_NETWORK,
      subnet: config.subnet ?? DEFAULT_SUBNET,
      subnet_cidr: config.subnet_cidr ?? DEFAULT_SUBNET_CIDR,
      firewall: config.firewall ?? DEFAULT_FIREWALL,
      instance_name: config.instance_name ?? DEFAULT_INSTANCE,
      disk_name: config.disk_name ?? DEFAULT_DISK,
      machine_type: config.machine_type ?? DEFAULT_MACHINE_TYPE,
      disk_type: config.disk_type ?? DEFAULT_DISK_TYPE,
      source_image: config.source_image ?? DEFAULT_SOURCE_IMAGE,
    };
    this.region = zoneToRegion(this.cfg.zone);
    this.net = net;
    this.desc = vpnGcpDescribe(instanceId);
    const rootDir = config.state_dir ?? join(tmpdir(), "forge-vpn-gcp-state");
    this.store = new ForgeAlchemyStateStore({
      rootDir,
      scope: `${this.cfg.project}/${this.cfg.zone}`,
    });
  }

  describe(): NetworkDescribe {
    return this.desc;
  }

  private async gceReq(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<HttpResponse> {
    try {
      return await this.net.http(DESTINATION, {
        method,
        path,
        headers: body !== undefined ? { "content-type": "application/json" } : {},
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch (err) {
      if (err instanceof NetError) {
        if (err.kind === "credential" || err.kind === "denied") {
          throw new Refusal(Reason.SW_PROVIDER_CONFIGURATION, err.message);
        }
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, err.message);
      }
      throw err;
    }
  }

  private async waitOperation(
    scope: "global" | "region" | "zone",
    op: GceOperation,
  ): Promise<void> {
    let cur = op;
    for (let i = 0; i < 300 && cur.status !== "DONE"; i++) {
      const path =
        scope === "global"
          ? `/compute/v1/projects/${this.cfg.project}/global/operations/${encodeURIComponent(cur.name)}`
          : scope === "region"
            ? `/compute/v1/projects/${this.cfg.project}/regions/${this.region}/operations/${encodeURIComponent(cur.name)}`
            : `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/operations/${encodeURIComponent(cur.name)}`;
      const resp = await this.gceReq("GET", path);
      if (resp.status >= 400) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(resp));
      }
      cur = parseJson<GceOperation>(resp);
      if (cur.status !== "DONE") {
        // Fast initial polling for local mocks, backing off to 1s for live GCE operations (up to ~2 min).
        await Bun.sleep(i < 4 ? 50 : 1000);
      }
    }
    if (cur.status !== "DONE") {
      throw new Refusal(
        Reason.SW_PROVIDER_UNAVAILABLE,
        `GCE operation ${cur.name} did not complete in time (status=${cur.status ?? "UNKNOWN"})`,
      );
    }
    if (cur.error?.errors && cur.error.errors.length > 0) {
      const msg = cur.error.errors.map((e) => e.message ?? e.code ?? "error").join("; ");
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, `GCE operation failed: ${msg}`);
    }
  }

  private async listManagedVms(): Promise<GceInstance[]> {
    const resp = await this.gceReq(
      "GET",
      `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances`,
    );
    if (resp.status === 404) return [];
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(resp));
    }
    const body = parseJson<{ items?: GceInstance[] }>(resp);
    return (body.items ?? []).filter(isManagedGatewayVm);
  }

  private async getInstance(name: string): Promise<GceInstance | undefined> {
    const resp = await this.gceReq(
      "GET",
      `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances/${encodeURIComponent(name)}`,
    );
    if (resp.status === 404) return undefined;
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(resp));
    }
    return parseJson<GceInstance>(resp);
  }

  private async getDisk(name: string): Promise<GceDisk | undefined> {
    const resp = await this.gceReq(
      "GET",
      `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/disks/${encodeURIComponent(name)}`,
    );
    if (resp.status === 404) return undefined;
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(resp));
    }
    return parseJson<GceDisk>(resp);
  }

  /**
   * Reconciles the dedicated custom-mode VPC, subnet (`172.31.254.0/28`), and strict
   * ingress-deny firewall (`forge-work-vpn-deny-ingress`). Idempotent across retries.
   */
  private async ensureNetworkTopology(): Promise<{
    networkSelfLink: string;
    subnetSelfLink: string;
    firewallSelfLink: string;
  }> {
    // 1. Custom-mode VPC network
    const netPath = `/compute/v1/projects/${this.cfg.project}/global/networks/${encodeURIComponent(this.cfg.network)}`;
    let netResp = await this.gceReq("GET", netPath);
    let network: GceNetwork;
    if (netResp.status === 404) {
      const reqId = deterministicRequestId(`vpn-gcp:network:${this.cfg.project}:${this.cfg.network}`);
      const createResp = await this.gceReq(
        "POST",
        `/compute/v1/projects/${this.cfg.project}/global/networks?requestId=${reqId}`,
        {
          name: this.cfg.network,
          autoCreateSubnetworks: false,
          description: OWNERSHIP_DESCRIPTION,
        },
      );
      if (createResp.status >= 400 && createResp.status !== 409) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(createResp));
      }
      if (createResp.status < 400) {
        await this.waitOperation("global", parseJson<GceOperation>(createResp));
      }
      netResp = await this.gceReq("GET", netPath);
    }
    if (netResp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(netResp));
    }
    network = parseJson<GceNetwork>(netResp);
    if (network.autoCreateSubnetworks) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `VPC ${this.cfg.network} must be custom-mode (autoCreateSubnetworks=false)`,
      );
    }
    const networkSelfLink =
      network.selfLink ?? `projects/${this.cfg.project}/global/networks/${this.cfg.network}`;

    // 2. Regional subnet
    const subPath = `/compute/v1/projects/${this.cfg.project}/regions/${this.region}/subnetworks/${encodeURIComponent(this.cfg.subnet)}`;
    let subResp = await this.gceReq("GET", subPath);
    if (subResp.status === 404) {
      const reqId = deterministicRequestId(
        `vpn-gcp:subnet:${this.cfg.project}:${this.region}:${this.cfg.subnet}`,
      );
      const createResp = await this.gceReq(
        "POST",
        `/compute/v1/projects/${this.cfg.project}/regions/${this.region}/subnetworks?requestId=${reqId}`,
        {
          name: this.cfg.subnet,
          network: networkSelfLink,
          ipCidrRange: this.cfg.subnet_cidr,
          description: OWNERSHIP_DESCRIPTION,
        },
      );
      if (createResp.status >= 400 && createResp.status !== 409) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(createResp));
      }
      if (createResp.status < 400) {
        await this.waitOperation("region", parseJson<GceOperation>(createResp));
      }
      subResp = await this.gceReq("GET", subPath);
    }
    if (subResp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(subResp));
    }
    const subnet = parseJson<GceSubnetwork>(subResp);
    const subnetSelfLink =
      subnet.selfLink ??
      `projects/${this.cfg.project}/regions/${this.region}/subnetworks/${this.cfg.subnet}`;

    // 3. Strict ingress-deny firewall (priority 1000, 0.0.0.0/0, target tag = instance_name)
    const fwPath = `/compute/v1/projects/${this.cfg.project}/global/firewalls/${encodeURIComponent(this.cfg.firewall)}`;
    let fwResp = await this.gceReq("GET", fwPath);
    if (fwResp.status === 404) {
      const reqId = deterministicRequestId(`vpn-gcp:firewall:${this.cfg.project}:${this.cfg.firewall}`);
      const createResp = await this.gceReq(
        "POST",
        `/compute/v1/projects/${this.cfg.project}/global/firewalls?requestId=${reqId}`,
        {
          name: this.cfg.firewall,
          network: networkSelfLink,
          direction: "INGRESS",
          priority: 1000,
          denied: [{ IPProtocol: "all" }],
          sourceRanges: ["0.0.0.0/0"],
          targetTags: [this.cfg.instance_name],
          description: OWNERSHIP_DESCRIPTION,
        },
      );
      if (createResp.status >= 400 && createResp.status !== 409) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(createResp));
      }
      if (createResp.status < 400) {
        await this.waitOperation("global", parseJson<GceOperation>(createResp));
      }
      fwResp = await this.gceReq("GET", fwPath);
    }
    if (fwResp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(fwResp));
    }
    const firewall = parseJson<GceFirewall>(fwResp);
    const firewallSelfLink =
      firewall.selfLink ?? `projects/${this.cfg.project}/global/firewalls/${this.cfg.firewall}`;

    await this.store.set("topology", {
      id: "topology",
      status: "created",
      output: {
        network: networkSelfLink,
        subnet: subnetSelfLink,
        firewall: firewallSelfLink,
      },
    });
    return { networkSelfLink, subnetSelfLink, firewallSelfLink };
  }

  private async ensureRetainedDisk(diskName: string, attemptKey: string): Promise<GceDisk> {
    let disk = await this.getDisk(diskName);
    if (!disk) {
      const reqId = deterministicRequestId(
        `vpn-gcp:disk:${this.cfg.project}:${this.cfg.zone}:${diskName}:${attemptKey}`,
      );
      const createResp = await this.gceReq(
        "POST",
        `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/disks?requestId=${reqId}`,
        {
          name: diskName,
          sizeGb: String(DEFAULT_DISK_SIZE_GB),
          type: `zones/${this.cfg.zone}/diskTypes/${this.cfg.disk_type}`,
          sourceImage: this.cfg.source_image,
          labels: {
            [LABEL_MANAGED_BY]: "forge",
            [LABEL_COMPONENT]: "work-vpn",
            "forge-retained": "true",
          },
        },
      );
      if (createResp.status >= 400 && createResp.status !== 409) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(createResp));
      }
      if (createResp.status < 400) {
        await this.waitOperation("zone", parseJson<GceOperation>(createResp));
      }
      disk = await this.getDisk(diskName);
    }
    if (!disk) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, `retained boot disk ${diskName} missing after create`);
    }
    return disk;
  }

  private async setBootAutoDeleteFalse(vmName: string, deviceName: string): Promise<void> {
    const resp = await this.gceReq(
      "POST",
      `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances/${encodeURIComponent(vmName)}/setDiskAutoDelete?autoDelete=false&deviceName=${encodeURIComponent(deviceName)}`,
    );
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(resp));
    }
    await this.waitOperation("zone", parseJson<GceOperation>(resp));
  }

  private toOwnedResource(inst: GceInstance): OwnedResource {
    const owner = ownerAttemptOf(inst) ?? "unknown";
    return {
      id: `gcp-vm:${this.cfg.project}/${this.cfg.zone}/${inst.name}`,
      kind: "gcp-gateway-vm",
      owner_attempt: owner,
      detail: `status=${inst.status ?? "UNKNOWN"} canIpForward=${String(inst.canIpForward ?? false)}`,
    };
  }

  async inspect(_guest: string): Promise<OwnedResource[]> {
    const vms = await this.listManagedVms();
    return vms
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((vm) => this.toOwnedResource(vm));
  }

  async establish(
    attemptKey: string,
    request: NetworkEstablishRequest,
    _guest: GuestRunner,
  ): Promise<OwnedResource[]> {
    // 1. Strict F2 check BEFORE any external API call.
    checkCarries(this.desc.carries, request.services);

    // 2. Check live GCE state first for idempotency.
    const existingAll = await this.listManagedVms();
    const alreadyOwned = existingAll.filter((vm) => ownerAttemptOf(vm) === attemptKey);
    if (alreadyOwned.length > 0) {
      const results: OwnedResource[] = [];
      for (const vm of alreadyOwned.sort((a, b) => a.name.localeCompare(b.name))) {
        const bootDisk = vm.disks?.[0];
        if (bootDisk?.autoDelete) {
          await this.setBootAutoDeleteFalse(vm.name, bootDisk.deviceName ?? this.cfg.disk_name);
        }
        if (vm.status === "TERMINATED") {
          const startResp = await this.gceReq(
            "POST",
            `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances/${encodeURIComponent(vm.name)}/start`,
          );
          if (startResp.status >= 400) {
            throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(startResp));
          }
          await this.waitOperation("zone", parseJson<GceOperation>(startResp));
        }
        const refreshed = (await this.getInstance(vm.name)) ?? vm;
        results.push(this.toOwnedResource(refreshed));
      }
      return results;
    }

    // 3. Reconcile VPC + subnet + ingress-deny firewall.
    const { networkSelfLink, subnetSelfLink } = await this.ensureNetworkTopology();

    // 4. Pick gateway VM + retained boot disk name without ever colliding with an unowned VM.
    const preferredVm = request.gateway?.trim() || this.cfg.instance_name;
    const collision = existingAll.find((vm) => vm.name === preferredVm);
    const vmName = collision ? `${preferredVm}-${shortHash(attemptKey)}` : preferredVm;
    const diskName = collision ? `${this.cfg.disk_name}-${shortHash(attemptKey)}` : this.cfg.disk_name;

    // 5. Ensure retained boot disk exists and is not attached to another VM.
    const disk = await this.ensureRetainedDisk(diskName, attemptKey);
    if (disk.users && disk.users.length > 0) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFLICT,
        `gateway disk ${diskName} is already attached to another instance`,
      );
    }

    // 6. Create hardened e2-micro gateway VM with autoDelete=false, canIpForward=true, zero service accounts.
    const reqId = deterministicRequestId(
      `vpn-gcp:vm:${this.cfg.project}:${this.cfg.zone}:${vmName}:${attemptKey}`,
    );
    const createResp = await this.gceReq(
      "POST",
      `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances?requestId=${reqId}`,
      {
        name: vmName,
        machineType: `zones/${this.cfg.zone}/machineTypes/${this.cfg.machine_type}`,
        canIpForward: true,
        serviceAccounts: [],
        shieldedInstanceConfig: {
          enableSecureBoot: true,
        },
        tags: {
          items: [this.cfg.instance_name],
        },
        labels: {
          [LABEL_MANAGED_BY]: "forge",
          [LABEL_COMPONENT]: "work-vpn",
          [LABEL_ATTEMPT]: sanitizeLabel(attemptKey),
        },
        metadata: {
          items: [
            { key: "block-project-ssh-keys", value: "TRUE" },
            { key: "enable-oslogin", value: "TRUE" },
            { key: "disable-legacy-endpoints", value: "TRUE" },
            { key: "serial-port-enable", value: "FALSE" },
            { key: META_OWNER_ATTEMPT, value: attemptKey },
          ],
        },
        disks: [
          {
            boot: true,
            autoDelete: false,
            mode: "READ_WRITE",
            deviceName: diskName,
            source:
              disk.selfLink ??
              `projects/${this.cfg.project}/zones/${this.cfg.zone}/disks/${diskName}`,
          },
        ],
        networkInterfaces: [
          {
            network: networkSelfLink,
            subnetwork: subnetSelfLink,
            stackType: "IPV4_ONLY",
            accessConfigs: [
              {
                name: "External NAT",
                type: "ONE_TO_ONE_NAT",
                networkTier: "STANDARD",
              },
            ],
          },
        ],
      },
    );
    if (createResp.status >= 400 && createResp.status !== 409) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(createResp));
    }
    if (createResp.status < 400) {
      await this.waitOperation("zone", parseJson<GceOperation>(createResp));
    }

    const created = await this.getInstance(vmName);
    if (!created) {
      throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, `gateway VM ${vmName} missing after create`);
    }
    if (created.disks?.[0]?.autoDelete) {
      await this.setBootAutoDeleteFalse(vmName, diskName);
    }

    await this.store.set(`attempt/${shortHash(attemptKey)}`, {
      id: `attempt/${shortHash(attemptKey)}`,
      status: "created",
      output: {
        attempt_key: attemptKey,
        vm_name: vmName,
        disk_name: diskName,
        guest: request.guest,
      },
    });

    return [this.toOwnedResource(created)];
  }

  async verify(request: NetworkVerifyRequest, guest: GuestRunner): Promise<VerifyRow[]> {
    checkCarries(this.desc.carries, request.services);
    // Always verify from inside the guest via GuestRunner (F2 invariant 4).
    return await verifyFromGuest(request.guest, request.services, guest);
  }

  async release(
    attemptKey: string,
    _request: NetworkReleaseRequest,
    _guest: GuestRunner,
  ): Promise<OwnedResource[]> {
    // Query live GCE instances and ONLY touch instances whose exact owner_attempt === attemptKey.
    // Retained boot disks, VPC, subnet, firewall, and unowned VMs remain untouched.
    const vms = await this.listManagedVms();
    const owned = vms
      .filter((vm) => ownerAttemptOf(vm) === attemptKey)
      .sort((a, b) => a.name.localeCompare(b.name));

    const released: OwnedResource[] = [];
    for (const vm of owned) {
      const bootDisk = vm.disks?.[0];
      const deviceName = bootDisk?.deviceName ?? this.cfg.disk_name;
      // Always confirm boot-disk autoDelete=false BEFORE stopping or deleting the VM!
      await this.setBootAutoDeleteFalse(vm.name, deviceName);
      const checked = await this.getInstance(vm.name);
      if (checked?.disks?.[0]?.autoDelete) {
        throw new Refusal(
          Reason.SW_PROVIDER_CONFLICT,
          `refusing to delete ${vm.name}: boot disk still has autoDelete=true`,
        );
      }

      if (checked?.status === "RUNNING") {
        const stopResp = await this.gceReq(
          "POST",
          `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances/${encodeURIComponent(vm.name)}/stop`,
        );
        if (stopResp.status >= 400 && stopResp.status !== 404) {
          throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(stopResp));
        }
        if (stopResp.status < 400) {
          await this.waitOperation("zone", parseJson<GceOperation>(stopResp));
        }
      }

      const delResp = await this.gceReq(
        "DELETE",
        `/compute/v1/projects/${this.cfg.project}/zones/${this.cfg.zone}/instances/${encodeURIComponent(vm.name)}`,
      );
      if (delResp.status >= 400 && delResp.status !== 404) {
        throw new Refusal(Reason.SW_PROVIDER_UNAVAILABLE, apiErrorMessage(delResp));
      }
      if (delResp.status < 400) {
        await this.waitOperation("zone", parseJson<GceOperation>(delResp));
      }

      released.push(this.toOwnedResource(vm));
    }

    await this.store.delete(`attempt/${shortHash(attemptKey)}`);
    return released;
  }

  async lookup(attemptKey: string, _guest: string): Promise<NetworkLookupResult> {
    const vms = await this.listManagedVms();
    const owned = vms
      .filter((vm) => ownerAttemptOf(vm) === attemptKey)
      .sort((a, b) => a.name.localeCompare(b.name))
      .map((vm) => this.toOwnedResource(vm));
    if (owned.length === 0) {
      return { state: "absent" };
    }
    return { state: "established", resources: owned };
  }
}

export function createVpnGcpProvider(opts?: {
  base?: string;
}): NetworkProviderApp<VpnGcpConfig, VpnGcpInstance> {
  const base = opts?.base ?? DEFAULT_GCP_BASE;
  const configSchema: Record<string, JsonValue> = {
    type: "object",
    additionalProperties: false,
    required: ["project", "zone"],
    properties: {
      project: { type: "string", minLength: 1 },
      zone: { type: "string", minLength: 1 },
      network: { type: "string", minLength: 1 },
      subnet: { type: "string", minLength: 1 },
      subnet_cidr: { type: "string", minLength: 1 },
      firewall: { type: "string", minLength: 1 },
      instance_name: { type: "string", minLength: 1 },
      disk_name: { type: "string", minLength: 1 },
      machine_type: { type: "string", minLength: 1 },
      disk_type: { type: "string", minLength: 1 },
      source_image: { type: "string", minLength: 1 },
      state_dir: { type: "string", minLength: 1 },
    },
  };

  return defineNetworkProvider<VpnGcpConfig, VpnGcpInstance>({
    kind: "vpn-gcp",
    package: {
      bundle: "sw-net-vpn-gcp",
      version: "0.1.0",
      publisher: "forge",
    },
    configSchema,
    describe: vpnGcpDescribe(),
    destinations: [
      {
        kind: "https",
        name: DESTINATION,
        base,
        account: "gcloud",
        credential: { kind: "gcp_bearer" },
      },
    ],
    configure(config, setup) {
      return new VpnGcpInstance(setup.instance, config, setup.net);
    },
  });
}

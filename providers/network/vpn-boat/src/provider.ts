/**
 * Forge `network_role` bundle for `boat.dev` sandbox tailnet enrolment (`kind: "vpn-boat"`).
 *
 * Implements the Boat guest VPN enrolment model (`cli/internal/workvpn/boat-guest.sh` and
 * `cli/internal/workvpn/tailscaleapi.go`) over brokered Tailscale v2 API auth + `GuestRunner`
 * + `ForgeAlchemyStateStore`:
 *   - Mints single-use, preauthorized `tag:forge-boat` auth keys (`expirySeconds: 600`).
 *   - Enrols guest sandboxes under `boat-<id>` with fork-safe `BOAT_ID` identity guard,
 *     `90-forge-guard` split-DNS dummy link (`192.0.2.53/32`), and Docker DNS guard.
 *   - Verifies service reachability strictly from inside the guest via `GuestRunner`.
 *   - Prunes/releases ONLY `tag:forge-boat` devices owned by its own `attempt_key`.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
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

export const DEFAULT_TAILSCALE_BASE = "https://api.tailscale.com";
const DESTINATION = "tailscale";
export const BOAT_TAG = "tag:forge-boat";
export const GUARD_DUMMY_IP = "192.0.2.53";

export interface VpnBoatConfig {
  tailnet?: string;
  private_dns_suffixes?: string[];
  state_dir?: string;
}

export interface TailnetDevice {
  nodeId: string;
  name: string;
  hostname?: string;
  tags?: string[];
  connectedToControl?: boolean;
  lastSeen?: string;
  expires?: string;
  addresses?: string[];
}

export function vpnBoatDescribe(instance = "vpn-boat"): NetworkDescribe {
  const carries = {
    protocols: ["ip", "tcp", "udp", "https", "ssh"],
    dns: ["private"],
  };
  return {
    kind: "vpn-boat",
    verbs: [...NETWORK_VERBS_ALL],
    class: "evidence_only",
    uses: ["tailscale", "boat"],
    carries,
    owns: ["boat-tailnet-node"],
    offers: [
      {
        offer: "vpn-boat.work-access.v1",
        instance,
        scope: DEFAULT_SCOPE,
        uses: ["tailscale", "boat"],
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
              destination: "tailnet:work",
            },
          },
        ],
        establishes: reachClauses(carries.protocols, "private"),
        carries,
        owns: ["boat-tailnet-node"],
        touches_unowned: [],
        effects: ["establish", "verify", "release"],
      },
    ],
  };
}

function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 8);
}

/** Extracts the DNS label (first segment) of a Tailscale device name. */
export function deviceLabel(device: TailnetDevice): string {
  const raw = device.hostname || device.name || "";
  const dot = raw.indexOf(".");
  return (dot === -1 ? raw : raw.slice(0, dot)).toLowerCase();
}

/**
 * Reports whether `device` is strictly a Forge Boat device:
 * tagged exclusively `["tag:forge-boat"]` with a `boat-*` label.
 */
export function isBoatDevice(device: TailnetDevice): boolean {
  const label = deviceLabel(device);
  const tags = device.tags ?? [];
  return (
    label.startsWith("boat-") &&
    label.length > "boat-".length &&
    tags.length === 1 &&
    tags[0] === BOAT_TAG
  );
}

/**
 * Selects stale Forge Boat devices for pruning (matching `cli/internal/workvpn/tailscaleapi.go`):
 * expired devices, or offline (> 15 min) devices whose sandbox is no longer in `activeSandboxes`.
 * Never selects an online, non-expired device or any non-Boat device.
 */
export function staleBoatDevices(
  devices: readonly TailnetDevice[],
  activeSandboxes: ReadonlySet<string>,
  now: Date = new Date(),
): TailnetDevice[] {
  const out: TailnetDevice[] = [];
  for (const d of devices) {
    if (!isBoatDevice(d)) continue;
    const label = deviceLabel(d);
    const sandboxId = label.slice("boat-".length).replace(/-\d+$/, "");
    const expired = d.expires ? new Date(d.expires).getTime() < now.getTime() : false;
    const lastSeenMs = d.lastSeen ? new Date(d.lastSeen).getTime() : 0;
    const offline =
      !d.connectedToControl && lastSeenMs > 0 && now.getTime() - lastSeenMs > 15 * 60 * 1000;
    if (expired || (offline && !activeSandboxes.has(sandboxId))) {
      out.push(d);
    }
  }
  return out;
}

export function boatHostnameFor(guest: string, suffix?: string): string {
  const unqualified = guest.includes("/") ? guest.slice(guest.indexOf("/") + 1) : guest;
  const stripped = unqualified
    .replace(/^bx_/, "")
    .replace(/^boat-/, "")
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-");
  const base = stripped.replace(/^-+|-+$/g, "") || "sandbox";
  const full = suffix ? `boat-${base}-${suffix}` : `boat-${base}`;
  return full.slice(0, 63).replace(/-+$/, "");
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/**
 * Builds the guest-side enrolment script matching `cli/internal/workvpn/boat-guest.sh`:
 * - Fork-safe `BOAT_ID` identity guard (wipes `/var/lib/tailscale/tailscaled.state` on fork)
 * - `90-forge-guard` systemd-networkd dummy link (`192.0.2.53/32`) with split-DNS `~suffix`
 * - Docker `/etc/docker/daemon.json` DNS guard
 * - `tailscale up --auth-key=file:...` via `0600` temp file shredded immediately after join
 */
export function buildBoatGuestEnrolScript(opts: {
  hostname: string;
  authKey: string;
  privateSuffixes: readonly string[];
}): string {
  const domains = opts.privateSuffixes
    .map((s) => s.replace(/^\.+/, "").trim())
    .filter(Boolean)
    .map((s) => `~${s}`)
    .join(" ");

  return [
    "set -eu",
    'SUDO=""',
    'if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then SUDO="sudo -n"; fi',
    // 1. Fork-safe BOAT_ID guard so cloned sandboxes never reuse parent tailnet state.
    'BOAT_CUR=""',
    'if [ -r /run/ascii-secrets/env.sh ]; then . /run/ascii-secrets/env.sh || true; BOAT_CUR="${BOAT_ID:-}"; fi',
    'if [ -n "$BOAT_CUR" ]; then',
    '  $SUDO mkdir -p /etc/forge',
    '  if [ -r /etc/forge/boat-id ] && [ "$(cat /etc/forge/boat-id)" != "$BOAT_CUR" ]; then',
    '    $SUDO rm -f /var/lib/tailscale/tailscaled.state',
    "  fi",
    '  printf "%s" "$BOAT_CUR" | $SUDO tee /etc/forge/boat-id >/dev/null',
    "fi",
    // 2. Configure 90-forge-guard dummy link for private split-DNS domains when requested.
    domains
      ? [
          "$SUDO mkdir -p /etc/systemd/network",
          "$SUDO tee /etc/systemd/network/90-forge-guard.netdev >/dev/null <<'EOF'",
          "[NetDev]",
          "Name=forge-guard",
          "Kind=dummy",
          "EOF",
          "$SUDO tee /etc/systemd/network/90-forge-guard.network >/dev/null <<'EOF'",
          "[Match]",
          "Name=forge-guard",
          "[Network]",
          `Address=${GUARD_DUMMY_IP}/32`,
          `DNS=${GUARD_DUMMY_IP}`,
          `Domains=${domains}`,
          "EOF",
        ].join("\n")
      : ":",
    // 2.5 Ensure tailscale CLI and tailscaled daemon are available in fresh sandboxes (static tarball: fast, no apt lock/mirror failures).
    'if ! command -v tailscale >/dev/null 2>&1 || ! command -v tailscaled >/dev/null 2>&1; then',
    '  ARCH="$(uname -m)"',
    '  case "$ARCH" in x86_64) TS_ARCH=amd64 ;; aarch64|arm64) TS_ARCH=arm64 ;; *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; esac',
    '  TB="$(curl -fsSL "https://pkgs.tailscale.com/stable/?mode=json" | sed -n "s/.*\\"$TS_ARCH\\" *: *\\"\\([^\\"]*\\)\\".*/\\1/p" | head -n 1)"',
    '  [ -n "$TB" ] || { echo "could not resolve Tailscale tarball for $TS_ARCH" >&2; exit 1; }',
    '  TS_TMP="$(mktemp -d /tmp/forge-ts-XXXXXX)"',
    '  curl -fsSL "https://pkgs.tailscale.com/stable/$TB" | tar -xz -C "$TS_TMP" --strip-components=1',
    '  $SUDO install -m 0755 "$TS_TMP/tailscale" /usr/local/bin/tailscale',
    '  $SUDO install -m 0755 "$TS_TMP/tailscaled" /usr/local/sbin/tailscaled',
    '  rm -rf "$TS_TMP"',
    'fi',
    'export PATH="/usr/local/sbin:/usr/local/bin:$PATH"',
    '$SUDO mkdir -p /var/lib/tailscale /run/tailscale',
    'if [ ! -S /run/tailscale/tailscaled.sock ]; then',
    '  if command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then',
    '    $SUDO systemctl start tailscaled >/dev/null 2>&1 || true',
    '  fi',
    'fi',
    'if [ ! -S /run/tailscale/tailscaled.sock ]; then',
    '  TUN_FLAG=""',
    '  [ -c /dev/net/tun ] || TUN_FLAG="--tun=userspace-networking"',
    '  $SUDO sh -c "PATH=/usr/local/sbin:/usr/local/bin:$PATH nohup tailscaled --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock $TUN_FLAG >/var/log/tailscaled.log 2>&1 &"',
    '  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do',
    '    [ -S /run/tailscale/tailscaled.sock ] && break',
    '    sleep 0.5',
    '  done',
    'fi',
    // 3. Join tailnet using a 0600 temp file (never passing auth key in argv) and shred after.
    'KEY_FILE="/tmp/forge-ts-authkey.$$"',
    "umask 077",
    `printf '%s' ${shellQuote(opts.authKey)} > "$KEY_FILE"`,
    'trap \'rm -f "$KEY_FILE"\' EXIT INT TERM',
    `$SUDO tailscale up --auth-key="file:$KEY_FILE" --hostname=${shellQuote(opts.hostname)} --accept-routes=true --accept-dns=true`,
    'rm -f "$KEY_FILE"',
  ].join("\n");
}

function parseJson<T>(resp: HttpResponse): T {
  const text = Buffer.from(resp.body).toString("utf8");
  if (!text.trim()) return {} as T;
  return JSON.parse(text) as T;
}

function apiErrorMessage(resp: HttpResponse): string {
  try {
    const body = parseJson<{ message?: string }>(resp);
    if (body.message) return body.message;
  } catch {
    // fall through
  }
  return Buffer.from(resp.body).toString("utf8").trim() || `HTTP ${resp.status}`;
}

interface StoredAttemptOwnership {
  attempt_key: string;
  guest: string;
  hostname: string;
  node_id: string;
}

export class VpnBoatInstance implements NetworkInstance {
  private readonly tailnet: string;
  private readonly privateSuffixes: string[];
  private readonly net: Net;
  private readonly store: ForgeAlchemyStateStore;
  private readonly desc: NetworkDescribe;

  constructor(instanceId: string, config: VpnBoatConfig, net: Net) {
    this.tailnet = config.tailnet?.trim() || "-";
    this.privateSuffixes = config.private_dns_suffixes ?? [];
    this.net = net;
    this.desc = vpnBoatDescribe(instanceId);
    const rootDir = config.state_dir ?? join(tmpdir(), "forge-vpn-boat-state");
    this.store = new ForgeAlchemyStateStore({
      rootDir,
      scope: `tailnet/${this.tailnet}`,
    });
  }

  describe(): NetworkDescribe {
    return this.desc;
  }

  private async tsReq(method: string, path: string, body?: unknown): Promise<HttpResponse> {
    try {
      return await this.net.http(DESTINATION, {
        method,
        path,
        headers: body !== undefined ? { "content-type": "application/json" } : {},
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
    } catch (err) {
      if (err instanceof NetError) {
        throw new Refusal(
          err.kind === "timeout" ? Reason.SW_PROVIDER_TIMEOUT : Reason.SW_PROVIDER_FAILED,
          err.message,
        );
      }
      throw err;
    }
  }

  private async listDevices(): Promise<TailnetDevice[]> {
    const resp = await this.tsReq(
      "GET",
      `/api/v2/tailnet/${encodeURIComponent(this.tailnet)}/devices?fields=all`,
    );
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, apiErrorMessage(resp));
    }
    const body = parseJson<{ devices?: TailnetDevice[] }>(resp);
    return body.devices ?? [];
  }

  private async mintBoatAuthKey(guest: string, attemptKey: string): Promise<string> {
    const resp = await this.tsReq(
      "POST",
      `/api/v2/tailnet/${encodeURIComponent(this.tailnet)}/keys`,
      {
        capabilities: {
          devices: {
            create: {
              reusable: false,
              ephemeral: false,
              preauthorized: true,
              tags: [BOAT_TAG],
            },
          },
        },
        expirySeconds: 600,
        description: `forge boat ${(guest.includes("/") ? guest.slice(guest.indexOf("/") + 1) : guest).replace(/^bx_/, "").replace(/[^a-zA-Z0-9-]/g, "-")} ${shortHash(attemptKey)}`.slice(0, 50),
      },
    );
    if (resp.status >= 400) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, apiErrorMessage(resp));
    }
    const body = parseJson<{ key?: string }>(resp);
    if (!body.key || !body.key.startsWith("tskey-auth-")) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        "Tailscale API returned an invalid auth key",
      );
    }
    return body.key;
  }

  private async deleteBoatDevice(device: TailnetDevice): Promise<void> {
    if (!isBoatDevice(device) || !device.nodeId) {
      throw new Refusal(
        Reason.SW_PROVIDER_KEY_CONFLICT,
        `refusing to delete ${device.name}: not a Forge Boat device (${BOAT_TAG})`,
      );
    }
    const resp = await this.tsReq("DELETE", `/api/v2/device/${encodeURIComponent(device.nodeId)}`);
    if (resp.status >= 400 && resp.status !== 404) {
      throw new Refusal(Reason.SW_PROVIDER_FAILED, apiErrorMessage(resp));
    }
  }

  private async loadOwnership(attemptKey: string): Promise<StoredAttemptOwnership | undefined> {
    const rec = await this.store.get(`attempt/${shortHash(attemptKey)}`);
    if (!rec?.output) return undefined;
    const out = rec.output as unknown as StoredAttemptOwnership;
    if (out.attempt_key !== attemptKey) return undefined;
    return out;
  }

  private async allOwnerships(): Promise<Map<string, StoredAttemptOwnership>> {
    const ids = await this.store.list();
    const map = new Map<string, StoredAttemptOwnership>();
    for (const id of ids) {
      if (!id.startsWith("attempt/")) continue;
      const rec = await this.store.get(id);
      const out = rec?.output as unknown as StoredAttemptOwnership | undefined;
      if (out?.node_id && out.attempt_key) {
        map.set(out.node_id, out);
      }
    }
    return map;
  }

  private toOwnedResource(device: TailnetDevice, ownerAttempt: string): OwnedResource {
    return {
      id: `ts-boat:${device.nodeId}`,
      kind: "boat-tailnet-node",
      owner_attempt: ownerAttempt,
      detail: `hostname=${deviceLabel(device)} tags=${(device.tags ?? []).join(",")}`,
    };
  }

  async inspect(_guest: string): Promise<OwnedResource[]> {
    const [devices, owners] = await Promise.all([this.listDevices(), this.allOwnerships()]);
    return devices
      .filter(isBoatDevice)
      .sort((a, b) => a.nodeId.localeCompare(b.nodeId))
      .map((d) => this.toOwnedResource(d, owners.get(d.nodeId)?.attempt_key ?? "unowned"));
  }

  async establish(
    attemptKey: string,
    request: NetworkEstablishRequest,
    guest: GuestRunner,
  ): Promise<OwnedResource[]> {
    // 1. Refuse unsupported protocols BEFORE any API or guest command!
    checkCarries(this.desc.carries, request.services);

    // 2. Check live Tailscale devices + stored attempt ownership for idempotency.
    const devices = await this.listDevices();
    const existingOwn = await this.loadOwnership(attemptKey);
    if (existingOwn) {
      const live = devices.find(
        (d) => d.nodeId === existingOwn.node_id && isBoatDevice(d),
      );
      if (live) {
        return [this.toOwnedResource(live, attemptKey)];
      }
    }

    // 3. Choose a deterministic `boat-*` hostname that never collides with an unowned device.
    const preferredHostname = boatHostnameFor(request.guest);
    const taken = devices.some((d) => deviceLabel(d) === preferredHostname);
    const hostname = taken
      ? boatHostnameFor(request.guest, shortHash(attemptKey))
      : preferredHostname;

    // 4. Mint a single-use, preauthorized `tag:forge-boat` auth key.
    const authKey = await this.mintBoatAuthKey(request.guest, attemptKey);

    // 5. Run the guest enrolment script inside `request.guest` via GuestRunner.
    const script = buildBoatGuestEnrolScript({
      hostname,
      authKey,
      privateSuffixes: this.privateSuffixes,
    });
    const enrolOut = await guest.runInGuest(request.guest, ["sh", "-c", script]);
    if (enrolOut.status !== 0) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `Boat guest tailnet enrolment failed (exit ${enrolOut.status}): ${enrolOut.stderr.trim() || enrolOut.stdout.trim()}`,
      );
    }

    // 6. Observe the enrolled `tag:forge-boat` device on Tailscale (retrying briefly for control-plane lag).
    let enrolled: TailnetDevice | undefined;
    for (let attempt = 0; attempt < 10; attempt++) {
      const updatedDevices = await this.listDevices();
      enrolled = updatedDevices.find(
        (d) => isBoatDevice(d) && deviceLabel(d) === hostname,
      );
      if (enrolled) break;
      if (attempt < 9) {
        await new Promise((r) => setTimeout(r, 1000));
      }
    }
    if (!enrolled) {
      throw new Refusal(
        Reason.SW_PROVIDER_FAILED,
        `tailnet device ${hostname} (${BOAT_TAG}) not observed after guest enrolment`,
      );
    }

    await this.store.set(`attempt/${shortHash(attemptKey)}`, {
      id: `attempt/${shortHash(attemptKey)}`,
      status: "created",
      output: {
        attempt_key: attemptKey,
        guest: request.guest,
        hostname,
        node_id: enrolled.nodeId,
      },
    });

    return [this.toOwnedResource(enrolled, attemptKey)];
  }

  async verify(request: NetworkVerifyRequest, guest: GuestRunner): Promise<VerifyRow[]> {
    checkCarries(this.desc.carries, request.services);

    // Check Tailscale status inside the guest first, then probe each requested service from inside the guest.
    const statusOut = await guest.runInGuest(request.guest, ["tailscale", "status", "--json"]);
    if (statusOut.status !== 0) {
      return request.services.map((svc) => ({
        service: svc.service,
        protocol: svc.protocol,
        dns: svc.dns,
        holds: false,
        evidence: `guest ${request.guest} tailscale status failed (exit ${statusOut.status}): ${statusOut.stderr.trim() || statusOut.stdout.trim()}`,
      }));
    }

    return await verifyFromGuest(request.guest, request.services, guest);
  }

  async release(
    attemptKey: string,
    request: NetworkReleaseRequest,
    guest: GuestRunner,
  ): Promise<OwnedResource[]> {
    const owned = await this.loadOwnership(attemptKey);
    if (!owned) {
      return [];
    }

    const devices = await this.listDevices();
    const live = devices.find((d) => d.nodeId === owned.node_id);
    const released: OwnedResource[] = [];

    if (live) {
      // Log out inside the guest before deleting the owned tailnet device.
      await guest.runInGuest(request.guest, [
        "sh",
        "-lc",
        "command -v tailscale >/dev/null 2>&1 && (sudo -n tailscale logout 2>/dev/null || tailscale logout) || true",
      ]);
      // Strict Boat-only guard: refuses any device not tagged exclusively `tag:forge-boat`.
      await this.deleteBoatDevice(live);
      released.push(this.toOwnedResource(live, attemptKey));
    }

    await this.store.delete(`attempt/${shortHash(attemptKey)}`);
    return released;
  }

  async lookup(attemptKey: string, _guest: string): Promise<NetworkLookupResult> {
    const owned = await this.loadOwnership(attemptKey);
    if (!owned) {
      return { state: "absent" };
    }
    const devices = await this.listDevices();
    const live = devices.find((d) => d.nodeId === owned.node_id && isBoatDevice(d));
    if (!live) {
      return { state: "absent" };
    }
    return {
      state: "established",
      resources: [this.toOwnedResource(live, attemptKey)],
    };
  }
}

export function createVpnBoatProvider(opts?: {
  base?: string;
}): NetworkProviderApp<VpnBoatConfig, VpnBoatInstance> {
  const base = opts?.base ?? DEFAULT_TAILSCALE_BASE;
  const configSchema: Record<string, JsonValue> = {
    type: "object",
    additionalProperties: false,
    properties: {
      tailnet: { type: "string", minLength: 1 },
      private_dns_suffixes: {
        type: "array",
        items: { type: "string", minLength: 1 },
      },
      state_dir: { type: "string", minLength: 1 },
    },
  };

  return defineNetworkProvider<VpnBoatConfig, VpnBoatInstance>({
    kind: "vpn-boat",
    package: {
      bundle: "sw-net-vpn-boat",
      version: "0.1.0",
      publisher: "forge",
    },
    configSchema,
    describe: vpnBoatDescribe(),
    destinations: [
      {
        kind: "https",
        name: DESTINATION,
        base,
        account: "TAILSCALE_API_TOKEN",
        credential: { kind: "bearer" },
      },
    ],
    configure(config, setup) {
      return new VpnBoatInstance(setup.instance, config, setup.net);
    },
  });
}

function readDotenvSecret(name: string, paths: string[]): string | undefined {
  for (const p of paths) {
    let text: string;
    try {
      text = readFileSync(p, "utf8");
    } catch {
      continue;
    }
    for (const rawLine of text.split(/\r?\n/)) {
      let line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("export ")) line = line.slice("export ".length).trim();
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      if (line.slice(0, eq).trim() !== name) continue;
      let val = line.slice(eq + 1).trim();
      if (
        (val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'"))
      ) {
        val = val.slice(1, -1);
      }
      if (val) return val;
    }
  }
  return undefined;
}

export interface TailscaleHostNetOptions {
  base?: string;
  apiToken?: string;
  oauthClientId?: string;
  oauthClientSecret?: string;
  secretsPaths?: string[];
  fetchImpl?: typeof fetch;
}

/**
 * Host-side Tailscale v2 API `Net` adapter supporting either a direct API token
 * (`TAILSCALE_API_TOKEN`) or OAuth client credentials (`TAILSCALE_OAUTH_CLIENT_ID`
 * + `TAILSCALE_OAUTH_CLIENT_SECRET`), read from options, process.env, or
 * `~/.config/somewhere/{secrets,daemon}.env`.
 */
export function createTailscaleHostNet(opts?: TailscaleHostNetOptions): Net {
  const base = (opts?.base ?? DEFAULT_TAILSCALE_BASE).replace(/\/+$/, "");
  const fetchFn = opts?.fetchImpl ?? fetch;
  const cfgDir = join(homedir(), ".config", "somewhere");
  const secretsPaths = opts?.secretsPaths ?? [
    join(cfgDir, "secrets.env"),
    join(cfgDir, "daemon.env"),
  ];
  const resolveSecret = (explicit: string | undefined, envName: string): string | undefined =>
    explicit?.trim() || process.env[envName]?.trim() || readDotenvSecret(envName, secretsPaths);

  let cachedToken: { token: string; expiresAtMs: number } | undefined;

  async function bearerToken(): Promise<string> {
    const direct = resolveSecret(opts?.apiToken, "TAILSCALE_API_TOKEN");
    if (direct) return direct;

    if (cachedToken && Date.now() < cachedToken.expiresAtMs) {
      return cachedToken.token;
    }
    const clientId = resolveSecret(opts?.oauthClientId, "TAILSCALE_OAUTH_CLIENT_ID");
    const clientSecret = resolveSecret(opts?.oauthClientSecret, "TAILSCALE_OAUTH_CLIENT_SECRET");
    if (!clientId || !clientSecret) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        "Tailscale credentials missing: set TAILSCALE_OAUTH_CLIENT_ID + TAILSCALE_OAUTH_CLIENT_SECRET (or TAILSCALE_API_TOKEN) in ~/.config/somewhere/secrets.env",
      );
    }
    const form = new URLSearchParams({
      grant_type: "client_credentials",
      client_id: clientId,
      client_secret: clientSecret,
    });
    const resp = await fetchFn(`${base}/api/v2/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString(),
    });
    if (!resp.ok) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        `Tailscale OAuth token exchange failed with HTTP ${resp.status}`,
      );
    }
    const body = (await resp.json()) as { access_token?: string; expires_in?: number };
    if (!body.access_token) {
      throw new Refusal(
        Reason.SW_PROVIDER_CONFIGURATION,
        "Tailscale OAuth token response omitted access_token",
      );
    }
    const ttlMs = Math.max(60_000, ((body.expires_in ?? 3600) - 60) * 1000);
    cachedToken = { token: body.access_token, expiresAtMs: Date.now() + ttlMs };
    return body.access_token;
  }

  return {
    async http(
      _dest: string,
      req: {
        method: string;
        path: string;
        headers?: Record<string, string>;
        body?: string;
        signal?: AbortSignal;
      },
    ) {
      const token = await bearerToken();
      const url = `${base}${req.path.startsWith("/") ? req.path : `/${req.path}`}`;
      const headers: Record<string, string> = {
        ...(req.headers ?? {}),
        authorization: `Bearer ${token}`,
      };
      const resp = await fetchFn(url, {
        method: req.method,
        headers,
        body: req.body !== undefined ? req.body : undefined,
        signal: req.signal,
      });
      const bytes = new Uint8Array(await resp.arrayBuffer());
      const outHeaders: Record<string, string> = {};
      resp.headers.forEach((v, k) => {
        outHeaders[k.toLowerCase()] = v;
      });
      return {
        status: resp.status,
        headers: outHeaders,
        body: bytes,
        text: () => new TextDecoder().decode(bytes),
        json: <T = unknown>() => JSON.parse(new TextDecoder().decode(bytes)) as T,
        header: (name: string) => outHeaders[name.toLowerCase()],
      };
    },
  } as unknown as Net;
}

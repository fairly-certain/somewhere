import { NetError, type HttpRequestOptions, type Net } from "../../src/index.ts";
import { lostReplyScenario, toHttpResponse } from "./lost-reply.ts";
import { createFlyMachinesProvider } from "../../../../../providers/compute/fly-machines/src/provider.ts";
import { APP, IDS, mockFly, TOKEN, VERSION } from "../../../../../providers/compute/fly-machines/test/mock-fly.ts";

export default lostReplyScenario("fly-machines-lost-start", async () => {
  const api = mockFly();
  const id = IDS[0]!;
  const clock = { now: () => new Date(), isManual: () => true };
  const signal = new AbortController().signal;
  const read = { instance: "fly-replay", clock, signal };
  const attempt = { key: "start-1", attempt: { operation: "start", restart: 0, fence: 1 }, signal };
  const context = { ...attempt, daemon: {}, capability: "machine.start.v1" };
  const machineUrl = `https://api.machines.dev/v1/apps/${APP}/machines/${id}?include_leases=true`;
  let stale: Awaited<ReturnType<typeof toHttpResponse>> | undefined;
  const net = {
    async http(_destination: string, request: HttpRequestOptions) {
      const url = `https://api.machines.dev${request.path}`;
      if (stale && request.method === "GET" && url === machineUrl) return stale;
      const headers = new Headers(request.headers);
      headers.set("authorization", `Bearer ${TOKEN}`);
      const isStart = request.method === "POST" && url.endsWith(`/${id}/start`);
      const before = isStart ? await toHttpResponse(await api.fetch(new Request(machineUrl, { headers }))) : undefined;
      const response = await api.fetch(new Request(url, { method: request.method, headers, body: JSON.stringify(request.json) }));
      if (before && response.ok) {
        stale = before;
        throw new NetError("timeout", "fixture", "lost start reply", 5000, true);
      }
      return toHttpResponse(response);
    },
  } as unknown as Net;
  const configure = () => createFlyMachinesProvider().spec.configure(
    { app: APP, machines: [{ id, version: VERSION }] },
    { ...read, net },
  );
  let provider = await configure();
  const inventory = async () => (await provider.list(read, { names: [id] })).resources[0]!;
  const target = { resource: id, generation: (await inventory()).generation };
  return {
    start: () => provider.start(context, target),
    async reopen() { provider = await configure(); },
    inventory,
    reveal() { stale = undefined; },
    lookup: () => provider.lookup(context, { verb: "start", request: target }),
    observation: () => ({
      state: api.machines.get(id)!.state,
      writes: api.requests.filter((request) => request.startsWith("POST ") && request.endsWith(`/${id}/start`)).length,
    }),
  };
}, "virtual");

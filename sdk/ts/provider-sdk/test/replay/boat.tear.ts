import { NetError, SW_META_INSTANCE, type HttpRequestOptions, type Net } from "../../src/index.ts";
import { lostReplyScenario, toHttpResponse } from "./lost-reply.ts";
import { createBoatProvider } from "../../../../../providers/compute/boat/src/provider.ts";
import { startMockBoat } from "../../../../../providers/compute/boat/test/mock-boat.ts";

export default lostReplyScenario("boat-lost-resume", async (directory) => {
  const api = await startMockBoat(directory, 0, { token: "boat-replay-fixture" });
  try {
    const id = "bx_replay";
    const name = "replay-sandbox";
    const clock = { now: () => new Date(), isManual: () => false };
    const signal = new AbortController().signal;
    const read = { instance: "boat-replay", clock, signal };
    const attempt = { key: "start-1", attempt: { operation: "start", restart: 0, fence: 1 }, signal };
    const context = { ...attempt, daemon: {}, capability: "machine.start.v1" };
    api.seedSandbox({ id, name, state: "stopped", labels: { [SW_META_INSTANCE]: read.instance } });
    const resumePath = `/sandboxes/${id}/resume`;
    const attemptPath = `/operations/${attempt.key}`;
    let hideWrite = false;
    let lastListing: Awaited<ReturnType<typeof toHttpResponse>> | undefined;
    const net = {
      async http(_destination: string, request: HttpRequestOptions) {
        const path = request.path.split("?")[0];
        const listing = request.method === "GET" && path === "/sandboxes";
        if (hideWrite && listing && lastListing) return lastListing;
        if (hideWrite && request.method === "GET" && path === attemptPath) {
          return toHttpResponse(Response.json({ error: "ledger unavailable" }, { status: 503 }));
        }
        const headers = new Headers(request.headers);
        headers.set("authorization", `Bearer ${api.token}`);
        if (request.json !== undefined) headers.set("content-type", "application/json");
        const response = await fetch(`${api.baseUrl}${request.path}`, {
          method: request.method, headers, body: JSON.stringify(request.json),
          tls: { rejectUnauthorized: false },
        });
        const result = await toHttpResponse(response);
        if (listing) lastListing = result;
        if (request.method === "POST" && path === resumePath && response.ok) {
          hideWrite = true;
          throw new NetError("timeout", "fixture", "lost resume reply", 5000, true);
        }
        return result;
      },
    } as unknown as Net;
    const configure = () => createBoatProvider({ base: api.baseUrl }).spec.configure({}, { ...read, net });
    let provider = await configure();
    const inventory = async () => (await provider.list(read, { names: [name] })).resources[0]!;
    const target = { resource: name, generation: (await inventory()).generation };
    return {
      start: () => provider.start(context, target),
      async reopen() { provider = await configure(); },
      inventory,
      reveal() { hideWrite = false; },
      lookup: () => provider.lookup(context, { verb: "start", request: target }),
      observation: () => ({
        state: api.getSandbox(id)!.state,
        writes: api.requests().filter(({ method, path }) => method === "POST" && path.endsWith(resumePath)).length,
      }),
      close: () => api.close(),
    };
  } catch (error) {
    await api.close();
    throw error;
  }
});

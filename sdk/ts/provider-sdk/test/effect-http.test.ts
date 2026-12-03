import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as BoatCredentials from "@distilled.cloud/boat-dev/Credentials";
import * as BoatRetry from "@distilled.cloud/boat-dev/Retry";
import { createSandbox, listSandboxes } from "@distilled.cloud/boat-dev/boat";
import * as GcpCredentials from "@distilled.cloud/gcp/Credentials";
import * as GcpRetry from "@distilled.cloud/gcp/Retry";
import { insertInstances, listInstances } from "@distilled.cloud/gcp/compute_v1";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as HttpBody from "effect/http/HttpBody";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";
import {
  BrokerHttpClientLayer,
  CREDENTIAL_HEADERS,
  createBoatBrokerCredentials,
  createBrokerHttpClient,
  createStaticGcpAuthStub,
  deterministicRequestId,
  disableDistilledRetries,
  extractOutcomeUnknown,
  invalidUpstreamEnvelope,
  mapUpstreamHttpError,
  Net,
  OutcomeUnknown,
  parseCloudError,
  parseUpstreamJson,
  pollOperation,
  ProviderFailure,
  Reason,
  Refusal,
  stripCredentialHeaders,
  withAttemptKey,
  type Destination,
} from "../src/index.ts";

interface RecordedBrokerRequest {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}

function startStandInBroker(
  dir: string,
  handler: (
    req: http.IncomingMessage,
    res: http.ServerResponse,
    recorded: RecordedBrokerRequest,
  ) => void,
): Promise<{
  socketPath: string;
  requests: RecordedBrokerRequest[];
  close: () => Promise<void>;
}> {
  const socketPath = join(dir, "broker.sock");
  const requests: RecordedBrokerRequest[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const rec: RecordedBrokerRequest = {
        method: req.method ?? "GET",
        url: req.url ?? "/",
        headers: req.headers,
        body: Buffer.concat(chunks),
      };
      requests.push(rec);
      handler(req, res, rec);
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      resolve({
        socketPath,
        requests,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

describe("CREDENTIAL_HEADERS stripping across brokerFetch & Effect HttpClient", () => {
  test("strips all five forge-broker CREDENTIAL_HEADERS + extra auth headers case-insensitively", async () => {
    expect(CREDENTIAL_HEADERS).toEqual([
      "authorization",
      "proxy-authorization",
      "private-token",
      "x-apikey",
      "x-api-key",
    ]);

    const cleaned = stripCredentialHeaders(
      [
        ["Authorization", "Bearer secret"],
        ["Proxy-Authorization", "Basic abc"],
        ["PRIVATE-TOKEN", "glpat-123"],
        ["X-ApiKey", "key1"],
        ["X-API-Key", "key2"],
        ["X-Goog-Api-Key", "goog-key"],
        ["X-Custom-Header", "keep-me"],
      ],
      ["x-goog-api-key"],
    );
    expect(cleaned).toEqual([["X-Custom-Header", "keep-me"]]);

    const dir = mkdtempSync(join(tmpdir(), "forge-broker-strip-"));
    const broker = await startStandInBroker(dir, (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    try {
      const destinations: Destination[] = [
        {
          kind: "https",
          name: "api",
          base: "https://api.example.test",
          account: "test-api",
          credential: { kind: "bearer" },
          methods: ["GET", "POST"],
          paths: ["/"],
        },
      ];
      const net = new Net(destinations, null, () => broker.socketPath);

      // 1. Net.createBrokerFetch strips all 5 forbidden headers + extraStripHeaders.
      const brokerFetch = net.createBrokerFetch("api", {
        extraStripHeaders: ["x-goog-api-key"],
      });
      const fetchRes = await brokerFetch("https://api.example.test/v1/ping", {
        headers: {
          Authorization: "Bearer leak1",
          "Proxy-Authorization": "Basic leak2",
          "Private-Token": "leak3",
          "X-ApiKey": "leak4",
          "X-API-Key": "leak5",
          "X-Goog-Api-Key": "leak6",
          "X-Trace": "allowed",
        },
      });
      expect(fetchRes.status).toBe(200);
      const h1 = broker.requests[0]!.headers;
      for (const forbidden of [...CREDENTIAL_HEADERS, "x-goog-api-key"]) {
        expect(h1[forbidden]).toBeUndefined();
      }
      expect(h1["x-trace"]).toBe("allowed");

      // 2. Effect HttpClient broker layer strips all 5 forbidden headers + stripHeaders.
      const client = createBrokerHttpClient(net, {
        destination: "api",
        stripHeaders: ["x-goog-api-key"],
      });
      const req = HttpClientRequest.get("https://api.example.test/v1/ping").pipe(
        HttpClientRequest.setHeaders({
          Authorization: "Bearer leak1",
          "Proxy-Authorization": "Basic leak2",
          "Private-Token": "leak3",
          "X-ApiKey": "leak4",
          "X-API-Key": "leak5",
          "X-Goog-Api-Key": "leak6",
          "X-Trace": "allowed-effect",
        }),
      );
      const effRes = await Effect.runPromise(client.execute(req));
      expect(effRes.status).toBe(200);
      const h2 = broker.requests[1]!.headers;
      for (const forbidden of [...CREDENTIAL_HEADERS, "x-goog-api-key"]) {
        expect(h2[forbidden]).toBeUndefined();
      }
      expect(h2["x-trace"]).toBe("allowed-effect");
    } finally {
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Real @distilled.cloud/boat-dev & @distilled.cloud/gcp through Forge broker layer", () => {
  test("@distilled.cloud/boat-dev read & write carry zero credentials and inject cx.key Idempotency-Key", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-distilled-boat-"));
    const broker = await startStandInBroker(dir, (_req, res, rec) => {
      if (rec.method === "GET" && rec.url === "/boat/sandboxes") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            type: "sandbox.list",
            sandboxes: [],
          }),
        );
        return;
      }
      if (rec.method === "POST" && rec.url === "/boat/sandboxes") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            type: "sandbox.create",
            sandbox: {
              id: "sbx_test_1",
              name: "forge-dev",
              status: "ready",
            },
          }),
        );
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: false, message: `unexpected ${rec.method} ${rec.url}` }));
    });

    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "boat",
            base: "https://boat.dev/api/v1",
            account: "boat",
            credential: { kind: "bearer" },
            methods: ["GET", "POST", "DELETE"],
            paths: ["/"],
          },
        ],
        null,
        () => broker.socketPath,
      );

      const layer = Layer.mergeAll(
        BrokerHttpClientLayer(net, { destination: "boat" }),
        createBoatBrokerCredentials(BoatCredentials.Credentials),
        disableDistilledRetries(BoatRetry.Retry),
      );

      // Typed GET via @distilled.cloud/boat-dev
      const listed = await Effect.runPromise(
        listSandboxes({}).pipe(Effect.provide(layer)),
      );
      expect(listed.ok).toBe(true);
      expect(listed.sandboxes).toEqual([]);
      for (const forbidden of CREDENTIAL_HEADERS) {
        expect(broker.requests[0]!.headers[forbidden]).toBeUndefined();
      }
      expect(broker.requests[0]!.headers["idempotency-key"]).toBeUndefined();

      // Typed POST write via @distilled.cloud/boat-dev with cx.key from AttemptKeyFiberRef
      const created = await Effect.runPromise(
        withAttemptKey(
          "attempt-boat-key-001",
          createSandbox({ name: "forge-dev" }),
          "create",
        ).pipe(Effect.provide(layer)),
      );
      expect(created.ok).toBe(true);
      expect(broker.requests[1]!.headers["idempotency-key"]).toBe("attempt-boat-key-001");
      for (const forbidden of CREDENTIAL_HEADERS) {
        expect(broker.requests[1]!.headers[forbidden]).toBeUndefined();
      }
    } finally {
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("@distilled.cloud/gcp uses static token stub (zero OAuth calls) and injects GCE ?requestId=<uuid>", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-distilled-gcp-"));
    const broker = await startStandInBroker(dir, (_req, res, rec) => {
      if (rec.method === "GET" && rec.url.includes("/projects/demo-proj/zones/europe-west1-b/instances")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            kind: "compute#instanceList",
            items: [{ id: "123", name: "forge-vm-1", status: "RUNNING" }],
          }),
        );
        return;
      }
      if (rec.method === "POST" && rec.url.includes("/projects/demo-proj/zones/europe-west1-b/instances")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            kind: "compute#operation",
            name: "op-gce-1",
            status: "RUNNING",
          }),
        );
        return;
      }
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: { code: 404, message: `unexpected ${rec.method} ${rec.url}` } }));
    });

    // Guard globalThis.fetch to prove @distilled.cloud/gcp makes ZERO direct OAuth/metadata calls.
    const originalFetch = globalThis.fetch;
    let directFetchCalls = 0;
    globalThis.fetch = (async () => {
      directFetchCalls += 1;
      throw new Error("forbidden direct fetch (oauth2.googleapis.com / metadata must never be called)");
    }) as unknown as typeof fetch;

    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "gce",
            base: "https://compute.googleapis.com",
            account: "gcp",
            credential: { kind: "gcp_bearer" },
            methods: ["GET", "POST", "DELETE"],
            paths: ["/"],
          },
        ],
        null,
        () => broker.socketPath,
      );

      const layer = Layer.mergeAll(
        BrokerHttpClientLayer(net, {
          destination: "gce",
          idempotencyMode: "gce-request-id",
        }),
        createStaticGcpAuthStub(GcpCredentials.Credentials, { project: "demo-proj" }),
        disableDistilledRetries(GcpRetry.Retry),
      );

      const listRes = await Effect.runPromise(
        listInstances({ project: "demo-proj", zone: "europe-west1-b" }).pipe(Effect.provide(layer)),
      );
      expect(listRes.items?.[0]?.name).toBe("forge-vm-1");
      expect(directFetchCalls).toBe(0);
      for (const forbidden of [...CREDENTIAL_HEADERS, "x-goog-api-key"]) {
        expect(broker.requests[0]!.headers[forbidden]).toBeUndefined();
      }

      const cxKey = "attempt-gcp-key-999";
      const expectedUuid = deterministicRequestId(cxKey);
      expect(expectedUuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(deterministicRequestId(cxKey)).toBe(expectedUuid);

      const insertRes = await Effect.runPromise(
        withAttemptKey(
          cxKey,
          insertInstances({
            project: "demo-proj",
            zone: "europe-west1-b",
            body: { name: "forge-vm-2" },
          }),
          "create",
        ).pipe(Effect.provide(layer)),
      );
      expect(insertRes.name).toBe("op-gce-1");
      expect(directFetchCalls).toBe(0);
      expect(broker.requests[1]!.url).toContain(`requestId=${expectedUuid}`);
      for (const forbidden of [...CREDENTIAL_HEADERS, "x-goog-api-key"]) {
        expect(broker.requests[1]!.headers[forbidden]).toBeUndefined();
      }
    } finally {
      globalThis.fetch = originalFetch;
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Write-retry suppression, OutcomeUnknown, cancellation, dynamic origins & >1 MiB streaming", () => {
  test("never retries dropped writes and surfaces OutcomeUnknown; idempotent reads retry within deadline", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-broker-retry-"));
    let postHits = 0;
    let getHits = 0;
    const broker = await startStandInBroker(dir, (req, res, rec) => {
      if (rec.method === "POST") {
        postHits += 1;
        // Abruptly destroy socket after receiving bytes -> simulates crash mid-response.
        req.socket.destroy();
        return;
      }
      if (rec.method === "GET") {
        getHits += 1;
        if (getHits < 3) {
          res.writeHead(503, { "content-type": "application/json" });
          res.end(JSON.stringify({ message: "transient" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true, attempts: getHits }));
      }
    });

    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "cloud",
            base: "https://cloud.example.test",
            account: "cloud",
            credential: { kind: "bearer" },
            methods: ["GET", "POST"],
            paths: ["/"],
          },
        ],
        null,
        () => broker.socketPath,
      );
      const client = createBrokerHttpClient(net, {
        destination: "cloud",
        readRetry: { maxAttempts: 4, baseDelayMs: 5, maxDelayMs: 10, deadlineMs: 5000, rng: () => 0.1 },
      });

      // POST drops after send -> MUST hit server ONCE and carry OutcomeUnknown.
      let caughtWrite: unknown;
      try {
        await Effect.runPromise(
          withAttemptKey(
            "write-key-1",
            client.execute(
              HttpClientRequest.post("https://cloud.example.test/v1/vms").pipe(
                HttpClientRequest.bodyJsonUnsafe({ name: "vm1" }),
              ),
            ),
            "create",
          ),
        );
      } catch (err) {
        caughtWrite = err;
      }
      expect(postHits).toBe(1);
      const unknown = extractOutcomeUnknown(caughtWrite);
      expect(unknown).toBeInstanceOf(OutcomeUnknown);
      expect(unknown?.action).toBe("create");
      const mapped = mapUpstreamHttpError(caughtWrite, { isWrite: true, bytesSent: true, action: "create" });
      expect(mapped).toBeInstanceOf(OutcomeUnknown);

      // GET retries transient 503 and succeeds on attempt 3.
      const readRes = await Effect.runPromise(
        client.execute(HttpClientRequest.get("https://cloud.example.test/v1/vms")),
      );
      expect(readRes.status).toBe(200);
      expect(getHits).toBe(3);
    } finally {
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("maps 502/503/504 gateway responses on mutating writes to OutcomeUnknown with 0 retries while preserving 4xx/500 and GET", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-broker-gw-"));
    const hitsByPath = new Map<string, number>();

    const broker = await startStandInBroker(dir, (_req, res, rec) => {
      hitsByPath.set(rec.url, (hitsByPath.get(rec.url) ?? 0) + 1);
      if (rec.url === "/cloud/v1/write-502") {
        res.writeHead(502, { "content-type": "text/plain", "x-request-id": "req-gw-502" });
        res.end("bad gateway from proxy");
        return;
      }
      if (rec.url === "/cloud/v1/write-503") {
        res.writeHead(503, {
          "content-type": "application/json",
          "x-request-id": "req-gw-503",
          "retry-after": "12",
        });
        res.end('{"error":"service temporarily unavailable"}');
        return;
      }
      if (rec.url === "/cloud/v1/write-504") {
        res.writeHead(504, { "content-type": "text/plain", "x-request-id": "req-gw-504" });
        res.end("gateway timeout waiting for upstream");
        return;
      }
      if (rec.url === "/cloud/v1/write-500") {
        res.writeHead(500, { "content-type": "application/json" });
        res.end('{"error":"internal server validation"}');
        return;
      }
      if (rec.url === "/cloud/v1/write-400") {
        res.writeHead(400, { "content-type": "application/json" });
        res.end('{"error":"invalid spec"}');
        return;
      }
      if (rec.url === "/cloud/v1/read-502") {
        res.writeHead(502, { "content-type": "text/plain" });
        res.end("read bad gateway");
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "cloud",
            base: "https://cloud.example.test",
            account: "cloud",
            credential: { kind: "bearer" },
            methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
            paths: ["/"],
          },
        ],
        null,
        () => broker.socketPath,
      );
      const client = createBrokerHttpClient(net, {
        destination: "cloud",
        readRetry: { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5, deadlineMs: 5000, rng: () => 0.1 },
      });

      const cases: Array<{
        status: number;
        path: string;
        req: HttpClientRequest.HttpClientRequest;
        action: "create" | "delete" | "start";
        expectedReqId: string;
        expectedBody: string;
      }> = [
        {
          status: 502,
          path: "/cloud/v1/write-502",
          req: HttpClientRequest.post("https://cloud.example.test/v1/write-502").pipe(
            HttpClientRequest.bodyJsonUnsafe({ name: "vm-502" }),
          ),
          action: "create",
          expectedReqId: "req-gw-502",
          expectedBody: "bad gateway from proxy",
        },
        {
          status: 503,
          path: "/cloud/v1/write-503",
          req: HttpClientRequest.patch("https://cloud.example.test/v1/write-503").pipe(
            HttpClientRequest.bodyJsonUnsafe({ state: "running" }),
          ),
          action: "start",
          expectedReqId: "req-gw-503",
          expectedBody: '{"error":"service temporarily unavailable"}',
        },
        {
          status: 504,
          path: "/cloud/v1/write-504",
          req: HttpClientRequest.make("DELETE")("https://cloud.example.test/v1/write-504"),
          action: "delete",
          expectedReqId: "req-gw-504",
          expectedBody: "gateway timeout waiting for upstream",
        },
      ];

      for (const tc of cases) {
        let caught: unknown;
        try {
          await Effect.runPromise(
            withAttemptKey(`write-gw-${tc.status}`, client.execute(tc.req), tc.action),
          );
        } catch (err) {
          caught = err;
        }
        // Strictly 1 attempt (0 retries) for mutating writes!
        expect(hitsByPath.get(tc.path)).toBe(1);
        const unknown = extractOutcomeUnknown(caught);
        expect(unknown).toBeInstanceOf(OutcomeUnknown);
        expect(unknown?.action).toBe(tc.action);
        expect(unknown?.message).toContain(`HTTP ${tc.status}`);
        expect(unknown?.message).toContain(tc.expectedBody);
        expect(unknown?.message).toContain(tc.expectedReqId);
        expect(unknown?.toDetail().code).toBe("outcome_unknown");
        expect(unknown?.toDetail().upstream?.status).toBe(tc.status);
        expect(unknown?.toDetail().upstream?.body).toBe(tc.expectedBody);
        expect(unknown?.toDetail().upstream?.requestId).toBe(tc.expectedReqId);
        expect(mapUpstreamHttpError(caught, { isWrite: true, bytesSent: true, action: tc.action })).toBe(
          unknown!,
        );
      }

      // Definite 4xx / 500 responses on POST remain verbatim HTTP responses (NOT OutcomeUnknown).
      const res500 = await Effect.runPromise(
        withAttemptKey(
          "write-500-key",
          client.execute(HttpClientRequest.post("https://cloud.example.test/v1/write-500")),
          "create",
        ),
      );
      expect(res500.status).toBe(500);
      expect(hitsByPath.get("/cloud/v1/write-500")).toBe(1);

      const res400 = await Effect.runPromise(
        withAttemptKey(
          "write-400-key",
          client.execute(HttpClientRequest.post("https://cloud.example.test/v1/write-400")),
          "create",
        ),
      );
      expect(res400.status).toBe(400);
      expect(hitsByPath.get("/cloud/v1/write-400")).toBe(1);

      // GET with 502 still follows readRetry and returns the HTTP response without OutcomeUnknown.
      const read502 = await Effect.runPromise(
        client.execute(HttpClientRequest.get("https://cloud.example.test/v1/read-502")),
      );
      expect(read502.status).toBe(502);
      expect(hitsByPath.get("/cloud/v1/read-502")).toBe(3);
    } finally {
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("aborts in-flight broker request on Effect fiber interruption, streams >1 MiB bodies, and honors baseFromConfig", async () => {
    const dir = mkdtempSync(join(tmpdir(), "forge-broker-stream-"));
    let receivedSha = "";
    let receivedBytes = 0;
    let abortedOnServer = false;

    const broker = await startStandInBroker(dir, (req, res, rec) => {
      if (rec.url === "/cloud/v1/upload") {
        receivedBytes = rec.body.byteLength;
        receivedSha = createHash("sha256").update(rec.body).digest("hex");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ bytes: receivedBytes, sha256: receivedSha }));
        return;
      }
      if (rec.url === "/cloud/v1/hang") {
        req.on("close", () => {
          abortedOnServer = true;
        });
        // Hold open until client aborts.
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ path: rec.url }));
    });

    try {
      const net = new Net(
        [
          {
            kind: "https",
            name: "cloud",
            base: "https://api.cloud.test",
            account: "cloud",
            credential: { kind: "bearer" },
            methods: ["GET", "POST"],
            paths: ["/"],
          },
        ],
        null,
        () => broker.socketPath,
      );
      const client = createBrokerHttpClient(net, {
        destination: "cloud",
        baseFromConfig: () => "https://eu-west.cloud.test",
        allowedOrigins: ["https://us-east.cloud.test"],
      });

      // Regional baseFromConfig origin allowed; undeclared origin refused.
      const regionalRes = await Effect.runPromise(
        client.execute(HttpClientRequest.get("https://eu-west.cloud.test/v1/info")),
      );
      expect(regionalRes.status).toBe(200);

      let evilErr: unknown;
      try {
        await Effect.runPromise(
          client.execute(HttpClientRequest.get("https://evil.example.net/v1/info")),
        );
      } catch (err) {
        evilErr = err;
      }
      expect(evilErr).toBeDefined();

      // Stream 1.5 MiB (> 1 MiB PART_BYTES) body over broker socket.
      const payload = Buffer.alloc(1536 * 1024, 0x61);
      payload[0] = 0x7a;
      payload[payload.byteLength - 1] = 0x79;
      const expectedSha = createHash("sha256").update(payload).digest("hex");
      const chunkStream = Stream.fromIterable([
        new Uint8Array(payload.subarray(0, 600 * 1024)),
        new Uint8Array(payload.subarray(600 * 1024, 1200 * 1024)),
        new Uint8Array(payload.subarray(1200 * 1024)),
      ]);
      const uploadReq = HttpClientRequest.post("https://eu-west.cloud.test/v1/upload").pipe(
        HttpClientRequest.setBody(HttpBody.stream(chunkStream, "application/octet-stream")),
      );
      const uploadRes = await Effect.runPromise(client.execute(uploadReq));
      expect(uploadRes.status).toBe(200);
      expect(receivedBytes).toBe(payload.byteLength);
      expect(receivedSha).toBe(expectedSha);

      // Fiber interruption cancels the in-flight request immediately.
      const fiber = Effect.runFork(
        client.execute(HttpClientRequest.get("https://eu-west.cloud.test/v1/hang")),
      );
      await Bun.sleep(40);
      await Effect.runPromise(Fiber.interrupt(fiber));
      await Bun.sleep(40);
      expect(abortedOnServer).toBe(true);
    } finally {
      await broker.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Shared pollOperation, parseCloudError, and verbatim mapUpstreamHttpError", () => {
  test("pollOperation settles cleanly and times out with SW_PROVIDER_TIMEOUT + hint", async () => {
    let n = 0;
    const val = await pollOperation({
      label: "vm-boot",
      intervalMs: 5,
      timeoutMs: 1000,
      check: async () => {
        n += 1;
        return n >= 3 ? { done: true, value: "ready" } : { done: false };
      },
    });
    expect(val).toBe("ready");
    expect(n).toBe(3);

    await expect(
      pollOperation({
        label: "stuck-op",
        intervalMs: 5,
        timeoutMs: 25,
        check: async () => ({ done: false }),
      }),
    ).rejects.toMatchObject({
      reason: Reason.SW_PROVIDER_TIMEOUT,
    });
  });

  test("mapUpstreamHttpError maps 401/403, 404, 409, 504 with hints and preserves verbatim body, request ID & quota headers", () => {
    const rawAuthBody = '{"error":{"code":401,"message":"Invalid token xyz-exact-quote","status":"UNAUTHENTICATED"}}';
    const parsed = parseCloudError({
      status: 401,
      headers: [
        ["X-Goog-Request-Id", "req-goog-98765"],
        ["X-RateLimit-Remaining", "0"],
        ["Retry-After", "42"],
      ],
      body: rawAuthBody,
    });
    expect(parsed.requestId).toBe("req-goog-98765");
    expect(parsed.quotaHeaders).toEqual({
      "x-ratelimit-remaining": "0",
      "retry-after": "42",
    });
    expect(parsed.rawBody).toBe(rawAuthBody);

    const err401 = mapUpstreamHttpError(
      {
        status: 401,
        headers: [
          ["X-Goog-Request-Id", "req-goog-98765"],
          ["Retry-After", "42"],
        ],
        body: rawAuthBody,
      },
      { provider: "gcp", action: "create", resource: "vm-1" },
    );
    expect(err401).toBeInstanceOf(Refusal);
    expect((err401 as Refusal).reason).toBe(Reason.SW_PROVIDER_CREDENTIALS_EXPIRED);
    expect((err401 as Refusal).hint).toContain("sw accounts");
    expect(err401.message).toContain(rawAuthBody);
    expect(err401.message).toContain("req-goog-98765");
    expect(err401.message).toContain("retry-after=42");
    expect(err401.toDetail().upstream?.body).toBe(rawAuthBody);
    expect(err401.toDetail().upstream?.requestId).toBe("req-goog-98765");

    const err404 = mapUpstreamHttpError(
      { status: 404, headers: { "x-request-id": "req-404" }, body: '{"message":"sandbox gone"}' },
      { provider: "boat", action: "start", resource: "sbx-1" },
    );
    expect(err404).toBeInstanceOf(Refusal);
    expect((err404 as Refusal).reason).toBe(Reason.SW_PROVIDER_TARGET_ABSENT);
    expect((err404 as Refusal).hint).toBeTruthy();
    expect(err404.message).toContain('{"message":"sandbox gone"}');

    const err409Key = mapUpstreamHttpError(
      { status: 409, headers: { "x-request-id": "req-409-k" }, body: '{"code":"idempotency_mismatch"}' },
      { provider: "boat", action: "create", conflictKind: "key" },
    );
    expect(err409Key).toBeInstanceOf(Refusal);
    expect((err409Key as Refusal).reason).toBe(Reason.SW_PROVIDER_KEY_CONFLICT);
    expect(err409Key.message).toContain("idempotency_mismatch");

    const err409Res = mapUpstreamHttpError(
      { status: 409, headers: { "x-request-id": "req-409-r" }, body: '{"code":"already_exists"}' },
      { provider: "gcp", action: "create", conflictKind: "resource" },
    );
    expect(err409Res).toBeInstanceOf(Refusal);
    expect((err409Res as Refusal).reason).toBe(Reason.SW_PROVIDER_RESOURCE_EXISTS);

    const err504 = mapUpstreamHttpError(
      { status: 504, headers: { "x-amzn-requestid": "amzn-504" }, body: "upstream gateway timeout" },
      { provider: "cloud", action: "inventory" },
    );
    expect(err504).toBeInstanceOf(ProviderFailure);
    expect((err504 as ProviderFailure).reason).toBe(Reason.SW_PROVIDER_TIMEOUT);
    expect((err504 as ProviderFailure).hint).toBeTruthy();
    expect(err504.message).toContain("upstream gateway timeout");
    expect(err504.message).toContain("amzn-504");

    // 500 on mutating write -> OutcomeUnknown (not Refusal or ProviderFailure).
    const err500Write = mapUpstreamHttpError(
      { status: 500, headers: { "x-request-id": "req-500-w" }, body: '{"error":"db commit timeout"}' },
      { provider: "daytona", action: "create", isWrite: true, bytesSent: true },
    );
    expect(err500Write).toBeInstanceOf(OutcomeUnknown);
    expect((err500Write as OutcomeUnknown).action).toBe("create");
    expect(err500Write.message).toContain("HTTP 500");
    expect(err500Write.message).toContain("db commit timeout");
    expect(err500Write.toDetail().upstream?.status).toBe(500);

    // 429 preserves Retry-After and rate-limit headers in message, hint, and upstream details.
    const err429 = mapUpstreamHttpError(
      {
        status: 429,
        headers: [
          ["Retry-After", "17"],
          ["X-RateLimit-Remaining", "0"],
        ],
        body: '{"message":"too many requests"}',
      },
      { provider: "e2b", action: "create", isWrite: true },
    );
    expect(err429).toBeInstanceOf(ProviderFailure);
    expect(err429.message).toContain("retry-after=17");
    expect((err429 as ProviderFailure).hint).toContain("retry-after: 17");
    expect(err429.toDetail().upstream?.quotaHeaders?.["retry-after"]).toBe("17");

    // Truncated 2xx JSON on write -> OutcomeUnknown; on read -> ProviderFailure(SW_PROVIDER_READ_FAILED).
    expect(() =>
      parseUpstreamJson(
        { status: 201, headers: [], body: '{"id":"sb_1","st' },
        { provider: "daytona", action: "create", isWrite: true },
      ),
    ).toThrow(OutcomeUnknown);
    let readParseErr: unknown;
    try {
      parseUpstreamJson(
        { status: 200, headers: [], body: '{"items":[' },
        { provider: "daytona", action: "inventory", isWrite: false },
      );
    } catch (e) {
      readParseErr = e;
    }
    expect(readParseErr).toBeInstanceOf(ProviderFailure);
    expect((readParseErr as ProviderFailure).reason).toBe(Reason.SW_PROVIDER_READ_FAILED);

    // Unexpected 200 envelope -> ProviderFailure(SW_PROVIDER_READ_FAILED) on read, OutcomeUnknown on write.
    const badInvEnv = invalidUpstreamEnvelope(
      { status: 200, headers: [], body: '{"data":[]}' },
      "array or { items: [...] }",
      { provider: "daytona", action: "inventory", isWrite: false },
    );
    expect(badInvEnv).toBeInstanceOf(ProviderFailure);
    expect((badInvEnv as ProviderFailure).reason).toBe(Reason.SW_PROVIDER_READ_FAILED);
    expect(badInvEnv.message).toContain('{"data":[]}');
  });
});

import { describe, expect, test } from "bun:test";
import http from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { NetError, sendOverBrokerSocket } from "../src/broker.ts";
import { orUnknown, ProviderFailure, Reason } from "../src/errors.ts";

describe("Phase 0: typed broker response body limit diagnostics", () => {
  test("oversized broker response settles with NetError(code=body_limit) instead of broker aborted", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sw-broker-limit-"));
    const socketPath = join(dir, "broker.sock");
    const bigPayload = JSON.stringify({
      exitCode: 0,
      stdout: "A".repeat(256 * 1024),
      stderr: "",
    });
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(bigPayload);
    });
    await new Promise<void>((resolve) => server.listen(socketPath, resolve));

    try {
      const reqOpts = {
        method: "POST",
        headers: [["content-type", "application/json"]] as Array<[string, string]>,
        body: Buffer.from(JSON.stringify({ command: "base64 big.bin", timeoutSeconds: 30 })),
        timeoutMs: 10_000,
        limit: 64 * 1024,
      };

      let caught: unknown;
      try {
        await sendOverBrokerSocket(socketPath, "boat", "/sandboxes/sb-1/commands", reqOpts);
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(NetError);
      const netErr = caught as NetError;
      expect(netErr.code).toBe("body_limit");
      expect(netErr.limitBytes).toBe(64 * 1024);
      expect(netErr.message).toContain("65536-byte limit");
      expect(netErr.message).not.toContain("aborted");

      // orUnknown must surface typed SW_BROKER_BODY_LIMIT instead of opaque SW_OUTCOME_UNKNOWN.
      let mapped: unknown;
      try {
        await orUnknown("exec", () =>
          sendOverBrokerSocket(socketPath, "boat", "/sandboxes/sb-1/commands", reqOpts),
        );
      } catch (err) {
        mapped = err;
      }
      expect(mapped).toBeInstanceOf(ProviderFailure);
      const failure = mapped as ProviderFailure;
      expect(failure.reason).toBe(Reason.SW_BROKER_BODY_LIMIT);
      expect(failure.message).toContain("65536-byte limit");
      expect(failure.hint).toContain("bounded chunks");
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

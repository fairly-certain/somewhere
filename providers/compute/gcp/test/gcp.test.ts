import { describe, expect, test } from "bun:test";
import {
  attemptKeyToRequestId,
  createGcpProvider,
  DEFAULT_GCP_BASE,
  sanitizeGceLabel,
} from "../src/provider.ts";

describe("provider-gcp manifest, UUIDv4 requestId, and GCE labels", () => {
  test("declares gcp-compute HTTPS destination with gcp_bearer credential", () => {
    const app = createGcpProvider();
    const { manifest } = app.manifest();
    expect(manifest.bundle).toBe("sw-kind-gcp");
    expect((manifest.provider as Record<string, unknown>).kind).toBe("gcp");
    expect((manifest.provider as Record<string, unknown>).verbs).toEqual([
      "inventory",
      "allocate",
      "start",
      "stop",
      "capture",
      "restore",
      "delete",
    ]);
    expect(manifest.destinations).toEqual([
      {
        name: "gcp-compute",
        base: DEFAULT_GCP_BASE,
        account: "gcloud",
        credential: "gcp_bearer",
        paths: ["/compute/v1/projects/"],
      },
    ]);
  });

  test("derives deterministic RFC 4122 UUIDv4 requestId from Forge AttemptKey", () => {
    const uuid = attemptKeyToRequestId("0123456789abcdef0123456789abcdef");
    expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(attemptKeyToRequestId("0123456789abcdef0123456789abcdef")).toBe(uuid);
    expect(sanitizeGceLabel("GCP.Prod/Eu-West")).toBe("gcp-prod-eu-west");
  });
});

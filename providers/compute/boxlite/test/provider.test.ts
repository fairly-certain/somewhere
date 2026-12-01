import { expect, test } from "bun:test";
import { Net } from "../../../../sdk/ts/provider-sdk/src/index.ts";
import { collectBoundedOutput, isAllowedGuestCwd } from "../src/protocol.ts";
import { boxliteProvider } from "../src/provider.ts";

test("a missing BoxLite bridge leaves inventory unavailable and fails readiness", async () => {
  const config = {socket: "/tmp/absent-boxlite-provider-test.sock"};
  const net = new Net(boxliteProvider.spec.describe.destinations ?? [], config, () => undefined,
    async () => { throw new Error("connect: no such file or directory"); });
  const clock = {now: () => new Date(), isManual: () => false};
  const instance = boxliteProvider.spec.configure(config, {instance: "boxlite-test", net, clock});
  const provider = await instance;
  const page = await provider.list({instance: "boxlite-test", clock, signal: new AbortController().signal},
    {names: []});

  expect(page.resources).toEqual([]);
  expect(page.coverage).toMatchObject([{scope: "inventory", status: "unavailable", complete: false}]);
  expect(await provider.checkReady("runtime")).toMatchObject({holds: false});
});

test("isAllowedGuestCwd contains paths inside /root without traversal", () => {
  expect(isAllowedGuestCwd("/root")).toBe(true);
  expect(isAllowedGuestCwd("/root/")).toBe(true);
  expect(isAllowedGuestCwd("/root/work/repo")).toBe(true);
  for (const rejected of [
    "/root/../etc",
    "/root/work/../../etc",
    "/rootfoo",
    "/etc",
    "root",
    "/root/a\0b",
  ]) {
    expect(isAllowedGuestCwd(rejected)).toBe(false);
  }
});

test("collectBoundedOutput truncates on UTF-8 code-point boundaries without corruption", async () => {
  const parts = ["a😀b", "extra-ignored-chunk"];
  let index = 0;
  const reader = {
    async next() {
      return index < parts.length ? parts[index++]! : null;
    },
  };
  // "a" is 1 byte, "😀" is 4 bytes; a 3-byte budget must stop cleanly after "a" without U+FFFD.
  const clipped = await collectBoundedOutput(reader, 3);
  expect(clipped).toEqual({text: "a", truncated: true});
  expect(clipped.text.includes("\ufffd")).toBe(false);
  expect(index).toBe(parts.length);
});

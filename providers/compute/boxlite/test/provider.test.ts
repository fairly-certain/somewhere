import { expect, test } from "bun:test";
import { Net } from "../../../../sdk/ts/provider-sdk/src/index.ts";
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

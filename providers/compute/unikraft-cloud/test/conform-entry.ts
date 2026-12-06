import { createUnikraftCloudProvider } from "../src/provider.ts";

declare const SW_UNIKRAFT_MOCK_BASE: string;

await createUnikraftCloudProvider({
  base: SW_UNIKRAFT_MOCK_BASE,
  guestExecReadyPollMs: 10,
  lifecyclePollMs: 10,
}).runMain();

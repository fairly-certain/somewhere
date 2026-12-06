import { createBlaxelProvider } from "../src/provider.ts";

declare const SW_BLAXEL_MOCK_API_BASE: string;
declare const SW_BLAXEL_MOCK_RUN_BASE: string;

await createBlaxelProvider({
  apiBase: SW_BLAXEL_MOCK_API_BASE,
  runBase: SW_BLAXEL_MOCK_RUN_BASE,
  guestExecReadyPollMs: 10,
  lifecyclePollMs: 10,
}).runMain();

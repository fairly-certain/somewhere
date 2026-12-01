#!/usr/bin/env bun
import { createTailscaleServeProvider } from "./provider.ts";

const app = createTailscaleServeProvider();
await app.runMain();

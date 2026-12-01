#!/usr/bin/env bun
import { createDns01WildcardProvider } from "./provider.ts";

const app = createDns01WildcardProvider();
await app.runMain();

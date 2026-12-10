import { defineConfig } from "vitest/config";

// The tests spawn real chronos processes that derive keys with scrypt (N=2^17), which is slow on CI runners.
export default defineConfig({ test: { testTimeout: 60_000 } });

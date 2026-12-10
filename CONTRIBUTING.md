# Contributing

```bash
pnpm install
pnpm build       # core first, then everything that depends on it
pnpm typecheck
pnpm test
```

Requires Node 22 or later and pnpm (the version is pinned in `package.json`).

* `pnpm --filter @guiamia/chronos-core test:live` runs the tests that talk to the real public beacon network.
* Contract tests run on an in-process chain with the Prague hard fork, so the BLS precompiles are real.

## Ground rules

* **Cryptography changes need a test that fails without them.** That includes negative tests: what must be
  rejected matters as much as what must work.
* **No new cryptographic dependencies** without discussion. The project builds on the `@noble` primitives
  (curves, hashes, ciphers, post-quantum) and implements its own protocols on top. It does not design new
  primitives: a scheme that has not had years of public cryptanalysis does not go into a capsule.
* **Format changes bump the version.** A capsule written today must either open tomorrow or be refused with a
  clear error. Update `docs/PROTOCOL.md` in the same change.
* **Say what is not covered.** If a change has a limit, write it in `docs/THREAT_MODEL.md`.

Security problems: see [SECURITY.md](SECURITY.md), not the issue tracker.

## Releasing

The five packages under `packages/` are published to npm under the `@guiamia` organisation; the web app is not.
All packages share one version number.

1. Set the same `version` in every `package.json` and in `VERSION` in `packages/cli/src/index.ts`.
2. Run `pnpm build`, `pnpm typecheck` and `pnpm test`.
3. Run `pnpm -r publish`. pnpm publishes in dependency order and replaces `workspace:*` with the real version.

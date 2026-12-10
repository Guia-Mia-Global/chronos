import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { defineNetwork, publicKeyFor, randomScalar } from "@guiamia/chronos-core";

const BIN = resolve(__dirname, "../dist/index.js");
const dir = mkdtempSync(join(tmpdir(), "chronos-cli-"));
const run = (args: string[], env: Record<string, string> = {}) =>
  spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: "utf8", env: { ...process.env, ...env } });
const PASS = { CHRONOS_PASSPHRASE: "correct horse battery staple" };

// Each test spawns real chronos processes that derive keys with scrypt (N=2^17), which is slow on CI runners.
describe("chronos CLI (offline parts)", { timeout: 60_000 }, () => {
  it("keygen encrypts the identity; seal (2-of-2) → inspect → open while locked exits 3", () => {
    const a = run(["keygen", "-o", "a.key", "-l", "alice"], PASS);
    const b = run(["keygen", "-o", "b.key", "-l", "bob"], PASS);
    expect(a.status, a.stderr).toBe(0);
    expect(a.stdout.trim()).toMatch(/^chronospq1/);
    const file = JSON.parse(readFileSync(join(dir, "a.key"), "utf8"));
    expect(file.secretKey).toBeUndefined();
    expect(file.encrypted.kdf).toBe("scrypt");
    // the public key is readable without the passphrase
    expect(run(["pubkey", "a.key"]).stdout.trim()).toBe(a.stdout.trim());
    expect(run(["pubkey", "a.key", "--short"]).stdout.trim()).toBe(file.publicKey);
    writeFileSync(join(dir, "secret.txt"), "exam answers");

    const sealArgs = ["seal", "secret.txt", "--in", "1h", "-t", "a.key", "-t", b.stdout.trim(), "-m", "2", "--title", "Exam", "-s", "a.key"];
    // signing needs the secret key, so the passphrase is required...
    const denied = run(sealArgs, { CHRONOS_PASSPHRASE: "wrong" });
    expect(denied.status).toBe(1);
    expect(denied.stderr).toMatch(/WRONG_PASSPHRASE/);
    // ...and with it the capsule is sealed
    const s = run(sealArgs, PASS);
    expect(s.status, s.stderr).toBe(0);
    const capsule = JSON.parse(readFileSync(join(dir, "secret.txt.chronos"), "utf8"));
    expect(capsule.header.version).toBe(1);
    expect(capsule.header.policy).toMatchObject({ kind: "threshold", threshold: 2 });
    expect(capsule.header.policy.recipients[0]).toBe(file.publicKey);

    const i = run(["inspect", "secret.txt.chronos"]);
    expect(i.stdout).toMatch(/2 of 2 recipients/);
    expect(i.stdout).toMatch(/quicknet round \d+/);
    expect(i.stdout).toMatch(/signature:ok/);
    expect(i.stdout).toMatch(/recipient slots post-quantum/);

    // a short key names an identity but cannot receive a capsule
    const short = run(["pubkey", "b.key", "--short"]).stdout.trim();
    const refused = run(["seal", "secret.txt", "--in", "1h", "-t", short, "-o", "short.chronos"]);
    expect(refused.status).toBe(1);
    expect(refused.stderr).toMatch(/recipient key \(chronospq1…\)/);

    const o = run(["open", "secret.txt.chronos", "-k", "a.key", "-k", "b.key"], PASS);
    expect(o.status).toBe(3);
    expect(o.stderr).toMatch(/LOCKED/);
  });

  it("refuses to write an unprotected key unless asked to", () => {
    const none = run(["keygen", "-o", "c.key"], { CHRONOS_PASSPHRASE: "" });
    expect(none.status, none.stderr).toBe(0); // an explicitly empty passphrase means "none"
    const noSource = spawnSync(process.execPath, [BIN, "keygen", "-o", "d.key"], {
      cwd: dir,
      encoding: "utf8",
      env: Object.fromEntries(Object.entries(process.env).filter(([k]) => k !== "CHRONOS_PASSPHRASE")),
      input: "",
    });
    expect(noSource.status).toBe(1);
    expect(noSource.stderr).toMatch(/--no-passphrase/);
    expect(existsSync(join(dir, "d.key"))).toBe(false);
    const plain = run(["keygen", "-o", "d.key", "--no-passphrase"]);
    expect(plain.status, plain.stderr).toBe(0);
    expect(JSON.parse(readFileSync(join(dir, "d.key"), "utf8")).secretKey).toBeTypeOf("string");
    // passwd adds a passphrase afterwards
    const pw = run(["passwd", "d.key"], { CHRONOS_NEW_PASSPHRASE: "nueva" });
    expect(pw.status, pw.stderr).toBe(0);
    expect(JSON.parse(readFileSync(join(dir, "d.key"), "utf8")).encrypted).toBeTruthy();
  });

  it("locks to several networks and streams detached payloads", () => {
    const own = defineNetwork({ name: "own", publicKey: publicKeyFor(randomScalar()), period: 10, genesisTime: 1_700_000_000 });
    writeFileSync(join(dir, "own.json"), JSON.stringify(own));
    const big = Buffer.alloc(300_000, 7);
    writeFileSync(join(dir, "big.bin"), big);
    const s = run(["seal", "big.bin", "--in", "2h", "--lock", "quicknet", "--lock", "own.json", "--time-threshold", "2", "--detached"]);
    expect(s.status, s.stderr).toBe(0);
    const capsule = JSON.parse(readFileSync(join(dir, "big.bin.chronos"), "utf8"));
    expect(capsule.header.unlock.threshold).toBe(2);
    expect(capsule.header.unlock.locks.map((l: { network: { name: string } }) => l.network.name)).toEqual(["quicknet", "own"]);
    expect(capsule.payload.data).toBeUndefined();
    expect(readFileSync(join(dir, "big.bin.chronos.bin")).length).toBe(capsule.payload.size);

    const i = run(["inspect", "big.bin.chronos"]);
    expect(i.stdout).toMatch(/2 of 2 networks \(quicknet, own\)/);
    expect(i.stdout).toMatch(/WARNING\s+unknown network\(s\): own/);
    // once the network file is supplied it is no longer unknown
    expect(run(["--network", "own.json", "inspect", "big.bin.chronos"]).stdout).not.toMatch(/WARNING/);

    const o = run(["open", "big.bin.chronos", "-o", "out.bin"]);
    expect(o.status).toBe(3);
    expect(existsSync(join(dir, "out.bin"))).toBe(false);
    expect(existsSync(join(dir, "out.bin.part"))).toBe(false);
  });

  it("round conversion is consistent", () => {
    const out = JSON.parse(execFileSync(process.execPath, [BIN, "round", "--at", "2030-01-01T00:00:00Z"], { encoding: "utf8" }));
    expect(Date.parse(out.time)).toBeGreaterThanOrEqual(Date.parse("2030-01-01T00:00:00Z"));
    expect(out.network).toBe("quicknet");
  });
});

describe.skipIf(!process.env.CHRONOS_LIVE)("chronos CLI (live)", () => {
  it("seals 5s ahead and opens after unlock, inline and streamed", { timeout: 60_000 }, async () => {
    writeFileSync(join(dir, "live.txt"), "hello");
    writeFileSync(join(dir, "live.bin"), Buffer.alloc(200_000, 3));
    expect(run(["keygen", "-o", "live.key"], PASS).status).toBe(0);
    expect(run(["seal", "live.txt", "--in", "5s", "-t", "live.key"]).status).toBe(0);
    expect(run(["seal", "live.bin", "--in", "5s", "--detached"]).status).toBe(0);
    await new Promise((r) => setTimeout(r, 9000));
    const o = run(["open", "live.txt.chronos", "-k", "live.key", "-o", "-"], PASS);
    expect(o.status, o.stderr).toBe(0);
    expect(o.stdout).toBe("hello");
    const big = run(["open", "live.bin.chronos", "-o", "live.out"]);
    expect(big.status, big.stderr).toBe(0);
    expect(readFileSync(join(dir, "live.out")).equals(Buffer.alloc(200_000, 3))).toBe(true);
  });
});

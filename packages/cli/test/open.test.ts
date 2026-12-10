/** Opening through the CLI against a local relay, so it runs offline. */
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { defineNetwork, publicKeyFor, randomScalar, sealCapsule, serializeCapsule, signBeacon, utf8, type BeaconNetwork } from "@guiamia/chronos-core";

const BIN = resolve(__dirname, "../dist/index.js");
const dir = mkdtempSync(join(tmpdir(), "chronos-open-"));
const work = join(dir, "work");
mkdirSync(work);

const run = (args: string[]) =>
  new Promise<{ status: number; stdout: string; stderr: string }>((done) => {
    execFile(process.execPath, [BIN, ...args], { cwd: work, encoding: "utf8" }, (err, stdout, stderr) =>
      done({ status: err ? ((err as { code?: number }).code ?? 1) : 0, stdout, stderr }),
    );
  });

const sk = randomScalar();
let server: Server;
let network: BeaconNetwork;

beforeAll(async () => {
  // a one-key network whose relay is this test: it answers with the beacon of whatever round is asked
  server = createServer((req, res) => {
    const round = Number((req.url ?? "").split("/").pop());
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(signBeacon(sk, round)));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as { port: number };
  network = defineNetwork({
    name: "local",
    publicKey: publicKeyFor(sk),
    period: 3,
    genesisTime: 1_700_000_000,
    relays: [`http://127.0.0.1:${port}`],
  });
  writeFileSync(join(work, "local.json"), JSON.stringify(network));
});
afterAll(() => server.close());

async function capsuleNamed(filename: string, file: string) {
  const unlockAt = Date.now() - 60_000;
  const { capsule } = await sealCapsule({ data: utf8("content"), unlockAt, now: unlockAt - 3600_000, network, filename });
  writeFileSync(join(work, file), serializeCapsule(capsule));
}

describe("chronos open", () => {
  it("opens a capsule locked to a custom network through its relay", async () => {
    await capsuleNamed("note.txt", "ok.chronos");
    const o = await run(["--network", "local.json", "open", "ok.chronos"]);
    expect(o.status, o.stderr).toBe(0);
    expect(readFileSync(join(work, "note.txt"), "utf8")).toBe("content");
  });

  it("never lets the capsule choose where the output is written", async () => {
    const outside = join(dir, "ESCAPED.txt");
    const absolute = join(dir, "ABSOLUTE.txt");
    const cases: Array<[string, string]> = [
      ["../ESCAPED.txt", "ESCAPED.txt"],
      ["..\\ESCAPED.txt", "ESCAPED.txt"],
      [absolute, "ABSOLUTE.txt"],
    ];
    for (const [i, [evil, expected]] of cases.entries()) {
      await capsuleNamed(evil, `evil${i}.chronos`);
      const o = await run(["--network", "local.json", "open", `evil${i}.chronos`, "-o", `out${i}-${expected}`]);
      expect(o.status, o.stderr).toBe(0); // an explicit --output is always honoured as given
    }
    // without --output the stored name is reduced to a plain file name in the working directory
    await capsuleNamed("../ESCAPED.txt", "evil-a.chronos");
    const a = await run(["--network", "local.json", "open", "evil-a.chronos"]);
    expect(a.status, a.stderr).toBe(0);
    expect(existsSync(outside)).toBe(false);
    expect(readFileSync(join(work, "ESCAPED.txt"), "utf8")).toBe("content");

    await capsuleNamed(absolute, "evil-b.chronos");
    const b = await run(["--network", "local.json", "open", "evil-b.chronos"]);
    expect(b.status, b.stderr).toBe(0);
    expect(existsSync(absolute)).toBe(false);
    expect(existsSync(join(work, "ABSOLUTE.txt"))).toBe(true);

    // names that are not names at all fall back to the capsule id
    await capsuleNamed("..", "evil-c.chronos");
    const c = await run(["--network", "local.json", "open", "evil-c.chronos"]);
    expect(c.status, c.stderr).toBe(0);
    expect(c.stderr).toMatch(/→ [0-9a-f]{12}\.out/);
  });
});

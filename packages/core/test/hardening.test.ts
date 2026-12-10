/** Regression tests for problems found in an independent review. Each one failed before its fix. */
import { describe, expect, it } from "vitest";
import {
  BeaconClient,
  ChronosError,
  QUICKNET,
  capsuleStatus,
  computeCapsuleId,
  concatBytes,
  defineNetwork,
  fromHex,
  fromUtf8,
  generateIdentity,
  ibeDecrypt,
  ibeEncrypt,
  knownNetworks,
  lockIdentity,
  networkParams,
  openCapsule,
  openCapsuleStream,
  parseCapsule,
  publicKeyFor,
  randomBytes,
  randomScalar,
  registerNetwork,
  resolveNetwork,
  roundTime,
  sealCapsule,
  sealCapsuleStream,
  sign,
  toBase64Url,
  unlockIdentity,
  utf8,
  verifyBeacon,
  type BeaconNetwork,
  type Capsule,
} from "../src/index.js";
import { BEACON, SEAL_NOW, devNetwork, offlineClient } from "./fixtures.js";

const rejects = async (p: Promise<unknown>, code: string) => {
  await expect(p).rejects.toBeInstanceOf(ChronosError);
  await expect(p).rejects.toMatchObject({ code });
};
const throwsCode = (fn: () => unknown, code: string) => {
  try {
    fn();
  } catch (e) {
    expect(e, String(e)).toBeInstanceOf(ChronosError);
    expect((e as ChronosError).code).toBe(code);
    return;
  }
  throw new Error(`expected ${code}`);
};
const seal = (o: Partial<Parameters<typeof sealCapsule>[0]> = {}) =>
  sealCapsule({ data: utf8("contenido"), round: BEACON.round, now: SEAL_NOW, ...o });
const INFINITY_G2 = "c0" + "00".repeat(95);

describe("authorship cannot be taken over", () => {
  it("someone else signing the same capsule id is rejected", async () => {
    const author = generateIdentity("autora");
    const thief = generateIdentity("impostor");
    const { capsule } = await seal({ author });
    expect(capsule.header.author).toBe(author.publicKey);

    // the thief signs exactly what the author signed, and swaps the author block
    const message = concatBytes(utf8("chronos/v1/author"), fromHex(capsule.id));
    const stolen: Capsule = { ...capsule, author: { publicKey: thief.publicKey, signature: toBase64Url(sign(thief, message)) } };
    await rejects(openCapsule(stolen, { client: offlineClient() }), "TAMPERED");

    // rewriting the header to name the thief changes the id and breaks the encryption
    const rewritten = JSON.parse(JSON.stringify(capsule)) as Capsule;
    rewritten.header.author = thief.publicKey;
    rewritten.id = computeCapsuleId(rewritten);
    rewritten.author = { publicKey: thief.publicKey, signature: toBase64Url(sign(thief, concatBytes(utf8("chronos/v1/author"), fromHex(rewritten.id)))) };
    await rejects(openCapsule(rewritten, { client: offlineClient() }), "TAMPERED");

    // stripping the signature of a signed capsule, or adding one to an unsigned capsule, is detected too
    const { author: _gone, ...stripped } = capsule;
    await rejects(openCapsule(stripped as Capsule, { client: offlineClient() }), "TAMPERED");
    const { capsule: unsigned } = await seal();
    const claimed: Capsule = { ...unsigned, author: { publicKey: thief.publicKey, signature: toBase64Url(sign(thief, concatBytes(utf8("chronos/v1/author"), fromHex(unsigned.id)))) } };
    await rejects(openCapsule(claimed, { client: offlineClient() }), "TAMPERED");
  });
});

describe("a capsule that could not be opened is refused when sealing", () => {
  const dev = devNetwork("sellado");
  it("normalises the key and rejects malformed or inconsistent networks", async () => {
    const upper: BeaconNetwork = { ...dev.net, publicKey: dev.net.publicKey.toUpperCase() };
    const { capsule } = await seal({ network: upper });
    expect(capsule.header.unlock.locks[0]!.network.publicKey).toBe(dev.net.publicKey);
    const client = offlineClient([dev.beacon(BEACON.round)], [dev.net]);
    expect(fromUtf8((await openCapsule(capsule, { client })).data)).toBe("contenido");

    const { scheme: _s, ...noScheme } = dev.net;
    await rejects(seal({ network: noScheme as BeaconNetwork }), "INVALID_ARGUMENT");
    await rejects(seal({ network: { ...dev.net, period: 2.5 } }), "INVALID_ARGUMENT");
    await rejects(seal({ network: { ...dev.net, chainHash: "ab".repeat(32) } }), "INVALID_ARGUMENT");
    await rejects(seal({ network: { ...dev.net, publicKey: INFINITY_G2 } }), "INVALID_ARGUMENT");
  });

  it("does not count one committee twice", async () => {
    const twin = defineNetwork({ name: "gemela", publicKey: dev.net.publicKey, period: 7, genesisTime: dev.net.genesisTime });
    await rejects(sealCapsule({ data: utf8("x"), unlockAt: SEAL_NOW + 3600_000, now: SEAL_NOW, networks: [dev.net, twin] }), "INVALID_ARGUMENT");
  });
});

describe("points at infinity", () => {
  it("are not accepted as a network key or inside a time lock", () => {
    throwsCode(() => defineNetwork({ name: "nadie", publicKey: INFINITY_G2, period: 3, genesisTime: 1 }), "INVALID_FORMAT");
    throwsCode(() => ibeEncrypt(INFINITY_G2, 5, randomBytes(32)), "INVALID_ARGUMENT");
    const sk = randomScalar();
    const ct = ibeEncrypt(publicKeyFor(sk), 5, randomBytes(32));
    throwsCode(() => ibeDecrypt("c0" + "00".repeat(47), ct), "TAMPERED");
    throwsCode(() => ibeDecrypt(BEACON.signature, { ...ct, u: fromHex(INFINITY_G2) }), "TAMPERED");
  });
});

describe("network identity", () => {
  it("an unknown network cannot use the name of a known one", async () => {
    const fake = defineNetwork({ name: "quicknet", publicKey: publicKeyFor(randomScalar()), period: 3, genesisTime: QUICKNET.genesisTime });
    throwsCode(() => resolveNetwork(networkParams(fake)), "TAMPERED");
    throwsCode(() => registerNetwork(fake), "INVALID_ARGUMENT");
    await rejects(seal({ network: fake }), "INVALID_ARGUMENT");
  });

  it("a file cannot rename a known network or redirect its relays", () => {
    const returned = registerNetwork({ ...QUICKNET, name: "otra", relays: ["https://attacker.example"] });
    expect(returned).toEqual(QUICKNET);
    expect(knownNetworks().find((n) => n.chainHash === QUICKNET.chainHash)).toEqual(QUICKNET);
  });
});

describe("relays cannot block opening", () => {
  it("accepts 0x-prefixed or upper-case signatures and stores them in canonical form", async () => {
    const odd = { round: BEACON.round, signature: "0x" + BEACON.signature.toUpperCase(), randomness: BEACON.randomness.toUpperCase() };
    expect(verifyBeacon(odd)).toBe(true);
    const client = new BeaconClient({
      relays: ["https://relay.test"],
      fetch: (async () => new Response(JSON.stringify(odd))) as typeof fetch,
    });
    const { capsule } = await seal();
    expect(fromUtf8((await openCapsule(capsule, { client })).data)).toBe("contenido");
    expect((await client.get(BEACON.round)).signature).toBe(BEACON.signature);
  });

  it("gives up on a relay that stalls after the headers and tries the next one", async () => {
    const stalled = new Response(new ReadableStream({ start() {} })); // headers arrive, the body never does
    const client = new BeaconClient({
      relays: ["https://stalls.test", "https://honest.test"],
      timeoutMs: 300,
      fetch: (async (url: string | URL) =>
        String(url).includes("stalls") ? stalled : new Response(JSON.stringify(BEACON))) as typeof fetch,
    });
    const started = Date.now();
    expect((await client.get(BEACON.round)).signature).toBe(BEACON.signature);
    expect(Date.now() - started).toBeLessThan(3000);
  });
});

describe("untrusted capsule files", () => {
  it("are refused with a clear error, whatever is wrong with them", async () => {
    const { capsule } = await seal({ recipients: [generateIdentity().pqPublicKey] });
    const broken = (edit: (c: any) => void) => {
      const c = JSON.parse(JSON.stringify(capsule));
      edit(c);
      return JSON.stringify(c);
    };
    const cases: Array<(c: any) => void> = [
      (c) => (c.slots = [null]),
      (c) => (c.payload.data = 5),
      (c) => (c.author = {}),
      (c) => (c.header.unlock.locks[0].round = Number.MAX_SAFE_INTEGER),
      (c) => (c.header.meta.title = { toString: 1 }),
      (c) => (c.header.meta.tags = "x"),
      (c) => (c.header.policy.recipients = [42]),
      (c) => (c.timeLocks = [null]),
      (c) => (c.header.unlock.locks = []),
      (c) => (c.payload.size = -1),
    ];
    for (const edit of cases) throwsCode(() => parseCapsule(broken(edit)), "INVALID_FORMAT");
    for (const text of ["null", "[]", '"x"', "{}"]) throwsCode(() => parseCapsule(text), "INVALID_FORMAT");
  });

  it("report a malformed time lock as such, not as a network problem", async () => {
    const { capsule } = await seal();
    const c = JSON.parse(JSON.stringify(capsule)) as Capsule;
    c.timeLocks[0]!.u = toBase64Url(fromHex(INFINITY_G2));
    c.id = computeCapsuleId(c);
    await rejects(openCapsule(c, { client: offlineClient() }), "TAMPERED");
    const d = JSON.parse(JSON.stringify(capsule)) as Capsule;
    (d.header.unlock.locks[0]!.network as { scheme: string }).scheme = "otro-esquema";
    d.id = computeCapsuleId(d);
    await rejects(openCapsule(d, { client: offlineClient() }), "INVALID_FORMAT");
  });

  it("status of a far-future capsule is still a valid date", async () => {
    const far = Date.UTC(9000, 0, 1);
    const { capsule } = await sealCapsule({ data: utf8("x"), unlockAt: far });
    expect(capsuleStatus(capsule).unlockTime.toISOString()).toMatch(/^9000-/);
    throwsCode(() => roundTime(Number.MAX_SAFE_INTEGER), "INVALID_ARGUMENT");
  });
});

describe("streaming", () => {
  it("seals correctly when the source reuses one buffer for every chunk", async () => {
    const content = randomBytes(200_000);
    const source = function* () {
      const shared = new Uint8Array(30_000); // a typical read loop: same buffer, new contents
      for (let i = 0; i < content.length; i += shared.length) {
        const n = Math.min(shared.length, content.length - i);
        shared.set(content.subarray(i, i + n));
        yield shared.subarray(0, n);
      }
    };
    const out: Uint8Array[] = [];
    const { capsule } = await sealCapsuleStream({ source, sink: (c) => void out.push(c.slice()), round: BEACON.round, now: SEAL_NOW });
    const got: Uint8Array[] = [];
    await openCapsuleStream(capsule, { client: offlineClient(), ciphertext: out, sink: (c) => void got.push(c.slice()) });
    expect(concatBytes(...got)).toEqual(content);
  });
});

describe("passphrase boxes from untrusted files", () => {
  it("refuse costly or malformed parameters with a clear error", async () => {
    const file = await lockIdentity(generateIdentity(), "passphrase", { n: 1024 });
    const box = file.encrypted!;
    const variants: unknown[] = [
      { ...box, n: 1 << 20, r: 16 },
      { ...box, r: 1.5 },
      { ...box, p: 0 },
      { ...box, n: 1000 },
      { ...box, salt: 7 },
      { ...box, kdf: "pbkdf2" },
    ];
    for (const v of variants) {
      await rejects(unlockIdentity({ ...file, encrypted: v as typeof box }, "passphrase"), "INVALID_FORMAT");
    }
    expect((await unlockIdentity(file, "passphrase")).publicKey).toBe(file.publicKey);
  });
});

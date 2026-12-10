import { describe, expect, it } from "vitest";
import {
  CHUNK_SIZE,
  ChronosError,
  QUICKNET,
  StreamDecryptor,
  StreamEncryptor,
  bidCommitment,
  canonicalJson,
  combineShares,
  computeCommitment,
  concatBytes,
  decodePublicKey,
  defineNetwork,
  exportIdentity,
  fromBase64,
  fromHex,
  generateIdentity,
  hex0x,
  ibeDecrypt,
  ibeEncrypt,
  importIdentity,
  isEncryptedIdentity,
  keccak256,
  lockIdentity,
  networkParams,
  openKeySlot,
  parseDuration,
  parseNetwork,
  parseTimelock,
  publicKeyFor,
  randomBytes,
  randomScalar,
  resolveNetwork,
  roundAt,
  roundForUnlock,
  roundTime,
  sealToRecipient,
  signRound,
  splitSecret,
  streamCiphertextSize,
  streamDecrypt,
  streamEncrypt,
  timelockDecrypt,
  timelockEncrypt,
  toBase64,
  toBase64Url,
  toHex,
  unlockIdentity,
  utf8,
  verifyBeacon,
} from "../src/index.js";
import { BEACON, devNetwork, offlineClient } from "./fixtures.js";

const expectCode = (fn: () => unknown, code: string) => {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(ChronosError);
    expect((e as ChronosError).code).toBe(code);
    return;
  }
  throw new Error(`expected ${code}`);
};

describe("encoding", () => {
  it("base64 / base64url round-trip for all small lengths", () => {
    for (let n = 0; n < 70; n++) {
      const b = randomBytes(n);
      expect(fromBase64(toBase64(b))).toEqual(b);
      expect(fromBase64(toBase64Url(b))).toEqual(b);
      expect(toBase64(b)).toBe(Buffer.from(b).toString("base64"));
    }
  });
  it("hex round-trip and validation", () => {
    const b = randomBytes(33);
    expect(fromHex(toHex(b))).toEqual(b);
    expect(fromHex("0x" + toHex(b))).toEqual(b);
    expect(() => fromHex("abc")).toThrow();
    expect(() => fromHex("zz")).toThrow();
  });
  it("canonical JSON sorts keys and drops undefined", () => {
    expect(canonicalJson({ b: 1, a: { d: undefined, c: [1, "x"] } })).toBe('{"a":{"c":[1,"x"]},"b":1}');
  });
});

describe("round / time math", () => {
  it("round 1 is genesis and times are consistent", () => {
    expect(roundTime(1)).toBe(QUICKNET.genesisTime * 1000);
    expect(roundAt(roundTime(1000))).toBe(1000);
    expect(roundAt(roundTime(1000) + 2999)).toBe(1000);
  });
  it("roundForUnlock never opens early", () => {
    for (const t of [Date.UTC(2030, 0, 1), Date.UTC(2030, 0, 1) + 1, Date.UTC(2030, 0, 1) + 1500]) {
      const r = roundForUnlock(t);
      expect(roundTime(r)).toBeGreaterThanOrEqual(t);
      expect(roundTime(r) - t).toBeLessThan(QUICKNET.period * 1000);
    }
  });
  it("parses durations", () => {
    expect(parseDuration("90s")).toBe(90_000);
    expect(parseDuration("2d")).toBe(172_800_000);
    expect(() => parseDuration("soon")).toThrow(ChronosError);
  });
});

describe("beacon verification", () => {
  it("accepts a genuine quicknet beacon", () => {
    expect(verifyBeacon(BEACON)).toBe(true);
  });
  it("rejects a beacon for the wrong round or with altered randomness", () => {
    expect(verifyBeacon({ ...BEACON, round: BEACON.round + 1 })).toBe(false);
    expect(verifyBeacon({ ...BEACON, randomness: "00".repeat(32) })).toBe(false);
  });
});

describe("identity-based time lock (own implementation)", () => {
  it("opens with the genuine quicknet signature of the round, and only that round", () => {
    const key = randomBytes(32);
    const ct = ibeEncrypt(QUICKNET.publicKey, BEACON.round, key);
    expect(ibeDecrypt(BEACON.signature, ct)).toEqual(key);
    // a ciphertext for the next round does not open with the signature of this one
    expectCode(() => ibeDecrypt(BEACON.signature, ibeEncrypt(QUICKNET.publicKey, BEACON.round + 1, key)), "TAMPERED");
  });
  it("works for any network key, and a signature from another network is useless", () => {
    const a = randomScalar();
    const b = randomScalar();
    const key = randomBytes(32);
    const ct = ibeEncrypt(publicKeyFor(a), 7, key);
    expect(ibeDecrypt(signRound(a, 7), ct)).toEqual(key);
    expectCode(() => ibeDecrypt(signRound(b, 7), ct), "TAMPERED");
    expectCode(() => ibeDecrypt(signRound(a, 8), ct), "TAMPERED");
  });
  it("is randomized and rejects any modified ciphertext (CCA check)", () => {
    const sk = randomScalar();
    const key = randomBytes(32);
    const c1 = ibeEncrypt(publicKeyFor(sk), 3, key);
    const c2 = ibeEncrypt(publicKeyFor(sk), 3, key);
    expect(toHex(c1.u)).not.toBe(toHex(c2.u));
    const sig = signRound(sk, 3);
    for (const field of ["v", "w"] as const) {
      const bad = { ...c1, [field]: c1[field].map((x, i) => (i === 5 ? x ^ 1 : x)) };
      expectCode(() => ibeDecrypt(sig, bad), "TAMPERED");
    }
    expectCode(() => ibeDecrypt(sig, { ...c1, u: c2.u }), "TAMPERED");
    expectCode(() => ibeDecrypt(sig, { ...c1, u: new Uint8Array(96) }), "TAMPERED");
    expect(() => ibeEncrypt(publicKeyFor(sk), 3, randomBytes(31))).toThrow(ChronosError);
  });
  it("time-lock blobs round-trip and expose their target", async () => {
    const dev = devNetwork("blob");
    const blob = timelockEncrypt(utf8("oferta"), 42, dev.net);
    expect(parseTimelock(blob)).toEqual({ chainHash: dev.net.chainHash, round: 42 });
    const client = offlineClient([dev.beacon(42)], [dev.net]);
    expect(await timelockDecrypt(blob, client)).toEqual(utf8("oferta"));
    const flipped = blob.slice();
    flipped[blob.length - 1]! ^= 1;
    await expect(timelockDecrypt(flipped, client)).rejects.toMatchObject({ code: "TAMPERED" });
  });
});

describe("networks", () => {
  it("defines self-certifying networks and refuses inconsistent ones", () => {
    const net = defineNetwork({ name: "mine", publicKey: publicKeyFor(randomScalar()), period: 5, genesisTime: 1_700_000_000 });
    expect(parseNetwork(JSON.stringify(net)).chainHash).toBe(net.chainHash);
    expect(resolveNetwork(networkParams(net)).relays).toEqual([]);
    expect(() => parseNetwork({ ...net, period: 6 })).toThrow(ChronosError);
    // nobody can claim to be quicknet with another key
    expectCode(() => resolveNetwork({ ...networkParams(QUICKNET), publicKey: net.publicKey }), "TAMPERED");
    expect(() => defineNetwork({ name: "bad", publicKey: "00".repeat(96), period: 3, genesisTime: 1 })).toThrow(ChronosError);
  });
});

describe("shamir", () => {
  it("any t of n shares recover the secret; t-1 do not", () => {
    const secret = randomBytes(32);
    const shares = splitSecret(secret, 5, 3);
    const combos = [
      [0, 1, 2],
      [0, 2, 4],
      [1, 3, 4],
      [4, 3, 2],
    ];
    for (const c of combos) expect(combineShares(c.map((i) => shares[i]!))).toEqual(secret);
    expect(combineShares([shares[0]!, shares[1]!])).not.toEqual(secret);
  });
  it("rejects duplicated shares", () => {
    const s = splitSecret(randomBytes(4), 3, 2);
    expect(() => combineShares([s[0]!, s[0]!])).toThrow(ChronosError);
  });
});

describe("chunked AEAD", () => {
  const key = randomBytes(32);
  const prefix = randomBytes(7);
  const aad = utf8("aad");
  it("round-trips at every chunk boundary", () => {
    for (const n of [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE, 2 * CHUNK_SIZE + 17]) {
      const pt = randomBytes(n);
      const ct = streamEncrypt(key, prefix, pt, aad);
      expect(ct.length).toBe(streamCiphertextSize(n));
      expect(streamDecrypt(key, prefix, ct, aad)).toEqual(pt);
    }
  });
  it("gives the same result whatever the size of the pieces fed in", () => {
    const pt = randomBytes(3 * CHUNK_SIZE + 5);
    const whole = streamEncrypt(key, prefix, pt, aad);
    const enc = new StreamEncryptor(key, prefix, aad);
    const out: Uint8Array[] = [];
    for (let i = 0; i < pt.length; i += 50_001) out.push(enc.update(pt.subarray(i, i + 50_001)));
    out.push(enc.final());
    expect(concatBytes(...out)).toEqual(whole);
    const dec = new StreamDecryptor(key, prefix, aad);
    const back: Uint8Array[] = [];
    for (let i = 0; i < whole.length; i += 70_003) back.push(dec.update(whole.subarray(i, i + 70_003)));
    back.push(dec.final());
    expect(concatBytes(...back)).toEqual(pt);
  });
  it("detects truncation, reordering and a wrong AAD", () => {
    const pt = randomBytes(2 * CHUNK_SIZE + 100);
    const ct = streamEncrypt(key, prefix, pt, aad);
    const C = CHUNK_SIZE + 16;
    expectCode(() => streamDecrypt(key, prefix, ct.subarray(0, 2 * C), aad), "TAMPERED"); // last chunk dropped
    expectCode(
      () => streamDecrypt(key, prefix, concatBytes(ct.subarray(C, 2 * C), ct.subarray(0, C), ct.subarray(2 * C)), aad),
      "TAMPERED",
    );
    expectCode(() => streamDecrypt(key, prefix, ct, utf8("other")), "TAMPERED");
    expectCode(() => streamDecrypt(key, prefix, new Uint8Array(3), aad), "TAMPERED");
  });
});

describe("identities and key slots", () => {
  it("public key round-trip with checksum", () => {
    const id = generateIdentity("alice");
    const decoded = decodePublicKey(id.publicKey);
    expect(decoded.signingKey).toEqual(id.signingKey);
    expect(decoded.boxKey).toEqual(id.boxKey);
    const typo = id.publicKey.slice(0, 12) + (id.publicKey[12] === "A" ? "B" : "A") + id.publicKey.slice(13);
    expect(() => decodePublicKey(typo)).toThrow(/checksum|curve/);
  });
  it("identity file export/import", () => {
    const id = generateIdentity("bob");
    const back = importIdentity(JSON.stringify(exportIdentity(id)));
    expect(back.publicKey).toBe(id.publicKey);
    expect(back.secretKey).toEqual(id.secretKey);
  });
  it("slot opens only for its recipient and only with the same AAD", () => {
    const alice = generateIdentity();
    const eve = generateIdentity();
    const aad = utf8("header");
    const secret = randomBytes(32);
    const slot = sealToRecipient(alice.publicKey, secret, aad);
    expect(openKeySlot(slot, alice, aad)).toEqual(secret);
    expect(() => openKeySlot(slot, eve, aad)).toThrow(/another key/);
    expect(() => openKeySlot(slot, alice, utf8("other"))).toThrow(/authenticated decryption failed/);
  });
});

describe("encrypted identity files", () => {
  it("locks with a passphrase and unlocks only with the same one", async () => {
    const id = generateIdentity("carol");
    const file = await lockIdentity(id, "correct horse", { n: 1024 });
    expect(file.secretKey).toBeUndefined();
    expect(JSON.stringify(file)).not.toContain(toBase64Url(id.secretKey));
    expect(isEncryptedIdentity(file)).toBe(true);
    expect((await unlockIdentity(JSON.stringify(file), "correct horse")).secretKey).toEqual(id.secretKey);
    await expect(unlockIdentity(file, "wrong")).rejects.toMatchObject({ code: "WRONG_PASSPHRASE" });
    await expect(unlockIdentity(file)).rejects.toMatchObject({ code: "WRONG_PASSPHRASE" });
    expectCode(() => importIdentity(file), "WRONG_PASSPHRASE");
    // plain files still load through the same entry point
    expect((await unlockIdentity(exportIdentity(id))).publicKey).toBe(id.publicKey);
  });
  it("refuses abusive key-derivation parameters", async () => {
    const file = await lockIdentity(generateIdentity(), "x", { n: 1024 });
    const abusive = { ...file, encrypted: { ...file.encrypted!, n: 1 << 24 } };
    await expect(unlockIdentity(abusive, "x")).rejects.toMatchObject({ code: "INVALID_FORMAT" });
  });
});

describe("commitments (Solidity-compatible)", () => {
  it("keccak256 matches the known empty-string hash", () => {
    expect(hex0x(keccak256(new Uint8Array()))).toBe("0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  });
  it("commitment = keccak256(salt || data)", () => {
    const salt = new Uint8Array(32);
    expect(computeCommitment(salt, new Uint8Array())).toBe(hex0x(keccak256(salt)));
  });
  it("bid commitment = keccak256(abi.encode(address,uint256,bytes32))", () => {
    // abi.encode(0x…01, 1, bytes32(0)): 96 bytes
    const enc = new Uint8Array(96);
    enc[31] = 1;
    enc[63] = 1;
    expect(bidCommitment("0x0000000000000000000000000000000000000001", 1n, new Uint8Array(32))).toBe(hex0x(keccak256(enc)));
  });
});

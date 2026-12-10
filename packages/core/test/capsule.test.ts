import { describe, expect, it } from "vitest";
import {
  CHUNK_SIZE,
  ChronosError,
  QUICKNET,
  beaconToEvm,
  capsuleStatus,
  checkIntegrity,
  concatBytes,
  encodeNetworkPublicKey,
  extractShare,
  fromUtf8,
  generateIdentity,
  hashToCurveVectors,
  networkParams,
  openBid,
  openCapsule,
  openCapsuleStream,
  oracleArgs,
  parseCapsule,
  randomBytes,
  roundForUnlock,
  roundTime,
  sealBid,
  sealCapsule,
  sealCapsuleStream,
  serializeCapsule,
  unlockTimeOf,
  utf8,
  verifyCommitment,
  type Capsule,
} from "../src/index.js";
import { BEACON, SEAL_NOW, devNetwork, offlineClient } from "./fixtures.js";

const expectCode = async (p: Promise<unknown>, code: string) => {
  await expect(p).rejects.toBeInstanceOf(ChronosError);
  await expect(p).rejects.toMatchObject({ code });
};

const seal = (o: Partial<Parameters<typeof sealCapsule>[0]> = {}) =>
  sealCapsule({ data: utf8("The secret of time"), round: BEACON.round, now: SEAL_NOW, ...o });

describe("public capsule", () => {
  it("seals offline and opens with the beacon of the round", async () => {
    const { capsule } = await seal({ title: "Public capsule", filename: "note.txt", mime: "text/plain" });
    expect(capsule.header.policy).toEqual({ kind: "public" });
    expect(capsule.slots).toHaveLength(0);
    expect(capsule.header.unlock.locks).toEqual([{ network: networkParams(QUICKNET), round: BEACON.round }]);
    expect(capsule.timeLocks).toHaveLength(1);

    const reparsed = parseCapsule(serializeCapsule(capsule));
    const out = await openCapsule(reparsed, { client: offlineClient() });
    expect(fromUtf8(out.data)).toBe("The secret of time");
    expect(out.filename).toBe("note.txt");
    expect(out.mime).toBe("text/plain");
    expect(verifyCommitment(capsule.header.commitment.value, out.salt, out.revealData)).toBe(true);
  });

  it("refuses to open before the unlock round (LOCKED)", async () => {
    const future = Date.now() + 3600_000;
    const { capsule } = await sealCapsule({ data: utf8("x"), unlockAt: future });
    await expectCode(openCapsule(capsule, { client: offlineClient() }), "LOCKED");
    const st = capsuleStatus(capsule);
    expect(st.unlocked).toBe(false);
    expect(st.unlockTime.getTime()).toBeGreaterThanOrEqual(future);
    expect(st.unknownNetworks).toEqual([]);
  });

  it("rejects unlock times in the past", async () => {
    await expectCode(sealCapsule({ data: utf8("x"), unlockAt: Date.now() - 1000 }), "INVALID_ARGUMENT");
    await expectCode(sealCapsule({ data: utf8("x") }), "INVALID_ARGUMENT");
  });

  it("detects tampering with the header, payload or time lock", async () => {
    const { capsule } = await seal({ title: "original" });
    const open = (c: Capsule) => openCapsule(c, { client: offlineClient() });
    const clone = (): Capsule => JSON.parse(JSON.stringify(capsule)) as Capsule;
    const reId = async (c: Capsule) => {
      const { computeCapsuleId } = await import("../src/index.js");
      c.id = computeCapsuleId(c);
      return c;
    };

    const a = clone();
    a.header.meta.title = "cambiado";
    await expectCode(open(a), "TAMPERED"); // id mismatch
    await expectCode(open(await reId(a)), "TAMPERED"); // header is the AEAD's AAD

    // moving the unlock to an earlier round cannot help, even holding that round's beacon:
    // the lock was made for the original round
    const dev = devNetwork("dev");
    const { capsule: onDev } = await seal({ network: dev.net });
    const devClient = () => offlineClient([dev.beacon(BEACON.round - 1), dev.beacon(BEACON.round)], [dev.net]);
    expect(fromUtf8((await openCapsule(onDev, { client: devClient() })).data)).toBe("The secret of time");
    const b = JSON.parse(JSON.stringify(onDev)) as Capsule;
    b.header.unlock.locks[0]!.round = BEACON.round - 1;
    await expectCode(openCapsule(await reId(b), { client: devClient() }), "TAMPERED");

    const c = clone();
    c.payload.data = c.payload.data!.slice(0, -8) + "AAAAAAA=";
    await expectCode(open(c), "TAMPERED");

    const d = clone();
    d.timeLocks[0]!.w = d.timeLocks[0]!.w.replace(/^./, (ch) => (ch === "A" ? "B" : "A"));
    await expectCode(open(await reId(d)), "TAMPERED");

    // a capsule cannot claim a known network with a different key
    const e = clone();
    e.header.unlock.locks[0]!.network.publicKey = devNetwork("evil").net.publicKey;
    await expectCode(open(await reId(e)), "TAMPERED");

    expect(checkIntegrity(a).idValid).toBe(true); // `a` was re-identified above
    expect(checkIntegrity(clone()).idValid).toBe(true);
  });

  it("supports detached payloads", async () => {
    const { capsule, ciphertext } = await seal({ detached: true, uri: "ipfs://bafy..." });
    expect(capsule.payload.data).toBeUndefined();
    await expectCode(openCapsule(capsule, { client: offlineClient() }), "INVALID_ARGUMENT");
    const out = await openCapsule(capsule, { client: offlineClient(), ciphertext });
    expect(fromUtf8(out.data)).toBe("The secret of time");
  });

  it("verifies the author signature", async () => {
    const author = generateIdentity("autora");
    const { capsule } = await seal({ author });
    expect((await openCapsule(capsule, { client: offlineClient() })).authorVerified).toBe(true);
    const forged: Capsule = { ...capsule, author: { ...capsule.author!, publicKey: generateIdentity().publicKey } };
    await expectCode(openCapsule(forged, { client: offlineClient() }), "TAMPERED");
    const { capsule: unsigned } = await seal();
    expect((await openCapsule(unsigned, { client: offlineClient() })).authorVerified).toBe(false);
  });

  it("full reveal mode commits to the content itself", async () => {
    const { capsule } = await seal({ reveal: "full" });
    const out = await openCapsule(capsule, { client: offlineClient() });
    expect(out.revealData).toEqual(out.data);
  });
});

describe("recipient capsule (time AND identity)", () => {
  it("opens for any listed recipient, never for others", async () => {
    const ana = generateIdentity("ana");
    const luis = generateIdentity("luis");
    const eva = generateIdentity("eva");
    const { capsule } = await seal({ recipients: [ana.pqPublicKey, luis.pqPublicKey] });
    expect(capsule.header.policy.kind).toBe("anyOf");
    for (const id of [ana, luis]) {
      const out = await openCapsule(capsule, { identities: [id], client: offlineClient() });
      expect(fromUtf8(out.data)).toBe("The secret of time");
    }
    await expectCode(openCapsule(capsule, { identities: [eva], client: offlineClient() }), "NOT_RECIPIENT");
    await expectCode(openCapsule(capsule, { client: offlineClient() }), "NOT_RECIPIENT");
  });

  it("a recipient still cannot open before the unlock time", async () => {
    const ana = generateIdentity();
    const { capsule } = await sealCapsule({ data: utf8("x"), unlockAt: Date.now() + 3600_000, recipients: [ana.pqPublicKey] });
    await expectCode(openCapsule(capsule, { identities: [ana], client: offlineClient() }), "LOCKED");
  });

  it("rejects duplicate recipients and bad thresholds", async () => {
    const ana = generateIdentity();
    await expectCode(seal({ recipients: [ana.pqPublicKey, ana.pqPublicKey] }), "INVALID_ARGUMENT");
    await expectCode(seal({ recipients: [ana.pqPublicKey], threshold: 2 }), "INVALID_ARGUMENT");
    await expectCode(seal({ threshold: 2 }), "INVALID_ARGUMENT");
  });
});

describe("threshold capsule (m-of-n)", () => {
  it("2-of-3 heirs: one alone fails, two together succeed (directly or via shares)", async () => {
    const heirs = [generateIdentity("a"), generateIdentity("b"), generateIdentity("c")];
    const { capsule } = await seal({ recipients: heirs.map((h) => h.pqPublicKey), threshold: 2 });
    expect(capsule.header.policy).toMatchObject({ kind: "threshold", threshold: 2 });

    await expectCode(openCapsule(capsule, { identities: [heirs[0]!], client: offlineClient() }), "THRESHOLD_NOT_MET");
    const both = await openCapsule(capsule, { identities: [heirs[0]!, heirs[2]!], client: offlineClient() });
    expect(fromUtf8(both.data)).toBe("The secret of time");

    // heir b sends their share to heir a over a private channel
    const share = extractShare(capsule, heirs[1]!);
    const viaShare = await openCapsule(capsule, { identities: [heirs[0]!], shares: [share], client: offlineClient() });
    expect(fromUtf8(viaShare.data)).toBe("The secret of time");

    const { capsule: other } = await seal({ recipients: heirs.map((h) => h.pqPublicKey), threshold: 2 });
    await expectCode(openCapsule(other, { identities: [heirs[0]!], shares: [share], client: offlineClient() }), "INVALID_ARGUMENT");
  });
});

describe("several independent beacon networks (t-of-n time lock)", () => {
  const A = devNetwork("alfa");
  const B = devNetwork("beta", 5);
  const C = devNetwork("gamma", 30);
  const nets = [A.net, B.net, C.net];
  const unlockAt = SEAL_NOW + 3600_000;
  const rounds = nets.map((n) => roundForUnlock(unlockAt, n));
  const sealMulti = (o: Partial<Parameters<typeof sealCapsule>[0]> = {}) =>
    sealCapsule({ data: utf8("do not depend on a single network"), unlockAt, now: SEAL_NOW, networks: nets, timeThreshold: 2, ...o });

  it("needs the beacons of 2 of the 3 networks, whichever they are", async () => {
    const { capsule } = await sealMulti();
    expect(capsule.header.unlock.threshold).toBe(2);
    expect(capsule.timeLocks).toHaveLength(3);
    expect(capsule.header.unlock.locks.map((l) => l.round)).toEqual(rounds);
    expect(capsuleStatus(capsule).timeLock).toBe("2 of 3 networks (alfa, beta, gamma)");

    const beacons = [A.beacon(rounds[0]!), B.beacon(rounds[1]!), C.beacon(rounds[2]!)];
    for (const pair of [
      [0, 1],
      [0, 2],
      [1, 2],
    ]) {
      const client = offlineClient(pair.map((i) => beacons[i]!), nets);
      expect(fromUtf8((await openCapsule(capsule, { client })).data)).toBe("do not depend on a single network");
    }
    // one network alone (even if its whole committee colludes) cannot open it; the rounds are in the past
    // for this test, so the failure is "network unreachable", not "locked"
    await expectCode(openCapsule(capsule, { client: offlineClient([beacons[0]!], nets) }), "NETWORK");
  });

  it("opens for someone who has never heard of the networks, from the capsule alone", async () => {
    const { capsule } = await sealMulti();
    expect(capsuleStatus(capsule).unknownNetworks).toEqual(["alfa", "beta", "gamma"]);
    const stranger = offlineClient([], []);
    // beacons obtained out-of-band are verified against the keys embedded in the capsule
    stranger.addBeacon(A.beacon(rounds[0]!), A.net);
    stranger.addBeacon(C.beacon(rounds[2]!), C.net);
    expect(fromUtf8((await openCapsule(capsule, { client: stranger })).data)).toBe("do not depend on a single network");
    expect(() => stranger.addBeacon(A.beacon(rounds[0]!), B.net)).toThrow(ChronosError);
  });

  it("reports LOCKED while fewer than t rounds have been emitted", async () => {
    const later = Date.now() + 3600_000;
    const { capsule } = await sealCapsule({ data: utf8("x"), unlockAt: later, networks: nets, timeThreshold: 2 });
    const p = openCapsule(capsule, { client: offlineClient([], nets) });
    await expectCode(p, "LOCKED");
    await expect(p).rejects.toMatchObject({ details: { need: 2, have: 0 } });
    expect(unlockTimeOf(capsule.header.unlock)).toBeGreaterThanOrEqual(later);
  });

  it("defaults to a majority and validates the threshold", async () => {
    expect((await sealMulti({ timeThreshold: undefined })).capsule.header.unlock.threshold).toBe(2);
    await expectCode(sealMulti({ timeThreshold: 4 }), "INVALID_ARGUMENT");
    await expectCode(sealMulti({ networks: [A.net, A.net] }), "INVALID_ARGUMENT");
    await expectCode(sealMulti({ unlockAt: undefined, round: 5 }), "INVALID_ARGUMENT");
  });

  it("combines with recipients: time AND identity", async () => {
    const ana = generateIdentity();
    const { capsule } = await sealMulti({ recipients: [ana.pqPublicKey], timeThreshold: 3 });
    const client = offlineClient([A.beacon(rounds[0]!), B.beacon(rounds[1]!), C.beacon(rounds[2]!)], nets);
    await expectCode(openCapsule(capsule, { client }), "NOT_RECIPIENT");
    expect(fromUtf8((await openCapsule(capsule, { client, identities: [ana] })).data)).toBe("do not depend on a single network");
    expect(unlockTimeOf(capsule.header.unlock)).toBe(Math.max(...nets.map((n, k) => roundTime(rounds[k]!, n))));
  });
});

describe("streaming (large payloads)", () => {
  const content = randomBytes(3 * CHUNK_SIZE + 1234);
  const pieces = (b: Uint8Array, n: number) =>
    function* () {
      for (let i = 0; i < b.length; i += n) yield b.subarray(i, i + n);
    };

  it("seals and opens without holding the payload, and matches the in-memory format", async () => {
    const ana = generateIdentity();
    const out: Uint8Array[] = [];
    const { capsule, contentSize } = await sealCapsuleStream({
      source: pieces(content, 40_000),
      sink: (c) => void out.push(c),
      round: BEACON.round,
      now: SEAL_NOW,
      recipients: [ana.pqPublicKey],
      filename: "video.bin",
    });
    const ciphertext = concatBytes(...out);
    expect(contentSize).toBe(content.length);
    expect(capsule.payload.size).toBe(ciphertext.length);
    expect(capsule.payload.data).toBeUndefined();

    // the in-memory opener reads a streamed capsule
    const mem = await openCapsule(capsule, { identities: [ana], client: offlineClient(), ciphertext });
    expect(mem.data).toEqual(content);

    // and the streaming opener delivers the same bytes
    const got: Uint8Array[] = [];
    let name: string | undefined;
    const res = await openCapsuleStream(capsule, {
      identities: [ana],
      client: offlineClient(),
      ciphertext: pieces(ciphertext, 100_000)(),
      onInfo: (i) => void (name = i.filename),
      sink: (c) => void got.push(c),
    });
    expect(concatBytes(...got)).toEqual(content);
    expect(name).toBe("video.bin");
    expect(res.size).toBe(content.length);
    expect(verifyCommitment(capsule.header.commitment.value, res.salt, res.revealData)).toBe(true);
  });

  it("rejects a truncated or swapped ciphertext stream", async () => {
    const out: Uint8Array[] = [];
    const { capsule } = await sealCapsuleStream({ source: pieces(content, 65_536), sink: (c) => void out.push(c), round: BEACON.round, now: SEAL_NOW });
    const ciphertext = concatBytes(...out);
    const open = (ct: Uint8Array) =>
      openCapsuleStream(capsule, { client: offlineClient(), ciphertext: pieces(ct, 30_000)(), sink: () => {} });
    await expectCode(open(ciphertext.subarray(0, 2 * (CHUNK_SIZE + 16))), "TAMPERED");
    const flipped = ciphertext.slice();
    flipped[flipped.length - 1]! ^= 1;
    await expectCode(open(flipped), "TAMPERED");
  });

  it("refuses a source that changes between the two passes", async () => {
    let pass = 0;
    const source = () => pieces(pass++ === 0 ? content : randomBytes(content.length), 50_000)();
    await expectCode(sealCapsuleStream({ source, sink: () => {}, round: BEACON.round, now: SEAL_NOW }), "INVALID_ARGUMENT");
  });
});

describe("sealed bids", () => {
  it("round-trips a bid and matches the on-chain commitment", async () => {
    const bidder = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
    const sealed = sealBid(bidder, 1234567890123456789n, BEACON.round);
    const opened = await openBid(sealed.ciphertext, offlineClient());
    expect(opened.bidder).toBe(bidder.toLowerCase());
    expect(opened.amount).toBe(1234567890123456789n);
    expect(opened.salt).toBe(sealed.salt);
    expect(opened.commitment).toBe(sealed.commitment);
    await expectCode(openBid("0x1234", offlineClient()), "INVALID_FORMAT");
    await expectCode(openBid(sealBid(bidder, 1n, roundForUnlock(Date.now() + 3600_000)).ciphertext, offlineClient()), "LOCKED");
  });
});

describe("EVM encodings", () => {
  it("produces EIP-2537 sized points", () => {
    const ev = beaconToEvm(BEACON);
    expect(ev.signature.length).toBe(2 + 96);
    expect(ev.signaturePoint.length).toBe(2 + 256);
    expect(encodeNetworkPublicKey().length).toBe(2 + 512);
    expect(hashToCurveVectors(BEACON.round).point.length).toBe(2 + 256);
    expect(oracleArgs()[0]).toBe(`0x${QUICKNET.chainHash}`);
  });
});

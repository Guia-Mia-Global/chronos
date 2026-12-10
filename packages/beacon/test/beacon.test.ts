import { describe, expect, it } from "vitest";
import {
  BeaconClient,
  ChronosError,
  QUICKNET,
  fromUtf8,
  generateIdentity,
  openCapsule,
  roundAt,
  roundTime,
  sealCapsule,
  utf8,
  verifyRoundSignature,
  type Beacon,
  type Identity,
} from "@guiamia/chronos-core";
import {
  BeaconNode,
  aggregate,
  ceremonyHash,
  createDeal,
  createNodeFile,
  dealerSetup,
  finishCeremony,
  networkOf,
  openNodeFile,
  partialSign,
  signDeal,
  verifyDeal,
  verifyPartial,
  type Ceremony,
  type Deal,
} from "../src/index.js";

/** A real quicknet beacon, to combine the public network with our own. */
const QUICKNET_BEACON: Beacon = {
  round: 34416205,
  signature: "97d6de476505beb7da7c9c3bb5b123ca31edd050c0d9f4d6cdabd96b55e924d04ba5d20b9db79b10b1479bfc57f4f42b",
  randomness: "20474f0c88056bc97a25b4a3c192b6e59310ae52323af0a4ef2a719c10589286",
};

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return (e as ChronosError).code;
  }
  return "no error";
};

describe("threshold BLS", () => {
  const { keys, shares } = dealerSetup(5, 3);

  it("any 3 of 5 members produce the same, valid group signature", () => {
    const round = 99;
    const partials = shares.map((s) => partialSign(s, round));
    for (const p of partials) expect(verifyPartial(keys, round, p)).toBe(true);
    const sigs = [
      [0, 1, 2],
      [0, 3, 4],
      [4, 2, 1],
    ].map((pick) => aggregate(pick.map((i) => partials[i]!), 3));
    expect(new Set(sigs).size).toBe(1);
    expect(verifyRoundSignature(keys.publicKey, round, sigs[0]!)).toBe(true);
    expect(verifyRoundSignature(keys.publicKey, round + 1, sigs[0]!)).toBe(false);
  });

  it("fewer than the threshold cannot sign, and a wrong partial is caught", () => {
    const partials = shares.map((s) => partialSign(s, 7));
    expect(code(() => aggregate(partials.slice(0, 2), 3))).toBe("THRESHOLD_NOT_MET");
    expect(code(() => aggregate([partials[0]!, partials[0]!, partials[0]!], 3))).toBe("THRESHOLD_NOT_MET"); // duplicates do not count
    // two members alone produce something, but not the group signature
    expect(verifyRoundSignature(keys.publicKey, 7, aggregate(partials.slice(0, 2), 2))).toBe(false);
    expect(verifyPartial(keys, 7, { index: 2, signature: partials[0]!.signature })).toBe(false);
    expect(verifyPartial(keys, 8, partials[0]!)).toBe(false);
    expect(verifyPartial(keys, 7, { index: 9, signature: partials[0]!.signature })).toBe(false);
  });
});

function ceremonyFor(ids: Identity[], threshold: number, genesisTime = QUICKNET.genesisTime): Ceremony {
  return {
    type: "chronos-dkg-ceremony",
    name: "consorcio",
    period: 5,
    genesisTime,
    threshold,
    members: ids.map((id, i) => ({ index: i + 1, identity: id.publicKey, url: `http://node${i + 1}.test` })),
    nonce: "00112233445566778899aabbccddeeff",
  };
}

describe("key generation ceremony (no trusted dealer)", () => {
  const ids = [generateIdentity("a"), generateIdentity("b"), generateIdentity("c")];
  const c = ceremonyFor(ids, 2);
  const deals = ids.map((id) => createDeal(c, id));

  it("every member derives the same group key, and their shares sign for it", () => {
    const results = ids.map((id) => finishCeremony(c, id, deals));
    const [first] = results;
    for (const r of results) expect(r.keys).toEqual(first!.keys);
    expect(new Set(results.map((r) => r.share.secret)).size).toBe(3);
    expect(results.map((r) => r.share.index)).toEqual([1, 2, 3]);

    const round = 1234;
    const partials = results.map((r) => partialSign(r.share, round));
    for (const p of partials) expect(verifyPartial(first!.keys, round, p)).toBe(true);
    const sig = aggregate([partials[2]!, partials[0]!], 2);
    expect(verifyRoundSignature(first!.keys.publicKey, round, sig)).toBe(true);
    // the network that results is self-certifying
    expect(networkOf(c, first!.keys).chainHash).toMatch(/^[0-9a-f]{64}$/);
    expect(networkOf(c, first!.keys).relays).toEqual(["http://node1.test", "http://node2.test", "http://node3.test"]);
  });

  it("stops, naming the dealer, on a missing, forged or inconsistent deal", () => {
    const [a, b] = ids;
    expect(code(() => finishCeremony(c, a!, deals.slice(0, 2)))).toBe("THRESHOLD_NOT_MET");
    expect(code(() => finishCeremony(c, a!, [...deals, deals[0]!]))).toBe("INVALID_ARGUMENT");
    expect(code(() => finishCeremony(c, generateIdentity(), deals))).toBe("NOT_RECIPIENT");

    // a deal altered after signing
    const altered: Deal = { ...deals[1]!, commitments: [deals[2]!.commitments[0]!, deals[1]!.commitments[1]!] };
    expect(code(() => verifyDeal(c, altered))).toBe("TAMPERED");

    // member 2 signs a deal whose share for member 1 does not match its own commitments
    const other = createDeal(c, b!);
    const cheating = createDeal(c, b!);
    const { signature: _unused, ...body } = cheating;
    const cheat = signDeal({ ...body, shares: [other.shares[0]!, cheating.shares[1]!, cheating.shares[2]!] }, b!);
    verifyDeal(c, cheat); // publicly it looks fine...
    try {
      finishCeremony(c, a!, [deals[0]!, cheat, deals[2]!]);
      throw new Error("expected the ceremony to stop");
    } catch (e) {
      expect((e as ChronosError).code).toBe("TAMPERED"); // ...but member 1 catches it
      expect((e as ChronosError).details).toEqual({ dealer: 2 });
    }
    // a deal from another ceremony
    const elsewhere = createDeal({ ...c, nonce: "ff".repeat(16) }, a!);
    expect(code(() => verifyDeal(c, elsewhere))).toBe("TAMPERED");
    expect(ceremonyHash(c)).not.toBe(ceremonyHash({ ...c, threshold: 3 }));
  });

  it("node files keep the share, optionally encrypted", async () => {
    const { share, keys } = finishCeremony(c, ids[0]!, deals);
    const plain = await createNodeFile(c, keys, share);
    expect((await openNodeFile(JSON.stringify(plain))).share).toEqual(share);
    expect(plain.peers.map((p) => p.index)).toEqual([2, 3]);
    const locked = await createNodeFile(c, keys, share, "passphrase");
    expect(locked.share).toBeUndefined();
    expect((await openNodeFile(locked, "passphrase")).share).toEqual(share);
    await expect(openNodeFile(locked, "otra")).rejects.toMatchObject({ code: "WRONG_PASSPHRASE" });
    await expect(openNodeFile(locked)).rejects.toMatchObject({ code: "WRONG_PASSPHRASE" });
  });
});

describe("a committee as a time authority", () => {
  const ids = [generateIdentity(), generateIdentity(), generateIdentity()];
  const c = ceremonyFor(ids, 2);
  const deals = ids.map((id) => createDeal(c, id));
  const members = ids.map((id) => finishCeremony(c, id, deals));
  const network = networkOf(c, members[0]!.keys);
  const peers = c.members.map((m) => ({ index: m.index, url: m.url! }));

  /** Three nodes wired together in memory; `down` simulates members that are offline. */
  function committee(o: { down?: number[]; now?: () => number; liar?: number } = {}) {
    const nodes = new Map<string, BeaconNode>();
    const fetchImpl = (async (url: string | URL) => {
      const u = new URL(String(url));
      const node = nodes.get(u.origin);
      const index = peers.find((p) => p.url === u.origin)?.index ?? 0;
      if (!node || o.down?.includes(index)) throw new Error("connection refused");
      const { status, body } = await node.route("GET", u.pathname);
      if (o.liar === index && u.pathname.includes("/partial/")) {
        // a faulty member answers with the partial of another round
        const wrong = await node.route("GET", u.pathname.replace(/\d+$/, "1"));
        return new Response(JSON.stringify(wrong.body), { status: 200 });
      }
      return new Response(JSON.stringify(body), { status });
    }) as typeof fetch;
    members.forEach((m, i) => {
      nodes.set(peers[i]!.url, new BeaconNode({ network, keys: m.keys, share: m.share, peers, fetch: fetchImpl, now: o.now }));
    });
    return { nodes: [...nodes.values()], fetch: fetchImpl };
  }

  it("serves verifiable beacons while a threshold of members is up", async () => {
    const { nodes } = committee({ down: [3] });
    const round = roundAt(Date.now() - 60_000, network);
    const res = await nodes[0]!.route("GET", `/${network.chainHash}/public/${round}`);
    expect(res.status).toBe(200);
    const b = res.body as Beacon;
    expect(verifyRoundSignature(network.publicKey, round, b.signature)).toBe(true);
    // the same beacon whichever member assembles it
    expect(((await nodes[1]!.route("GET", `/${network.chainHash}/public/${round}`)).body as Beacon).signature).toBe(b.signature);

    const alone = committee({ down: [2, 3] });
    expect((await alone.nodes[0]!.route("GET", `/${network.chainHash}/public/${round}`)).status).toBe(503);
  });

  it("never signs a round before its time", async () => {
    const { nodes } = committee();
    const future = roundAt(Date.now() + 3600_000, network);
    for (const kind of ["public", "partial"]) {
      const res = await nodes[0]!.route("GET", `/${network.chainHash}/${kind}/${future}`);
      expect(res.status).toBe(425);
    }
    expect(() => nodes[0]!.partial(future)).toThrow(ChronosError);
    expect((await nodes[0]!.route("GET", `/${network.chainHash}/public/latest`)).status).toBe(200);
    expect((await nodes[0]!.route("GET", "/deadbeef/public/1")).status).toBe(404);
    expect((await nodes[0]!.route("POST", `/${network.chainHash}/public/1`)).status).toBe(405);
  });

  it("ignores a member that answers with wrong partials", async () => {
    const { nodes } = committee({ liar: 2 });
    const round = roundAt(Date.now() - 60_000, network);
    const res = await nodes[0]!.route("GET", `/${network.chainHash}/public/${round}`);
    expect(res.status).toBe(200); // member 3 was enough
    const both = committee({ liar: 2, down: [3] });
    expect((await both.nodes[0]!.route("GET", `/${network.chainHash}/public/${round}`)).status).toBe(503);
  });

  it("rejects a share that does not belong to the group", () => {
    const stranger = dealerSetup(3, 2);
    expect(() => new BeaconNode({ network, keys: members[0]!.keys, share: stranger.shares[0]!, peers })).toThrow(ChronosError);
  });

  it("locks a capsule that opens through our own nodes, with no third party involved", async () => {
    const { fetch: fetchImpl } = committee();
    const unlockAt = Date.now() - 30_000;
    const { capsule } = await sealCapsule({ data: utf8("own network"), unlockAt, now: unlockAt - 3600_000, network });
    const client = new BeaconClient({ network, fetch: fetchImpl });
    expect(fromUtf8((await openCapsule(capsule, { client })).data)).toBe("own network");

    // still locked for a capsule whose time has not come: the nodes refuse, and so does the client
    const later = await sealCapsule({ data: utf8("x"), unlockAt: Date.now() + 3600_000, network });
    await expect(openCapsule(later.capsule, { client })).rejects.toMatchObject({ code: "LOCKED" });
  });

  it("quicknet AND our committee: neither can open the capsule alone", async () => {
    const unlockAt = roundTime(QUICKNET_BEACON.round);
    const { capsule } = await sealCapsule({
      data: utf8("dos relojes independientes"),
      unlockAt,
      now: unlockAt - 3600_000,
      networks: [QUICKNET, network],
      timeThreshold: 2,
    });
    const offline = (async () => {
      throw new Error("offline");
    }) as typeof fetch;
    const up = committee();
    // route requests for our network to the nodes; quicknet relays are unreachable, its beacon is supplied by hand
    const mixed = (async (url: string | URL) => (String(url).startsWith("http://node") ? up.fetch(url) : offline(url))) as typeof fetch;

    const both = new BeaconClient({ networks: [network], beacons: [QUICKNET_BEACON], fetch: mixed });
    expect(fromUtf8((await openCapsule(capsule, { client: both })).data)).toBe("dos relojes independientes");

    // the League of Entropy alone (our committee silent) cannot open it...
    const onlyQuicknet = new BeaconClient({ networks: [network], beacons: [QUICKNET_BEACON], fetch: offline });
    await expect(openCapsule(capsule, { client: onlyQuicknet })).rejects.toMatchObject({ code: "NETWORK" });
    // ...and neither can our committee alone
    const onlyOurs = new BeaconClient({ networks: [network], fetch: mixed });
    await expect(openCapsule(capsule, { client: onlyOurs })).rejects.toMatchObject({ code: "NETWORK" });
  });

  it("serves over real HTTP", async () => {
    const { nodes } = committee();
    const server = await nodes[0]!.listen(0, "127.0.0.1");
    try {
      const { port } = server.address() as { port: number };
      const health = await (await fetch(`http://127.0.0.1:${port}/health`)).json();
      expect(health).toMatchObject({ ok: true });
      const info = await (await fetch(`http://127.0.0.1:${port}/${network.chainHash}/info`)).json();
      expect(info).toMatchObject({ chainHash: network.chainHash, threshold: 2, members: 3, member: 1 });
    } finally {
      server.close();
    }
  });
});

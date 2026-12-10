/** Regression tests for problems found in an independent review. Each one failed before its fix. */
import { describe, expect, it } from "vitest";
import { bls12_381 as bls } from "@noble/curves/bls12-381";
import {
  ChronosError,
  QUICKNET,
  fromHex,
  generateIdentity,
  randomScalar,
  sealToRecipient,
  utf8,
  type Identity,
} from "@guiamia/chronos-core";
import {
  BeaconNode,
  Fr,
  ceremonyHash,
  commit,
  createDeal,
  dealerSetup,
  evalPoly,
  finishCeremony,
  groupFingerprint,
  networkOf,
  parseG2,
  provePossession,
  signDeal,
  verifyDeal,
  verifyPossession,
  type Ceremony,
  type Deal,
  type G2Point,
} from "../src/index.js";

const G2 = bls.G2.ProjectivePoint;
const scalarBytes = (s: bigint) => fromHex(s.toString(16).padStart(64, "0"));
const shareAad = (ceremony: string, dealer: number, to: number) => utf8(`chronos/dkg/v1/${ceremony}/${dealer}/${to}`);

function ceremonyFor(ids: Identity[], threshold: number, genesisTime = QUICKNET.genesisTime): Ceremony {
  return {
    type: "chronos-dkg-ceremony",
    name: "consorcio",
    period: 5,
    genesisTime,
    threshold,
    members: ids.map((id, i) => ({ index: i + 1, identity: id.publicKey, url: `http://node${i + 1}.test` })),
    nonce: "0f".repeat(16),
  };
}

/** Builds a signed deal from explicit commitments and shares, the way a cheating member would. */
function craftDeal(c: Ceremony, dealer: Identity, index: number, commitments: G2Point[], shares: bigint[], proof: Deal["proof"]): Deal {
  const ceremony = ceremonyHash(c);
  return signDeal(
    {
      type: "chronos-dkg-deal",
      ceremony,
      dealer: index,
      proof,
      commitments: commitments.map((p) => p.toHex(true)),
      shares: c.members.map((m, i) => sealToRecipient(m.identity, scalarBytes(shares[i]!), shareAad(ceremony, index, m.index))),
    },
    dealer,
  );
}

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return (e as ChronosError).code ?? String(e);
  }
  return "no error";
};

describe("rogue-key attack on the ceremony", () => {
  it("a member who deals last cannot steer the group key to a secret they know", () => {
    const [honest, attacker] = [generateIdentity("honest"), generateIdentity("attacker")];
    const c = ceremonyFor([honest, attacker], 2);
    const ceremony = ceremonyHash(c);
    const honestDeal = createDeal(c, honest);

    // The attack: C0 = x·G2 − A and C1 = c1·G2 + A, where A is the honest constant commitment.
    // The A terms cancel at the honest index, so the honest share check passes and the group key becomes x·G2.
    const A = parseG2(honestDeal.commitments[0]!);
    const x = randomScalar();
    const c1 = randomScalar();
    const C0 = G2.BASE.multiply(x).subtract(A);
    const C1 = G2.BASE.multiply(c1).add(A);
    const shareForHonest = Fr.add(x, c1); // f(1)·G2 = C0 + C1 = (x + c1)·G2
    const shareForSelf = randomScalar();

    // the attacker does not know the secret behind C0, so no proof it can produce is valid for C0
    const attempts: Deal["proof"][] = [
      provePossession(ceremony, 2, x), // a proof for x·G2, not for C0
      honestDeal.proof, // replaying the honest proof
      { commitment: G2.BASE.multiply(randomScalar()).toHex(true), response: randomScalar().toString(16).padStart(64, "0") },
    ];
    for (const proof of attempts) {
      const rogue = craftDeal(c, attacker, 2, [C0, C1], [shareForHonest, shareForSelf], proof);
      expect(code(() => verifyDeal(c, rogue))).toBe("TAMPERED");
      expect(() => verifyDeal(c, rogue)).toThrow(/no valid proof/);
      expect(code(() => finishCeremony(c, honest, [honestDeal, rogue]))).toBe("TAMPERED");
    }
  });

  it("the proof is bound to its ceremony and dealer, and identity commitments are refused", () => {
    const ids = [generateIdentity(), generateIdentity()];
    const c = ceremonyFor(ids, 2);
    const ceremony = ceremonyHash(c);
    const secret = randomScalar();
    const c0 = G2.BASE.multiply(secret).toHex(true);
    const proof = provePossession(ceremony, 1, secret);
    expect(verifyPossession(ceremony, 1, c0, proof)).toBe(true);
    expect(verifyPossession(ceremony, 2, c0, proof)).toBe(false);
    expect(verifyPossession("00".repeat(32), 1, c0, proof)).toBe(false);
    expect(verifyPossession(ceremony, 1, G2.BASE.multiply(randomScalar()).toHex(true), proof)).toBe(false);
    expect(verifyPossession(ceremony, 1, c0, { ...proof, response: "00".repeat(32) })).toBe(false);

    expect(code(() => parseG2("c0" + "00".repeat(95)))).toBe("INVALID_FORMAT");
    const deal = createDeal(c, ids[0]!);
    const { signature: _s, ...body } = deal;
    const zeroed = signDeal({ ...body, commitments: ["c0" + "00".repeat(95), deal.commitments[1]!] }, ids[0]!);
    expect(code(() => verifyDeal(c, zeroed))).toBe("TAMPERED");
  });
});

describe("a dealer showing different deals to different members", () => {
  it("is exposed by the group fingerprint, even though the network id is the same", () => {
    const ids = [generateIdentity(), generateIdentity(), generateIdentity()];
    const c = ceremonyFor(ids, 2);
    const ceremony = ceremonyHash(c);
    const d1 = createDeal(c, ids[0]!);
    const d2 = createDeal(c, ids[1]!);

    // member 3 keeps the same constant term but uses a different polynomial for each audience
    const a0 = randomScalar();
    const proof = provePossession(ceremony, 3, a0);
    const version = () => {
      const poly = [a0, randomScalar()];
      return craftDeal(c, ids[2]!, 3, commit(poly), [1, 2, 3].map((j) => evalPoly(poly, BigInt(j))), proof);
    };
    const forMember1 = version();
    const forMember2 = version();
    verifyDeal(c, forMember1);
    verifyDeal(c, forMember2);

    const m1 = finishCeremony(c, ids[0]!, [d1, d2, forMember1]);
    const m2 = finishCeremony(c, ids[1]!, [d1, d2, forMember2]);
    expect(networkOf(c, m1.keys).chainHash).toBe(networkOf(c, m2.keys).chainHash); // the id alone would not reveal it
    expect(m1.fingerprint).not.toBe(m2.fingerprint);

    // honest runs agree on the fingerprint
    const d3 = createDeal(c, ids[2]!);
    const prints = ids.map((id) => finishCeremony(c, id, [d1, d2, d3]).fingerprint);
    expect(new Set(prints).size).toBe(1);
  });

  it("nodes refuse to start together when their fingerprints differ", async () => {
    const a = dealerSetup(3, 2);
    const b = dealerSetup(3, 2);
    const c = ceremonyFor([generateIdentity(), generateIdentity(), generateIdentity()], 2);
    const netA = networkOf(c, a.keys);
    // a peer answering with another key set (same chain hash on the wire is irrelevant: the fingerprint differs)
    const fetchImpl = (async (url: string | URL) => {
      const u = new URL(String(url));
      const fp = u.origin === "http://node2.test" ? groupFingerprint(b.keys) : groupFingerprint(a.keys);
      if (u.origin === "http://node3.test") throw new Error("connection refused");
      return new Response(JSON.stringify({ fingerprint: fp }));
    }) as typeof fetch;
    const node = new BeaconNode({
      network: netA,
      keys: a.keys,
      share: a.shares[0]!,
      peers: c.members.map((m) => ({ index: m.index, url: m.url! })),
      fetch: fetchImpl,
    });
    const { mismatched, unreachable } = await node.checkPeers();
    expect(mismatched).toHaveLength(1);
    expect(mismatched[0]).toMatch(/member 2/);
    expect(unreachable).toHaveLength(1);
    expect(unreachable[0]).toMatch(/member 3/);
  });
});

describe("node robustness", () => {
  const { keys, shares } = dealerSetup(1, 1);
  const future = Math.floor(Date.now() / 1000) + 3600;
  const c = ceremonyFor([generateIdentity()], 1, future);
  const network = networkOf(c, keys);

  it("answers before genesis instead of crashing", async () => {
    const node = new BeaconNode({ network, keys, share: shares[0]! });
    expect(node.currentRound()).toBe(0);
    expect(await node.route("GET", "/health")).toMatchObject({ status: 200, body: { ok: true, round: 0 } });
    expect((await node.route("GET", `/${network.chainHash}/public/latest`)).status).toBe(425);
    expect((await node.route("GET", `/${network.chainHash}/partial/1`)).status).toBe(425);

    // over real HTTP: the process must survive every one of these
    const server = await node.listen(0, "127.0.0.1");
    try {
      const { port } = server.address() as { port: number };
      const base = `http://127.0.0.1:${port}`;
      expect((await fetch(`${base}/health`)).status).toBe(200);
      for (const path of ["/", "/x/y/z", `/${network.chainHash}/public/99999999999999999999`, `/${network.chainHash}/public/9007199254740991`]) {
        const res = await fetch(base + path);
        expect([400, 404, 425]).toContain(res.status);
      }
      expect((await fetch(`${base}/health`)).status).toBe(200);
    } finally {
      server.close();
    }
  });
});

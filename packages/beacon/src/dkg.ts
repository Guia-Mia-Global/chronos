/**
 * Distributed key generation with no trusted dealer (joint-Feldman / Pedersen DKG),
 * run as an exchange of files so it needs no special infrastructure.
 *
 * 1. Everyone agrees on a `Ceremony` (who takes part, the threshold, the network clock).
 * 2. Each member i picks a secret polynomial f_i of degree t-1 and publishes a `Deal`:
 *      - Feldman commitments  C_ik = a_ik · G2
 *      - the share f_i(j) for every member j, encrypted to j's Chronos identity
 *      - an Ed25519 signature by i's identity over all of it
 * 3. Each member j checks every deal (signature, and that their share matches the
 *    commitments: f_i(j)·G2 = Σ C_ik·j^k) and adds up what they received:
 *      x_j = Σ_i f_i(j)          the member's share of the group key
 *      P   = Σ_i C_i0            the group public key
 *
 * Nobody ever knows the group secret Σ f_i(0); it takes t members to sign.
 *
 * Two additions close the known attacks on the plain scheme:
 *
 *  - Proof of possession. Each deal carries a Schnorr proof that the dealer knows the
 *    secret behind its constant commitment C_i0, bound to the ceremony and the dealer.
 *    Without it, a member who deals last could choose C_i0 = x·G2 − Σ(others) and end
 *    up knowing the group secret x (a rogue-key attack).
 *  - Group fingerprint. A dealer could show different deals to different members with
 *    the same C_i0: the group key would match but the shares would not fit together.
 *    The fingerprint covers every member public share, so members who compare it
 *    (out of band, before using the network) detect that.
 *
 * This is an abort-on-fault ceremony: every member must deal, and any invalid deal
 * stops it (naming the dealer) so it can be re-run without them.
 */
import {
  ChronosError,
  canonicalJson,
  concatBytes,
  decodePublicKey,
  randomScalar,
  fromBase64Url,
  fromHex,
  openKeySlot,
  sealToRecipient,
  sign,
  toBase64Url,
  toHex,
  utf8,
  verifySignature,
  type Identity,
  type KeySlot,
} from "@guiamia/chronos-core";
import { sha256 } from "@noble/hashes/sha2";
import { hash_to_field } from "@noble/curves/abstract/hash-to-curve";
import {
  Fr,
  commit,
  evalPoly,
  groupFingerprint,
  parseG2,
  publicShareAt,
  randomPolynomial,
  type GroupKeys,
  type KeyShare,
} from "./threshold.js";
import { bls12_381 as bls } from "@noble/curves/bls12-381";

const G2 = bls.G2.ProjectivePoint;

export interface Member {
  /** 1-based index. */
  index: number;
  /** Chronos public key ("chronos1…") used to encrypt and sign deals. */
  identity: string;
  /** Public base URL of this member's node, if any. */
  url?: string;
}

export interface Ceremony {
  type: "chronos-dkg-ceremony";
  /** Name of the network being created. */
  name: string;
  /** Seconds between rounds. */
  period: number;
  /** Unix time (seconds) of round 1. */
  genesisTime: number;
  threshold: number;
  members: Member[];
  /** Random value making this ceremony unique (hex). */
  nonce: string;
}

export interface Deal {
  type: "chronos-dkg-deal";
  /** Hash of the ceremony this deal belongs to. */
  ceremony: string;
  dealer: number;
  /** Feldman commitments, constant term first (compressed G2 hex). */
  commitments: string[];
  /** One encrypted share per member, in member order. */
  shares: KeySlot[];
  /** Schnorr proof that the dealer knows the secret of `commitments[0]`. */
  proof: { commitment: string; response: string };
  /** Ed25519 signature of the dealer over everything above, base64url. */
  signature: string;
}

export function validateCeremony(c: Ceremony): void {
  const bad = (m: string): never => {
    throw new ChronosError("INVALID_FORMAT", `invalid ceremony: ${m}`);
  };
  if (!c || c.type !== "chronos-dkg-ceremony") bad("not a ceremony file");
  if (!Array.isArray(c.members) || c.members.length < 1 || c.members.length > 255) bad("members");
  if (!Number.isInteger(c.threshold) || c.threshold < 1 || c.threshold > c.members.length) bad("threshold");
  if (!Number.isSafeInteger(c.period) || c.period < 1 || !Number.isSafeInteger(c.genesisTime)) bad("clock");
  c.members.forEach((m, i) => {
    if (m.index !== i + 1) bad("member indices must be 1..n in order");
    if (decodePublicKey(m.identity).id !== m.identity) bad("member identities must be short keys (chronos1…)");
  });
  if (new Set(c.members.map((m) => m.identity)).size !== c.members.length) bad("duplicate member identity");
}

export const ceremonyHash = (c: Ceremony): string => toHex(sha256(utf8(canonicalJson(c))));

const shareAad = (ceremony: string, dealer: number, to: number): Uint8Array => utf8(`chronos/dkg/v1/${ceremony}/${dealer}/${to}`);

const dealBody = (d: Omit<Deal, "signature">): Uint8Array =>
  sha256(
    concatBytes(
      utf8("chronos/dkg/deal/v1"),
      utf8(
        canonicalJson({ ceremony: d.ceremony, commitments: d.commitments, dealer: d.dealer, proof: d.proof, shares: d.shares, type: d.type }),
      ),
    ),
  );

const scalarHex = (s: bigint): string => s.toString(16).padStart(64, "0");
const scalarBytes = (s: bigint): Uint8Array => fromHex(scalarHex(s));

/** Fiat-Shamir challenge of the proof of possession. Bound to the ceremony and the dealer, so a proof cannot be reused. */
function popChallenge(ceremony: string, dealer: number, c0: string, commitment: string): bigint {
  const input = utf8(canonicalJson({ c0, ceremony, commitment, dealer }));
  const out = hash_to_field(input, 1, { DST: utf8("chronos/dkg/pop/v1"), p: Fr.ORDER, m: 1, k: 128, expand: "xmd", hash: sha256 });
  return out[0]![0]!;
}

/** Proves knowledge of `secret` where c0 = secret·G2. */
export function provePossession(ceremony: string, dealer: number, secret: bigint): Deal["proof"] {
  const c0 = G2.BASE.multiply(secret).toHex(true);
  const k = randomScalar();
  const commitment = G2.BASE.multiply(k).toHex(true);
  const response = Fr.add(k, Fr.mul(popChallenge(ceremony, dealer, c0, commitment), secret));
  return { commitment, response: scalarHex(response) };
}

export function verifyPossession(ceremony: string, dealer: number, c0: string, proof: Deal["proof"]): boolean {
  try {
    if (!proof || !/^[0-9a-f]{64}$/.test(proof.response)) return false;
    const z = BigInt(`0x${proof.response}`);
    if (z === 0n || z >= Fr.ORDER) return false;
    const R = parseG2(proof.commitment);
    const C = parseG2(c0);
    // z·G2 == R + c·C0
    return G2.BASE.multiply(z).equals(R.add(C.multiply(popChallenge(ceremony, dealer, c0, proof.commitment))));
  } catch {
    return false;
  }
}

function memberOf(c: Ceremony, me: Identity): Member {
  const m = c.members.find((x) => x.identity === me.publicKey);
  if (!m) throw new ChronosError("NOT_RECIPIENT", "this identity is not a member of the ceremony");
  return m;
}

/** Step 2: produce this member's deal. The polynomial is discarded; only the deal leaves the machine. */
export function createDeal(c: Ceremony, me: Identity): Deal {
  validateCeremony(c);
  const self = memberOf(c, me);
  const ceremony = ceremonyHash(c);
  const poly = randomPolynomial(c.threshold);
  const body = {
    type: "chronos-dkg-deal" as const,
    ceremony,
    dealer: self.index,
    proof: provePossession(ceremony, self.index, poly[0]!),
    commitments: commit(poly).map((p) => p.toHex(true)),
    shares: c.members.map((m) =>
      sealToRecipient(m.identity, scalarBytes(evalPoly(poly, BigInt(m.index))), shareAad(ceremony, self.index, m.index)),
    ),
  };
  return signDeal(body, me);
}

/** Signs a deal body as its dealer. */
export const signDeal = (body: Omit<Deal, "signature">, dealer: Identity): Deal => ({
  ...body,
  signature: toBase64Url(sign(dealer, dealBody(body))),
});

/** Public checks on a deal: right ceremony, right shape, valid points, signed by the dealer it names. */
export function verifyDeal(c: Ceremony, d: Deal): void {
  const who = `deal of member ${d?.dealer}`;
  const bad = (m: string): never => {
    throw new ChronosError("TAMPERED", `${who}: ${m}`, { dealer: d?.dealer });
  };
  if (!d || d.type !== "chronos-dkg-deal") bad("not a deal file");
  if (d.ceremony !== ceremonyHash(c)) bad("belongs to a different ceremony");
  const dealer = c.members[d.dealer - 1];
  if (!dealer) bad("unknown dealer");
  if (!Array.isArray(d.commitments) || d.commitments.length !== c.threshold) bad("wrong number of commitments");
  if (!Array.isArray(d.shares) || d.shares.length !== c.members.length) bad("wrong number of shares");
  try {
    d.commitments.forEach((h) => parseG2(h));
  } catch {
    bad("invalid commitment");
  }
  if (!verifyPossession(d.ceremony, d.dealer, d.commitments[0]!, d.proof)) {
    bad("no valid proof that the dealer knows its own secret");
  }
  d.shares.forEach((s, i) => {
    if (s.to !== c.members[i]!.identity) bad("shares are not addressed to the members in order");
  });
  const { signature, ...body } = d;
  if (!verifySignature(dealer!.identity, dealBody(body), fromBase64Url(signature))) bad("invalid signature");
}

/**
 * Step 3: combine everyone's deals into this member's share and the public group keys.
 * Throws (naming the dealer) if any deal is missing or invalid.
 */
export function finishCeremony(
  c: Ceremony,
  me: Identity,
  deals: Deal[],
): { share: KeyShare; keys: GroupKeys; /** Compare with every other member before using the network. */ fingerprint: string } {
  validateCeremony(c);
  const self = memberOf(c, me);
  const ceremony = ceremonyHash(c);
  const byDealer = new Map<number, Deal>();
  for (const d of deals) {
    verifyDeal(c, d);
    if (byDealer.has(d.dealer)) throw new ChronosError("INVALID_ARGUMENT", `two deals from member ${d.dealer}`);
    byDealer.set(d.dealer, d);
  }
  const missing = c.members.filter((m) => !byDealer.has(m.index)).map((m) => m.index);
  if (missing.length) {
    throw new ChronosError("THRESHOLD_NOT_MET", `missing the deal of member(s) ${missing.join(", ")}: every member must deal`, { missing });
  }

  let secret = 0n;
  const sums = Array.from({ length: c.threshold }, () => G2.ZERO);
  for (const m of c.members) {
    const d = byDealer.get(m.index)!;
    const commitments = d.commitments.map(parseG2);
    let mine: bigint;
    try {
      mine = BigInt(`0x${toHex(openKeySlot(d.shares[self.index - 1]!, me, shareAad(ceremony, d.dealer, self.index)))}`);
    } catch {
      throw new ChronosError("TAMPERED", `deal of member ${d.dealer}: my share does not decrypt`, { dealer: d.dealer });
    }
    const consistent = mine > 0n && mine < Fr.ORDER && G2.BASE.multiply(mine).equals(publicShareAt(commitments, self.index));
    if (!consistent) {
      throw new ChronosError("TAMPERED", `deal of member ${d.dealer}: my share does not match the commitments`, { dealer: d.dealer });
    }
    secret = Fr.add(secret, mine);
    commitments.forEach((p, k) => {
      sums[k] = sums[k]!.add(p);
    });
  }
  const keys: GroupKeys = {
    threshold: c.threshold,
    publicKey: sums[0]!.toHex(true),
    publicShares: c.members.map((m) => publicShareAt(sums, m.index).toHex(true)),
  };
  if (keys.publicShares[self.index - 1] !== G2.BASE.multiply(secret).toHex(true)) {
    throw new ChronosError("TAMPERED", "combined share does not match the combined commitments");
  }
  return { share: { index: self.index, secret }, keys, fingerprint: groupFingerprint(keys) };
}

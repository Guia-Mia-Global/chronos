/**
 * Threshold BLS for a beacon committee.
 *
 * The group secret key s is never assembled anywhere. Member j holds x_j = f(j),
 * a point of a secret polynomial f of degree t-1 with f(0) = s. For round r:
 *
 *   partial_j = x_j · H(r)                     (member j alone)
 *   signature = Σ λ_j · partial_j = s · H(r)   (any t partials, Lagrange at 0)
 *
 * The result is an ordinary BLS signature under the group public key s·G2, so
 * clients and the on-chain oracle cannot tell (and need not care) how many
 * members there are.
 */
import { bls12_381 as bls } from "@noble/curves/bls12-381";
import { sha256 } from "@noble/hashes/sha2";
import { ChronosError, canonicalJson, randomScalar, roundPoint, toHex, utf8 } from "@guiamia/chronos-core";

const G1 = bls.G1.ProjectivePoint;
const G2 = bls.G2.ProjectivePoint;
export const Fr = bls.fields.Fr;
export type G2Point = InstanceType<typeof G2>;

export interface KeyShare {
  /** 1-based member index: the x coordinate of the share. */
  index: number;
  secret: bigint;
}

/** Everything public about a committee key. */
export interface GroupKeys {
  threshold: number;
  /** Group public key s·G2, compressed hex. */
  publicKey: string;
  /** Public share x_j·G2 of each member, in index order (member 1 first). */
  publicShares: string[];
}

export interface Partial {
  index: number;
  /** x_j · H(round), compressed G1 hex. */
  signature: string;
}

/** f(x) for f given by its coefficients, constant term first. */
export function evalPoly(coeffs: bigint[], x: bigint): bigint {
  let y = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) y = Fr.add(Fr.mul(y, x), coeffs[i]!);
  return y;
}

/** Lagrange coefficient at 0 for the point `xs[i]` among `xs`. */
export function lagrangeAtZero(xs: bigint[], i: number): bigint {
  let num = 1n;
  let den = 1n;
  for (let j = 0; j < xs.length; j++) {
    if (j === i) continue;
    num = Fr.mul(num, xs[j]!);
    den = Fr.mul(den, Fr.sub(xs[j]!, xs[i]!));
  }
  return Fr.div(num, den);
}

export const randomPolynomial = (threshold: number): bigint[] => Array.from({ length: threshold }, () => randomScalar());

/** Feldman commitments to a polynomial: coefficient_k · G2. */
export const commit = (coeffs: bigint[]): G2Point[] => coeffs.map((c) => G2.BASE.multiply(c));

/** f(index)·G2 computed from the commitments alone: Σ C_k · index^k. */
export function publicShareAt(commitments: G2Point[], index: number): G2Point {
  let acc = G2.ZERO;
  let pow = 1n;
  const x = BigInt(index);
  for (const c of commitments) {
    acc = acc.add(pow === 1n ? c : c.multiply(pow));
    pow = Fr.mul(pow, x);
  }
  return acc;
}

export function parseG2(hex: string): G2Point {
  let p: G2Point;
  try {
    p = G2.fromHex(hex);
    p.assertValidity();
  } catch {
    throw new ChronosError("INVALID_FORMAT", "not a valid G2 point");
  }
  // the identity is a valid encoding, but as a key or commitment it would mean "secret zero"
  if (p.equals(G2.ZERO)) throw new ChronosError("INVALID_FORMAT", "point at infinity");
  return p;
}

/**
 * Fingerprint of a committee key set. Two members hold consistent shares exactly when they compute the same
 * fingerprint: it covers the threshold and every member public share, not just the group key.
 */
export function groupFingerprint(keys: GroupKeys): string {
  return toHex(
    sha256(utf8(canonicalJson({ publicKey: keys.publicKey, publicShares: keys.publicShares, threshold: keys.threshold }))),
  );
}

/** One member signs a round with their share. */
export function partialSign(share: KeyShare, round: number): Partial {
  return { index: share.index, signature: roundPoint(round).multiply(share.secret).toHex(true) };
}

/** Checks a partial against the member public share, so a faulty member cannot spoil the aggregate. */
export function verifyPartial(keys: GroupKeys, round: number, p: Partial): boolean {
  const pub = keys.publicShares[p.index - 1];
  if (!pub) return false;
  try {
    return bls.verifyShortSignature(p.signature, roundPoint(round) as never, pub);
  } catch {
    return false;
  }
}

/** Combines `threshold` verified partials into the group signature (compressed G1 hex). */
export function aggregate(partials: Partial[], threshold: number): string {
  const byIndex = new Map(partials.map((p) => [p.index, p]));
  const used = [...byIndex.values()].slice(0, threshold);
  if (used.length < threshold) {
    throw new ChronosError("THRESHOLD_NOT_MET", `need ${threshold} partial signatures, have ${used.length}`);
  }
  const xs = used.map((p) => BigInt(p.index));
  let acc = G1.ZERO;
  used.forEach((p, i) => {
    acc = acc.add(G1.fromHex(p.signature).multiply(lagrangeAtZero(xs, i)));
  });
  return acc.toHex(true);
}

/**
 * Trusted-dealer setup: one machine generates the key and hands out the shares.
 * Only for tests and throwaway networks: whoever runs this knows the group key.
 * Real committees use the ceremony in `dkg.ts`.
 */
export function dealerSetup(members: number, threshold: number): { keys: GroupKeys; shares: KeyShare[] } {
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > members) {
    throw new ChronosError("INVALID_ARGUMENT", "need 1 <= threshold <= members");
  }
  const poly = randomPolynomial(threshold);
  const shares = Array.from({ length: members }, (_, i) => ({ index: i + 1, secret: evalPoly(poly, BigInt(i + 1)) }));
  return {
    keys: {
      threshold,
      publicKey: G2.BASE.multiply(poly[0]!).toHex(true),
      publicShares: shares.map((s) => G2.BASE.multiply(s.secret).toHex(true)),
    },
    shares,
  };
}

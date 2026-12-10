/**
 * Identity-based encryption to a beacon round: Chronos' own time-lock primitive.
 *
 * This is Boneh-Franklin "FullIdent" (IBE with the Fujisaki-Okamoto transform,
 * IND-ID-CCA in the random-oracle model under bilinear Diffie-Hellman) over
 * BLS12-381, where the identity is a round number and the identity's private
 * key is the network's BLS signature of that round.
 *
 *   P    = group public key            (G2)
 *   Qid  = hash_to_curve_G1(sha256(u64be(round)))
 *   Sid  = sk · Qid                    (G1) the round's beacon signature
 *
 *   encrypt(M, 32 bytes):
 *     sigma = random(32)
 *     r     = H3(sigma ‖ M)            scalar
 *     U     = r · G2
 *     V     = sigma XOR H2( e(r·Qid, P) )
 *     W     = M     XOR H4(sigma)
 *   decrypt(Sid):
 *     sigma = V XOR H2( e(Sid, U) )
 *     M     = W XOR H4(sigma)
 *     accept only if  H3(sigma ‖ M) · G2 == U
 *
 * e(Sid, U) = e(sk·Qid, r·G2) = e(r·Qid, sk·G2) = e(r·Qid, P), so both sides derive
 * the same mask, and nobody can before the committee signs the round.
 *
 * Built on @noble/curves only; the hashes are domain-separated for this protocol.
 */
import { bls12_381 as bls } from "@noble/curves/bls12-381";
import { hash_to_field } from "@noble/curves/abstract/hash-to-curve";
import { sha256 } from "@noble/hashes/sha2";
import { randomBytes } from "@noble/hashes/utils";
import { ChronosError } from "../errors.js";
import { concatBytes, fromHex, toHex, u64be, utf8 } from "../encoding.js";

const G1 = bls.G1.ProjectivePoint;
const G2 = bls.G2.ProjectivePoint;
const { Fp12, Fr } = bls.fields;
type G1Point = InstanceType<typeof G1>;

/** IETF BLS signature ciphersuite DST (signatures on G1). Fixed by the beacon scheme. */
export const BEACON_DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

export const IBE_KEY_BYTES = 32;
const H2_TAG = utf8("chronos/ibe/v1/h2");
const H3_DST = utf8("chronos/ibe/v1/h3");
const H4_TAG = utf8("chronos/ibe/v1/h4");

/** The message a beacon network signs for a round. */
export const roundMessage = (round: number | bigint): Uint8Array => sha256(u64be(round));

/** Qid: the round hashed to G1 (RFC 9380). */
export const roundPoint = (round: number | bigint): G1Point =>
  bls.G1.hashToCurve(roundMessage(round), { DST: BEACON_DST }) as unknown as G1Point;

export interface IbeCiphertext {
  /** r·G2, compressed (96 bytes). */
  u: Uint8Array;
  /** masked sigma (32 bytes). */
  v: Uint8Array;
  /** masked message (32 bytes). */
  w: Uint8Array;
}

const xor = (a: Uint8Array, b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i]! ^ b[i]!;
  return out;
};

const h2 = (gt: unknown): Uint8Array => sha256(concatBytes(H2_TAG, Fp12.toBytes(gt as never)));
const h4 = (sigma: Uint8Array): Uint8Array => sha256(concatBytes(H4_TAG, sigma));

function h3(sigma: Uint8Array, msg: Uint8Array): bigint {
  const out = hash_to_field(concatBytes(sigma, msg), 1, { DST: H3_DST, p: Fr.ORDER, m: 1, k: 128, expand: "xmd", hash: sha256 });
  const r = out[0]![0]!;
  if (r === 0n) throw new ChronosError("INVALID_ARGUMENT", "degenerate IBE randomness"); // probability 2^-255
  return r;
}

/**
 * Encrypts a 32-byte key so that it can only be recovered with the network's
 * signature of `round`. Needs no network access.
 */
export function ibeEncrypt(groupPublicKey: string, round: number, msg: Uint8Array): IbeCiphertext {
  if (msg.length !== IBE_KEY_BYTES) throw new ChronosError("INVALID_ARGUMENT", "IBE message must be 32 bytes");
  if (!Number.isSafeInteger(round) || round < 1) throw new ChronosError("INVALID_ARGUMENT", "invalid round");
  let pub;
  try {
    pub = G2.fromHex(groupPublicKey);
    pub.assertValidity();
  } catch {
    throw new ChronosError("INVALID_ARGUMENT", "group public key is not a valid G2 point");
  }
  if (pub.equals(G2.ZERO)) throw new ChronosError("INVALID_ARGUMENT", "group public key is the point at infinity");
  const sigma = randomBytes(IBE_KEY_BYTES);
  const r = h3(sigma, msg);
  const u = G2.BASE.multiply(r);
  const mask = h2(bls.pairing(roundPoint(round).multiply(r), pub));
  return { u: u.toRawBytes(true), v: xor(sigma, mask), w: xor(msg, h4(sigma)) };
}

/**
 * Recovers the key with the round's beacon signature (compressed G1, hex or bytes).
 * The caller must have verified the signature against the network's public key.
 * Throws TAMPERED if the ciphertext is malformed or was made for another round or network.
 */
export function ibeDecrypt(signature: string | Uint8Array, ct: IbeCiphertext): Uint8Array {
  if (ct.u.length !== 96 || ct.v.length !== IBE_KEY_BYTES || ct.w.length !== IBE_KEY_BYTES) {
    throw new ChronosError("TAMPERED", "malformed time-lock ciphertext");
  }
  let sig, u;
  try {
    sig = G1.fromHex(typeof signature === "string" ? signature.replace(/^0x/, "").toLowerCase() : toHex(signature));
    u = G2.fromHex(toHex(ct.u));
    sig.assertValidity();
    u.assertValidity();
  } catch {
    throw new ChronosError("TAMPERED", "time-lock ciphertext or beacon is not a valid curve point");
  }
  // the identity is a valid encoding but never a real signature or ciphertext point
  if (sig.equals(G1.ZERO) || u.equals(G2.ZERO)) {
    throw new ChronosError("TAMPERED", "time-lock ciphertext or beacon is the point at infinity");
  }
  const sigma = xor(ct.v, h2(bls.pairing(sig, u)));
  const msg = xor(ct.w, h4(sigma));
  if (!G2.BASE.multiply(h3(sigma, msg)).equals(u)) {
    throw new ChronosError("TAMPERED", "time-lock ciphertext does not open with this beacon");
  }
  return msg;
}

/** Verifies `signature` (compressed G1 hex) is the group signature of `round`. */
export function verifyRoundSignature(groupPublicKey: string, round: number, signature: string): boolean {
  try {
    return bls.verifyShortSignature(fromHex(signature), roundPoint(round) as never, fromHex(groupPublicKey));
  } catch {
    return false;
  }
}

/** Signs a round with a plain secret key: a one-member "network". For development and tests. */
export function signRound(secretKey: bigint, round: number): string {
  return roundPoint(round).multiply(Fr.create(secretKey)).toHex(true);
}

export const publicKeyFor = (secretKey: bigint): string => G2.BASE.multiply(Fr.create(secretKey)).toHex(true);

/** A uniformly random non-zero scalar. */
export function randomScalar(): bigint {
  for (;;) {
    const out = hash_to_field(randomBytes(48), 1, { DST: utf8("chronos/scalar/v1"), p: Fr.ORDER, m: 1, k: 128, expand: "xmd", hash: sha256 });
    const s = out[0]![0]!;
    if (s !== 0n) return s;
  }
}

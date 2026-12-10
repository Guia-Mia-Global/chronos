/**
 * Encodings needed to verify beacons inside the EVM with the EIP-2537
 * BLS12-381 precompiles (Prague/Pectra).
 *
 *   Fp  -> 64 bytes: 16 zero bytes || 48-byte big-endian
 *   G1  -> x || y                       (128 bytes)
 *   G2  -> x.c0 || x.c1 || y.c0 || y.c1 (256 bytes)
 */
import { bls12_381 } from "@noble/curves/bls12-381";
import { hash_to_field } from "@noble/curves/abstract/hash-to-curve";
import { sha256 } from "@noble/hashes/sha2";
import { concatBytes, fromHex, toHex, utf8 } from "./encoding.js";
import type { Beacon } from "./beacon.js";
import { BEACON_DST, roundMessage } from "./crypto/ibe.js";
import { QUICKNET, type NetworkParams } from "./networks.js";

const FP_P = bls12_381.fields.Fp.ORDER;

function fpBytes(v: bigint): Uint8Array {
  const out = new Uint8Array(64);
  out.set(fromHex(v.toString(16).padStart(96, "0")), 16);
  return out;
}

const hex0x = (b: Uint8Array): `0x${string}` => `0x${toHex(b)}`;

export function encodeG1(compressedHex: string): `0x${string}` {
  const p = bls12_381.G1.ProjectivePoint.fromHex(compressedHex).toAffine();
  return hex0x(concatBytes(fpBytes(p.x), fpBytes(p.y)));
}

export function encodeG2(compressedHex: string): `0x${string}` {
  const p = bls12_381.G2.ProjectivePoint.fromHex(compressedHex).toAffine();
  return hex0x(concatBytes(fpBytes(p.x.c0), fpBytes(p.x.c1), fpBytes(p.y.c0), fpBytes(p.y.c1)));
}

/** Group public key of the network, EIP-2537 encoded: constructor argument of `BeaconOracle`. */
export const encodeNetworkPublicKey = (net: NetworkParams = QUICKNET): `0x${string}` => encodeG2(net.publicKey);

/** Constructor arguments of `BeaconOracle` for a network. */
export const oracleArgs = (net: NetworkParams = QUICKNET, clockFallback = false) =>
  [`0x${net.chainHash}` as `0x${string}`, BigInt(net.genesisTime), BigInt(net.period), encodeNetworkPublicKey(net), clockFallback] as const;

/** Arguments for `BeaconOracle.submitBeacon(round, sigCompressed, sigPoint)`. */
export function beaconToEvm(b: Beacon): { round: bigint; signature: `0x${string}`; signaturePoint: `0x${string}`; randomness: `0x${string}` } {
  return {
    round: BigInt(b.round),
    signature: `0x${b.signature.replace(/^0x/, "")}`,
    signaturePoint: encodeG1(b.signature),
    randomness: `0x${b.randomness.replace(/^0x/, "")}`,
  };
}

/** Test vectors for the on-chain hash-to-curve: u0, u1 (field elements) and H(m) as an EIP-2537 G1 point. */
export function hashToCurveVectors(round: number): { message: `0x${string}`; u0: `0x${string}`; u1: `0x${string}`; point: `0x${string}` } {
  const msg = roundMessage(round);
  const [u0, u1] = hash_to_field(msg, 2, { DST: utf8(BEACON_DST), p: FP_P, m: 1, k: 128, expand: "xmd", hash: sha256 });
  const pt = bls12_381.G1.hashToCurve(msg, { DST: BEACON_DST }).toAffine();
  return {
    message: hex0x(msg),
    u0: hex0x(fpBytes(u0![0]!)),
    u1: hex0x(fpBytes(u1![0]!)),
    point: hex0x(concatBytes(fpBytes(pt.x as bigint), fpBytes(pt.y as bigint))),
  };
}

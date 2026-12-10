/**
 * Time locks: a key (or a small blob) that can only be recovered once a beacon
 * network has signed a round. Chronos' own implementation, see `crypto/ibe.ts`.
 */
import { BeaconClient } from "./beacon.js";
import { ChronosError } from "./errors.js";
import { concatBytes, equalBytes, fromBase64Url, fromHex, toBase64Url, toHex, u64be, utf8 } from "./encoding.js";
import { aeadDecrypt, aeadEncrypt, deriveKey, randomBytes } from "./crypto/aead.js";
import { ibeDecrypt, ibeEncrypt, type IbeCiphertext } from "./crypto/ibe.js";
import { networkByHash, type BeaconNetwork, type NetworkParams } from "./networks.js";

/** JSON form of an IBE ciphertext (base64url fields). The round and network live next to it, authenticated. */
export interface TimeLockBox {
  u: string;
  v: string;
  w: string;
}

export const encodeLock = (c: IbeCiphertext): TimeLockBox => ({ u: toBase64Url(c.u), v: toBase64Url(c.v), w: toBase64Url(c.w) });

export function decodeLock(b: TimeLockBox): IbeCiphertext {
  try {
    return { u: fromBase64Url(b.u), v: fromBase64Url(b.v), w: fromBase64Url(b.w) };
  } catch {
    throw new ChronosError("INVALID_FORMAT", "malformed time lock");
  }
}

/** Locks a 32-byte key to `round` of `net`. Offline. */
export const lockKey = (key: Uint8Array, round: number, net: NetworkParams): TimeLockBox =>
  encodeLock(ibeEncrypt(net.publicKey, round, key));

/** Recovers a locked key. Fetches and verifies the beacon; throws LOCKED if it is too early. */
export async function unlockKey(box: TimeLockBox, round: number, net: BeaconNetwork, client: BeaconClient): Promise<Uint8Array> {
  const beacon = await client.get(round, net);
  return ibeDecrypt(beacon.signature, decodeLock(box));
}

// Self-contained binary blobs, e.g. sealed bids posted on-chain:
//
//   "CTL1" ‖ chainHash(32) ‖ round(u64 BE) ‖ U(96) ‖ V(32) ‖ W(32) ‖ iv(12) ‖ AES-256-GCM(data)
//
// A fresh 32-byte key is IBE-locked to the round; the data is encrypted under a key derived from it.

const MAGIC = utf8("CTL1");
const HEADER_LEN = 4 + 32 + 8 + 96 + 32 + 32 + 12;

export function timelockEncrypt(data: Uint8Array, round: number, net: NetworkParams): Uint8Array {
  const k = randomBytes(32);
  const lock = ibeEncrypt(net.publicKey, round, k);
  const head = concatBytes(MAGIC, fromHex(net.chainHash), u64be(round));
  const iv = randomBytes(12);
  const ct = aeadEncrypt(deriveKey(k, head, "timelock"), iv, data, head);
  return concatBytes(head, lock.u, lock.v, lock.w, iv, ct);
}

/** Reads the target network and round of a blob without decrypting it. */
export function parseTimelock(blob: Uint8Array): { chainHash: string; round: number } {
  if (blob.length < HEADER_LEN + 16 || !equalBytes(blob.subarray(0, 4), MAGIC)) {
    throw new ChronosError("INVALID_FORMAT", "not a Chronos time-lock blob");
  }
  const round = new DataView(blob.buffer, blob.byteOffset, blob.byteLength).getBigUint64(36);
  if (round < 1n || round > BigInt(Number.MAX_SAFE_INTEGER)) throw new ChronosError("INVALID_FORMAT", "invalid round in time-lock blob");
  return { chainHash: toHex(blob.subarray(4, 36)), round: Number(round) };
}

export async function timelockDecrypt(blob: Uint8Array, client: BeaconClient = new BeaconClient()): Promise<Uint8Array> {
  const { chainHash, round } = parseTimelock(blob);
  const net = client.networks.find((n) => n.chainHash === chainHash) ?? networkByHash(chainHash);
  const beacon = await client.get(round, net);
  const head = blob.subarray(0, 44);
  const k = ibeDecrypt(beacon.signature, { u: blob.subarray(44, 140), v: blob.subarray(140, 172), w: blob.subarray(172, 204) });
  return aeadDecrypt(deriveKey(k, head, "timelock"), blob.subarray(204, 216), blob.subarray(216), head);
}

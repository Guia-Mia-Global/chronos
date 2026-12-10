/**
 * On-chain commitments, byte-compatible with Solidity:
 *   commitment = keccak256(abi.encodePacked(bytes32 salt, bytes revealData))
 */
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha2";
import { ChronosError } from "./errors.js";
import { concatBytes, fromHex, toHex } from "./encoding.js";

export type RevealMode =
  /** revealData = sha256(content). Proves content without publishing it on-chain. */
  | "digest"
  /** revealData = content. Publishes the content itself on-chain at reveal (keep it small). */
  | "full";

export interface Commitment {
  scheme: "keccak256(salt||revealData)";
  mode: RevealMode;
  /** 0x-prefixed keccak256 hash. */
  value: string;
}

export const keccak256 = (b: Uint8Array): Uint8Array => keccak_256(b);
export const hex0x = (b: Uint8Array): `0x${string}` => `0x${toHex(b)}`;

export function revealDataFor(content: Uint8Array, mode: RevealMode): Uint8Array {
  return mode === "digest" ? sha256(content) : content;
}

export function computeCommitment(salt: Uint8Array, revealData: Uint8Array): `0x${string}` {
  if (salt.length !== 32) throw new ChronosError("INVALID_ARGUMENT", "salt must be 32 bytes");
  return hex0x(keccak256(concatBytes(salt, revealData)));
}

export function verifyCommitment(commitment: string, salt: Uint8Array, revealData: Uint8Array): boolean {
  return computeCommitment(salt, revealData).toLowerCase() === commitment.toLowerCase();
}

/** Solidity `abi.encode` of (address, uint256, bytes32), used by sealed-bid auctions. */
export function abiEncodeAddressUintBytes32(addr: string, amount: bigint, b32: Uint8Array): Uint8Array {
  const a = fromHex(addr);
  if (a.length !== 20) throw new ChronosError("INVALID_ARGUMENT", "address must be 20 bytes");
  if (b32.length !== 32) throw new ChronosError("INVALID_ARGUMENT", "bytes32 must be 32 bytes");
  if (amount < 0n || amount >= 1n << 256n) throw new ChronosError("INVALID_ARGUMENT", "uint256 out of range");
  const out = new Uint8Array(96);
  out.set(a, 12);
  out.set(fromHex(amount.toString(16).padStart(64, "0")), 32);
  out.set(b32, 64);
  return out;
}

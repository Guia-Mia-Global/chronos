/**
 * Sealed bids for `ChronosSealedBidAuction`.
 *
 *   commitment = keccak256(abi.encode(address bidder, uint256 amount, bytes32 salt))
 *   ciphertext = timelock(abi.encode(bidder, amount, salt), endRound)
 *
 * The ciphertext is posted on-chain with the commitment, so after `endRound`
 * anyone can decrypt and reveal an honest bid, and no auctioneer can peek early.
 * The contract cannot check that a ciphertext matches its commitment, so a bid
 * that nobody reveals inside the reveal window forfeits its deposit.
 */
import { BeaconClient } from "./beacon.js";
import { ChronosError } from "./errors.js";
import { abiEncodeAddressUintBytes32, hex0x, keccak256 } from "./commitment.js";
import { fromHex, toHex } from "./encoding.js";
import { randomBytes } from "./crypto/aead.js";
import { QUICKNET, type NetworkParams } from "./networks.js";
import { timelockDecrypt, timelockEncrypt } from "./timelock.js";

export interface SealedBid {
  bidder: `0x${string}`;
  amount: bigint;
  salt: `0x${string}`;
  commitment: `0x${string}`;
  /** Time-lock blob as 0x-hex (pass as `bytes` to the contract). */
  ciphertext: `0x${string}`;
}

export function bidCommitment(bidder: string, amount: bigint, salt: Uint8Array): `0x${string}` {
  return hex0x(keccak256(abiEncodeAddressUintBytes32(bidder, amount, salt)));
}

/** Seals a bid to the auction's closing round. `net` must be the network of the auction's oracle. Offline. */
export function sealBid(bidder: string, amount: bigint, endRound: number, net: NetworkParams = QUICKNET): SealedBid {
  const salt = randomBytes(32);
  const encoded = abiEncodeAddressUintBytes32(bidder, amount, salt);
  return {
    bidder: bidder.toLowerCase() as `0x${string}`,
    amount,
    salt: hex0x(salt),
    commitment: hex0x(keccak256(encoded)),
    ciphertext: hex0x(timelockEncrypt(encoded, endRound, net)),
  };
}

export async function openBid(ciphertextHex: string, client = new BeaconClient()): Promise<Omit<SealedBid, "ciphertext">> {
  let blob: Uint8Array;
  try {
    blob = fromHex(ciphertextHex);
  } catch {
    throw new ChronosError("INVALID_FORMAT", "sealed bid is not hex");
  }
  const enc = await timelockDecrypt(blob, client);
  if (enc.length !== 96) throw new ChronosError("INVALID_FORMAT", "sealed bid has unexpected length");
  const bidder = `0x${toHex(enc.subarray(12, 32))}` as `0x${string}`;
  const amount = BigInt(`0x${toHex(enc.subarray(32, 64))}`);
  const salt = enc.slice(64, 96);
  return { bidder, amount, salt: hex0x(salt), commitment: hex0x(keccak256(enc)) };
}

/**
 * Chronos identities. One 32-byte seed yields:
 *   - an Ed25519 signing key (authorship) and its X25519 equivalent (key slots of the beacon ceremony);
 *   - an X-Wing key (X25519 + ML-KEM-768, draft-connolly-cfrg-xwing-kem) for the recipient key slots of
 *     capsules, derived as xwingSeed = HKDF(seed, "xwing-seed").
 *
 * Short key, the identity's name:  "chronos1" + base64url(ed25519Pub(32) || sha256(ed25519Pub)[0..4])
 * Recipient key, shared to receive: "chronospq1" + base64url(ed25519Pub(32) || xwingPub(1216) || binding(64) || checksum(4))
 *   binding  = Ed25519 signature over "chronos/v1/pq-key" || xwingPub, so the X-Wing key cannot be
 *              swapped for someone else's while keeping the same short key and fingerprint;
 *   checksum = sha256(everything before it)[0..4].
 */
import { ed25519, x25519 } from "@noble/curves/ed25519";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { sha256 } from "@noble/hashes/sha2";
import { ChronosError } from "../errors.js";
import { concatBytes, equalBytes, fromBase64Url, toBase64Url, utf8 } from "../encoding.js";
import { aeadDecrypt, aeadEncrypt, deriveKey, randomBytes } from "./aead.js";
import { passphraseDecrypt, passphraseEncrypt, type PassphraseBox } from "./keystore.js";

export const PUBKEY_PREFIX = "chronos1";
export const PQ_PUBKEY_PREFIX = "chronospq1";
export const XWING = "X-Wing";
const XWING_PUB = 1216;
const XWING_CT = 1120;
const PQ_RAW = 32 + XWING_PUB + 64 + 4;
const pqBindingMessage = (kemKey: Uint8Array): Uint8Array => concatBytes(utf8("chronos/v1/pq-key"), kemKey);

export interface Identity {
  /** 32-byte secret seed. Keep private. */
  secretKey: Uint8Array;
  /** Ed25519 public key (32 bytes). */
  signingKey: Uint8Array;
  /** X25519 public key (32 bytes). */
  boxKey: Uint8Array;
  /** X-Wing public key (1216 bytes). */
  kemKey: Uint8Array;
  /** Short key ("chronos1…"): names the identity in capsules and is what fingerprints are computed from. */
  publicKey: string;
  /** Recipient key ("chronospq1…"): what others need to seal to this identity with post-quantum protection. */
  pqPublicKey: string;
  label?: string;
}

/** Serialized identity file (`*.key`). The secret is either in the clear or passphrase-encrypted. */
export interface IdentityFile {
  type: "chronos-identity";
  version: 1;
  publicKey: string;
  /** Recipient key, stored so it can be shared without the passphrase. */
  pqPublicKey: string;
  /** base64url seed. Present only in unencrypted files. */
  secretKey?: string;
  /** Passphrase-encrypted seed. Present only in encrypted files. */
  encrypted?: PassphraseBox;
  label?: string;
  createdAt: string;
}

export function encodePublicKey(signingKey: Uint8Array): string {
  return PUBKEY_PREFIX + toBase64Url(concatBytes(signingKey, sha256(signingKey).subarray(0, 4)));
}

export interface DecodedPublicKey {
  /** The short key ("chronos1…") of the identity, whichever form was decoded. */
  id: string;
  signingKey: Uint8Array;
  boxKey: Uint8Array;
  /** X-Wing key, present only when a recipient key ("chronospq1…") was decoded. */
  kemKey?: Uint8Array;
}

const toBoxKey = (signingKey: Uint8Array): Uint8Array => {
  try {
    return ed25519.utils.toMontgomery(signingKey);
  } catch {
    throw new ChronosError("INVALID_FORMAT", "public key is not a valid curve point");
  }
};

export function encodePqPublicKey(signingKey: Uint8Array, kemKey: Uint8Array, binding: Uint8Array): string {
  const body = concatBytes(signingKey, kemKey, binding);
  return PQ_PUBKEY_PREFIX + toBase64Url(concatBytes(body, sha256(body).subarray(0, 4)));
}

function decodePqPublicKey(pk: string): DecodedPublicKey {
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(pk.slice(PQ_PUBKEY_PREFIX.length));
  } catch {
    throw new ChronosError("INVALID_FORMAT", "public key is not valid base64url");
  }
  if (raw.length !== PQ_RAW) throw new ChronosError("INVALID_FORMAT", "public key has wrong length");
  const body = raw.subarray(0, PQ_RAW - 4);
  if (!equalBytes(sha256(body).subarray(0, 4), raw.subarray(PQ_RAW - 4))) {
    throw new ChronosError("INVALID_FORMAT", "public key checksum mismatch (typo?)");
  }
  const signingKey = new Uint8Array(body.subarray(0, 32));
  const kemKey = new Uint8Array(body.subarray(32, 32 + XWING_PUB));
  const binding = body.subarray(32 + XWING_PUB);
  const boxKey = toBoxKey(signingKey);
  let bound = false;
  try {
    bound = ed25519.verify(binding, pqBindingMessage(kemKey), signingKey);
  } catch {
    bound = false;
  }
  if (!bound) throw new ChronosError("INVALID_FORMAT", "post-quantum key is not signed by its identity");
  return { id: encodePublicKey(signingKey), signingKey, boxKey, kemKey };
}

/** Decodes and checksums a public key of either form ("chronos1…" or "chronospq1…"). */
export function decodePublicKey(pk: string): DecodedPublicKey {
  if (typeof pk === "string" && pk.startsWith(PQ_PUBKEY_PREFIX)) return decodePqPublicKey(pk);
  if (typeof pk !== "string" || !pk.startsWith(PUBKEY_PREFIX)) {
    throw new ChronosError("INVALID_FORMAT", `public key must start with "${PUBKEY_PREFIX}" or "${PQ_PUBKEY_PREFIX}"`);
  }
  let raw: Uint8Array;
  try {
    raw = fromBase64Url(pk.slice(PUBKEY_PREFIX.length));
  } catch {
    throw new ChronosError("INVALID_FORMAT", "public key is not valid base64url");
  }
  if (raw.length !== 36) throw new ChronosError("INVALID_FORMAT", "public key has wrong length");
  const signingKey = raw.subarray(0, 32);
  if (!equalBytes(sha256(signingKey).subarray(0, 4), raw.subarray(32))) {
    throw new ChronosError("INVALID_FORMAT", "public key checksum mismatch (typo?)");
  }
  const key = new Uint8Array(signingKey);
  return { id: encodePublicKey(key), signingKey: key, boxKey: toBoxKey(key) };
}

/** The short key of either form of public key. */
export const shortPublicKey = (pk: string): string => decodePublicKey(pk).id;

const xwingSeed = (secretKey: Uint8Array): Uint8Array => deriveKey(secretKey, new Uint8Array(0), "xwing-seed");

export function identityFromSecret(secretKey: Uint8Array, label?: string): Identity {
  if (secretKey.length !== 32) throw new ChronosError("INVALID_FORMAT", "secret key must be 32 bytes");
  const signingKey = ed25519.getPublicKey(secretKey);
  const kemKey = xwing.keygen(xwingSeed(secretKey)).publicKey;
  const binding = ed25519.sign(pqBindingMessage(kemKey), secretKey);
  return {
    secretKey,
    signingKey,
    boxKey: ed25519.utils.toMontgomery(signingKey),
    kemKey,
    publicKey: encodePublicKey(signingKey),
    pqPublicKey: encodePqPublicKey(signingKey, kemKey, binding),
    label,
  };
}

export const generateIdentity = (label?: string): Identity => identityFromSecret(randomBytes(32), label);

/** Serializes an identity with its secret in the clear. Prefer `lockIdentity`. */
export function exportIdentity(id: Identity): IdentityFile {
  return {
    type: "chronos-identity",
    version: 1,
    publicKey: id.publicKey,
    pqPublicKey: id.pqPublicKey,
    secretKey: toBase64Url(id.secretKey),
    label: id.label,
    createdAt: new Date().toISOString(),
  };
}

const parseIdentityFile = (file: IdentityFile | string): IdentityFile => {
  let f: IdentityFile;
  try {
    f = typeof file === "string" ? (JSON.parse(file) as IdentityFile) : file;
  } catch {
    throw new ChronosError("INVALID_FORMAT", "not a Chronos identity file");
  }
  if (!f || f.type !== "chronos-identity" || f.version !== 1 || typeof f.publicKey !== "string" || typeof f.pqPublicKey !== "string") {
    throw new ChronosError("INVALID_FORMAT", "not a Chronos identity file");
  }
  return f;
};

export const isEncryptedIdentity = (file: IdentityFile | string): boolean => !!parseIdentityFile(file).encrypted;

function fromSeed(f: IdentityFile, seed: Uint8Array): Identity {
  const id = identityFromSecret(seed, f.label);
  if (id.publicKey !== f.publicKey) throw new ChronosError("TAMPERED", "identity file public key does not match secret");
  if (f.pqPublicKey !== id.pqPublicKey) {
    throw new ChronosError("TAMPERED", "identity file post-quantum key does not match secret");
  }
  return id;
}

/** Loads an unencrypted identity file. Encrypted files need `unlockIdentity`. */
export function importIdentity(file: IdentityFile | string): Identity {
  const f = parseIdentityFile(file);
  if (f.encrypted) throw new ChronosError("WRONG_PASSPHRASE", "identity file is encrypted: a passphrase is required");
  if (typeof f.secretKey !== "string") throw new ChronosError("INVALID_FORMAT", "identity file has no secret key");
  return fromSeed(f, fromBase64Url(f.secretKey));
}

/** Serializes an identity with its secret encrypted under a passphrase (scrypt + AES-256-GCM). */
export async function lockIdentity(id: Identity, passphrase: string, opts: { n?: number } = {}): Promise<IdentityFile> {
  return {
    type: "chronos-identity",
    version: 1,
    publicKey: id.publicKey,
    pqPublicKey: id.pqPublicKey,
    encrypted: await passphraseEncrypt(id.secretKey, passphrase, utf8(id.publicKey), opts),
    label: id.label,
    createdAt: new Date().toISOString(),
  };
}

/** Loads an identity file of either kind. The passphrase is only used for encrypted files. */
export async function unlockIdentity(file: IdentityFile | string, passphrase?: string): Promise<Identity> {
  const f = parseIdentityFile(file);
  if (!f.encrypted) return importIdentity(f);
  if (!passphrase) throw new ChronosError("WRONG_PASSPHRASE", "identity file is encrypted: a passphrase is required");
  return fromSeed(f, await passphraseDecrypt(f.encrypted, passphrase, utf8(f.publicKey)));
}

export const sign = (id: Identity, message: Uint8Array): Uint8Array => ed25519.sign(message, id.secretKey);

/** The recipient key stored in an identity file, checked against its short key. Needs no passphrase. */
export function identityFilePqKey(file: IdentityFile | string): string {
  const f = parseIdentityFile(file);
  if (shortPublicKey(f.pqPublicKey) !== f.publicKey) throw new ChronosError("TAMPERED", "identity file keys do not belong together");
  return f.pqPublicKey;
}

export function verifySignature(publicKey: string, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, message, decodePublicKey(publicKey).signingKey);
  } catch {
    return false;
  }
}

/**
 * A secret sealed to one recipient. `to` is always the recipient's short key.
 *   hybrid:    X-Wing encapsulation + HKDF + AES-256-GCM (`kem`, `enc`). Breaking it takes breaking both
 *              X25519 and ML-KEM-768. Capsules use only this kind.
 *   classical: ephemeral X25519 + HKDF + AES-256-GCM (`epk`). Used by the beacon ceremony, whose result,
 *              a BLS group key, is not post-quantum anyway.
 */
export type KeySlot = ClassicalKeySlot | HybridKeySlot;

export interface ClassicalKeySlot {
  to: string;
  /** Ephemeral X25519 public key, base64url. */
  epk: string;
  iv: string;
  ct: string;
}

export interface HybridKeySlot {
  to: string;
  kem: typeof XWING;
  /** X-Wing ciphertext (1120 bytes), base64url. */
  enc: string;
  iv: string;
  ct: string;
}

export const isHybridSlot = (s: KeySlot): s is HybridKeySlot => (s as HybridKeySlot).kem === XWING;

/**
 * Seals `secret` to `recipient`. A recipient key ("chronospq1…") gives a hybrid slot; a short key
 * ("chronos1…") can only give a classical one.
 */
export function sealToRecipient(recipient: string, secret: Uint8Array, aad: Uint8Array): KeySlot {
  const { id, boxKey, kemKey } = decodePublicKey(recipient);
  const iv = randomBytes(12);
  if (kemKey) {
    const { cipherText, sharedSecret } = xwing.encapsulate(kemKey);
    const key = deriveKey(sharedSecret, concatBytes(cipherText, utf8(id)), "slot-xwing");
    return { to: id, kem: XWING, enc: toBase64Url(cipherText), iv: toBase64Url(iv), ct: toBase64Url(aeadEncrypt(key, iv, secret, aad)) };
  }
  const esk = randomBytes(32);
  const epk = x25519.getPublicKey(esk);
  const shared = x25519.getSharedSecret(esk, boxKey);
  const key = deriveKey(shared, concatBytes(epk, boxKey), "slot");
  return { to: id, epk: toBase64Url(epk), iv: toBase64Url(iv), ct: toBase64Url(aeadEncrypt(key, iv, secret, aad)) };
}

export function openKeySlot(slot: KeySlot, id: Identity, aad: Uint8Array): Uint8Array {
  if (slot.to !== id.publicKey) throw new ChronosError("NOT_RECIPIENT", "slot is addressed to another key");
  if (isHybridSlot(slot)) {
    const enc = fromBase64Url(slot.enc);
    if (enc.length !== XWING_CT) throw new ChronosError("TAMPERED", "key slot is malformed");
    const shared = xwing.decapsulate(enc, xwingSeed(id.secretKey));
    const key = deriveKey(shared, concatBytes(enc, utf8(id.publicKey)), "slot-xwing");
    return aeadDecrypt(key, fromBase64Url(slot.iv), fromBase64Url(slot.ct), aad);
  }
  const epk = fromBase64Url(slot.epk);
  const xsk = ed25519.utils.toMontgomerySecret(id.secretKey);
  const shared = x25519.getSharedSecret(xsk, epk);
  const key = deriveKey(shared, concatBytes(epk, id.boxKey), "slot");
  return aeadDecrypt(key, fromBase64Url(slot.iv), fromBase64Url(slot.ct), aad);
}

/** Fingerprint for display: first 8 bytes of sha256(short key), grouped. Both key forms of an identity give the same one. */
export function fingerprint(publicKey: string): string {
  let short = publicKey;
  try {
    short = shortPublicKey(publicKey);
  } catch {
    // not a valid key: fingerprint the string as given
  }
  const h = sha256(utf8(short));
  return Array.from(h.subarray(0, 8), (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .replace(/(.{4})(?!$)/g, "$1-");
}

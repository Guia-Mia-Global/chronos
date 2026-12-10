import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { randomBytes as nobleRandom } from "@noble/hashes/utils";
import { ChronosError } from "../errors.js";
import { utf8 } from "../encoding.js";

/** Cryptographically secure random bytes, of any length (the platform RNG serves at most 64 KiB per call). */
export function randomBytes(n: number): Uint8Array {
  if (n <= 65536) return nobleRandom(n);
  const out = new Uint8Array(n);
  for (let off = 0; off < n; off += 65536) out.set(nobleRandom(Math.min(65536, n - off)), off);
  return out;
}

/** AES-256-GCM encryption. Returns ciphertext||tag. */
export function aeadEncrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad?: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new ChronosError("INVALID_ARGUMENT", "AES-256 key must be 32 bytes");
  if (iv.length !== 12) throw new ChronosError("INVALID_ARGUMENT", "GCM nonce must be 12 bytes");
  return gcm(key, iv, aad).encrypt(plaintext);
}

export function aeadDecrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, aad?: Uint8Array): Uint8Array {
  try {
    return gcm(key, iv, aad).decrypt(ciphertext);
  } catch {
    throw new ChronosError("TAMPERED", "authenticated decryption failed (wrong key or modified data)");
  }
}

/** HKDF-SHA256 with a protocol-scoped info label. */
export function deriveKey(ikm: Uint8Array, salt: Uint8Array, label: string, length = 32): Uint8Array {
  return hkdf(sha256, ikm, salt, utf8(`chronos/v1/${label}`), length);
}

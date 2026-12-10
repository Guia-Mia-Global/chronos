/**
 * Passphrase-based encryption for secrets at rest (identity files, browser vaults):
 * scrypt (memory-hard) + AES-256-GCM.
 */
import { scryptAsync } from "@noble/hashes/scrypt";
import { ChronosError } from "../errors.js";
import { fromBase64Url, toBase64Url, utf8 } from "../encoding.js";
import { aeadEncrypt, randomBytes } from "./aead.js";
import { gcm } from "@noble/ciphers/aes";

export interface PassphraseBox {
  kdf: "scrypt";
  /** CPU/memory cost (power of two). */
  n: number;
  r: number;
  p: number;
  salt: string;
  iv: string;
  ct: string;
}

/** scrypt cost. 2^17 with r=8 uses ~128 MiB and is the current OWASP baseline. */
export const DEFAULT_SCRYPT_N = 1 << 17;
const MAX_SCRYPT_MEMORY = 256 * 1024 * 1024;

const key = (passphrase: string, salt: Uint8Array, n: number, r: number, p: number): Promise<Uint8Array> =>
  scryptAsync(utf8(passphrase.normalize("NFKC")), salt, { N: n, r, p, dkLen: 32 });

export async function passphraseEncrypt(
  plaintext: Uint8Array,
  passphrase: string,
  aad: Uint8Array = new Uint8Array(0),
  opts: { n?: number } = {},
): Promise<PassphraseBox> {
  if (!passphrase) throw new ChronosError("INVALID_ARGUMENT", "passphrase must not be empty");
  const n = opts.n ?? DEFAULT_SCRYPT_N;
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const ct = aeadEncrypt(await key(passphrase, salt, n, 8, 1), iv, plaintext, aad);
  return { kdf: "scrypt", n, r: 8, p: 1, salt: toBase64Url(salt), iv: toBase64Url(iv), ct: toBase64Url(ct) };
}

export async function passphraseDecrypt(box: PassphraseBox, passphrase: string, aad: Uint8Array = new Uint8Array(0)): Promise<Uint8Array> {
  const unsupported = () => new ChronosError("INVALID_FORMAT", "unsupported key-derivation parameters");
  if (!box || typeof box !== "object" || box.kdf !== "scrypt") throw unsupported();
  const int = (v: unknown, min: number, max: number) => Number.isInteger(v) && (v as number) >= min && (v as number) <= max;
  if (!int(box.n, 2, 1 << 20) || (box.n & (box.n - 1)) !== 0 || !int(box.r, 1, 16) || !int(box.p, 1, 4)) throw unsupported();
  // scrypt needs about 128·r·N bytes: stop a hostile file from asking for more than 256 MiB
  if (128 * box.r * box.n * box.p > MAX_SCRYPT_MEMORY) throw unsupported();
  if (typeof box.salt !== "string" || typeof box.iv !== "string" || typeof box.ct !== "string") throw unsupported();
  if (typeof passphrase !== "string") throw new ChronosError("WRONG_PASSPHRASE", "a passphrase is required");
  let k: Uint8Array;
  let iv: Uint8Array;
  let ct: Uint8Array;
  try {
    iv = fromBase64Url(box.iv);
    ct = fromBase64Url(box.ct);
    k = await key(passphrase, fromBase64Url(box.salt), box.n, box.r, box.p);
  } catch {
    throw unsupported();
  }
  try {
    return gcm(k, iv, aad).decrypt(ct);
  } catch {
    throw new ChronosError("WRONG_PASSPHRASE", "wrong passphrase (or the encrypted data was modified)");
  }
}

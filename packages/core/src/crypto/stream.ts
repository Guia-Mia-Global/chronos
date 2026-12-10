/**
 * Chunked authenticated encryption (the STREAM construction of Hoang, Reyhanitabar,
 * Rogaway and Vizár) so payloads of any size can be sealed and opened without
 * holding them in memory.
 *
 *   plaintext is cut into 64 KiB chunks; chunk i is AES-256-GCM encrypted with
 *     nonce = prefix(7 random bytes) ‖ u32be(i) ‖ (last ? 1 : 0)
 *   and the caller's AAD. Every chunk except the last is exactly 64 KiB; the
 *   last one is 1..64 KiB (or empty when the whole plaintext is empty).
 *
 * The "last" flag in the nonce makes truncation, reordering and extension fail
 * authentication.
 */
import { gcm } from "@noble/ciphers/aes";
import { ChronosError } from "../errors.js";
import { concatBytes } from "../encoding.js";

export const STREAM_ALG = "AES-256-GCM-STREAM-64K" as const;
export const CHUNK_SIZE = 64 * 1024;
export const NONCE_PREFIX_BYTES = 7;
const TAG = 16;

function nonce(prefix: Uint8Array, counter: number, last: boolean): Uint8Array {
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  new DataView(n.buffer).setUint32(7, counter);
  n[11] = last ? 1 : 0;
  return n;
}

function checkParams(key: Uint8Array, prefix: Uint8Array): void {
  if (key.length !== 32) throw new ChronosError("INVALID_ARGUMENT", "stream key must be 32 bytes");
  if (prefix.length !== NONCE_PREFIX_BYTES) throw new ChronosError("INVALID_ARGUMENT", "stream nonce prefix must be 7 bytes");
}

/** Bytes buffered across `update` calls without re-copying on every call. */
class Buffer0 {
  private parts: Uint8Array[] = [];
  length = 0;
  push(b: Uint8Array): void {
    if (b.length) {
      // copy: bytes may be held until a later call, and callers commonly reuse their read buffer
      this.parts.push(b.slice());
      this.length += b.length;
    }
  }
  /** Removes and returns the first `n` bytes. */
  take(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const head = this.parts[0]!;
      const need = n - off;
      if (head.length <= need) {
        out.set(head, off);
        off += head.length;
        this.parts.shift();
      } else {
        out.set(head.subarray(0, need), off);
        this.parts[0] = head.subarray(need);
        off = n;
      }
    }
    this.length -= n;
    return out;
  }
}

export class StreamEncryptor {
  private readonly buf = new Buffer0();
  private counter = 0;
  private done = false;

  constructor(
    private readonly key: Uint8Array,
    private readonly prefix: Uint8Array,
    private readonly aad: Uint8Array,
  ) {
    checkParams(key, prefix);
  }

  private seal(chunk: Uint8Array, last: boolean): Uint8Array {
    if (this.counter > 0xffffffff) throw new ChronosError("INVALID_ARGUMENT", "stream too long");
    return gcm(this.key, nonce(this.prefix, this.counter++, last), this.aad).encrypt(chunk);
  }

  /** Feeds plaintext; returns the ciphertext that is ready (possibly empty). */
  update(plaintext: Uint8Array): Uint8Array {
    if (this.done) throw new ChronosError("INVALID_ARGUMENT", "stream already finished");
    this.buf.push(plaintext);
    const out: Uint8Array[] = [];
    // keep at least one byte back: the final chunk must be flagged as such
    while (this.buf.length > CHUNK_SIZE) out.push(this.seal(this.buf.take(CHUNK_SIZE), false));
    return concatBytes(...out);
  }

  final(): Uint8Array {
    if (this.done) throw new ChronosError("INVALID_ARGUMENT", "stream already finished");
    this.done = true;
    return this.seal(this.buf.take(this.buf.length), true);
  }
}

export class StreamDecryptor {
  private readonly buf = new Buffer0();
  private counter = 0;
  private done = false;

  constructor(
    private readonly key: Uint8Array,
    private readonly prefix: Uint8Array,
    private readonly aad: Uint8Array,
  ) {
    checkParams(key, prefix);
  }

  private open(chunk: Uint8Array, last: boolean): Uint8Array {
    try {
      return gcm(this.key, nonce(this.prefix, this.counter++, last), this.aad).decrypt(chunk);
    } catch {
      throw new ChronosError("TAMPERED", "authenticated decryption failed (wrong key, or modified or truncated data)");
    }
  }

  update(ciphertext: Uint8Array): Uint8Array {
    if (this.done) throw new ChronosError("INVALID_ARGUMENT", "stream already finished");
    this.buf.push(ciphertext);
    const out: Uint8Array[] = [];
    while (this.buf.length > CHUNK_SIZE + TAG) out.push(this.open(this.buf.take(CHUNK_SIZE + TAG), false));
    return concatBytes(...out);
  }

  final(): Uint8Array {
    if (this.done) throw new ChronosError("INVALID_ARGUMENT", "stream already finished");
    this.done = true;
    if (this.buf.length < TAG) throw new ChronosError("TAMPERED", "ciphertext is truncated");
    return this.open(this.buf.take(this.buf.length), true);
  }
}

export function streamEncrypt(key: Uint8Array, prefix: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  const e = new StreamEncryptor(key, prefix, aad);
  return concatBytes(e.update(plaintext), e.final());
}

export function streamDecrypt(key: Uint8Array, prefix: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Uint8Array {
  const d = new StreamDecryptor(key, prefix, aad);
  return concatBytes(d.update(ciphertext), d.final());
}

/** Ciphertext length for a plaintext of `n` bytes. */
export const streamCiphertextSize = (n: number): number => n + Math.max(1, Math.ceil(n / CHUNK_SIZE)) * TAG;

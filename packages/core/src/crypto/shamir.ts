/**
 * Shamir secret sharing over GF(2^8) (AES polynomial x^8+x^4+x^3+x+1), byte-wise.
 * A share is [x (1 byte, 1..255)] || [y bytes (same length as the secret)].
 */
import { ChronosError } from "../errors.js";
import { randomBytes } from "./aead.js";

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    // multiply by generator 3
    x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0);
    x &= 0xff;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]!;
})();

const mul = (a: number, b: number): number => (a === 0 || b === 0 ? 0 : EXP[LOG[a]! + LOG[b]!]!);
const div = (a: number, b: number): number => {
  if (b === 0) throw new Error("division by zero");
  return a === 0 ? 0 : EXP[(LOG[a]! + 255 - LOG[b]!) % 255]!;
};

export function splitSecret(secret: Uint8Array, shares: number, threshold: number): Uint8Array[] {
  if (!Number.isInteger(threshold) || threshold < 1) throw new ChronosError("INVALID_ARGUMENT", "threshold must be >= 1");
  if (!Number.isInteger(shares) || shares < threshold || shares > 255) {
    throw new ChronosError("INVALID_ARGUMENT", "need threshold <= shares <= 255");
  }
  const out = Array.from({ length: shares }, (_, i) => {
    const s = new Uint8Array(secret.length + 1);
    s[0] = i + 1;
    return s;
  });
  for (let b = 0; b < secret.length; b++) {
    // random polynomial of degree threshold-1 with constant term = secret byte
    const coeffs = randomBytes(threshold - 1);
    for (let i = 0; i < shares; i++) {
      const x = i + 1;
      let y = 0;
      for (let c = coeffs.length - 1; c >= 0; c--) y = mul(y, x) ^ coeffs[c]!;
      y = mul(y, x) ^ secret[b]!;
      out[i]![b + 1] = y;
    }
  }
  return out;
}

export function combineShares(shares: Uint8Array[]): Uint8Array {
  if (shares.length === 0) throw new ChronosError("THRESHOLD_NOT_MET", "no shares supplied");
  const len = shares[0]!.length;
  const xs = shares.map((s) => s[0]!);
  if (shares.some((s) => s.length !== len) || xs.some((x) => x === 0) || new Set(xs).size !== xs.length) {
    throw new ChronosError("INVALID_FORMAT", "shares are malformed or duplicated");
  }
  const secret = new Uint8Array(len - 1);
  for (let b = 1; b < len; b++) {
    // Lagrange interpolation at x = 0
    let acc = 0;
    for (let i = 0; i < shares.length; i++) {
      let num = 1;
      let den = 1;
      for (let j = 0; j < shares.length; j++) {
        if (i === j) continue;
        num = mul(num, xs[j]!);
        den = mul(den, xs[i]! ^ xs[j]!);
      }
      acc ^= mul(shares[i]![b]!, div(num, den));
    }
    secret[b - 1] = acc;
  }
  return secret;
}

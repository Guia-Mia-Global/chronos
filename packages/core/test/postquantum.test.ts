import { describe, expect, it } from "vitest";
import {
  ChronosError,
  PQ_PUBKEY_PREFIX,
  XWING,
  computeCapsuleId,
  decodePublicKey,
  encodePqPublicKey,
  exportIdentity,
  extractShare,
  fingerprint,
  fromBase64Url,
  fromUtf8,
  generateIdentity,
  identityFilePqKey,
  identityFromSecret,
  isHybridSlot,
  lockIdentity,
  openCapsule,
  parseCapsule,
  sealCapsule,
  sealToRecipient,
  serializeCapsule,
  shortPublicKey,
  toBase64Url,
  unlockIdentity,
  utf8,
  validateCapsule,
  type Capsule,
} from "../src/index.js";
import { BEACON, SEAL_NOW, offlineClient } from "./fixtures.js";

const seal = (o: Partial<Parameters<typeof sealCapsule>[0]> = {}) =>
  sealCapsule({ data: utf8("Succession plan"), round: BEACON.round, now: SEAL_NOW, ...o });

const code = (f: () => unknown): string | undefined => {
  try {
    f();
  } catch (e) {
    return e instanceof ChronosError ? e.code : "not a ChronosError";
  }
  return undefined;
};

/** Re-hashes a modified capsule so the id check passes and the change reaches the layer under test. */
const rehash = (c: Capsule): Capsule => ({ ...c, id: computeCapsuleId(c) });

describe("recipient keys", () => {
  it("are derived deterministically and name the same identity as the short key", () => {
    const seed = new Uint8Array(32).fill(9);
    const a = identityFromSecret(seed);
    const b = identityFromSecret(new Uint8Array(seed));
    expect(a.pqPublicKey).toBe(b.pqPublicKey);
    expect(a.pqPublicKey.startsWith(PQ_PUBKEY_PREFIX)).toBe(true);
    expect(a.kemKey).toHaveLength(1216);

    const d = decodePublicKey(a.pqPublicKey);
    expect(d.id).toBe(a.publicKey);
    expect(d.kemKey).toEqual(a.kemKey);
    expect(shortPublicKey(a.pqPublicKey)).toBe(a.publicKey);
    expect(fingerprint(a.pqPublicKey)).toBe(fingerprint(a.publicKey));
  });

  it("are refused when the X-Wing key was not signed by the identity it claims", () => {
    const victim = generateIdentity("victim");
    const attacker = generateIdentity("attacker");
    const raw = fromBase64Url(attacker.pqPublicKey.slice(PQ_PUBKEY_PREFIX.length));
    const attackerBinding = raw.subarray(32 + 1216, 32 + 1216 + 64);
    // the victim's name and fingerprint, the attacker's KEM key: the checksum is fine, the binding is not
    const forged = encodePqPublicKey(victim.signingKey, attacker.kemKey, attackerBinding);
    expect(code(() => decodePublicKey(forged))).toBe("INVALID_FORMAT");
  });

  it("are refused with a typo", () => {
    const k = generateIdentity().pqPublicKey;
    const typo = k.slice(0, 200) + (k[200] === "A" ? "B" : "A") + k.slice(201);
    expect(code(() => decodePublicKey(typo))).toBe("INVALID_FORMAT");
  });

  it("are stored in identity files and checked when the file is loaded", async () => {
    const id = generateIdentity("ana");
    const file = await lockIdentity(id, "correct horse", { n: 2 ** 10 });
    expect(file.pqPublicKey).toBe(id.pqPublicKey);
    expect(identityFilePqKey(file)).toBe(id.pqPublicKey);
    expect((await unlockIdentity(file, "correct horse")).pqPublicKey).toBe(id.pqPublicKey);

    const other = generateIdentity();
    await expect(unlockIdentity({ ...file, pqPublicKey: other.pqPublicKey }, "correct horse")).rejects.toMatchObject({ code: "TAMPERED" });
    expect(code(() => identityFilePqKey({ ...file, pqPublicKey: other.pqPublicKey }))).toBe("TAMPERED");

    const { pqPublicKey: _, ...missing } = exportIdentity(id);
    expect(code(() => identityFilePqKey(missing as never))).toBe("INVALID_FORMAT");
  });
});

describe("capsule key slots", () => {
  it("are X-Wing slots addressed by short key, and open with the identity", async () => {
    const ana = generateIdentity("ana");
    const luis = generateIdentity("luis");
    const { capsule } = await seal({ recipients: [ana.pqPublicKey, luis.pqPublicKey] });

    expect(capsule.header.version).toBe(1);
    expect(capsule.header.policy).toEqual({ kind: "anyOf", recipients: [ana.publicKey, luis.publicKey] });
    expect(capsule.slots.every(isHybridSlot)).toBe(true);
    expect(capsule.slots[0]).toMatchObject({ to: ana.publicKey, kem: XWING });
    expect(fromBase64Url((capsule.slots[0] as { enc: string }).enc)).toHaveLength(1120);

    const reparsed = parseCapsule(serializeCapsule(capsule));
    const out = await openCapsule(reparsed, { identities: [luis], client: offlineClient() });
    expect(fromUtf8(out.data)).toBe("Succession plan");
    await expect(openCapsule(reparsed, { identities: [generateIdentity()], client: offlineClient() })).rejects.toMatchObject({
      code: "NOT_RECIPIENT",
    });
  });

  it("cannot be sealed to a short key", async () => {
    const ana = generateIdentity();
    await expect(seal({ recipients: [ana.publicKey] })).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
  });

  it("combine like any shares under a threshold policy", async () => {
    const [a, b, c] = [generateIdentity(), generateIdentity(), generateIdentity()];
    const { capsule } = await seal({ recipients: [a.pqPublicKey, b.pqPublicKey, c.pqPublicKey], threshold: 2 });
    const share = extractShare(capsule, a);
    const out = await openCapsule(capsule, { identities: [c], shares: [share], client: offlineClient() });
    expect(fromUtf8(out.data)).toBe("Succession plan");
  });

  it("count one identity once, whichever key form names it", async () => {
    const ana = generateIdentity();
    await expect(seal({ recipients: [ana.publicKey, ana.pqPublicKey] })).rejects.toMatchObject({ code: "INVALID_ARGUMENT" });
  });

  it("fail to open when the X-Wing ciphertext is modified", async () => {
    const ana = generateIdentity();
    const { capsule } = await seal({ recipients: [ana.pqPublicKey] });
    const enc = fromBase64Url((capsule.slots[0] as { enc: string }).enc);
    enc[500]! ^= 1;
    const bad = rehash({ ...capsule, slots: [{ ...capsule.slots[0]!, enc: toBase64Url(enc) } as Capsule["slots"][number]] });
    await expect(openCapsule(bad, { identities: [ana], client: offlineClient() })).rejects.toBeInstanceOf(ChronosError);
  });

  it("refuse classical slots, unknown slot types and other versions", async () => {
    const ana = generateIdentity();
    const { capsule } = await seal({ recipients: [ana.pqPublicKey] });
    const classical = sealToRecipient(ana.publicKey, new Uint8Array(32), new Uint8Array(0));
    expect(() => validateCapsule({ ...capsule, slots: [classical] })).toThrow(/unsupported key slot type/);
    expect(() => validateCapsule({ ...capsule, slots: [{ ...capsule.slots[0]!, kem: "Kyber512" }] })).toThrow(
      /unsupported key slot type Kyber512/,
    );
    expect(code(() => validateCapsule({ ...capsule, header: { ...capsule.header, version: 2 as never } }))).toBe("INVALID_FORMAT");
  });
});

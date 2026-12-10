/** Opt-in network test against the real quicknet relays: `pnpm test:live`. */
import { describe, expect, it } from "vitest";
import { BeaconClient, capsuleStatus, fromUtf8, generateIdentity, openCapsule, sealCapsule, utf8 } from "../src/index.js";

describe.skipIf(!process.env.CHRONOS_LIVE)("live quicknet", () => {
  it("seals 6 seconds ahead, is locked, then opens", { timeout: 60_000 }, async () => {
    const client = new BeaconClient();
    const me = generateIdentity();
    const { capsule } = await sealCapsule({ data: utf8("hello future"), unlockAt: Date.now() + 6000, recipients: [me.pqPublicKey], client });
    await expect(openCapsule(capsule, { identities: [me], client })).rejects.toMatchObject({ code: "LOCKED" });
    await new Promise((r) => setTimeout(r, Math.max(0, capsuleStatus(capsule).unlockTime.getTime() - Date.now()) + 2500));
    const out = await openCapsule(capsule, { identities: [me], client });
    expect(fromUtf8(out.data)).toBe("hello future");
  });
});

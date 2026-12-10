import { describe, expect, it } from "vitest";
import {
  ChronosError,
  QUICKNET,
  capsuleStatus,
  defineNetwork,
  isChronosError,
  publicKeyFor,
  randomScalar,
  roundTime,
  sealCapsule,
  unlockTimeOf,
  utf8,
} from "@guiamia/chronos-core";
import { explainError, formatBytes, groupDigits, shortHex, splitDuration } from "./format";
import { previewKind, slugify } from "./files";
import { parseNetworks, registryRound, rememberNetwork } from "./networks";

describe("format helpers", () => {
  it("splits durations", () => {
    expect(splitDuration(90061)).toEqual({ days: 1, hours: 1, minutes: 1, seconds: 1 });
    expect(splitDuration(-5)).toEqual({ days: 0, hours: 0, minutes: 0, seconds: 0 });
  });
  it("formats sizes and hex", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(shortHex("0x" + "ab".repeat(32), 4)).toBe("0xabab…abab");
    expect(groupDigits(34416205).replace(/\s/g, "")).toBe("34416205");
  });
  it("explains Chronos errors in plain language", () => {
    expect(explainError(new ChronosError("LOCKED", "x"))).toMatch(/^Not yet/);
    expect(explainError(new ChronosError("TAMPERED", "bad tag"))).toMatch(/bad tag/);
    expect(explainError(new Error("boom"))).toBe("boom");
  });
  it("explains a wrong passphrase without the technical suffix", () => {
    expect(explainError(new ChronosError("WRONG_PASSPHRASE", "wrong passphrase (or the encrypted data was modified)"))).toBe(
      "Wrong passphrase (or the encrypted data was modified).",
    );
  });
});

describe("network descriptions", () => {
  const custom = defineNetwork({
    name: "my-network",
    publicKey: publicKeyFor(randomScalar()),
    period: 30,
    genesisTime: 1_700_000_000,
    relays: ["https://relay.example", "ftp://relay.example", "javascript:alert(1)"],
  });
  const invalid = (text: string) => {
    try {
      parseNetworks(text);
      return false;
    } catch (e) {
      return isChronosError(e, "INVALID_FORMAT");
    }
  };

  it("parses one network.json and keeps only HTTP(S) relays", () => {
    const [net, ...rest] = parseNetworks(JSON.stringify(custom));
    expect(rest).toEqual([]);
    expect(net).toMatchObject({ name: "my-network", chainHash: custom.chainHash, period: 30 });
    expect(net!.relays).toEqual(["https://relay.example"]);
  });
  it("parses a list of networks, quicknet included", () => {
    expect(parseNetworks(JSON.stringify([custom, QUICKNET])).map((n) => n.chainHash)).toEqual([custom.chainHash, QUICKNET.chainHash]);
  });
  it("rejects what is not a valid network description", () => {
    expect(invalid("not json")).toBe(true);
    expect(invalid("[]")).toBe(true);
    expect(invalid('["quicknet"]')).toBe(true);
    expect(invalid(JSON.stringify({ ...custom, period: 3 }))).toBe(true); // chainHash no longer matches the parameters
    expect(invalid(JSON.stringify({ ...custom, publicKey: "00".repeat(96) }))).toBe(true);
    expect(invalid(JSON.stringify({ ...QUICKNET, publicKey: custom.publicKey }))).toBe(true); // lying about a known network
  });

  it("a capsule locked to an added network reports it as unknown until it is remembered", async () => {
    const [net] = parseNetworks(JSON.stringify(custom));
    const { capsule } = await sealCapsule({ data: utf8("x"), unlockAt: Date.now() + 3_600_000, networks: [QUICKNET, net!], timeThreshold: 2 });
    expect(capsuleStatus(capsule).timeLock).toBe("2 of 2 networks (quicknet, my-network)");
    expect(capsuleStatus(capsule).unknownNetworks).toEqual(["my-network"]);
    rememberNetwork(net!);
    expect(capsuleStatus(capsule).unknownNetworks).toEqual([]);
    expect(rememberNetwork(QUICKNET)).toBe(QUICKNET); // the built-in network is never stored as an added one
  });

  it("picks the round to register on-chain", async () => {
    const single = (await sealCapsule({ data: utf8("x"), unlockAt: Date.now() + 3_600_000 })).capsule.header.unlock;
    expect(registryRound(single, QUICKNET)).toBe(single.locks[0]!.round);

    // two networks, both required: the capsule opens with the later round, so quicknet must wait for it
    const multi = (await sealCapsule({ data: utf8("x"), unlockAt: Date.now() + 3_600_000, networks: [QUICKNET, custom], timeThreshold: 2 })).capsule
      .header.unlock;
    const opens = unlockTimeOf(multi);
    for (const lock of multi.locks) {
      const round = registryRound(multi, lock.network);
      expect(roundTime(round, lock.network)).toBeGreaterThanOrEqual(opens);
      expect(roundTime(round - 1, lock.network)).toBeLessThan(opens);
    }
  });
});

describe("file helpers", () => {
  it("slugifies titles", () => {
    expect(slugify("Letter for 2035 — Café!")).toBe("letter-for-2035-cafe");
    expect(slugify("!!!")).toBe("capsule");
  });
  it("detects preview kinds", () => {
    expect(previewKind("image/png", new Uint8Array())).toBe("image");
    expect(previewKind(undefined, new TextEncoder().encode("hello"))).toBe("text");
    expect(previewKind(undefined, new Uint8Array([0xff, 0xfe, 0x00, 0x80]))).toBe("binary");
  });
});

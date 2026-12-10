/**
 * Beacon networks.
 *
 * A beacon network is a threshold-BLS committee that, every `period` seconds,
 * publishes the group signature of the round number. Nobody holds the group
 * secret key, so the signature of a future round does not exist yet. That is
 * what makes it usable as the decryption key of a time lock.
 *
 * Chronos is network-agnostic: any committee using the scheme below can be a
 * time authority (see `packages/beacon` for a reference node), and a capsule may
 * be locked to several independent networks at once (t-of-n).
 *
 * Scheme `bls12381-g1sig-rfc9380`:
 *   message   = sha256(round as u64 big-endian)
 *   signature = sk · hash_to_curve_G1(message)        (48 bytes, compressed)
 *   publicKey = sk · G2                                (96 bytes, compressed)
 *   DST       = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
 */
import { bls12_381 } from "@noble/curves/bls12-381";
import { sha256 } from "@noble/hashes/sha2";
import { ChronosError } from "./errors.js";
import { canonicalJson, toHex, utf8 } from "./encoding.js";

export const BEACON_SCHEME = "bls12381-g1sig-rfc9380" as const;

/** The parameters that define a network cryptographically. Embedded in every capsule. */
export interface NetworkParams {
  /** Human name. Informative only. */
  name: string;
  /** Network identity (hex, 32 bytes). */
  chainHash: string;
  /** Group public key: compressed G2 point, hex. */
  publicKey: string;
  /** Seconds between rounds. */
  period: number;
  /** Unix time (seconds) of round 1. */
  genesisTime: number;
  scheme: typeof BEACON_SCHEME;
}

export interface BeaconNetwork extends NetworkParams {
  /** HTTP relays serving `GET {relay}/{chainHash}/public/{round}`. Untrusted: beacons are verified locally. */
  relays: string[];
}

/**
 * "quicknet": the public network operated by the League of Entropy (3 s rounds).
 * Only its public parameters are used here, no third-party code. It is the one
 * public network of this kind today, so it is the default; it is not a
 * requirement of the protocol.
 */
export const QUICKNET: BeaconNetwork = {
  name: "quicknet",
  chainHash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  publicKey:
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
  period: 3,
  genesisTime: 1692803367,
  scheme: BEACON_SCHEME,
  relays: ["https://api.drand.sh", "https://api2.drand.sh", "https://api3.drand.sh", "https://drand.cloudflare.com"],
};

/** Self-certifying identity of a network: a hash of everything that defines it. */
export function networkId(p: Pick<NetworkParams, "publicKey" | "period" | "genesisTime">): string {
  return toHex(
    sha256(
      utf8(
        canonicalJson({
          genesisTime: p.genesisTime,
          period: p.period,
          publicKey: p.publicKey.toLowerCase(),
          scheme: BEACON_SCHEME,
        }),
      ),
    ),
  );
}

function assertParams(p: NetworkParams): void {
  const bad = (m: string): never => {
    throw new ChronosError("INVALID_FORMAT", `invalid beacon network: ${m}`);
  };
  if (!p || typeof p !== "object") bad("not an object");
  if (p.scheme !== BEACON_SCHEME) bad(`unsupported scheme ${String(p.scheme)}`);
  if (typeof p.name !== "string") bad("name");
  if (typeof p.chainHash !== "string" || !/^[0-9a-f]{64}$/.test(p.chainHash)) bad("chainHash");
  if (!Number.isSafeInteger(p.period) || p.period < 1) bad("period");
  if (!Number.isSafeInteger(p.genesisTime) || p.genesisTime < 0) bad("genesisTime");
  if (typeof p.publicKey !== "string" || !/^[0-9a-f]{192}$/.test(p.publicKey)) bad("publicKey");
  let zero = false;
  try {
    // decodes, checks the curve equation and the prime-order subgroup
    const point = bls12_381.G2.ProjectivePoint.fromHex(p.publicKey);
    point.assertValidity();
    zero = point.equals(bls12_381.G2.ProjectivePoint.ZERO);
  } catch {
    bad("publicKey is not a valid G2 point");
  }
  // the identity passes the curve checks but is the key of nobody: anyone could "sign" for it
  if (zero) bad("publicKey is the point at infinity");
}

/** Two different networks must not share a name: a capsule could pass one off as the other. */
function nameTaken(p: NetworkParams): boolean {
  const name = p.name.trim().toLowerCase();
  for (const n of REGISTRY.values()) if (n.chainHash !== p.chainHash && n.name.trim().toLowerCase() === name) return true;
  return false;
}

const REGISTRY = new Map<string, BeaconNetwork>([[QUICKNET.chainHash, QUICKNET]]);

export const sameParams = (a: NetworkParams, b: NetworkParams): boolean =>
  a.chainHash === b.chainHash &&
  a.publicKey.toLowerCase() === b.publicKey.toLowerCase() &&
  a.period === b.period &&
  a.genesisTime === b.genesisTime &&
  a.scheme === b.scheme;

export const networkParams = (n: NetworkParams): NetworkParams => ({
  name: n.name,
  chainHash: n.chainHash,
  publicKey: typeof n.publicKey === "string" ? n.publicKey.toLowerCase() : n.publicKey,
  period: n.period,
  genesisTime: n.genesisTime,
  scheme: n.scheme,
});

/**
 * Makes a network known to this process (its relays become the default for that network).
 * A network that is already known is left untouched and returned as it is: a file cannot
 * rename a known network or redirect its relays.
 */
export function registerNetwork(net: BeaconNetwork): BeaconNetwork {
  assertParams(net);
  if (!Array.isArray(net.relays)) throw new ChronosError("INVALID_FORMAT", "invalid beacon network: relays");
  const known = REGISTRY.get(net.chainHash);
  if (known) {
    if (!sameParams(known, net)) {
      throw new ChronosError("INVALID_ARGUMENT", `network ${net.chainHash} is already registered with different parameters`);
    }
    return known;
  }
  if (net.chainHash !== networkId(net)) {
    throw new ChronosError("INVALID_ARGUMENT", "chainHash does not match the network parameters (use defineNetwork)");
  }
  if (nameTaken(net)) throw new ChronosError("INVALID_ARGUMENT", `another known network is already called "${net.name}"`);
  const stored = { ...networkParams(net), relays: net.relays.map(String) };
  REGISTRY.set(stored.chainHash, stored);
  return stored;
}

export const knownNetworks = (): BeaconNetwork[] => [...REGISTRY.values()];

export function networkByHash(chainHash: string): BeaconNetwork {
  const n = REGISTRY.get(chainHash);
  if (!n) throw new ChronosError("INVALID_ARGUMENT", `unknown beacon network ${chainHash}`);
  return n;
}

/** Builds a network description for your own committee; its `chainHash` is derived from its parameters. */
export function defineNetwork(p: {
  name: string;
  publicKey: string;
  period: number;
  genesisTime: number;
  relays?: string[];
}): BeaconNetwork {
  const publicKey = p.publicKey.toLowerCase().replace(/^0x/, "");
  const net: BeaconNetwork = {
    name: p.name,
    chainHash: networkId({ publicKey, period: p.period, genesisTime: p.genesisTime }),
    publicKey,
    period: p.period,
    genesisTime: p.genesisTime,
    scheme: BEACON_SCHEME,
    relays: p.relays ?? [],
  };
  assertParams(net);
  return net;
}

/** Parses a network description (e.g. a `network.json` published by a committee). */
export function parseNetwork(json: unknown): BeaconNetwork {
  const o = (typeof json === "string" ? JSON.parse(json) : json) as Partial<BeaconNetwork>;
  const net = { ...o, relays: Array.isArray(o?.relays) ? o.relays.map(String) : [] } as BeaconNetwork;
  assertParams(net);
  const known = REGISTRY.get(net.chainHash);
  if (known ? !sameParams(known, net) : net.chainHash !== networkId(net)) {
    throw new ChronosError("INVALID_FORMAT", "invalid beacon network: chainHash does not match its parameters");
  }
  return net;
}

/**
 * Turns the network description found inside a capsule into something usable.
 * A capsule cannot lie about a known network (the parameters must match), and an
 * unknown network must be self-certifying (chainHash = hash of its parameters).
 */
export function resolveNetwork(p: NetworkParams, extra: BeaconNetwork[] = []): BeaconNetwork {
  assertParams(p);
  const known = extra.find((n) => n.chainHash === p.chainHash) ?? REGISTRY.get(p.chainHash);
  if (known) {
    if (!sameParams(known, p)) {
      throw new ChronosError("TAMPERED", `capsule claims network ${p.chainHash} but with different parameters`);
    }
    return known;
  }
  if (p.chainHash !== networkId(p)) {
    throw new ChronosError("TAMPERED", `network ${p.chainHash} is unknown and its id does not match its parameters`);
  }
  if (nameTaken(p)) {
    throw new ChronosError("TAMPERED", `unknown network ${p.chainHash} uses the name of a known network ("${p.name}")`);
  }
  return { ...networkParams(p), relays: [] };
}

/** Latest moment the protocol deals with: the end of year 9999. */
export const MAX_TIME_MS = 253402300799000;

/** Latest round emitted at or before `time` (ms since epoch or Date). Round 1 == genesis. */
export function roundAt(time: number | Date, net: NetworkParams = QUICKNET): number {
  const t = typeof time === "number" ? time : time.getTime();
  if (t < net.genesisTime * 1000) throw new ChronosError("INVALID_ARGUMENT", "time is before the network genesis");
  return Math.floor((t / 1000 - net.genesisTime) / net.period) + 1;
}

/** First round emitted at or after `time`: the round to lock to so content opens no earlier than `time`. */
export function roundForUnlock(time: number | Date, net: NetworkParams = QUICKNET): number {
  const t = (typeof time === "number" ? time : time.getTime()) / 1000;
  if (t <= net.genesisTime) return 1;
  return Math.ceil((t - net.genesisTime) / net.period) + 1;
}

/** Unix time (ms) at which `round` is emitted. */
export function roundTime(round: number, net: NetworkParams = QUICKNET): number {
  if (!Number.isSafeInteger(round) || round < 1) {
    throw new ChronosError("INVALID_ARGUMENT", "round must be a positive integer");
  }
  const ms = (net.genesisTime + (round - 1) * net.period) * 1000;
  // beyond what a Date can represent: refuse instead of producing an invalid time downstream
  if (!(ms <= MAX_TIME_MS)) throw new ChronosError("INVALID_ARGUMENT", "round is too far in the future");
  return ms;
}

export const currentRound = (net: NetworkParams = QUICKNET, now = Date.now()): number => roundAt(now, net);

/** Parses durations like "90s", "15m", "12h", "30d", "2w", "1y" into milliseconds. */
export function parseDuration(s: string): number {
  const m = /^\s*(\d+(?:\.\d+)?)\s*(s|m|h|d|w|y)\s*$/i.exec(s);
  if (!m) throw new ChronosError("INVALID_ARGUMENT", `invalid duration "${s}" (use e.g. 30s, 10m, 12h, 7d, 2w, 1y)`);
  const mult: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800, y: 31557600 };
  return Number(m[1]) * mult[m[2]!.toLowerCase()]! * 1000;
}

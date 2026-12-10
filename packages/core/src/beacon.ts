import { sha256 } from "@noble/hashes/sha2";
import { ChronosError } from "./errors.js";
import { fromHex, toHex } from "./encoding.js";
import { signRound, verifyRoundSignature } from "./crypto/ibe.js";
import { QUICKNET, resolveNetwork, roundAt, roundTime, type BeaconNetwork, type NetworkParams } from "./networks.js";

/** A beacon: the group signature of one round. */
export interface Beacon {
  round: number;
  /** BLS signature over sha256(round as u64 BE): 48-byte compressed G1 point, hex. */
  signature: string;
  /** sha256(signature), hex. */
  randomness: string;
  /** chainHash of the network that produced it. Defaults to the client's primary network. */
  network?: string;
}

const SIGNATURE_HEX = /^[0-9a-f]{96}$/;

/** Canonical form of a beacon: bare lower-case hex. Relays differ in case and "0x" prefixes. */
export function normalizeBeacon(b: Beacon): Beacon {
  const hex = (v: unknown) => String(v).trim().replace(/^0x/i, "").toLowerCase();
  return { round: Number(b.round), signature: hex(b.signature), randomness: hex(b.randomness), ...(b.network ? { network: b.network } : {}) };
}

/** Verifies a beacon against a network's pinned group public key. Pure, offline. */
export function verifyBeacon(beacon: Beacon, net: NetworkParams = QUICKNET): boolean {
  try {
    const b = normalizeBeacon(beacon);
    if (!Number.isSafeInteger(b.round) || b.round < 1 || !SIGNATURE_HEX.test(b.signature)) return false;
    if (!verifyRoundSignature(net.publicKey, b.round, b.signature)) return false;
    return toHex(sha256(fromHex(b.signature))) === b.randomness;
  } catch {
    return false;
  }
}

/** Produces the beacon of a one-key network. For development networks and tests. */
export function signBeacon(secretKey: bigint, round: number, net?: NetworkParams): Beacon {
  const signature = signRound(secretKey, round);
  return { round, signature, randomness: toHex(sha256(fromHex(signature))), network: net?.chainHash };
}

export interface BeaconClientOptions {
  /** Primary network: the default for sealing and for beacons without a `network` field. */
  network?: BeaconNetwork;
  /** Other networks this client can fetch beacons from. */
  networks?: BeaconNetwork[];
  /** Override the primary network's relay list. */
  relays?: string[];
  /** Beacons obtained out-of-band (a blockchain, a file, a friend); used before any relay. */
  beacons?: Beacon[];
  /** Per-request timeout, ms. */
  timeoutMs?: number;
  fetch?: typeof fetch;
}

/**
 * Beacon client with no trusted server:
 *  - network parameters are pinned (sealing never touches the network),
 *  - beacons can come from any relay (tried in order) or be injected,
 *  - every beacon is BLS-verified locally against the network's group key.
 */
export class BeaconClient {
  readonly network: BeaconNetwork;
  readonly networks: BeaconNetwork[];
  private readonly cache = new Map<string, Beacon>();
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: BeaconClientOptions = {}) {
    const primary = opts.network ?? QUICKNET;
    this.network = opts.relays ? { ...primary, relays: opts.relays } : primary;
    const seen = new Set([this.network.chainHash]);
    this.networks = [this.network];
    for (const n of opts.networks ?? []) {
      if (!seen.has(n.chainHash)) {
        seen.add(n.chainHash);
        this.networks.push(n);
      }
    }
    this.timeoutMs = opts.timeoutMs ?? 8000;
    this.fetchImpl = opts.fetch ?? ((...a) => fetch(...a));
    for (const b of opts.beacons ?? []) this.addBeacon(b);
  }

  /** Resolves the network description embedded in a capsule (see `resolveNetwork`). */
  resolve(params: NetworkParams): BeaconNetwork {
    return resolveNetwork(params, this.networks);
  }

  private byHash(chainHash?: string): BeaconNetwork {
    if (!chainHash) return this.network;
    const n = this.networks.find((x) => x.chainHash === chainHash);
    if (!n) throw new ChronosError("INVALID_ARGUMENT", `beacon client does not know network ${chainHash}`);
    return n;
  }

  /** Inject a beacon (verified before being accepted). */
  addBeacon(b: Beacon, net: NetworkParams = this.byHash(b.network)): void {
    if (!verifyBeacon(b, net)) throw new ChronosError("TAMPERED", `invalid beacon for round ${b.round}`);
    this.cache.set(`${net.chainHash}:${b.round}`, { ...normalizeBeacon(b), network: net.chainHash });
  }

  currentRound(now = Date.now(), net: NetworkParams = this.network): number {
    return roundAt(now, net);
  }

  async latest(net: BeaconNetwork = this.network): Promise<Beacon> {
    return this.fetchFromRelays("latest", net);
  }

  /** The beacon of `round`. Throws LOCKED if the round has not been emitted yet. */
  async get(round: number, net: BeaconNetwork = this.network): Promise<Beacon> {
    const cached = this.cache.get(`${net.chainHash}:${round}`);
    if (cached) return cached;
    if (roundTime(round, net) > Date.now() + 1000) {
      throw new ChronosError("LOCKED", `round ${round} of ${net.name} has not been emitted yet`, {
        round,
        network: net.chainHash,
        unlockTime: new Date(roundTime(round, net)).toISOString(),
      });
    }
    return this.fetchFromRelays(round, net);
  }

  private async fetchFromRelays(round: number | "latest", net: BeaconNetwork): Promise<Beacon> {
    const relays = (this.networks.find((n) => n.chainHash === net.chainHash)?.relays ?? net.relays).map((r) => r.replace(/\/+$/, ""));
    if (relays.length === 0) {
      throw new ChronosError("NETWORK", `no relay is known for network ${net.name} (${net.chainHash}); configure one or supply the beacon`);
    }
    const errors: string[] = [];
    for (const relay of relays) {
      const url = `${relay}/${net.chainHash}/public/${round}`;
      try {
        // the timeout covers the body too: a relay that stalls after the headers must not block the next one
        const ctl = new AbortController();
        let timer: ReturnType<typeof setTimeout> | undefined;
        const timeout = new Promise<never>((_, reject) => {
          timer = setTimeout(() => {
            ctl.abort();
            reject(new Error("timed out"));
          }, this.timeoutMs);
        });
        let text: string;
        try {
          text = await Promise.race([
            (async () => {
              const res = await this.fetchImpl(url, { signal: ctl.signal });
              if (!res.ok) throw new Error(`HTTP ${res.status}`);
              return res.text();
            })(),
            timeout,
          ]);
        } finally {
          clearTimeout(timer);
        }
        if (text.length > 4096) throw new Error("oversized answer");
        const json = JSON.parse(text) as Beacon;
        const beacon = normalizeBeacon({ round: json.round, signature: json.signature, randomness: json.randomness, network: net.chainHash });
        if (round !== "latest" && beacon.round !== round) throw new Error(`relay returned round ${beacon.round}`);
        if (!verifyBeacon(beacon, net)) throw new Error("beacon failed BLS verification");
        this.cache.set(`${net.chainHash}:${beacon.round}`, beacon);
        return beacon;
      } catch (e) {
        errors.push(`${relay}: ${(e as Error).message}`);
      }
    }
    throw new ChronosError("NETWORK", `no relay of ${net.name} could serve round ${round}`, { errors });
  }
}

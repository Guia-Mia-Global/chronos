/**
 * A beacon committee member.
 *
 * The node is stateless apart from its key share: the partial signature of a
 * round is a deterministic function of the share and the round number, so there
 * is no chain to keep in sync and a node that was down answers again when
 * it is back. A beacon is assembled on demand from `threshold` partials.
 *
 * A node never signs a round whose time has not come by its own clock; that rule
 * is what makes the committee a clock. Opening something early therefore
 * takes `threshold` members with wrong clocks or bad intentions.
 *
 * HTTP API (the same paths the Chronos beacon client reads):
 *   GET /{chainHash}/info              network parameters, threshold, members
 *   GET /{chainHash}/public/{round}    the beacon of a round ("latest" for the current one)
 *   GET /{chainHash}/partial/{round}   this member's partial signature
 *   GET /health
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { sha256 } from "@noble/hashes/sha2";
import {
  ChronosError,
  fromHex,
  isChronosError,
  networkParams,
  roundAt,
  roundTime,
  toHex,
  verifyBeacon,
  type Beacon,
  type BeaconNetwork,
} from "@guiamia/chronos-core";
import { aggregate, groupFingerprint, partialSign, verifyPartial, type GroupKeys, type KeyShare, type Partial } from "./threshold.js";

export interface Peer {
  index: number;
  url: string;
}

export interface BeaconNodeOptions {
  network: BeaconNetwork;
  keys: GroupKeys;
  share: KeyShare;
  /** The other members' nodes. */
  peers?: Peer[];
  /** Tolerated clock difference with whoever asks, ms. Default 0: sign only once the round time has passed here. */
  earlyToleranceMs?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
  log?: (msg: string) => void;
}

const CACHE_LIMIT = 20_000;
/** Beacons being assembled at once. Each one costs outbound requests and pairings, so the queue is bounded. */
const MAX_PENDING = 64;

export class BeaconNode {
  readonly network: BeaconNetwork;
  readonly keys: GroupKeys;
  private readonly share: KeyShare;
  private readonly peers: Peer[];
  private readonly o: BeaconNodeOptions;
  private readonly cache = new Map<number, Beacon>();
  private readonly pending = new Map<number, Promise<Beacon>>();

  constructor(o: BeaconNodeOptions) {
    if (o.keys.publicKey !== o.network.publicKey) {
      throw new ChronosError("INVALID_ARGUMENT", "the group key does not belong to this network");
    }
    const self = partialSign(o.share, 1);
    if (!verifyPartial(o.keys, 1, self)) throw new ChronosError("INVALID_ARGUMENT", "the key share does not match the group keys");
    this.o = o;
    this.network = o.network;
    this.keys = o.keys;
    this.share = o.share;
    this.peers = (o.peers ?? []).filter((p) => p.index !== o.share.index).map((p) => ({ ...p, url: p.url.replace(/\/+$/, "") }));
  }

  private now(): number {
    return (this.o.now ?? Date.now)();
  }

  /** The round in progress, or 0 before the network genesis. */
  currentRound(): number {
    const now = this.now();
    return now < this.network.genesisTime * 1000 ? 0 : roundAt(now, this.network);
  }

  private assertEmitted(round: number): void {
    if (!Number.isSafeInteger(round) || round < 1) throw new ChronosError("INVALID_ARGUMENT", "invalid round");
    let at: number;
    try {
      at = roundTime(round, this.network);
    } catch {
      throw new ChronosError("LOCKED", `round ${round} is beyond any reachable time`, { round });
    }
    if (at > this.now() + (this.o.earlyToleranceMs ?? 0)) {
      throw new ChronosError("LOCKED", `round ${round} has not been reached yet`, { round, unlockTime: new Date(at).toISOString() });
    }
  }

  /** This member's partial signature of a round. Refuses future rounds. */
  partial(round: number): Partial {
    this.assertEmitted(round);
    return partialSign(this.share, round);
  }

  /** The beacon of a round, gathering partials from peers if this node has not built it yet. */
  async beacon(round: number): Promise<Beacon> {
    const cached = this.cache.get(round);
    if (cached) return cached;
    this.assertEmitted(round);
    let job = this.pending.get(round);
    if (!job) {
      if (this.pending.size >= MAX_PENDING) throw new ChronosError("NETWORK", "busy: too many beacons being assembled");
      job = this.assemble(round).finally(() => this.pending.delete(round));
      this.pending.set(round, job);
    }
    return job;
  }

  private async assemble(round: number): Promise<Beacon> {
    const { threshold } = this.keys;
    const partials: Partial[] = [this.partial(round)];
    const problems: string[] = [];
    if (partials.length < threshold) {
      // ask everyone at once; stop caring as soon as there are enough
      await new Promise<void>((done) => {
        let left = this.peers.length;
        if (left === 0) return done();
        for (const peer of this.peers) {
          this.fetchPartial(peer, round)
            .then((p) => {
              if (partials.length < threshold) partials.push(p);
            })
            .catch((e: Error) => problems.push(`member ${peer.index}: ${e.message}`))
            .finally(() => {
              if (--left === 0 || partials.length >= threshold) done();
            });
        }
      });
    }
    if (partials.length < threshold) {
      throw new ChronosError("NETWORK", `only ${partials.length} of the ${threshold} partial signatures needed for round ${round}`, { problems });
    }
    const signature = aggregate(partials, threshold);
    const beacon: Beacon = { round, signature, randomness: toHex(sha256(fromHex(signature))), network: this.network.chainHash };
    if (!verifyBeacon(beacon, this.network)) throw new ChronosError("TAMPERED", `aggregate for round ${round} does not verify`);
    if (this.cache.size >= CACHE_LIMIT) this.cache.delete(this.cache.keys().next().value!);
    this.cache.set(round, beacon);
    return beacon;
  }

  private async fetchPartial(peer: Peer, round: number): Promise<Partial> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.o.timeoutMs ?? 4000);
    try {
      const res = await (this.o.fetch ?? fetch)(`${peer.url}/${this.network.chainHash}/partial/${round}`, { signal: ctl.signal });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as Partial;
      const p: Partial = { index: Number(json.index), signature: String(json.signature) };
      if (p.index !== peer.index) throw new Error(`answered as member ${p.index}`);
      // a member that sends a wrong partial is ignored, it cannot spoil the round
      if (!verifyPartial(this.keys, round, p)) throw new Error("invalid partial signature");
      return p;
    } finally {
      clearTimeout(timer);
    }
  }

  info() {
    return {
      ...networkParams(this.network),
      threshold: this.keys.threshold,
      members: this.keys.publicShares.length,
      member: this.share.index,
      fingerprint: groupFingerprint(this.keys),
    };
  }

  /**
   * Asks every peer for its group fingerprint. A different fingerprint means that member came out of the
   * ceremony with shares that do not fit ours (a dealer cheated, or the files got mixed up): the network
   * must not be used. Returns one line per problem; unreachable peers are reported, not fatal.
   */
  async checkPeers(): Promise<{ mismatched: string[]; unreachable: string[] }> {
    const mine = groupFingerprint(this.keys);
    const mismatched: string[] = [];
    const unreachable: string[] = [];
    await Promise.all(
      this.peers.map(async (peer) => {
        const ctl = new AbortController();
        const timer = setTimeout(() => ctl.abort(), this.o.timeoutMs ?? 4000);
        try {
          const res = await (this.o.fetch ?? fetch)(`${peer.url}/${this.network.chainHash}/info`, { signal: ctl.signal });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const info = (await res.json()) as { fingerprint?: string };
          if (info.fingerprint !== mine) mismatched.push(`member ${peer.index} (${peer.url}) reports fingerprint ${String(info.fingerprint)}`);
        } catch (e) {
          unreachable.push(`member ${peer.index} (${peer.url}): ${(e as Error).message}`);
        } finally {
          clearTimeout(timer);
        }
      }),
    );
    return { mismatched, unreachable };
  }

  /** Request handler for `node:http` (or anything compatible). */
  readonly handler = (req: IncomingMessage, res: ServerResponse): void => {
    this.route(req.method ?? "GET", (req.url ?? "/").split("?")[0]!)
      // nothing a client sends may take the process down
      .catch((e: unknown) => ({ status: 500, body: { error: (e as Error).message }, immutable: false }))
      .then(({ status, body, immutable }) => {
        res.writeHead(status, {
          "content-type": "application/json",
          "access-control-allow-origin": "*", // beacons are public; browsers must be able to read them
          "cache-control": status === 200 && immutable ? "public, max-age=31536000, immutable" : "no-store",
        });
        res.end(JSON.stringify(body));
      });
  };

  /** Pure routing, exposed for tests and for embedding in other servers. */
  async route(method: string, path: string): Promise<{ status: number; body: unknown; immutable?: boolean }> {
    if (method !== "GET") return { status: 405, body: { error: "method not allowed" } };
    const parts = path.split("/").filter(Boolean);
    try {
      if (parts.length === 1 && parts[0] === "health") return { status: 200, body: { ok: true, round: this.currentRound() } };
      if (parts[0] !== this.network.chainHash) return { status: 404, body: { error: "unknown network" } };
      if (parts.length === 2 && parts[1] === "info") return { status: 200, body: this.info() };
      if (parts.length === 3 && (parts[1] === "public" || parts[1] === "partial")) {
        const latest = parts[2] === "latest";
        const round = latest ? this.currentRound() : Number(parts[2]);
        if (!latest && !/^\d{1,16}$/.test(parts[2]!)) return { status: 400, body: { error: "invalid round" } };
        if (latest && round === 0) return { status: 425, body: { error: "the network has not started yet" } };
        // the answer for a given round never changes, so it can be cached forever
        if (parts[1] === "partial") return { status: 200, body: this.partial(round), immutable: !latest };
        const b = await this.beacon(round);
        return { status: 200, body: { round: b.round, signature: b.signature, randomness: b.randomness }, immutable: !latest };
      }
      return { status: 404, body: { error: "not found" } };
    } catch (e) {
      if (isChronosError(e, "LOCKED")) return { status: 425, body: { error: e.message, ...e.details } };
      if (isChronosError(e, "INVALID_ARGUMENT")) return { status: 400, body: { error: e.message } };
      (this.o.log ?? (() => {}))(`${path}: ${(e as Error).message}`);
      return { status: 503, body: { error: (e as Error).message } };
    }
  }

  listen(port: number, host?: string): Promise<Server> {
    return new Promise((resolve, reject) => {
      const server = createServer(this.handler);
      server.once("error", reject);
      server.listen(port, host, () => resolve(server));
    });
  }
}

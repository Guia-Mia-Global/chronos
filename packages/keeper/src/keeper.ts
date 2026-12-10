/**
 * GMG Chronos keeper: a permissionless relayer. Anyone can run one; none is privileged.
 *
 * Loop:
 *  1. index ChronosRegistry `CapsuleSealed` and auction `BidPlaced` events;
 *  2. when the round of an item is due, make sure the BeaconOracle knows it
 *     (submits one BLS-verified beacon that covers every due round);
 *  3. public capsules: fetch from `uri`, open off-chain, `reveal` on-chain
 *     (recipient capsules too, if the keeper was given a matching identity);
 *  4. sealed-bid auctions: decrypt every bid ciphertext, `revealBid`, then `finalize`.
 *
 * With `statePath` the keeper remembers what it has indexed, so a restart resumes
 * where it stopped instead of scanning the chain again.
 */
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import type { Account, Address, Chain, Hex, PublicClient, Transport, WalletClient } from "viem";
import {
  BeaconClient,
  beaconToEvm,
  hex0x,
  isChronosError,
  openBid,
  openCapsule,
  roundTime,
  unlockTimeOf,
  type Capsule,
  type Identity,
} from "@guiamia/chronos-core";
import { beaconOracleAbi, chronosRegistryAbi, chronosSealedBidAuctionAbi } from "@guiamia/chronos-contracts/abis";
import { fetchCapsule, type FetchOptions } from "./fetch-capsule.js";

export type KeeperWallet = WalletClient<Transport, Chain | undefined, Account>;

export interface KeeperOptions {
  publicClient: PublicClient;
  walletClient: KeeperWallet;
  registry?: Address;
  oracle?: Address;
  auctions?: Address[];
  /** Beacon client. Its primary network must be the network of the oracle. */
  beacons?: BeaconClient;
  /** File where the keeper keeps its index between runs. */
  statePath?: string;
  /** Identities the keeper may use to open recipient-restricted capsules (e.g. an executor). */
  identities?: Identity[];
  fromBlock?: bigint;
  /** Max block span per getLogs call. */
  logChunk?: bigint;
  autoFinalize?: boolean;
  maxAttempts?: number;
  fetchOptions?: FetchOptions;
  /** Resolves a capsule from its URI (override for tests / custom storage). */
  resolveCapsule?: (uri: string) => Promise<Capsule>;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
  now?: () => number;
}

export type ItemStatus = "pending" | "revealed" | "skipped" | "failed";

export interface TrackedCapsule {
  key: Hex;
  creator: Address;
  round: number;
  commitment: Hex;
  uri: string;
  status: ItemStatus;
  attempts: number;
  reason?: string;
}

interface TrackedBid {
  commitment: Hex;
  ciphertext: Hex;
  revealed: boolean;
  failed?: string;
}

interface TrackedAuction {
  address: Address;
  endRound: number;
  bids: Map<Address, TrackedBid>;
  finalized: boolean;
}

export interface TickReport {
  beaconsSubmitted: number[];
  capsulesRevealed: Hex[];
  bidsRevealed: Address[];
  auctionsFinalized: Address[];
  skipped: Hex[];
  errors: string[];
}

const PERMANENT = new Set(["INVALID_FORMAT", "TAMPERED", "NOT_RECIPIENT", "THRESHOLD_NOT_MET", "INVALID_ARGUMENT"]);

export class ChronosKeeper {
  readonly capsules = new Map<Hex, TrackedCapsule>();
  readonly auctions = new Map<Address, TrackedAuction>();
  private cursor: bigint | undefined;
  private readonly o: Required<Pick<KeeperOptions, "logChunk" | "autoFinalize" | "maxAttempts">> & KeeperOptions;
  private readonly beacons: BeaconClient;
  private running = false;

  constructor(opts: KeeperOptions) {
    this.o = { logChunk: 5_000n, autoFinalize: true, maxAttempts: 5, ...opts };
    this.beacons = opts.beacons ?? new BeaconClient();
    this.cursor = opts.fromBlock;
    this.loadState();
  }

  private stateScope(): string {
    return [this.o.registry ?? "", this.o.oracle ?? "", ...(this.o.auctions ?? [])].join(",").toLowerCase();
  }

  private loadState(): void {
    const path = this.o.statePath;
    if (!path || !existsSync(path)) return;
    try {
      const st = JSON.parse(readFileSync(path, "utf8")) as {
        version: number;
        scope: string;
        cursor?: string;
        capsules: TrackedCapsule[];
        auctions: Array<Omit<TrackedAuction, "bids"> & { bids: Array<[Address, TrackedBid]> }>;
      };
      // an index built for other contracts is of no use here
      if (st.version !== 1 || st.scope !== this.stateScope()) return;
      if (st.cursor !== undefined) this.cursor = BigInt(st.cursor);
      for (const c of st.capsules) this.capsules.set(c.key, c);
      for (const a of st.auctions) this.auctions.set(a.address, { ...a, bids: new Map(a.bids) });
      this.log("state restored", { capsules: this.capsules.size, auctions: this.auctions.size, cursor: st.cursor });
    } catch (e) {
      this.log("ignoring unreadable state file", { error: (e as Error).message });
    }
  }

  private saveState(): void {
    const path = this.o.statePath;
    if (!path) return;
    const st = {
      version: 1,
      scope: this.stateScope(),
      cursor: this.cursor?.toString(),
      capsules: [...this.capsules.values()],
      auctions: [...this.auctions.values()].map((a) => ({ ...a, bids: [...a.bids] })),
    };
    writeFileSync(`${path}.tmp`, JSON.stringify(st));
    renameSync(`${path}.tmp`, path); // atomic: a crash never leaves half a file
  }

  private log(msg: string, extra?: Record<string, unknown>) {
    (this.o.log ?? ((m, e) => console.log(`[keeper] ${m}`, e ?? "")))(msg, extra);
  }

  private now() {
    return (this.o.now ?? Date.now)();
  }

  async sync(): Promise<void> {
    const { publicClient } = this.o;
    const head = await publicClient.getBlockNumber();
    let from = this.cursor ?? 0n;
    if (from > head) return;

    for (const addr of this.o.auctions ?? []) {
      if (!this.auctions.has(addr)) {
        const endRound = await publicClient.readContract({ address: addr, abi: chronosSealedBidAuctionAbi, functionName: "endRound" });
        const finalized = await publicClient.readContract({ address: addr, abi: chronosSealedBidAuctionAbi, functionName: "finalized" });
        this.auctions.set(addr, { address: addr, endRound: Number(endRound), bids: new Map(), finalized });
      }
    }

    while (from <= head) {
      const to = from + this.o.logChunk - 1n < head ? from + this.o.logChunk - 1n : head;
      if (this.o.registry) {
        const sealed = await publicClient.getContractEvents({
          address: this.o.registry,
          abi: chronosRegistryAbi,
          eventName: "CapsuleSealed",
          fromBlock: from,
          toBlock: to,
          strict: true,
        });
        for (const e of sealed) {
          if (this.capsules.has(e.args.key)) continue;
          this.capsules.set(e.args.key, {
            key: e.args.key,
            creator: e.args.creator,
            round: Number(e.args.round),
            commitment: e.args.commitment,
            uri: e.args.uri,
            status: "pending",
            attempts: 0,
          });
          this.log("capsule sealed", { key: e.args.key, round: Number(e.args.round) });
        }
        const revealed = await publicClient.getContractEvents({
          address: this.o.registry,
          abi: chronosRegistryAbi,
          eventName: "CapsuleRevealed",
          fromBlock: from,
          toBlock: to,
          strict: true,
        });
        for (const e of revealed) {
          const c = this.capsules.get(e.args.key);
          if (c) c.status = "revealed";
        }
      }
      for (const a of this.auctions.values()) {
        const placed = await publicClient.getContractEvents({
          address: a.address,
          abi: chronosSealedBidAuctionAbi,
          eventName: "BidPlaced",
          fromBlock: from,
          toBlock: to,
          strict: true,
        });
        for (const e of placed) {
          a.bids.set(e.args.bidder, { commitment: e.args.commitment, ciphertext: e.args.ciphertext, revealed: false });
        }
        const rev = await publicClient.getContractEvents({
          address: a.address,
          abi: chronosSealedBidAuctionAbi,
          eventName: "BidRevealed",
          fromBlock: from,
          toBlock: to,
          strict: true,
        });
        for (const e of rev) {
          const b = a.bids.get(e.args.bidder);
          if (b) b.revealed = true;
        }
      }
      from = to + 1n;
    }
    this.cursor = head + 1n;
  }

  /** Ensures the on-chain oracle considers `round` reached; submits one verified beacon if needed. */
  async ensureRound(round: number): Promise<number | null> {
    if (!this.o.oracle) return null;
    const { publicClient } = this.o;
    const reached = await publicClient.readContract({
      address: this.o.oracle,
      abi: beaconOracleAbi,
      functionName: "isRoundReached",
      args: [BigInt(round)],
    });
    if (reached) return null;
    const beacon = await this.beacons.get(round);
    const ev = beaconToEvm(beacon);
    await this.write(this.o.oracle, beaconOracleAbi, "submitBeacon", [ev.round, ev.signature, ev.signaturePoint]);
    this.log("beacon submitted", { round });
    return round;
  }

  async tick(): Promise<TickReport> {
    try {
      return await this.work();
    } finally {
      this.saveState();
    }
  }

  private async work(): Promise<TickReport> {
    const report: TickReport = { beaconsSubmitted: [], capsulesRevealed: [], bidsRevealed: [], auctionsFinalized: [], skipped: [], errors: [] };
    await this.sync();
    const now = this.now();
    const due = (round: number) => roundTime(round, this.beacons.network) <= now;

    const dueCapsules = [...this.capsules.values()].filter((c) => c.status === "pending" && due(c.round));
    const dueAuctions = [...this.auctions.values()].filter((a) => !a.finalized && due(a.endRound));

    // One beacon (the highest due round) covers every lower round.
    const maxRound = Math.max(0, ...dueCapsules.map((c) => c.round), ...dueAuctions.map((a) => a.endRound));
    if (maxRound > 0) {
      try {
        const r = await this.ensureRound(maxRound);
        if (r !== null) report.beaconsSubmitted.push(r);
      } catch (e) {
        report.errors.push(`beacon ${maxRound}: ${(e as Error).message}`);
        return report; // nothing below can succeed without it
      }
    }

    for (const c of dueCapsules) {
      try {
        const outcome = await this.revealCapsule(c);
        if (outcome === "revealed") report.capsulesRevealed.push(c.key);
        else if (outcome === "skipped") report.skipped.push(c.key);
      } catch (e) {
        c.attempts++;
        const code = isChronosError(e) ? e.code : "";
        c.reason = (e as Error).message;
        if (PERMANENT.has(code) || c.attempts >= this.o.maxAttempts) c.status = "failed";
        report.errors.push(`capsule ${c.key}: ${c.reason}`);
      }
    }

    for (const a of dueAuctions) {
      const windowOpen = await this.revealWindowOpen(a);
      for (const [bidder, b] of a.bids) {
        if (b.revealed || b.failed) continue;
        if (!windowOpen) {
          b.failed = "reveal window closed";
          continue;
        }
        try {
          const opened = await openBid(b.ciphertext, this.beacons);
          if (opened.commitment.toLowerCase() !== b.commitment.toLowerCase() || opened.bidder.toLowerCase() !== bidder.toLowerCase()) {
            b.failed = "ciphertext does not match commitment";
            report.errors.push(`bid ${bidder}: ${b.failed}`);
            continue;
          }
          await this.write(a.address, chronosSealedBidAuctionAbi, "revealBid", [opened.bidder, opened.amount, opened.salt]);
          b.revealed = true;
          report.bidsRevealed.push(bidder);
        } catch (e) {
          if (isChronosError(e) && PERMANENT.has(e.code)) b.failed = e.message;
          report.errors.push(`bid ${bidder}: ${(e as Error).message}`);
        }
      }
      if (this.o.autoFinalize) {
        try {
          if (await this.tryFinalize(a)) report.auctionsFinalized.push(a.address);
        } catch (e) {
          report.errors.push(`finalize ${a.address}: ${(e as Error).message}`);
        }
      }
    }
    return report;
  }

  private async revealCapsule(c: TrackedCapsule): Promise<"revealed" | "skipped"> {
    const { publicClient } = this.o;
    const info = await publicClient.readContract({
      address: this.o.registry!,
      abi: chronosRegistryAbi,
      functionName: "getCapsule",
      args: [c.key],
    });
    if (info.revealed) {
      c.status = "revealed";
      return "skipped";
    }
    if (!c.uri) {
      c.status = "skipped";
      c.reason = "no uri";
      return "skipped";
    }
    const capsule = await (this.o.resolveCapsule ?? ((u: string) => fetchCapsule(u, this.o.fetchOptions)))(c.uri);
    if (capsule.header.commitment.value.toLowerCase() !== c.commitment.toLowerCase()) {
      c.status = "failed";
      c.reason = "capsule at uri does not match the on-chain commitment";
      throw new Error(c.reason);
    }
    // The registered round must not precede the moment the capsule itself can be opened.
    if (roundTime(c.round, this.beacons.network) < unlockTimeOf(capsule.header.unlock)) {
      c.status = "failed";
      c.reason = "registered round is earlier than the unlock time of the capsule";
      throw new Error(c.reason);
    }
    if (capsule.header.policy.kind !== "public") {
      const mine = (this.o.identities ?? []).filter((id) => capsule.slots.some((s) => s.to === id.publicKey));
      if (mine.length === 0) {
        c.status = "skipped";
        c.reason = `policy ${capsule.header.policy.kind}: only recipients can reveal`;
        this.log("skipping restricted capsule", { key: c.key });
        return "skipped";
      }
    }
    const opened = await openCapsule(capsule, { client: this.beacons, identities: this.o.identities });
    await this.write(this.o.registry!, chronosRegistryAbi, "reveal", [c.key, hex0x(opened.salt), hex0x(opened.revealData)]);
    c.status = "revealed";
    this.log("capsule revealed", { key: c.key });
    return "revealed";
  }

  /** Bids can only be revealed until the reveal deadline; later attempts would just burn gas. */
  private async revealWindowOpen(a: TrackedAuction): Promise<boolean> {
    const { publicClient } = this.o;
    const [deadline, block] = await Promise.all([
      publicClient.readContract({ address: a.address, abi: chronosSealedBidAuctionAbi, functionName: "revealDeadline" }),
      publicClient.getBlock(),
    ]);
    return block.timestamp < deadline;
  }

  private async tryFinalize(a: TrackedAuction): Promise<boolean> {
    const { publicClient } = this.o;
    const [deadline, finalized, block] = await Promise.all([
      publicClient.readContract({ address: a.address, abi: chronosSealedBidAuctionAbi, functionName: "revealDeadline" }),
      publicClient.readContract({ address: a.address, abi: chronosSealedBidAuctionAbi, functionName: "finalized" }),
      publicClient.getBlock(),
    ]);
    if (finalized) {
      a.finalized = true;
      return false;
    }
    if (block.timestamp < deadline) return false;
    await this.write(a.address, chronosSealedBidAuctionAbi, "finalize", []);
    a.finalized = true;
    this.log("auction finalized", { auction: a.address });
    return true;
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  private async write(address: Address, abi: any, functionName: string, args: readonly unknown[]): Promise<Hex> {
    const { walletClient, publicClient } = this.o;
    const hash = await walletClient.writeContract({
      address,
      abi,
      functionName,
      args,
      account: walletClient.account,
      chain: walletClient.chain,
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success") throw new Error(`${functionName} reverted (${hash})`);
    return hash;
  }

  /** Runs `tick` forever every `intervalMs` until `stop()`. */
  async run(intervalMs = 15_000): Promise<void> {
    this.running = true;
    while (this.running) {
      try {
        const r = await this.tick();
        const busy = r.beaconsSubmitted.length + r.capsulesRevealed.length + r.bidsRevealed.length + r.auctionsFinalized.length;
        if (busy || r.errors.length) this.log("tick", { ...r });
      } catch (e) {
        this.log("tick failed", { error: (e as Error).message });
      }
      await new Promise((res) => setTimeout(res, intervalMs));
    }
  }

  stop(): void {
    this.running = false;
  }
}

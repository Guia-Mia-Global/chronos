/**
 * End-to-end: real SDK capsules and sealed bids, a strict (BLS-verifying) BeaconOracle,
 * and the permissionless keeper doing all the unlocking work.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { parseEther, zeroAddress, stringToHex, keccak256 } from "viem";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  generateIdentity,
  roundTime,
  sealBid,
  sealCapsule,
  serializeCapsule,
  utf8,
  type Capsule,
} from "@guiamia/chronos-core";
import { ChronosKeeper, toDataUri } from "../../keeper/src/index.js";
import { BEACON, BEACON_EVM, BEACON_TIME_S, BEFORE_BEACON, QUICKNET_ARGS, offlineClient } from "./helpers.js";

const offline = () => offlineClient();

describe("keeper end-to-end", async () => {
  const { viem, networkHelpers } = await network.create(BEFORE_BEACON);
  const [creator, alice, bob, keeperWallet, seller] = await viem.getWalletClients();
  const publicClient = await viem.getPublicClient();

  it("reveals due capsules and auction bids, skips what it cannot open, finalizes", async () => {
    const oracle = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, false]);
    const registry = await viem.deployContract("ChronosRegistry", [oracle.address]);
    const auction = await viem.deployContract("ChronosSealedBidAuction", [
      oracle.address,
      seller.account.address,
      zeroAddress, // forfeited deposits are burned
      BEACON_EVM.round,
      60n,
      3600n,
      0n,
      "Entrada VIP",
    ]);

    const chainNowMs = async () => (await networkHelpers.time.latest()) * 1000;
    const executor = generateIdentity("executor");
    const stranger = generateIdentity("someone");

    const seal = async (label: string, recipients: string[] = []) => {
      const { capsule } = await sealCapsule({
        data: utf8(`contenido ${label}`),
        round: BEACON.round,
        recipients,
        now: await chainNowMs(),
        client: offline(),
      });
      await registry.write.seal(
        [
          keccak256(stringToHex(label)),
          BigInt(capsule.header.unlock.locks[0]!.round),
          capsule.header.commitment.value as `0x${string}`,
          toDataUri(serializeCapsule(capsule)),
          zeroAddress,
          "0x",
        ],
        { account: creator.account },
      );
      return { capsule, key: await registry.read.capsuleKey([creator.account.address, keccak256(stringToHex(label))]) };
    };

    const pub = await seal("publico");
    const forExecutor = await seal("executor", [executor.pqPublicKey]);
    const forStranger = await seal("private", [stranger.pqPublicKey]);

    for (const [w, amount] of [
      [alice, parseEther("1")],
      [bob, parseEther("2")],
    ] as const) {
      const s = sealBid(w.account.address, amount, BEACON.round);
      await auction.write.bid([s.commitment, s.ciphertext], { account: w.account, value: amount });
    }

    // a bid whose ciphertext is garbage: the keeper cannot reveal it, and it will be forfeited
    await auction.write.bid([`0x${"ab".repeat(32)}`, "0x00"], { account: creator.account, value: parseEther("5") });

    let fakeNow = await chainNowMs();
    const statePath = join(mkdtempSync(join(tmpdir(), "chronos-keeper-")), "state.json");
    const keeperOptions = {
      publicClient: publicClient as never,
      walletClient: keeperWallet,
      registry: registry.address,
      oracle: oracle.address,
      auctions: [auction.address],
      identities: [executor],
      beacons: offline(),
      fromBlock: 0n,
      now: () => fakeNow,
      log: () => {},
      statePath,
    };
    const keeper = new ChronosKeeper(keeperOptions);

    // 1) before the round: indexes everything, does nothing
    let r = await keeper.tick();
    assert.equal(keeper.capsules.size, 3);
    assert.deepEqual([r.beaconsSubmitted, r.capsulesRevealed, r.bidsRevealed], [[], [], []]);

    // 2) round emitted: one beacon, public + executor capsules revealed, stranger's skipped, bids revealed
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 3);
    fakeNow = roundTime(BEACON.round) + 3000;
    r = await keeper.tick();
    assert.equal(r.errors.length, 1); // the garbage bid
    assert.match(r.errors[0]!, /bid 0x/);
    assert.deepEqual(r.beaconsSubmitted, [BEACON.round]);
    assert.deepEqual(new Set(r.capsulesRevealed), new Set([pub.key, forExecutor.key]));
    assert.deepEqual(r.skipped, [forStranger.key]);
    assert.equal(r.bidsRevealed.length, 2);
    assert.deepEqual(r.auctionsFinalized, []);
    assert.equal((await registry.read.getCapsule([pub.key])).revealed, true);
    assert.equal((await registry.read.getCapsule([forStranger.key])).revealed, false);
    assert.equal((await auction.read.winner()).toLowerCase(), bob.account.address.toLowerCase());

    // 3) after the reveal window: finalizes; idempotent afterwards
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 3700);
    r = await keeper.tick();
    assert.deepEqual(r.auctionsFinalized, [auction.address]);
    assert.equal(await auction.read.finalized(), true);
    r = await keeper.tick();
    assert.deepEqual([r.beaconsSubmitted, r.capsulesRevealed, r.bidsRevealed, r.auctionsFinalized, r.errors], [[], [], [], [], []]);

    // the undecryptable bid was never revealed: its deposit is forfeited, the honest loser is refunded
    await auction.write.settle([creator.account.address]);
    await auction.write.settle([alice.account.address]);
    assert.equal(await auction.read.pendingWithdrawals([zeroAddress]), parseEther("5"));
    assert.equal(await auction.read.pendingWithdrawals([alice.account.address]), parseEther("1"));
    assert.equal(await auction.read.pendingWithdrawals([seller.account.address]), parseEther("2"));

    // a restarted keeper resumes from its state file instead of indexing the chain again
    const restarted = new ChronosKeeper(keeperOptions);
    assert.equal(restarted.capsules.size, 3);
    assert.equal(restarted.capsules.get(pub.key)!.status, "revealed");
    r = await restarted.tick();
    assert.deepEqual([r.beaconsSubmitted, r.capsulesRevealed, r.bidsRevealed, r.auctionsFinalized, r.errors], [[], [], [], [], []]);

    // the on-chain reveal of the public capsule is verifiable against its commitment
    const revealed = await registry.read.revealedData([pub.key]);
    assert.equal(revealed.length, 2 + 64); // digest mode: sha256(content)
    void (pub.capsule as Capsule);
  });
});

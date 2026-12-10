import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { parseEther, parseEventLogs, zeroAddress } from "viem";
import { bidCommitment, hex0x, openBid, randomBytes, sealBid } from "@guiamia/chronos-core";
import { BEACON, BEACON_EVM, BEACON_TIME_S, BEFORE_BEACON, QUICKNET_ARGS, offlineClient } from "./helpers.js";

const REVEAL_WINDOW = 3600n;
const CLOSE_MARGIN = 60n;
const garbage = "0xdeadbeef" as const;

describe("ChronosSealedBidAuction", async () => {
  const { viem, networkHelpers } = await network.create(BEFORE_BEACON);
  const wallets = await viem.getWalletClients();
  const [seller, alice, bob, carol, keeper, charity] = wallets;
  const publicClient = await viem.getPublicClient();
  const beaconArgs = [BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint] as const;

  const args = (o: { forfeit?: `0x${string}`; margin?: bigint; window?: bigint; reserve?: bigint } = {}) =>
    [
      seller.account.address,
      o.forfeit ?? charity.account.address,
      BEACON_EVM.round,
      o.margin ?? CLOSE_MARGIN,
      o.window ?? REVEAL_WINDOW,
      o.reserve ?? parseEther("1"),
      "Obra digital #1",
    ] as const;

  async function deploy() {
    const oracle = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, false]);
    const auction = await viem.deployContract("ChronosSealedBidAuction", [oracle.address, ...args()]);
    return { oracle, auction };
  }

  it("full flow: sealed bids, nobody can reveal early, a keeper reveals all, highest wins, refunds", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);

    const plan = [
      { w: alice, amount: parseEther("2"), deposit: parseEther("5") },
      { w: bob, amount: parseEther("3"), deposit: parseEther("3") },
      { w: carol, amount: parseEther("4"), deposit: parseEther("3.5") }, // underfunded -> invalid
    ];
    for (const p of plan) {
      const sealed = sealBid(p.w.account.address, p.amount, BEACON.round);
      await auction.write.bid([sealed.commitment, sealed.ciphertext], { account: p.w.account, value: p.deposit });
    }
    assert.equal(await auction.read.bidCount(), 3n);

    // before the closing round nobody can reveal, not even with the right preimage
    await viem.assertions.revertWithCustomError(
      auction.write.revealBid([alice.account.address, 1n, hex0x(randomBytes(32))]),
      auction,
      "RoundNotReached",
    );
    await viem.assertions.revertWithCustomError(auction.write.finalize(), auction, "RoundNotReached");

    // bidding closes a safety margin BEFORE the round is emitted
    await networkHelpers.time.increaseTo(BEACON_TIME_S - Number(CLOSE_MARGIN));
    assert.equal(await auction.read.biddingOpen(), false);
    await viem.assertions.revertWithCustomError(
      auction.write.bid([`0x${"11".repeat(32)}`, "0x"], { account: keeper.account, value: parseEther("1") }),
      auction,
      "BiddingClosed",
    );

    // time passes; the network emits the round; a keeper submits the beacon
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 5);
    await oracle.write.submitBeacon([...beaconArgs], { account: keeper.account });

    // keeper reads ciphertexts from the event log and reveals every bid
    const logs = parseEventLogs({
      abi: auction.abi,
      eventName: "BidPlaced",
      logs: await publicClient.getLogs({ address: auction.address, fromBlock: 0n }),
    });
    assert.equal(logs.length, 3);
    for (const l of logs) {
      const b = await openBid(l.args.ciphertext, offlineClient());
      assert.equal(b.commitment, l.args.commitment);
      await auction.write.revealBid([b.bidder, b.amount, b.salt], { account: keeper.account });
    }
    assert.equal((await auction.read.winner()).toLowerCase(), bob.account.address.toLowerCase());
    assert.equal(await auction.read.winningAmount(), parseEther("3"));

    await viem.assertions.revertWithCustomError(auction.write.finalize(), auction, "RevealWindowOpen");
    await viem.assertions.revertWithCustomError(auction.write.settle([alice.account.address]), auction, "NotFinalized");
    await networkHelpers.time.increase(Number(REVEAL_WINDOW) + 10);
    await auction.write.finalize();
    assert.equal(await auction.read.pendingWithdrawals([seller.account.address]), parseEther("3"));

    // anyone can settle a bidder; settling twice changes nothing
    for (const p of plan) await auction.write.settle([p.w.account.address], { account: keeper.account });
    await auction.write.settle([carol.account.address]);
    assert.equal(await auction.read.pendingWithdrawals([alice.account.address]), parseEther("5"));
    assert.equal(await auction.read.pendingWithdrawals([bob.account.address]), 0n);
    assert.equal(await auction.read.pendingWithdrawals([carol.account.address]), parseEther("3.5"));
    assert.equal(await auction.read.pendingWithdrawals([charity.account.address]), 0n);

    await viem.assertions.balancesHaveChanged(auction.write.withdraw({ account: alice.account }), [
      { address: alice.account.address, amount: parseEther("5") },
    ]);
    await viem.assertions.revertWithCustomError(auction.write.withdraw({ account: bob.account }), auction, "NothingToWithdraw");
    await viem.assertions.revertWithCustomError(auction.write.finalize(), auction, "AlreadyFinalized");
  });

  it("rejects forged reveals and double bids; ties go to the earliest bid", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    const saltA = randomBytes(32);
    const saltB = randomBytes(32);
    const amt = parseEther("2");
    await auction.write.bid([bidCommitment(alice.account.address, amt, saltA), "0x"], { account: alice.account, value: amt });
    await auction.write.bid([bidCommitment(bob.account.address, amt, saltB), "0x"], { account: bob.account, value: amt });
    await viem.assertions.revertWithCustomError(
      auction.write.bid([bidCommitment(alice.account.address, amt, saltA), "0x"], { account: alice.account, value: amt }),
      auction,
      "AlreadyBid",
    );
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 5);
    await oracle.write.submitBeacon([...beaconArgs]);

    await viem.assertions.revertWithCustomError(
      auction.write.revealBid([alice.account.address, amt + 1n, hex0x(saltA)]),
      auction,
      "CommitmentMismatch",
    );
    // reveal later bidder first: earliest bidder still wins the tie
    await auction.write.revealBid([bob.account.address, amt, hex0x(saltB)]);
    await auction.write.revealBid([alice.account.address, amt, hex0x(saltA)]);
    assert.equal((await auction.read.winner()).toLowerCase(), alice.account.address.toLowerCase());
    await viem.assertions.revertWithCustomError(
      auction.write.revealBid([alice.account.address, amt, hex0x(saltA)]),
      auction,
      "AlreadyRevealed",
    );
  });

  it("reserve price: deposits below it are refused; revealed bids below it are refunded, seller gets nothing", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    const salt = randomBytes(32);
    const low = parseEther("0.5");
    const commitment = bidCommitment(alice.account.address, low, salt);
    await viem.assertions.revertWithCustomError(
      auction.write.bid([commitment, "0x"], { account: alice.account, value: low }),
      auction,
      "DepositTooLow",
    );
    await viem.assertions.revertWithCustomError(
      auction.write.bid([`0x${"00".repeat(32)}`, "0x"], { account: alice.account, value: parseEther("1") }),
      auction,
      "EmptyCommitment",
    );
    await auction.write.bid([commitment, "0x"], { account: alice.account, value: parseEther("1") });
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 5);
    await oracle.write.submitBeacon([...beaconArgs]);
    await auction.write.revealBid([alice.account.address, low, hex0x(salt)]);
    await networkHelpers.time.increase(Number(REVEAL_WINDOW) + 10);
    await auction.write.finalize();
    assert.equal(await auction.read.winner(), zeroAddress);
    await viem.assertions.balancesHaveChanged(auction.write.withdraw({ account: alice.account }), [
      { address: alice.account.address, amount: parseEther("1") },
    ]);
    assert.equal(await auction.read.pendingWithdrawals([seller.account.address]), 0n);
  });

  it("a bid nobody reveals forfeits its deposit: posting an undecryptable ciphertext buys no option", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    // mallory commits to a high bid but posts garbage instead of the ciphertext, hoping to decide later
    const mallory = carol;
    const mSalt = randomBytes(32);
    const mAmount = parseEther("10");
    await auction.write.bid([bidCommitment(mallory.account.address, mAmount, mSalt), garbage], {
      account: mallory.account,
      value: mAmount,
    });
    const honest = sealBid(alice.account.address, parseEther("2"), BEACON.round);
    await auction.write.bid([honest.commitment, honest.ciphertext], { account: alice.account, value: parseEther("2") });

    await networkHelpers.time.increaseTo(BEACON_TIME_S + 5);
    await oracle.write.submitBeacon([...beaconArgs]);
    // the keeper can open the honest bid, not the garbage one
    await assert.rejects(openBid(garbage, offlineClient()));
    const opened = await openBid(honest.ciphertext, offlineClient());
    await auction.write.revealBid([opened.bidder, opened.amount, opened.salt], { account: keeper.account });

    // mallory sees she would have to pay 10 to beat 2 and stays silent; after the window it is too late
    await networkHelpers.time.increase(Number(REVEAL_WINDOW) + 10);
    await viem.assertions.revertWithCustomError(
      auction.write.revealBid([mallory.account.address, mAmount, hex0x(mSalt)], { account: mallory.account }),
      auction,
      "RevealWindowClosed",
    );
    await auction.write.finalize();
    assert.equal((await auction.read.winner()).toLowerCase(), alice.account.address.toLowerCase());

    await viem.assertions.emit(auction.write.settle([mallory.account.address]), auction, "DepositForfeited");
    await viem.assertions.revertWithCustomError(auction.write.withdraw({ account: mallory.account }), auction, "NothingToWithdraw");
    // the forfeit goes to the neutral recipient, never to the seller
    assert.equal(await auction.read.pendingWithdrawals([seller.account.address]), parseEther("2"));
    await viem.assertions.balancesHaveChanged(auction.write.withdraw({ account: charity.account }), [
      { address: charity.account.address, amount: mAmount },
    ]);
  });

  it("the reveal window starts when the round is seen on-chain, however late the beacon arrives", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    const sealed = sealBid(alice.account.address, parseEther("2"), BEACON.round);
    await auction.write.bid([sealed.commitment, sealed.ciphertext], { account: alice.account, value: parseEther("2") });

    // nobody relays the beacon until long after the round: honest bidders must not be punished for that
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 3 * Number(REVEAL_WINDOW));
    await viem.assertions.revertWithCustomError(auction.write.openReveal(), auction, "RoundNotReached");
    await viem.assertions.revertWithCustomError(auction.write.finalize(), auction, "RoundNotReached");
    await oracle.write.submitBeacon([...beaconArgs]);
    await viem.assertions.emit(auction.write.openReveal(), auction, "RevealOpened");
    await viem.assertions.revertWithCustomError(auction.write.finalize(), auction, "RevealWindowOpen");
    await auction.write.revealBid([sealed.bidder, sealed.amount, sealed.salt]);
    await networkHelpers.time.increase(Number(REVEAL_WINDOW) + 1);
    await auction.write.finalize();
    assert.equal((await auction.read.winner()).toLowerCase(), alice.account.address.toLowerCase());
  });

  it("if the oracle never learns the round, the auction can be aborted and everyone is refunded in full", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    const sealed = sealBid(alice.account.address, parseEther("2"), BEACON.round);
    await auction.write.bid([sealed.commitment, sealed.ciphertext], { account: alice.account, value: parseEther("3") });
    await auction.write.bid([`0x${"cd".repeat(32)}`, garbage], { account: bob.account, value: parseEther("1") });

    // the beacon network is gone: nobody can ever submit the round
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 13 * 24 * 3600);
    await viem.assertions.revertWithCustomError(auction.write.abort(), auction, "CannotAbort");
    await viem.assertions.revertWithCustomError(auction.write.withdraw({ account: alice.account }), auction, "NothingToWithdraw");
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 14 * 24 * 3600 + 1);
    await viem.assertions.emit(auction.write.abort({ account: keeper.account }), auction, "AuctionAborted");
    assert.equal(await auction.read.aborted(), true);

    // no winner, no forfeits: even the bid with a useless ciphertext comes back whole
    await viem.assertions.balancesHaveChanged(auction.write.withdraw({ account: alice.account }), [
      { address: alice.account.address, amount: parseEther("3") },
    ]);
    await viem.assertions.balancesHaveChanged(auction.write.withdraw({ account: bob.account }), [
      { address: bob.account.address, amount: parseEther("1") },
    ]);
    assert.equal(await auction.read.pendingWithdrawals([seller.account.address]), 0n);
    assert.equal(await auction.read.pendingWithdrawals([charity.account.address]), 0n);
    await viem.assertions.revertWithCustomError(auction.write.revealBid([sealed.bidder, sealed.amount, sealed.salt]), auction, "AlreadyFinalized");
    await viem.assertions.revertWithCustomError(auction.write.abort(), auction, "CannotAbort");
    void oracle;
  });

  it("an auction whose round is known cannot be aborted", async () => {
    const { oracle, auction } = await networkHelpers.loadFixture(deploy);
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 15 * 24 * 3600);
    await oracle.write.submitBeacon([...beaconArgs]);
    await viem.assertions.revertWithCustomError(auction.write.abort(), auction, "CannotAbort");
    await auction.write.openReveal();
    await viem.assertions.revertWithCustomError(auction.write.abort(), auction, "CannotAbort");
  });

  it("finishing costs the same however many bids there are (no loop a spammer can inflate)", async () => {
    async function finalizeGas(bidderCount: number) {
      const oracle = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, true]); // clock mode: no beacon needed
      const now = await networkHelpers.time.latest();
      const endRound = (BigInt(now) + 3600n - QUICKNET_ARGS[1]) / QUICKNET_ARGS[2] + 2n;
      const auction = await viem.deployContract("ChronosSealedBidAuction", [
        oracle.address,
        seller.account.address,
        charity.account.address,
        endRound,
        CLOSE_MARGIN,
        REVEAL_WINDOW,
        1n,
        "spam",
      ]);
      for (const w of wallets.slice(1, 1 + bidderCount)) {
        await auction.write.bid([bidCommitment(w.account.address, 1n, new Uint8Array(32)), "0x"], { account: w.account, value: 1n });
      }
      await networkHelpers.time.increaseTo(await oracle.read.roundTime([endRound]));
      await auction.write.openReveal();
      await networkHelpers.time.increase(Number(REVEAL_WINDOW) + 1);
      const receipt = await publicClient.waitForTransactionReceipt({ hash: await auction.write.finalize() });
      return receipt.gasUsed;
    }
    const few = await finalizeGas(1);
    const many = await finalizeGas(15);
    assert.equal(few, many);
    assert.ok(many < 80_000n, `finalize gas ${many}`);
  });

  it("refuses unsafe configurations", async () => {
    const { oracle } = await networkHelpers.loadFixture(deploy);
    const bad = async (o: Parameters<typeof args>[0]) => {
      await assert.rejects(viem.deployContract("ChronosSealedBidAuction", [oracle.address, ...args(o)]), /InvalidConfig/);
    };
    await bad({ forfeit: seller.account.address }); // the seller must not profit from hidden bids
    await bad({ margin: 5n });
    await bad({ window: 600n });
    // burning forfeits is allowed
    await viem.deployContract("ChronosSealedBidAuction", [oracle.address, ...args({ forfeit: zeroAddress })]);
  });
});

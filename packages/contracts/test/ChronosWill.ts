import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { keccak256, parseEther, stringToHex, zeroAddress } from "viem";

const DAY = 86_400;

describe("ChronosWill", async () => {
  const { viem, networkHelpers } = await network.create("hardhatMainnet");
  const [owner, heirA, heirB, executor] = await viem.getWalletClients();
  const letter = keccak256(stringToHex("letter"));

  async function deploy() {
    const will = await viem.deployContract(
      "ChronosWill",
      [[heirA.account.address, heirB.account.address], [7000, 3000], BigInt(30 * DAY), zeroAddress, letter],
      { value: parseEther("10") },
    );
    return { will };
  }

  it("cannot execute while heartbeats keep arriving", async () => {
    const { will } = await networkHelpers.loadFixture(deploy);
    await networkHelpers.time.increase(29 * DAY);
    await will.write.heartbeat();
    await networkHelpers.time.increase(29 * DAY);
    await viem.assertions.revertWithCustomError(will.write.execute({ account: executor.account }), will, "OwnerStillAlive");
    assert.equal(await will.read.isExecutable(), false);
  });

  it("anyone executes after the deadline; heirs withdraw their shares", async () => {
    const { will } = await networkHelpers.loadFixture(deploy);
    await networkHelpers.time.increase(31 * DAY);
    assert.equal(await will.read.isExecutable(), true);
    await viem.assertions.emit(will.write.execute({ account: executor.account }), will, "WillExecuted");
    assert.equal(await will.read.pendingWithdrawals([heirA.account.address]), parseEther("7"));
    assert.equal(await will.read.pendingWithdrawals([heirB.account.address]), parseEther("3"));
    await viem.assertions.balancesHaveChanged(will.write.withdraw({ account: heirB.account }), [
      { address: heirB.account.address, amount: parseEther("3") },
    ]);
    await viem.assertions.revertWithCustomError(will.write.heartbeat(), will, "AlreadyExecuted");
    await viem.assertions.revertWithCustomError(will.write.execute(), will, "AlreadyExecuted");
  });

  it("only the owner manages heirs, and shares must sum to 100%", async () => {
    const { will } = await networkHelpers.loadFixture(deploy);
    await viem.assertions.revertWithCustomError(
      will.write.setHeirs([[heirA.account.address], [10000]], { account: heirA.account }),
      will,
      "NotOwner",
    );
    await viem.assertions.revertWithCustomError(
      will.write.setHeirs([[heirA.account.address], [9000]]),
      will,
      "InvalidHeirs",
    );
    await will.write.setHeirs([[heirB.account.address], [10000]]);
    const [heirs, bps] = await will.read.heirs();
    assert.deepEqual(heirs.map((h) => h.toLowerCase()), [heirB.account.address.toLowerCase()]);
    assert.deepEqual([...bps], [10000]);
  });

  it("links the letter capsule and lets the owner reclaim funds while alive", async () => {
    const { will } = await networkHelpers.loadFixture(deploy);
    assert.equal(await will.read.letterCapsule(), letter);
    await viem.assertions.balancesHaveChanged(will.write.ownerWithdraw([parseEther("4")]), [
      { address: owner.account.address, amount: parseEther("4") },
    ]);
  });
});

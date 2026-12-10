import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { decodeEventLog, keccak256, encodeAbiParameters, toHex, stringToHex } from "viem";
import {
  computeCommitment,
  hex0x,
  openCapsule,
  sealCapsule,
  utf8,
  randomBytes,
  roundTime,
} from "@guiamia/chronos-core";
import { BEACON, BEACON_EVM, BEFORE_BEACON, QUICKNET_ARGS, offlineClient } from "./helpers.js";

const offline = () => offlineClient();

describe("ChronosRegistry", async () => {
  const { viem, networkHelpers } = await network.create(BEFORE_BEACON);
  const [creator, stranger] = await viem.getWalletClients();
  const ROUND = BEACON_EVM.round;

  async function deploy() {
    const oracle = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, false]);
    const registry = await viem.deployContract("ChronosRegistry", [oracle.address]);
    const hook = await viem.deployContract("RecordingHook");
    const flaky = await viem.deployContract("FlakyHook");
    return { oracle, registry, hook, flaky };
  }

  const salt = hex0x(randomBytes(32));
  const data = stringToHex("respuesta: 42");
  const commitment = keccak256(`${salt}${data.slice(2)}` as `0x${string}`);
  const clientId = keccak256(stringToHex("final-exam-2027"));

  it("commitment scheme matches the core SDK", () => {
    const s = randomBytes(32);
    const d = utf8("hello");
    assert.equal(computeCommitment(s, d), keccak256(`${hex0x(s)}${hex0x(d).slice(2)}` as `0x${string}`));
  });

  it("derives creator-scoped keys (no front-running)", async () => {
    const { registry } = await networkHelpers.loadFixture(deploy);
    const expected = keccak256(encodeAbiParameters([{ type: "address" }, { type: "bytes32" }], [creator.account.address, clientId]));
    assert.equal((await registry.read.capsuleKey([creator.account.address, clientId])).toLowerCase(), expected.toLowerCase());
    assert.notEqual(
      await registry.read.capsuleKey([creator.account.address, clientId]),
      await registry.read.capsuleKey([stranger.account.address, clientId]),
    );
  });

  it("seals, records proof of existence and rejects duplicates / past rounds / empty commitment", async () => {
    const { registry } = await networkHelpers.loadFixture(deploy);
    await viem.assertions.emit(
      registry.write.seal([clientId, ROUND, commitment, "ipfs://cid", "0x0000000000000000000000000000000000000000", "0x"]),
      registry,
      "CapsuleSealed",
    );
    const key = await registry.read.capsuleKey([creator.account.address, clientId]);
    const [who, c, sealedAt, round, revealed] = await registry.read.proofOfExistence([key]);
    assert.equal(who.toLowerCase(), creator.account.address.toLowerCase());
    assert.equal(c, commitment);
    assert.equal(BigInt(sealedAt), BigInt(await networkHelpers.time.latest()));
    assert.equal(round, ROUND);
    assert.equal(revealed, false);
    assert.equal(await registry.read.capsuleCount(), 1n);

    await viem.assertions.revertWithCustomError(
      registry.write.seal([clientId, ROUND, commitment, "", "0x0000000000000000000000000000000000000000", "0x"]),
      registry,
      "CapsuleExists",
    );
    await viem.assertions.revertWithCustomError(
      registry.write.seal([toHex(1, { size: 32 }), 10n, commitment, "", "0x0000000000000000000000000000000000000000", "0x"]),
      registry,
      "InvalidRound",
    );
    await viem.assertions.revertWithCustomError(
      registry.write.seal([toHex(2, { size: 32 }), ROUND, toHex(0, { size: 32 }), "", "0x0000000000000000000000000000000000000000", "0x"]),
      registry,
      "EmptyCommitment",
    );
  });

  it("cannot reveal before the beacon round, even after the scheduled time (strict oracle)", async () => {
    const { registry } = await networkHelpers.loadFixture(deploy);
    await registry.write.seal([clientId, ROUND, commitment, "", "0x0000000000000000000000000000000000000000", "0x"]);
    const key = await registry.read.capsuleKey([creator.account.address, clientId]);
    await viem.assertions.revertWithCustomError(registry.write.reveal([key, salt, data]), registry, "RoundNotReached");
    await networkHelpers.time.increaseTo(roundTime(BEACON.round) / 1000 + 60);
    await viem.assertions.revertWithCustomError(registry.write.reveal([key, salt, data]), registry, "RoundNotReached");
  });

  it("anyone reveals after the beacon is verified; wrong data is rejected; hook runs", async () => {
    const { oracle, registry, hook } = await networkHelpers.loadFixture(deploy);
    await registry.write.seal([clientId, ROUND, commitment, "", hook.address, stringToHex("level-7")]);
    const key = await registry.read.capsuleKey([creator.account.address, clientId]);
    await oracle.write.submitBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]);
    assert.equal(await registry.read.isRevealable([key]), true);

    await viem.assertions.revertWithCustomError(
      registry.write.reveal([key, salt, stringToHex("respuesta: 41")], { account: stranger.account }),
      registry,
      "CommitmentMismatch",
    );
    await viem.assertions.emitWithArgs(
      registry.write.reveal([key, salt, data], { account: stranger.account }),
      registry,
      "CapsuleRevealed",
      [key, (a: string) => a.toLowerCase() === stranger.account.address.toLowerCase(), data],
    );
    assert.equal(await registry.read.revealedData([key]), data);
    assert.equal(await hook.read.calls(), 1n);
    assert.equal(await hook.read.lastRevealData(), data);
    assert.equal(await hook.read.lastHookData(), stringToHex("level-7"));
    assert.equal((await hook.read.lastCreator()).toLowerCase(), creator.account.address.toLowerCase());
    await viem.assertions.revertWithCustomError(registry.write.reveal([key, salt, data]), registry, "AlreadyRevealed");
  });

  it("a failing hook does not block the reveal and can be retried", async () => {
    const { oracle, registry, flaky } = await networkHelpers.loadFixture(deploy);
    await registry.write.seal([clientId, ROUND, commitment, "", flaky.address, "0x"]);
    const key = await registry.read.capsuleKey([creator.account.address, clientId]);
    await oracle.write.submitBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]);
    await viem.assertions.emit(registry.write.reveal([key, salt, data]), registry, "HookFailed");
    assert.equal((await registry.read.getCapsule([key])).revealed, true);
    assert.equal((await registry.read.getCapsule([key])).hookExecuted, false);
    await flaky.write.enable();
    await viem.assertions.emit(registry.write.retryHook([key]), registry, "HookExecuted");
    assert.equal(await flaky.read.calls(), 1n);
    await viem.assertions.revertWithCustomError(registry.write.retryHook([key]), registry, "NothingToRetry");
  });

  it("end-to-end: SDK capsule -> seal on-chain -> beacon -> open off-chain -> reveal", async () => {
    const { oracle, registry } = await networkHelpers.loadFixture(deploy);
    const now = (await networkHelpers.time.latest()) * 1000;
    const { capsule } = await sealCapsule({
      data: utf8("Research results"),
      round: BEACON.round,
      now,
      reveal: "digest",
      client: offline(),
    });
    const id = `0x${capsule.id}` as `0x${string}`;
    const txHash = await registry.write.seal([
      id,
      BigInt(capsule.header.unlock.locks[0]!.round),
      capsule.header.commitment.value as `0x${string}`,
      "data:application/json;base64,…",
      "0x0000000000000000000000000000000000000000",
      "0x",
    ]);
    const publicClient = await viem.getPublicClient();
    const receipt = await publicClient.getTransactionReceipt({ hash: txHash });
    const log = decodeEventLog({ abi: registry.abi, ...receipt.logs[0]! });
    assert.equal(log.eventName, "CapsuleSealed");

    await oracle.write.submitBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]);
    const opened = await openCapsule(capsule, { client: offline() });
    const key = await registry.read.capsuleKey([creator.account.address, id]);
    await registry.write.reveal([key, hex0x(opened.salt), hex0x(opened.revealData)], { account: stranger.account });
    assert.equal((await registry.read.getCapsule([key])).revealed, true);
  });
});

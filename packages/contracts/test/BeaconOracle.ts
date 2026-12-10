import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { beaconToEvm, defineNetwork, hashToCurveVectors, oracleArgs, publicKeyFor, randomScalar, signBeacon } from "@guiamia/chronos-core";
import { BEACON, BEACON_EVM, BEACON_TIME_S, BEFORE_BEACON, QUICKNET_ARGS } from "./helpers.js";

describe("BeaconOracle (EIP-2537 BLS verification)", async () => {
  const { viem, networkHelpers } = await network.create(BEFORE_BEACON);
  const vectors = hashToCurveVectors(BEACON.round);

  async function deployStrict() {
    const oracle = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, false]);
    return { oracle };
  }

  it("computes the round message", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(await oracle.read.roundMessage([BigInt(BEACON.round)]), vectors.message);
  });

  it("hash_to_field matches RFC 9380 (noble) vectors", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    const [u0, u1] = await oracle.read.hashToField([vectors.message]);
    assert.equal(u0, vectors.u0);
    assert.equal(u1, vectors.u1);
  });

  it("hash_to_curve point matches noble", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(await oracle.read.hashToPoint([BigInt(BEACON.round)]), vectors.point);
  });

  it("verifies a genuine quicknet beacon", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(
      await oracle.read.verifyBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]),
      true,
    );
  });

  it("stores randomness, advances latestVerifiedRound and reaches earlier rounds", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(await oracle.read.isRoundReached([BEACON_EVM.round]), false);
    await viem.assertions.emitWithArgs(
      oracle.write.submitBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]),
      oracle,
      "BeaconVerified",
      [BEACON_EVM.round, BEACON_EVM.randomness, (a: string) => /^0x[0-9a-fA-F]{40}$/.test(a)],
    );
    assert.equal(await oracle.read.randomness([BEACON_EVM.round]), BEACON_EVM.randomness);
    assert.equal(await oracle.read.latestVerifiedRound(), BEACON_EVM.round);
    assert.equal(await oracle.read.isRoundReached([BEACON_EVM.round - 1000n]), true);
    assert.equal(await oracle.read.isRoundReached([BEACON_EVM.round + 1n]), false);
  });

  it("submitBeacon costs a bounded amount of gas", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    const publicClient = await viem.getPublicClient();
    const [sender] = await viem.getWalletClients();
    const gas = await publicClient.estimateContractGas({
      address: oracle.address,
      abi: oracle.abi,
      functionName: "submitBeacon",
      args: [BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint],
      account: sender.account,
    });
    console.log(`      submitBeacon gas: ${gas}`);
    assert.ok(gas < 300_000n, `gas ${gas}`);
  });

  it("rejects the signature for a different round", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(
      await oracle.read.verifyBeacon([BEACON_EVM.round + 1n, BEACON_EVM.signature, BEACON_EVM.signaturePoint]),
      false,
    );
    await viem.assertions.revertWithCustomError(
      oracle.write.submitBeacon([BEACON_EVM.round + 1n, BEACON_EVM.signature, BEACON_EVM.signaturePoint]),
      oracle,
      "InvalidSignature",
    );
  });

  it("rejects an uncompressed point that does not match the compressed signature", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    // flip the sort flag (sign of y)
    const sig = BEACON_EVM.signature;
    const flipped = (`0x${(parseInt(sig.slice(2, 4), 16) ^ 0x20).toString(16).padStart(2, "0")}${sig.slice(4)}`) as `0x${string}`;
    await viem.assertions.revertWithCustomError(
      oracle.write.submitBeacon([BEACON_EVM.round, flipped, BEACON_EVM.signaturePoint]),
      oracle,
      "InvalidSignatureEncoding",
    );
    // wrong length
    await viem.assertions.revertWithCustomError(
      oracle.write.submitBeacon([BEACON_EVM.round, "0x00", BEACON_EVM.signaturePoint]),
      oracle,
      "InvalidSignatureEncoding",
    );
  });

  it("clock math matches the network", async () => {
    const { oracle } = await networkHelpers.loadFixture(deployStrict);
    assert.equal(await oracle.read.roundTime([BEACON_EVM.round]), BigInt(BEACON_TIME_S));
    const now = BigInt(await networkHelpers.time.latest());
    const expected = (now - BigInt(QUICKNET_ARGS[1])) / 3n + 1n;
    assert.equal(await oracle.read.currentRound(), expected);
  });

  it("strict mode ignores the clock; fallback mode accepts it", async () => {
    const strict = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, false]);
    const fallback = await viem.deployContract("BeaconOracle", [...QUICKNET_ARGS, true]);
    assert.equal(await fallback.read.isRoundReached([BEACON_EVM.round]), false);
    await networkHelpers.time.increaseTo(BEACON_TIME_S + 1);
    assert.equal(await fallback.read.isRoundReached([BEACON_EVM.round]), true);
    assert.equal(await strict.read.isRoundReached([BEACON_EVM.round]), false);
  });

  it("is network-agnostic: verifies the beacons of an independent committee, and only those", async () => {
    const sk = randomScalar();
    const own = defineNetwork({ name: "own", publicKey: publicKeyFor(sk), period: 5, genesisTime: Number(QUICKNET_ARGS[1]) });
    const oracle = await viem.deployContract("BeaconOracle", [...oracleArgs(own)]);
    const round = 1234n;
    const mine = beaconToEvm(signBeacon(sk, Number(round), own));
    assert.equal(await oracle.read.verifyBeacon([round, mine.signature, mine.signaturePoint]), true);
    await oracle.write.submitBeacon([round, mine.signature, mine.signaturePoint]);
    assert.equal(await oracle.read.latestVerifiedRound(), round);
    assert.equal(await oracle.read.randomness([round]), mine.randomness);
    // a quicknet beacon means nothing to this oracle, and a beacon signed by another key is rejected
    assert.equal(await oracle.read.verifyBeacon([BEACON_EVM.round, BEACON_EVM.signature, BEACON_EVM.signaturePoint]), false);
    const forged = beaconToEvm(signBeacon(randomScalar(), Number(round) + 1));
    await viem.assertions.revertWithCustomError(
      oracle.write.submitBeacon([round + 1n, forged.signature, forged.signaturePoint]),
      oracle,
      "InvalidSignature",
    );
  });
});

#!/usr/bin/env node
/**
 * chronos-keeper: runs a permissionless GMG Chronos relayer.
 *
 * Environment:
 *   RPC_URL         JSON-RPC endpoint (required)
 *   PRIVATE_KEY     0x… key paying gas for beacons/reveals (required)
 *   REGISTRY        ChronosRegistry address (optional)
 *   ORACLE          BeaconOracle address (optional; required to push beacons)
 *   AUCTION         comma-separated ChronosSealedBidAuction addresses (optional)
 *   FROM_BLOCK      first block to index (default: current head - 50_000)
 *   INTERVAL_MS     polling interval (default 15000)
 *   IPFS_GATEWAY    e.g. https://ipfs.io/ipfs/
 *   IDENTITY_FILES  comma-separated Chronos identity files the keeper may use
 *   IDENTITY_PASSPHRASE  passphrase for encrypted identity files
 *   NETWORK_FILE    network.json of the beacon network the oracle follows (default: quicknet)
 *   BEACON_RELAYS   comma-separated beacon HTTP relays (overrides the relays of the network)
 *   STATE_FILE      where the keeper remembers its index (default ./chronos-keeper.state.json)
 */
import { readFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, isAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { BeaconClient, parseNetwork, unlockIdentity } from "@guiamia/chronos-core";
import { ChronosKeeper } from "./keeper.js";

function env(name: string, required = false): string | undefined {
  const v = process.env[name]?.trim();
  if (required && !v) {
    console.error(`missing required env var ${name}`);
    process.exit(2);
  }
  return v || undefined;
}

const addr = (name: string, v?: string): Address | undefined => {
  if (!v) return undefined;
  if (!isAddress(v)) throw new Error(`${name} is not an address: ${v}`);
  return v;
};

async function main() {
  const rpc = env("RPC_URL", true)!;
  const account = privateKeyToAccount(env("PRIVATE_KEY", true) as Hex);
  const transport = http(rpc);
  const publicClient = createPublicClient({ transport });
  const chainId = await publicClient.getChainId();
  const chain = {
    id: chainId,
    name: `chain-${chainId}`,
    nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [rpc] } },
  } as const;
  const walletClient = createWalletClient({ account, chain, transport });

  const head = await publicClient.getBlockNumber();
  const fromBlock = env("FROM_BLOCK") ? BigInt(env("FROM_BLOCK")!) : head > 50_000n ? head - 50_000n : 0n;
  const auctions = (env("AUCTION") ?? "").split(",").filter(Boolean).map((a) => addr("AUCTION", a)!);
  const identities = await Promise.all(
    (env("IDENTITY_FILES") ?? "")
      .split(",")
      .filter(Boolean)
      .map((f) => unlockIdentity(readFileSync(f, "utf8"), env("IDENTITY_PASSPHRASE"))),
  );
  const relays = env("BEACON_RELAYS")?.split(",").filter(Boolean);
  const network = env("NETWORK_FILE") ? parseNetwork(readFileSync(env("NETWORK_FILE")!, "utf8")) : undefined;

  const keeper = new ChronosKeeper({
    publicClient,
    walletClient,
    registry: addr("REGISTRY", env("REGISTRY")),
    oracle: addr("ORACLE", env("ORACLE")),
    auctions,
    identities,
    fromBlock,
    beacons: new BeaconClient({ network, relays }),
    statePath: env("STATE_FILE") ?? "chronos-keeper.state.json",
    fetchOptions: { ipfsGateway: env("IPFS_GATEWAY") },
  });
  console.log(`[keeper] chain ${chainId}, account ${account.address}, from block ${fromBlock}`);
  process.on("SIGINT", () => keeper.stop());
  await keeper.run(Number(env("INTERVAL_MS") ?? 15_000));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

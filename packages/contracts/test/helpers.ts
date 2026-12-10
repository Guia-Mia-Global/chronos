import { BeaconClient, QUICKNET, beaconToEvm, encodeNetworkPublicKey, roundTime, type Beacon, type BeaconNetwork } from "@guiamia/chronos-core";

/** Real quicknet beacon (same fixture as packages/core/test/fixtures.ts). */
export const BEACON: Beacon = {
  round: 34416205,
  signature: "97d6de476505beb7da7c9c3bb5b123ca31edd050c0d9f4d6cdabd96b55e924d04ba5d20b9db79b10b1479bfc57f4f42b",
  randomness: "20474f0c88056bc97a25b4a3c192b6e59310ae52323af0a4ef2a719c10589286",
};
export const BEACON_EVM = beaconToEvm(BEACON);
export const BEACON_TIME_S = roundTime(BEACON.round) / 1000;

export const QUICKNET_ARGS = [
  `0x${QUICKNET.chainHash}` as `0x${string}`,
  BigInt(QUICKNET.genesisTime),
  BigInt(QUICKNET.period),
  encodeNetworkPublicKey(),
] as const;

/** A simulated chain whose clock starts one hour before the fixture round. */
export const BEFORE_BEACON = { network: "hardhatMainnet", override: { initialDate: new Date((BEACON_TIME_S - 3600) * 1000) } };

/** Offline beacon client: knows the given beacons, every relay request fails. */
export const offlineClient = (beacons: Beacon[] = [BEACON], networks: BeaconNetwork[] = []) =>
  new BeaconClient({
    beacons,
    networks,
    fetch: (async () => {
      throw new Error("offline");
    }) as typeof fetch,
  });

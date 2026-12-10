import {
  BeaconClient,
  QUICKNET,
  defineNetwork,
  publicKeyFor,
  randomScalar,
  roundTime,
  signBeacon,
  type Beacon,
  type BeaconNetwork,
} from "../src/index.js";

/** A real quicknet beacon (as published by the League of Entropy relays). */
export const BEACON: Beacon = {
  round: 34416205,
  signature: "97d6de476505beb7da7c9c3bb5b123ca31edd050c0d9f4d6cdabd96b55e924d04ba5d20b9db79b10b1479bfc57f4f42b",
  randomness: "20474f0c88056bc97a25b4a3c192b6e59310ae52323af0a4ef2a719c10589286",
};

/** "now" for sealing: one hour before the fixture round, so the round is still in the future. */
export const SEAL_NOW = roundTime(BEACON.round) - 3600_000;

/** A one-key network we control, so tests can produce the beacon of any round. Same clock as quicknet. */
export function devNetwork(name: string, period = QUICKNET.period) {
  const sk = randomScalar();
  const net = defineNetwork({ name, publicKey: publicKeyFor(sk), period, genesisTime: QUICKNET.genesisTime });
  return { net, sk, beacon: (round: number): Beacon => signBeacon(sk, round, net) };
}

/** Offline client: knows the given beacons, every relay request fails. */
export function offlineClient(beacons: Beacon[] = [BEACON], networks: BeaconNetwork[] = []): BeaconClient {
  return new BeaconClient({
    beacons,
    networks,
    fetch: (async () => {
      throw new Error("offline");
    }) as typeof fetch,
  });
}

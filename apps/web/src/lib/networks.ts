/**
 * Beacon networks the user added on top of the built-in one (quicknet).
 *
 * A network description is public data (`network.json`): name, group public key, period, genesis and relays.
 * Added networks are registered with the core, so capsules locked to them resolve their relays, and are
 * remembered in localStorage so that still holds after a reload.
 */
import { useSyncExternalStore } from "react";
import {
  ChronosError,
  QUICKNET,
  parseNetwork,
  registerNetwork,
  roundForUnlock,
  unlockTimeOf,
  type BeaconNetwork,
  type NetworkParams,
  type Unlock,
} from "@guiamia/chronos-core";
import { browserStorage } from "./files";

const KEY = "chronos:networks:v1";

let added: BeaconNetwork[] = [];
const listeners = new Set<() => void>();

/**
 * Parses pasted or loaded text: one network description or a JSON array of them.
 * Every entry is validated by the core (`parseNetwork`: valid G2 key, chainHash matching its parameters).
 */
export function parseNetworks(text: string): BeaconNetwork[] {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new ChronosError("INVALID_FORMAT", "network description is not valid JSON");
  }
  const list: unknown[] = Array.isArray(json) ? json : [json];
  if (list.length === 0) throw new ChronosError("INVALID_FORMAT", "no network description found");
  return list.map((entry) => {
    if (!entry || typeof entry !== "object") throw new ChronosError("INVALID_FORMAT", "invalid beacon network: not an object");
    const net = parseNetwork(entry);
    // relays are only ever fetched over HTTP(S); drop anything else a file may carry
    return { ...net, relays: net.relays.filter((r) => /^https?:\/\//i.test(r)) };
  });
}

/**
 * The round to register on-chain for a capsule, in a registry whose oracle follows `network`: that network's
 * first round at or after the moment the capsule opens. For a single-network capsule it is the capsule's own round.
 */
export const registryRound = (unlock: Unlock, network: NetworkParams): number => roundForUnlock(unlockTimeOf(unlock), network);

function persist(): void {
  try {
    browserStorage()?.setItem(KEY, JSON.stringify(added));
  } catch {
    // not persisted: the network stays known until the tab is closed
  }
}

function publish(next: BeaconNetwork[]): void {
  added = next;
  listeners.forEach((l) => l());
}

/** Makes a network known to this app (now and after a reload). Returns the registered network. */
export function rememberNetwork(net: BeaconNetwork): BeaconNetwork {
  if (net.chainHash === QUICKNET.chainHash) return QUICKNET;
  registerNetwork(net);
  publish([...added.filter((n) => n.chainHash !== net.chainHash), net]);
  persist();
  return net;
}

/**
 * Stops remembering a network. The core has no way to unregister one, so capsules locked to it keep
 * resolving until the page is reloaded; from then on it is unknown again.
 */
export function forgetNetwork(chainHash: string): void {
  publish(added.filter((n) => n.chainHash !== chainHash));
  persist();
}

/** Registers the networks remembered by an earlier session. Entries that no longer validate are dropped. */
export function restoreNetworks(): void {
  let stored: unknown;
  try {
    stored = JSON.parse(browserStorage()?.getItem(KEY) ?? "[]");
  } catch {
    return;
  }
  if (!Array.isArray(stored)) return;
  const ok: BeaconNetwork[] = [];
  for (const entry of stored) {
    try {
      const [net] = parseNetworks(JSON.stringify(entry));
      if (net && net.chainHash !== QUICKNET.chainHash && !ok.some((n) => n.chainHash === net.chainHash)) ok.push(registerNetwork(net));
    } catch {
      // an entry that no longer validates is dropped
    }
  }
  publish(ok);
}

const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => {
    listeners.delete(l);
  };
};

/** The networks the user added, most recent last. */
export function useAddedNetworks(): BeaconNetwork[] {
  return useSyncExternalStore(subscribe, () => added);
}

/** The file a committee member keeps: the network, the public group keys, and their own secret share. */
import {
  ChronosError,
  defineNetwork,
  fromHex,
  parseNetwork,
  passphraseDecrypt,
  passphraseEncrypt,
  toHex,
  utf8,
  type BeaconNetwork,
  type PassphraseBox,
} from "@guiamia/chronos-core";
import type { Ceremony } from "./dkg.js";
import type { Peer } from "./node.js";
import type { GroupKeys, KeyShare } from "./threshold.js";

export interface NodeFile {
  type: "chronos-beacon-node";
  version: 1;
  network: BeaconNetwork;
  keys: GroupKeys;
  index: number;
  /** Secret share, hex. Present only in unencrypted files. */
  share?: string;
  /** Secret share encrypted with a passphrase. */
  encryptedShare?: PassphraseBox;
  peers: Peer[];
}

/** The public description of the network a ceremony produced (publish this as `network.json`). */
export function networkOf(c: Ceremony, keys: GroupKeys): BeaconNetwork {
  return defineNetwork({
    name: c.name,
    publicKey: keys.publicKey,
    period: c.period,
    genesisTime: c.genesisTime,
    relays: c.members.flatMap((m) => (m.url ? [m.url] : [])),
  });
}

export async function createNodeFile(c: Ceremony, keys: GroupKeys, share: KeyShare, passphrase?: string): Promise<NodeFile> {
  const network = networkOf(c, keys);
  const secret = fromHex(share.secret.toString(16).padStart(64, "0"));
  return {
    type: "chronos-beacon-node",
    version: 1,
    network,
    keys,
    index: share.index,
    ...(passphrase
      ? { encryptedShare: await passphraseEncrypt(secret, passphrase, utf8(`${network.chainHash}/${share.index}`)) }
      : { share: toHex(secret) }),
    peers: c.members.flatMap((m) => (m.url && m.index !== share.index ? [{ index: m.index, url: m.url }] : [])),
  };
}

export async function openNodeFile(
  file: NodeFile | string,
  passphrase?: string,
): Promise<{ network: BeaconNetwork; keys: GroupKeys; share: KeyShare; peers: Peer[] }> {
  const f = (typeof file === "string" ? JSON.parse(file) : file) as NodeFile;
  if (!f || f.type !== "chronos-beacon-node" || f.version !== 1) throw new ChronosError("INVALID_FORMAT", "not a beacon node file");
  const network = parseNetwork(f.network);
  let secret: Uint8Array;
  if (f.encryptedShare) {
    if (!passphrase) throw new ChronosError("WRONG_PASSPHRASE", "the node file is encrypted: a passphrase is required");
    secret = await passphraseDecrypt(f.encryptedShare, passphrase, utf8(`${network.chainHash}/${f.index}`));
  } else if (typeof f.share === "string") {
    secret = fromHex(f.share);
  } else {
    throw new ChronosError("INVALID_FORMAT", "node file has no key share");
  }
  return { network, keys: f.keys, share: { index: f.index, secret: BigInt(`0x${toHex(secret)}`) }, peers: f.peers ?? [] };
}

/**
 * Chronos capsule, format version 1.
 *
 * Key schedule
 *   kTime  = random 32B                                               (time condition)
 *              one network:   IBE-locked to round R of that network
 *              n networks:    Shamir(kTime, n, t); share i IBE-locked to network i
 *   kId    = random 32B, sealed to recipients (any-of) or Shamir-split (m-of-n)  (permission condition)
 *              each recipient slot: X-Wing (X25519 + ML-KEM-768) + HKDF + AES-256-GCM
 *   aad    = sha256(canonicalJson(header))
 *   DEK    = HKDF-SHA256(ikm = kTime || kId, salt = aad, info = "chronos/v1/dek")
 *   payload = STREAM(AES-256-GCM, DEK, 64 KiB chunks, aad) over frame
 *   frame  = "GMC1" || salt(32) || u32 len || innerJson || content
 *
 * Opening needs both the beacons of the unlock rounds (which nobody, including the
 * author, can produce early) and the policy's identity material.
 */
import { sha256 } from "@noble/hashes/sha2";
import { BeaconClient } from "./beacon.js";
import { ChronosError, isChronosError } from "./errors.js";
import {
  canonicalJson,
  concatBytes,
  equalBytes,
  fromBase64,
  fromBase64Url,
  fromHex,
  fromUtf8,
  readU32be,
  toBase64,
  toBase64Url,
  toHex,
  u32be,
  utf8,
} from "./encoding.js";
import { deriveKey, randomBytes } from "./crypto/aead.js";
import {
  decodePublicKey,
  isHybridSlot,
  openKeySlot,
  sealToRecipient,
  sign,
  verifySignature,
  XWING,
  type Identity,
  type KeySlot,
} from "./crypto/identity.js";
import { combineShares, splitSecret } from "./crypto/shamir.js";
import { NONCE_PREFIX_BYTES, STREAM_ALG, StreamDecryptor, StreamEncryptor, streamDecrypt, streamEncrypt } from "./crypto/stream.js";
import { computeCommitment, revealDataFor, verifyCommitment, type Commitment, type RevealMode } from "./commitment.js";
import {
  QUICKNET,
  knownNetworks,
  networkParams,
  resolveNetwork,
  roundForUnlock,
  roundTime,
  type BeaconNetwork,
  type NetworkParams,
} from "./networks.js";
import { lockKey, unlockKey, type TimeLockBox } from "./timelock.js";

export const PROTOCOL = "chronos";
export const CAPSULE_VERSION = 1;
export const MAX_TIME_LOCKS = 16;
const FRAME_MAGIC = utf8("GMC1");
const SHARE_PREFIX = "chronosshare1";
const MAX_INNER = 64 * 1024;

export type Policy =
  | { kind: "public" }
  | { kind: "anyOf"; recipients: string[] }
  | { kind: "threshold"; threshold: number; recipients: string[] };

export interface CapsuleMeta {
  title?: string;
  description?: string;
  tags?: string[];
  createdAt: string;
}

/** One time lock: a round of one beacon network. The network is described in full, so a capsule is self-contained. */
export interface UnlockLock {
  network: NetworkParams;
  round: number;
}

/** The time condition: `threshold` of the `locks` must have been emitted. */
export interface Unlock {
  /** Moment the capsule becomes openable (ISO). Informative: the locks are what bind. */
  time: string;
  threshold: number;
  locks: UnlockLock[];
}

/** Authenticated header. Every field here is public but tamper-evident (it is the AEAD's AAD). */
export interface CapsuleHeader {
  protocol: typeof PROTOCOL;
  version: typeof CAPSULE_VERSION;
  unlock: Unlock;
  policy: Policy;
  commitment: Commitment;
  meta: CapsuleMeta;
  /** Public key of the author, when the capsule is signed. Being in the header, nobody else can claim the capsule. */
  author?: string;
}

export interface CapsulePayload {
  alg: typeof STREAM_ALG;
  /** 7-byte nonce prefix of the chunked AEAD, base64url. */
  nonce: string;
  /** Ciphertext length in bytes. */
  size: number;
  /** sha256 of the ciphertext, hex. */
  sha256: string;
  /** Inline ciphertext (base64). Absent for detached capsules. */
  data?: string;
  /** Where a detached ciphertext lives (ipfs://, ar://, https://…). */
  uri?: string;
}

/** Unauthenticated pointer to an on-chain registration of this capsule. */
export interface Anchor {
  chainId: number;
  registry: string;
  capsuleKey: string;
  txHash?: string;
}

export interface Capsule {
  header: CapsuleHeader;
  /** One box per `header.unlock.locks` entry, same order. */
  timeLocks: TimeLockBox[];
  slots: KeySlot[];
  payload: CapsulePayload;
  /** hex sha256 over header, timeLocks, slots and payload digest. */
  id: string;
  author?: { publicKey: string; signature: string };
  anchors?: Anchor[];
}

interface SealCommon {
  /** Unlock no earlier than this moment. Exactly one of unlockAt / round. */
  unlockAt?: Date | number;
  /** Exact round (single-network capsules only). */
  round?: number;
  /** Beacon network to lock to. Default: the client's network, else quicknet. */
  network?: BeaconNetwork;
  /** Lock to several independent networks; `timeThreshold` of them must emit their round. */
  networks?: BeaconNetwork[];
  /** How many of `networks` are needed to open. Default: a majority. */
  timeThreshold?: number;
  /** Recipient keys ("chronospq1…"). Empty = public capsule. The header names each recipient by its short key. */
  recipients?: string[];
  /** m-of-n: number of recipients that must cooperate. Default 1 (any recipient). */
  threshold?: number;
  title?: string;
  description?: string;
  tags?: string[];
  /** Private (encrypted) file info. */
  filename?: string;
  mime?: string;
  /** Sign the capsule id with this identity. */
  author?: Identity;
  uri?: string;
  /** Only used to pick the default network; sealing never touches the network. */
  client?: BeaconClient;
  /** Override "now" (tests). */
  now?: number;
}

export interface SealOptions extends SealCommon {
  data: Uint8Array;
  /** What the on-chain commitment opens to. Default "digest". */
  reveal?: RevealMode;
  /** Keep ciphertext out of the capsule JSON (returned separately). */
  detached?: boolean;
}

export interface SealResult {
  capsule: Capsule;
  /** Raw ciphertext: store it at `uri` when detached. */
  ciphertext: Uint8Array;
  /** Commitment salt (also inside the ciphertext). Keep if you plan to reveal on-chain yourself. */
  salt: Uint8Array;
}

export interface OpenOptions {
  identities?: Identity[];
  /** Shares exported by co-recipients via `extractShare` (threshold policy). */
  shares?: string[];
  client?: BeaconClient;
  /** Ciphertext for detached capsules. */
  ciphertext?: Uint8Array;
}

export interface OpenResult {
  data: Uint8Array;
  filename?: string;
  mime?: string;
  salt: Uint8Array;
  /** Bytes to pass to `ChronosRegistry.reveal(…)`. */
  revealData: Uint8Array;
  authorVerified: boolean;
}

export const headerAad = (h: CapsuleHeader): Uint8Array => sha256(utf8(canonicalJson(h)));

/** What an author signs: a tag (so the key cannot be made to sign anything else by accident) and the capsule id. */
const authorMessage = (id: string): Uint8Array => concatBytes(utf8("chronos/v1/author"), fromHex(id));

export function computeCapsuleId(c: Pick<Capsule, "header" | "timeLocks" | "slots" | "payload">): string {
  const { alg, nonce, size, sha256: digest } = c.payload;
  const body = { header: c.header, timeLocks: c.timeLocks, slots: c.slots, payload: { alg, nonce, size, sha256: digest } };
  return toHex(sha256(utf8(canonicalJson(body))));
}

/** The moment the time condition is met: when the `threshold`-th lock's round is emitted. */
export function unlockTimeOf(u: Pick<Unlock, "threshold" | "locks">): number {
  const times = u.locks.map((l) => roundTime(l.round, l.network)).sort((a, b) => a - b);
  return times[Math.min(u.threshold, times.length) - 1]!;
}

/** The policy, with recipients named by short key, and the keys to seal each slot to (same order). */
function buildPolicy(recipients: string[], threshold: number | undefined): { policy: Policy; sealTo: string[] } {
  const decoded = recipients.map((r) => ({ key: r, ...decodePublicKey(r) }));
  const ids = decoded.map((d) => d.id);
  if (new Set(ids).size !== ids.length) throw new ChronosError("INVALID_ARGUMENT", "duplicate recipient");
  const short = decoded.find((d) => !d.kemKey);
  if (short) {
    throw new ChronosError("INVALID_ARGUMENT", `${short.id} is a short key: seal to the recipient key (chronospq1…) of that identity`);
  }
  const sealTo = decoded.map((d) => d.key);
  if (ids.length === 0) {
    if (threshold !== undefined && threshold > 1) throw new ChronosError("INVALID_ARGUMENT", "threshold needs recipients");
    return { policy: { kind: "public" }, sealTo };
  }
  const t = threshold ?? 1;
  if (!Number.isInteger(t) || t < 1 || t > ids.length) {
    throw new ChronosError("INVALID_ARGUMENT", `threshold must be between 1 and ${ids.length}`);
  }
  const policy: Policy = t === 1 ? { kind: "anyOf", recipients: ids } : { kind: "threshold", threshold: t, recipients: ids };
  return { policy, sealTo };
}

function buildUnlock(o: SealCommon, now: number): Unlock {
  const nets = o.networks?.length ? o.networks : [o.network ?? o.client?.network ?? QUICKNET];
  if (nets.length > MAX_TIME_LOCKS) throw new ChronosError("INVALID_ARGUMENT", `at most ${MAX_TIME_LOCKS} networks`);
  if (new Set(nets.map((n) => n.chainHash)).size !== nets.length) throw new ChronosError("INVALID_ARGUMENT", "duplicate network");
  // two "networks" with the same key are one committee counted twice
  if (new Set(nets.map((n) => String(n.publicKey).toLowerCase())).size !== nets.length) {
    throw new ChronosError("INVALID_ARGUMENT", "two networks share the same group key");
  }
  for (const net of nets) {
    // run the checks an opener will run, so a capsule that cannot be opened is refused now rather than at unlock
    try {
      resolveNetwork(networkParams(net));
    } catch (e) {
      throw new ChronosError("INVALID_ARGUMENT", `cannot lock to network "${String(net?.name)}": ${(e as Error).message}`);
    }
  }
  if ((o.round === undefined) === (o.unlockAt === undefined)) {
    throw new ChronosError("INVALID_ARGUMENT", "specify exactly one of `unlockAt` or `round`");
  }
  if (o.round !== undefined && nets.length > 1) {
    throw new ChronosError("INVALID_ARGUMENT", "`round` only makes sense with one network; use `unlockAt`");
  }
  if (o.unlockAt !== undefined) {
    const at = typeof o.unlockAt === "number" ? o.unlockAt : o.unlockAt.getTime();
    if (!Number.isFinite(at) || at <= now) throw new ChronosError("INVALID_ARGUMENT", "unlock time must be in the future");
  }
  const threshold = o.timeThreshold ?? Math.floor(nets.length / 2) + 1;
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > nets.length) {
    throw new ChronosError("INVALID_ARGUMENT", `timeThreshold must be between 1 and ${nets.length}`);
  }
  const locks = nets.map((net) => {
    const round = o.round ?? roundForUnlock(o.unlockAt!, net);
    if (!Number.isSafeInteger(round) || round < 1) throw new ChronosError("INVALID_ARGUMENT", "invalid round");
    if (roundTime(round, net) <= now) throw new ChronosError("INVALID_ARGUMENT", "unlock time must be in the future");
    return { network: networkParams(net), round };
  });
  return { time: new Date(unlockTimeOf({ threshold, locks })).toISOString(), threshold, locks };
}

interface Prepared {
  header: CapsuleHeader;
  aad: Uint8Array;
  timeLocks: TimeLockBox[];
  slots: KeySlot[];
  dek: Uint8Array;
  salt: Uint8Array;
  noncePrefix: Uint8Array;
  frameHead: Uint8Array;
}

function prepare(o: SealCommon, revealData: Uint8Array, mode: RevealMode): Prepared {
  const now = o.now ?? Date.now();
  const unlock = buildUnlock(o, now);
  const { policy, sealTo } = buildPolicy(o.recipients ?? [], o.threshold);
  const salt = randomBytes(32);

  const header: CapsuleHeader = {
    protocol: PROTOCOL,
    version: CAPSULE_VERSION,
    unlock,
    policy,
    commitment: { scheme: "keccak256(salt||revealData)", mode, value: computeCommitment(salt, revealData) },
    meta: {
      title: o.title,
      description: o.description,
      tags: o.tags?.length ? o.tags : undefined,
      createdAt: new Date(now).toISOString(),
    },
    author: o.author?.publicKey,
  };
  const aad = headerAad(header);

  // time condition
  const kTime = randomBytes(32);
  const { locks, threshold } = unlock;
  let timeLocks: TimeLockBox[];
  if (locks.length === 1) {
    timeLocks = [lockKey(kTime, locks[0]!.round, locks[0]!.network)];
  } else {
    const shares = splitSecret(kTime, locks.length, threshold);
    timeLocks = locks.map((l, i) => lockKey(shares[i]!.subarray(1), l.round, l.network)); // x = i + 1, implicit
  }

  // permission condition
  let kId: Uint8Array = new Uint8Array(0);
  let slots: KeySlot[] = [];
  if (policy.kind === "anyOf") {
    kId = randomBytes(32);
    slots = sealTo.map((r) => sealToRecipient(r, kId, aad));
  } else if (policy.kind === "threshold") {
    kId = randomBytes(32);
    const shares = splitSecret(kId, policy.recipients.length, policy.threshold);
    slots = sealTo.map((r, i) => sealToRecipient(r, shares[i]!, aad));
  }

  const inner = utf8(canonicalJson({ filename: o.filename, mime: o.mime }));
  if (inner.length > MAX_INNER) throw new ChronosError("INVALID_ARGUMENT", "filename / mime too long");
  return {
    header,
    aad,
    timeLocks,
    slots,
    dek: deriveKey(concatBytes(kTime, kId), aad, "dek"),
    salt,
    noncePrefix: randomBytes(NONCE_PREFIX_BYTES),
    frameHead: concatBytes(FRAME_MAGIC, salt, u32be(inner.length), inner),
  };
}

function finish(p: Prepared, payload: Omit<CapsulePayload, "alg" | "nonce">, author?: Identity): Capsule {
  const capsule: Capsule = {
    header: p.header,
    timeLocks: p.timeLocks,
    slots: p.slots,
    payload: { alg: STREAM_ALG, nonce: toBase64Url(p.noncePrefix), ...payload },
    id: "",
  };
  capsule.id = computeCapsuleId(capsule);
  if (author) {
    capsule.author = { publicKey: author.publicKey, signature: toBase64Url(sign(author, authorMessage(capsule.id))) };
  }
  return capsule;
}

/** Seals `data`. Works fully offline: only the networks' public parameters are needed. */
export async function sealCapsule(opts: SealOptions): Promise<SealResult> {
  const mode: RevealMode = opts.reveal ?? "digest";
  const p = prepare(opts, revealDataFor(opts.data, mode), mode);
  const ciphertext = streamEncrypt(p.dek, p.noncePrefix, concatBytes(p.frameHead, opts.data), p.aad);
  const capsule = finish(
    p,
    {
      size: ciphertext.length,
      sha256: toHex(sha256(ciphertext)),
      data: opts.detached ? undefined : toBase64(ciphertext),
      uri: opts.uri,
    },
    opts.author,
  );
  return { capsule, ciphertext, salt: p.salt };
}

export interface SealStreamOptions extends SealCommon {
  /** Returns the content. Called twice: once to hash it (the commitment), once to encrypt it. */
  source: () => AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
  /** Receives the ciphertext, in order. */
  sink: (chunk: Uint8Array) => void | Promise<void>;
}

/** Seals a stream into a detached capsule without holding the content in memory. Commitment mode is "digest". */
export async function sealCapsuleStream(opts: SealStreamOptions): Promise<{ capsule: Capsule; salt: Uint8Array; contentSize: number }> {
  const first = sha256.create();
  for await (const chunk of opts.source()) first.update(chunk);
  const digest = first.digest();

  const p = prepare(opts, digest, "digest");
  const enc = new StreamEncryptor(p.dek, p.noncePrefix, p.aad);
  const ctHash = sha256.create();
  const second = sha256.create();
  let size = 0;
  let contentSize = 0;
  const emit = async (b: Uint8Array) => {
    if (!b.length) return;
    ctHash.update(b);
    size += b.length;
    await opts.sink(b);
  };
  await emit(enc.update(p.frameHead));
  for await (const chunk of opts.source()) {
    second.update(chunk);
    contentSize += chunk.length;
    await emit(enc.update(chunk));
  }
  await emit(enc.final());
  if (!equalBytes(second.digest(), digest)) {
    throw new ChronosError("INVALID_ARGUMENT", "the source changed while it was being sealed");
  }
  const capsule = finish(p, { size, sha256: toHex(ctHash.digest()), uri: opts.uri }, opts.author);
  return { capsule, salt: p.salt, contentSize };
}

export interface OpenStreamOptions extends Omit<OpenOptions, "ciphertext"> {
  ciphertext: AsyncIterable<Uint8Array> | Iterable<Uint8Array>;
  /** Called once, before any content is delivered, with the private file info. */
  onInfo?: (info: { filename?: string; mime?: string }) => void | Promise<void>;
  /** Receives the content, in order. Every chunk delivered has been authenticated. */
  sink: (chunk: Uint8Array) => void | Promise<void>;
}

/**
 * Opens a detached capsule as a stream. If this throws, discard whatever the sink received:
 * the final checks (ciphertext digest, commitment) only run once the whole stream was read.
 */
export async function openCapsuleStream(c: Capsule, opts: OpenStreamOptions): Promise<Omit<OpenResult, "data"> & { size: number }> {
  validateCapsule(c);
  const report = assertIntegrity(c, undefined, true);
  const aad = headerAad(c.header);
  const kId = recoverIdentityKey(c, aad, opts.identities ?? [], opts.shares ?? []);
  const kTime = await recoverTimeKey(c, opts.client ?? new BeaconClient());
  const dec = new StreamDecryptor(deriveKey(concatBytes(kTime, kId), aad, "dek"), fromBase64Url(c.payload.nonce), aad);

  const mode = c.header.commitment.mode;
  const ctHash = sha256.create();
  const contentHash = sha256.create();
  const full: Uint8Array[] = [];
  let ctSize = 0;
  let size = 0;
  let head: Uint8Array = new Uint8Array(0);
  let info: { salt: Uint8Array; filename?: string; mime?: string } | undefined;

  const deliver = async (b: Uint8Array) => {
    if (!b.length) return;
    size += b.length;
    contentHash.update(b);
    if (mode === "full") full.push(b);
    await opts.sink(b);
  };
  const feed = async (plain: Uint8Array, last: boolean) => {
    if (info) return deliver(plain);
    head = concatBytes(head, plain);
    const parsed = parseFrameHead(head, last);
    if (!parsed) return;
    info = parsed;
    await opts.onInfo?.({ filename: parsed.filename, mime: parsed.mime });
    await deliver(head.subarray(parsed.offset));
  };

  for await (const chunk of opts.ciphertext) {
    ctHash.update(chunk);
    ctSize += chunk.length;
    await feed(dec.update(chunk), false);
  }
  await feed(dec.final(), true);
  if (!info) throw new ChronosError("INVALID_FORMAT", "bad payload frame");
  if (ctSize !== c.payload.size || toHex(ctHash.digest()) !== c.payload.sha256) {
    throw new ChronosError("TAMPERED", "payload ciphertext digest mismatch");
  }
  const revealData = mode === "digest" ? contentHash.digest() : concatBytes(...full);
  if (!verifyCommitment(c.header.commitment.value, info.salt, revealData)) {
    throw new ChronosError("TAMPERED", "content does not match the public commitment");
  }
  return { filename: info.filename, mime: info.mime, salt: info.salt, revealData, authorVerified: report.authorVerified === true, size };
}

/** Parses "GMC1" ‖ salt ‖ len ‖ innerJson. Returns undefined while more bytes are needed. */
function parseFrameHead(
  buf: Uint8Array,
  complete: boolean,
): { salt: Uint8Array; filename?: string; mime?: string; offset: number } | undefined {
  const bad = () => new ChronosError("INVALID_FORMAT", "bad payload frame");
  if (buf.length < 40) {
    if (complete) throw bad();
    return undefined;
  }
  if (!equalBytes(buf.subarray(0, 4), FRAME_MAGIC)) throw bad();
  const innerLen = readU32be(buf, 36);
  if (innerLen > MAX_INNER) throw bad();
  if (buf.length < 40 + innerLen) {
    if (complete) throw bad();
    return undefined;
  }
  let inner: { filename?: string; mime?: string };
  try {
    inner = JSON.parse(fromUtf8(buf.subarray(40, 40 + innerLen))) as typeof inner;
  } catch {
    throw bad();
  }
  return {
    salt: buf.slice(4, 36),
    filename: typeof inner.filename === "string" ? inner.filename : undefined,
    mime: typeof inner.mime === "string" ? inner.mime : undefined,
    offset: 40 + innerLen,
  };
}

export interface IntegrityReport {
  idValid: boolean;
  payloadValid: boolean | null; // null when detached and no ciphertext supplied
  authorVerified: boolean | null; // null when unsigned
}

export function checkIntegrity(c: Capsule, ciphertext?: Uint8Array): IntegrityReport {
  const idValid = computeCapsuleId(c) === c.id;
  const ct = ciphertext ?? (c.payload.data ? fromBase64(c.payload.data) : undefined);
  const payloadValid = ct ? toHex(sha256(ct)) === c.payload.sha256 && ct.length === c.payload.size : null;
  // The author is declared in the (authenticated) header and proven by the signature: both must agree.
  let authorVerified: boolean | null = null;
  if (c.header.author !== undefined || c.author !== undefined) {
    authorVerified = false;
    if (idValid && c.author && c.author.publicKey === c.header.author) {
      try {
        authorVerified = verifySignature(c.author.publicKey, authorMessage(c.id), fromBase64Url(c.author.signature));
      } catch {
        authorVerified = false;
      }
    }
  }
  return { idValid, payloadValid, authorVerified };
}

function assertIntegrity(c: Capsule, ciphertext?: Uint8Array, streaming = false): IntegrityReport {
  const r = checkIntegrity(c, ciphertext);
  if (!r.idValid) throw new ChronosError("TAMPERED", "capsule id does not match its contents");
  if (r.payloadValid === false) throw new ChronosError("TAMPERED", "payload ciphertext digest mismatch");
  if (r.payloadValid === null && !streaming) throw new ChronosError("INVALID_ARGUMENT", "detached capsule: supply `ciphertext`");
  if (r.authorVerified === false) throw new ChronosError("TAMPERED", "author signature is missing or invalid");
  return r;
}

/** Recover kId (permission layer). Works before the unlock time, but is useless without kTime. */
function recoverIdentityKey(c: Capsule, aad: Uint8Array, identities: Identity[], shareStrings: string[]): Uint8Array {
  const p = c.header.policy;
  if (p.kind === "public") return new Uint8Array(0);

  if (p.kind === "anyOf") {
    for (const id of identities) {
      const slot = c.slots.find((s) => s.to === id.publicKey);
      if (slot) return openKeySlot(slot, id, aad);
    }
    throw new ChronosError("NOT_RECIPIENT", "none of the supplied identities is a recipient of this capsule", {
      recipients: p.recipients,
    });
  }

  const shares = new Map<number, Uint8Array>();
  for (const s of shareStrings) {
    const share = decodeShare(s, c.id);
    shares.set(share[0]!, share);
  }
  for (const id of identities) {
    const slot = c.slots.find((s) => s.to === id.publicKey);
    if (slot) {
      const share = openKeySlot(slot, id, aad);
      shares.set(share[0]!, share);
    }
  }
  if (shares.size < p.threshold) {
    throw new ChronosError("THRESHOLD_NOT_MET", `need ${p.threshold} of ${p.recipients.length} shares, have ${shares.size}`, {
      have: shares.size,
      need: p.threshold,
    });
  }
  return combineShares([...shares.values()].slice(0, p.threshold));
}

/** Recover kTime (time layer): needs the beacons of `threshold` of the capsule's locks. */
async function recoverTimeKey(c: Capsule, client: BeaconClient): Promise<Uint8Array> {
  const { locks, threshold } = c.header.unlock;
  const results = await Promise.all(
    locks.map(async (lock, i) => {
      try {
        const net = client.resolve(lock.network);
        return { i, key: await unlockKey(c.timeLocks[i]!, lock.round, net, client) };
      } catch (error) {
        // anything that is not one of our own errors comes from malformed capsule data
        return { i, error: isChronosError(error) ? error : new ChronosError("INVALID_FORMAT", `malformed time lock: ${(error as Error).message}`) };
      }
    }),
  );
  const opened = results.flatMap((r) => (r.key ? [{ i: r.i, key: r.key }] : []));
  if (opened.length < threshold) {
    const failed = results.flatMap((r) => (r.error ? [{ i: r.i, error: r.error }] : []));
    const locked = failed.filter((f) => isChronosError(f.error, "LOCKED"));
    if (opened.length + locked.length >= threshold) {
      const when = new Date(unlockTimeOf(c.header.unlock)).toISOString();
      throw new ChronosError("LOCKED", "the unlock time has not been reached", {
        round: locks[0]!.round,
        unlockTime: when,
        have: opened.length,
        need: threshold,
      });
    }
    const broken = failed.find((f) => isChronosError(f.error, "TAMPERED") || isChronosError(f.error, "INVALID_FORMAT"));
    if (broken) throw broken.error;
    throw new ChronosError("NETWORK", `could not obtain ${threshold} of ${locks.length} beacons`, {
      errors: failed.map((f) => `${locks[f.i]!.network.name}: ${(f.error as Error).message}`),
    });
  }
  if (locks.length === 1) return opened[0]!.key;
  return combineShares(opened.slice(0, threshold).map((o) => concatBytes(Uint8Array.of(o.i + 1), o.key)));
}

export async function openCapsule(c: Capsule, opts: OpenOptions = {}): Promise<OpenResult> {
  validateCapsule(c);
  const report = assertIntegrity(c, opts.ciphertext);
  const aad = headerAad(c.header);

  // Permission layer first: cheap, and gives a precise error before touching the network.
  const kId = recoverIdentityKey(c, aad, opts.identities ?? [], opts.shares ?? []);

  // Time layer: requires the beacons of the unlock rounds.
  const kTime = await recoverTimeKey(c, opts.client ?? new BeaconClient());

  const dek = deriveKey(concatBytes(kTime, kId), aad, "dek");
  const ct = opts.ciphertext ?? fromBase64(c.payload.data!);
  const frame = streamDecrypt(dek, fromBase64Url(c.payload.nonce), ct, aad);
  const head = parseFrameHead(frame, true)!;
  const data = frame.slice(head.offset);
  const revealData = revealDataFor(data, c.header.commitment.mode);
  if (!verifyCommitment(c.header.commitment.value, head.salt, revealData)) {
    throw new ChronosError("TAMPERED", "content does not match the public commitment");
  }
  return { data, filename: head.filename, mime: head.mime, salt: head.salt, revealData, authorVerified: report.authorVerified === true };
}

/** Decrypts this identity's Shamir share so it can be handed to co-recipients. The result is secret. */
export function extractShare(c: Capsule, id: Identity): string {
  if (c.header.policy.kind !== "threshold") throw new ChronosError("INVALID_ARGUMENT", "capsule is not a threshold capsule");
  const slot = c.slots.find((s) => s.to === id.publicKey);
  if (!slot) throw new ChronosError("NOT_RECIPIENT", "identity is not a recipient of this capsule");
  const share = openKeySlot(slot, id, headerAad(c.header));
  return `${SHARE_PREFIX}.${c.id}.${toBase64Url(share)}`;
}

export function decodeShare(s: string, capsuleId: string): Uint8Array {
  const [prefix, cid, body] = s.trim().split(".");
  if (prefix !== SHARE_PREFIX || !cid || !body) throw new ChronosError("INVALID_FORMAT", "not a Chronos share");
  if (cid !== capsuleId) throw new ChronosError("INVALID_ARGUMENT", "share belongs to a different capsule");
  return fromBase64Url(body);
}

export const serializeCapsule = (c: Capsule): string => JSON.stringify(c, null, 2);

export function parseCapsule(text: string): Capsule {
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new ChronosError("INVALID_FORMAT", "capsule is not valid JSON");
  }
  validateCapsule(obj);
  return obj;
}

export function validateCapsule(obj: unknown): asserts obj is Capsule {
  const fail = (m: string): never => {
    throw new ChronosError("INVALID_FORMAT", `invalid capsule: ${m}`);
  };
  const str = (v: unknown, max = 4096): v is string => typeof v === "string" && v.length <= max;
  const optStr = (v: unknown, max = 4096): boolean => v === undefined || str(v, max);
  const obj0 = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
  const c = obj as Capsule;
  if (!obj0(c)) fail("not an object");
  const h = c.header;
  if (!obj0(h) || h.protocol !== PROTOCOL) fail("not a GMG Chronos capsule");
  if (h.version !== CAPSULE_VERSION) fail(`unsupported version ${String(h.version)}`);

  const u = h.unlock;
  if (!obj0(u) || !Array.isArray(u.locks) || u.locks.length < 1 || u.locks.length > MAX_TIME_LOCKS) fail("unlock.locks");
  if (!Number.isInteger(u.threshold) || u.threshold < 1 || u.threshold > u.locks.length) fail("unlock.threshold");
  if (!str(u.time, 64)) fail("unlock.time");
  for (const l of u.locks) {
    if (!obj0(l) || !Number.isSafeInteger(l.round) || l.round < 1) fail("unlock round");
    const n = l.network;
    if (!obj0(n) || !str(n.chainHash, 64) || !str(n.publicKey, 192) || !str(n.name, 128) || !str(n.scheme, 64)) fail("unlock network");
    if (!Number.isSafeInteger(n.period) || n.period < 1 || !Number.isSafeInteger(n.genesisTime) || n.genesisTime < 0) fail("unlock network");
    try {
      roundTime(l.round, n); // refuses rounds beyond representable time
    } catch {
      fail("unlock round is out of range");
    }
  }
  if (new Set(u.locks.map((l) => l.network.chainHash)).size !== u.locks.length) fail("duplicate network");
  if (new Set(u.locks.map((l) => l.network.publicKey.toLowerCase())).size !== u.locks.length) fail("two networks share a group key");
  if (!Array.isArray(c.timeLocks) || c.timeLocks.length !== u.locks.length) fail("timeLocks do not match unlock.locks");
  for (const t of c.timeLocks) if (!obj0(t) || !str(t.u, 256) || !str(t.v, 64) || !str(t.w, 64)) fail("timeLocks");

  const cm = h.commitment;
  if (!obj0(cm) || !str(cm.value, 66) || !["digest", "full"].includes(cm.mode)) fail("commitment");
  const meta = h.meta;
  if (!obj0(meta) || !str(meta.createdAt, 64) || !optStr(meta.title) || !optStr(meta.description, 65536)) fail("meta");
  if (meta.tags !== undefined && (!Array.isArray(meta.tags) || meta.tags.length > 64 || !meta.tags.every((t) => str(t, 256)))) fail("meta.tags");
  if (!optStr(h.author, 128)) fail("author");

  const p = h.policy;
  if (!obj0(p) || !["public", "anyOf", "threshold"].includes(p.kind)) fail("policy");
  if (!Array.isArray(c.slots)) fail("slots");
  for (const s of c.slots) {
    if (!obj0(s) || !str(s.to, 128) || !str(s.iv, 32) || !str(s.ct, 256)) fail("slots");
    if (!isHybridSlot(s)) fail(`unsupported key slot type ${String((s as { kem?: unknown }).kem)} (supported: ${XWING})`);
    if (!str((s as { enc?: unknown }).enc, 1600)) fail("slots");
  }
  if (p.kind === "public") {
    if (c.slots.length !== 0) fail("a public capsule has no slots");
  } else {
    if (!Array.isArray(p.recipients) || p.recipients.length === 0 || p.recipients.length > 255) fail("policy.recipients");
    if (!p.recipients.every((r) => str(r, 128))) fail("policy.recipients");
    if (c.slots.length !== p.recipients.length) fail("slots do not match recipients");
    if (p.kind === "threshold" && (!Number.isInteger(p.threshold) || p.threshold < 2 || p.threshold > p.recipients.length)) {
      fail("policy.threshold");
    }
  }
  const pl = c.payload;
  if (!obj0(pl) || pl.alg !== STREAM_ALG || !str(pl.nonce, 16) || !str(pl.sha256, 64)) fail("payload");
  if (!Number.isSafeInteger(pl.size) || pl.size < 0) fail("payload.size");
  if (pl.data !== undefined && typeof pl.data !== "string") fail("payload.data");
  if (!optStr(pl.uri)) fail("payload.uri");
  if (typeof c.id !== "string" || !/^[0-9a-f]{64}$/.test(c.id)) fail("id");
  if (c.author !== undefined && (!obj0(c.author) || !str(c.author.publicKey, 128) || !str(c.author.signature, 128))) fail("author");
}

export interface CapsuleStatus {
  id: string;
  title?: string;
  /** Round of the first lock (the only one for single-network capsules). */
  round: number;
  unlockTime: Date;
  unlocked: boolean;
  secondsRemaining: number;
  /** Who may open it. */
  policy: string;
  /** What has to happen in time for it to open. */
  timeLock: string;
  /** Networks of this capsule that this build does not know (their parameters come from the capsule itself). */
  unknownNetworks: string[];
  integrity: IntegrityReport;
}

export function capsuleStatus(c: Capsule, now = Date.now()): CapsuleStatus {
  const u = c.header.unlock;
  const t = unlockTimeOf(u);
  const p = c.header.policy;
  const policy =
    p.kind === "public"
      ? "public: anyone can open after unlock"
      : p.kind === "anyOf"
        ? `any of ${p.recipients.length} recipient(s)`
        : `${p.threshold} of ${p.recipients.length} recipients must cooperate`;
  const names = u.locks.map((l) => l.network.name).join(", ");
  const timeLock =
    u.locks.length === 1 ? `${names} round ${u.locks[0]!.round}` : `${u.threshold} of ${u.locks.length} networks (${names})`;
  const known = new Set(knownNetworks().map((n) => n.chainHash));
  return {
    id: c.id,
    title: c.header.meta.title,
    round: u.locks[0]!.round,
    unlockTime: new Date(t),
    unlocked: now >= t,
    secondsRemaining: Math.max(0, Math.ceil((t - now) / 1000)),
    policy,
    timeLock,
    unknownNetworks: u.locks.filter((l) => !known.has(l.network.chainHash)).map((l) => l.network.name),
    integrity: checkIntegrity(c),
  };
}

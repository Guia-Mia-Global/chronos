#!/usr/bin/env node
import { Command, Option } from "commander";
import { createReadStream, createWriteStream, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { once } from "node:events";
import { basename } from "node:path";
import {
  BeaconClient,
  ChronosError,
  PQ_PUBKEY_PREFIX,
  PUBKEY_PREFIX,
  QUICKNET,
  beaconToEvm,
  capsuleStatus,
  decodePublicKey,
  exportIdentity,
  extractShare,
  fingerprint,
  generateIdentity,
  identityFilePqKey,
  isEncryptedIdentity,
  knownNetworks,
  lockIdentity,
  openBid,
  openCapsule,
  openCapsuleStream,
  parseCapsule,
  parseDuration,
  parseNetwork,
  registerNetwork,
  roundForUnlock,
  roundTime,
  sealBid,
  sealCapsule,
  sealCapsuleStream,
  serializeCapsule,
  toHex,
  unlockIdentity,
  type BeaconNetwork,
  type Capsule,
  type Identity,
} from "@guiamia/chronos-core";

const VERSION = "0.1.0";

const readText = (p: string): string => readFileSync(p, "utf8");

function readInput(p: string): Uint8Array {
  if (p === "-") return new Uint8Array(readFileSync(0));
  return new Uint8Array(readFileSync(p));
}

const log = (...a: unknown[]) => console.error(...a); // human output → stderr, data → stdout

/** Reads a line from the terminal without echoing it. */
function promptHidden(question: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let value = "";
    const finish = (err?: Error) => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.off("data", onData);
      process.stderr.write("\n");
      if (err) reject(err);
      else resolve(value);
    };
    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") return finish();
        if (ch === "\u0003") return finish(new ChronosError("INVALID_ARGUMENT", "cancelled"));
        if (ch === "\u007f" || ch === "\b") value = value.slice(0, -1);
        else value += ch;
      }
    };
    stdin.on("data", onData);
  });
}

/**
 * Where a passphrase comes from, in order: --passphrase-file, CHRONOS_PASSPHRASE, an interactive prompt.
 * Returns undefined when none is available (non-interactive run without either).
 */
async function getPassphrase(question: string, confirm = false): Promise<string | undefined> {
  const file = program.opts<{ passphraseFile?: string }>().passphraseFile;
  if (file) return readText(file).replace(/\r?\n$/, "");
  if (process.env.CHRONOS_PASSPHRASE !== undefined) return process.env.CHRONOS_PASSPHRASE;
  if (!process.stdin.isTTY) return undefined;
  const first = await promptHidden(question);
  if (confirm && first && (await promptHidden("Repeat passphrase: ")) !== first) {
    throw new ChronosError("INVALID_ARGUMENT", "passphrases do not match");
  }
  return first;
}

async function loadIdentity(path: string): Promise<Identity> {
  let text: string;
  try {
    text = readText(path);
  } catch (e) {
    throw new ChronosError("INVALID_ARGUMENT", `cannot read identity "${path}": ${(e as Error).message}`);
  }
  if (!isEncryptedIdentity(text)) return unlockIdentity(text);
  const pass = await getPassphrase(`Passphrase for ${path}: `);
  if (!pass) {
    throw new ChronosError("WRONG_PASSPHRASE", `${path} is encrypted: set CHRONOS_PASSPHRASE or use --passphrase-file`);
  }
  return unlockIdentity(text, pass);
}

/** Accepts a recipient key ("chronospq1…"), an identity file (encrypted or not), or a text file containing a recipient key. */
function resolveRecipient(v: string): string {
  if (v.startsWith(PUBKEY_PREFIX) || v.startsWith(PQ_PUBKEY_PREFIX)) return (decodePublicKey(v), v);
  if (!existsSync(v)) throw new ChronosError("INVALID_ARGUMENT", `recipient "${v}" is neither a public key nor a file`);
  const text = readText(v).trim();
  if (text.startsWith("{")) return identityFilePqKey(text);
  return (decodePublicKey(text), text);
}

const collect = (v: string, prev: string[] = []): string[] => [...prev, v];

/** Reduces a file name that came from inside a capsule to a plain name in the current directory. */
function safeName(name?: string): string | undefined {
  if (typeof name !== "string") return undefined;
  const base = name.split(/[\\/]/).pop()!.replace(/[\u0000-\u001f<>:"|?*]/g, "_").trim();
  if (!base || base === "." || base === ".." || base === "-" || base.length > 255) return undefined;
  return base;
}

function fmtDuration(sec: number): string {
  if (sec <= 0) return "0s";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  return [d && `${d}d`, h && `${h}h`, m && `${m}m`, s && `${s}s`].filter(Boolean).join(" ");
}

function unlockMoment(o: { at?: string; in?: string }): number {
  const t = o.at ? Date.parse(o.at) : Date.now() + parseDuration(o.in!);
  if (Number.isNaN(t)) throw new ChronosError("INVALID_ARGUMENT", `invalid date "${o.at}" (use ISO 8601, e.g. 2027-01-01T00:00:00Z)`);
  return t;
}

/** Resolves the --at / --in / --round options into what `sealCapsule` expects. */
function unlockSpec(o: { at?: string; in?: string; round?: string }): { unlockAt?: number; round?: number } {
  const given = [o.at, o.in, o.round].filter((x) => x !== undefined).length;
  if (given !== 1) throw new ChronosError("INVALID_ARGUMENT", "use exactly one of --at, --in or --round");
  return o.round ? { round: Number(o.round) } : { unlockAt: unlockMoment(o) };
}

/** "quicknet", the name or chain hash of a registered network, or a path to a network.json. */
function resolveNet(v: string): BeaconNetwork {
  const known = knownNetworks().find((n) => n.name === v || n.chainHash === v);
  if (known) return known;
  if (existsSync(v)) return registerNetwork(parseNetwork(readText(v)));
  throw new ChronosError("INVALID_ARGUMENT", `unknown beacon network "${v}" (give a name, a chain hash or a network.json file)`);
}

const program = new Command()
  .name("chronos")
  .description("GMG Chronos: encrypt files that nobody, including you, can decrypt before a chosen time.")
  .version(VERSION)
  .option("--network <file>", "network.json of a beacon network to know about (repeatable)", collect)
  .option("--relay <url>", "beacon relay base URL for the primary network (repeatable)", collect)
  .option("--passphrase-file <file>", "read the identity passphrase from this file");

function loadNetworks(): BeaconNetwork[] {
  return (program.opts<{ network?: string[] }>().network ?? []).map(resolveNet);
}

/** A beacon client that knows quicknet plus every --network; `on` selects the primary network. */
function client(on?: string): BeaconClient {
  const extra = loadNetworks();
  const relays = program.opts<{ relay?: string[] }>().relay;
  const primary = on ? resolveNet(on) : QUICKNET;
  return new BeaconClient({ network: primary, networks: [...extra, ...knownNetworks()], ...(relays?.length ? { relays } : {}) });
}

async function writeIdentity(path: string, id: Identity, plain: boolean): Promise<boolean> {
  let pass: string | undefined;
  if (!plain) {
    pass = await getPassphrase("Passphrase to protect the identity (empty for none): ", true);
    if (pass === undefined) {
      throw new ChronosError(
        "INVALID_ARGUMENT",
        "no passphrase available: set CHRONOS_PASSPHRASE, use --passphrase-file, or pass --no-passphrase to store the key unencrypted",
      );
    }
  }
  const file = pass ? await lockIdentity(id, pass) : exportIdentity(id);
  writeFileSync(path, JSON.stringify(file, null, 2) + "\n", { mode: 0o600 });
  return !!pass;
}

program
  .command("keygen")
  .description("create a new identity (signing + recipient key), encrypted with a passphrase")
  .option("-o, --output <file>", "where to write the identity", "identity.key")
  .option("-l, --label <label>", "human label")
  .option("-f, --force", "overwrite an existing file")
  .option("--no-passphrase", "store the secret key unencrypted")
  .action(async (o: { output: string; label?: string; force?: boolean; passphrase: boolean }) => {
    if (existsSync(o.output) && !o.force) throw new ChronosError("INVALID_ARGUMENT", `${o.output} exists (use --force)`);
    const id = generateIdentity(o.label);
    const encrypted = await writeIdentity(o.output, id, !o.passphrase);
    log(`identity written to ${o.output}  (${encrypted ? "encrypted with your passphrase" : "NOT encrypted: keep this file secret"})`);
    log(`identity    ${id.publicKey}`);
    log(`fingerprint ${fingerprint(id.publicKey)}`);
    log("recipient key (share it so others can seal to you, post-quantum):");
    console.log(id.pqPublicKey);
  });

program
  .command("passwd")
  .description("set, change or remove the passphrase of an identity file")
  .argument("<identity>")
  .option("--remove", "store the secret key unencrypted")
  .action(async (p: string, o: { remove?: boolean }) => {
    const id = await loadIdentity(p);
    let pass: string | undefined;
    if (!o.remove) {
      const env = process.env.CHRONOS_NEW_PASSPHRASE;
      pass = env ?? (process.stdin.isTTY ? await promptHidden("New passphrase: ") : undefined);
      if (!pass) throw new ChronosError("INVALID_ARGUMENT", "no new passphrase: set CHRONOS_NEW_PASSPHRASE or use --remove");
      if (env === undefined && (await promptHidden("Repeat passphrase: ")) !== pass) {
        throw new ChronosError("INVALID_ARGUMENT", "passphrases do not match");
      }
    }
    const file = pass ? await lockIdentity(id, pass) : exportIdentity(id);
    writeFileSync(p, JSON.stringify(file, null, 2) + "\n", { mode: 0o600 });
    log(pass ? `${p} is now encrypted with the new passphrase` : `${p} is now unencrypted`);
  });

program
  .command("pubkey")
  .description("print the recipient key of an identity file, what others need to seal to it (no passphrase needed)")
  .argument("<identity>")
  .option("--short", "print the short key (chronos1…) that names the identity instead")
  .action((p: string, o: { short?: boolean }) => {
    const key = resolveRecipient(p);
    console.log(o.short ? decodePublicKey(key).id : key);
  });

program
  .command("seal")
  .description("encrypt a file so that it cannot be opened before a moment in time")
  .argument("<input>", "file to seal, or - for stdin")
  .option("--at <datetime>", "unlock at this ISO-8601 date-time")
  .option("--in <duration>", "unlock after a duration, e.g. 10m, 12h, 30d, 1y")
  .option("--round <n>", "unlock at an exact round (single network only)")
  .option("--lock <network>", "beacon network to lock to: quicknet, a name, or a network.json (repeatable; default quicknet)", collect)
  .option("--time-threshold <t>", "how many of the --lock networks must emit their round (default: a majority)")
  .option("-t, --to <recipient>", "recipient public key or identity/pubkey file (repeatable)", collect)
  .option("-m, --threshold <m>", "require m of the recipients to cooperate")
  .option("--title <title>", "public title")
  .option("--description <text>", "public description")
  .option("--tag <tag>", "public tag (repeatable)", collect)
  .option("-s, --sign <identity>", "sign the capsule as author")
  .addOption(new Option("--reveal <mode>", "on-chain reveal: digest of content or full content").choices(["digest", "full"]).default("digest"))
  .option("--detached", "write the ciphertext to <output>.bin instead of inline; streams, so the file can be of any size")
  .option("--uri <uri>", "where the detached ciphertext will be hosted")
  .option("-o, --output <file>", "output capsule (default <input>.chronos)")
  .action(async (input: string, o: Record<string, any>) => {
    loadNetworks();
    const networks = ((o.lock as string[] | undefined) ?? ["quicknet"]).map(resolveNet);
    const out = o.output ?? (input === "-" ? "capsule.chronos" : `${input}.chronos`);
    const common = {
      ...unlockSpec(o),
      networks,
      timeThreshold: o.timeThreshold ? Number(o.timeThreshold) : undefined,
      recipients: ((o.to as string[] | undefined) ?? []).map(resolveRecipient),
      threshold: o.threshold ? Number(o.threshold) : undefined,
      title: o.title as string | undefined,
      description: o.description as string | undefined,
      tags: o.tag as string[] | undefined,
      filename: input === "-" ? undefined : basename(input),
      author: o.sign ? await loadIdentity(o.sign) : undefined,
      uri: o.uri as string | undefined,
    };

    let capsule: Capsule;
    let size: number;
    if (o.detached && input !== "-") {
      if (o.reveal === "full") throw new ChronosError("INVALID_ARGUMENT", "--reveal full cannot be combined with --detached");
      const bin = createWriteStream(`${out}.bin`);
      try {
        const res = await sealCapsuleStream({
          ...common,
          source: () => createReadStream(input, { highWaterMark: 1 << 20 }),
          sink: async (chunk) => {
            if (!bin.write(chunk)) await once(bin, "drain");
          },
        });
        bin.end();
        await once(bin, "finish");
        capsule = res.capsule;
        size = res.contentSize;
      } catch (e) {
        bin.destroy();
        rmSync(`${out}.bin`, { force: true });
        throw e;
      }
    } else {
      const data = readInput(input);
      if (data.length > 64 * 1024 * 1024 && !o.detached) log("note: large input; --detached streams it instead of loading it in memory");
      const res = await sealCapsule({ ...common, data, reveal: o.reveal, detached: !!o.detached });
      if (o.detached) writeFileSync(`${out}.bin`, res.ciphertext);
      capsule = res.capsule;
      size = data.length;
    }
    writeFileSync(out, serializeCapsule(capsule) + "\n");
    const st = capsuleStatus(capsule);
    log(`sealed ${size} bytes → ${out}${o.detached ? ` (+ ${out}.bin)` : ""}`);
    log(`  id          ${capsule.id}`);
    log(`  unlocks     ${st.unlockTime.toISOString()}  (in ${fmtDuration(st.secondsRemaining)})`);
    log(`  time lock   ${st.timeLock}`);
    log(`  policy      ${st.policy}`);
    log(`  commitment  ${capsule.header.commitment.value}`);
    console.log(out);
  });

program
  .command("inspect")
  .description("show the public header of a capsule, its unlock status and integrity")
  .argument("<capsule>")
  .option("--json", "machine-readable output")
  .action((p: string, o: { json?: boolean }) => {
    loadNetworks();
    const c = parseCapsule(readText(p));
    const st = capsuleStatus(c);
    if (o.json) {
      console.log(JSON.stringify({ ...st, header: c.header, author: c.author?.publicKey }, null, 2));
      return;
    }
    const ok = (b: boolean | null) => (b === null ? "n/a" : b ? "ok" : "FAILED");
    console.log(`GMG Chronos capsule ${c.id}`);
    if (c.header.meta.title) console.log(`  title        ${c.header.meta.title}`);
    if (c.header.meta.description) console.log(`  description  ${c.header.meta.description}`);
    console.log(`  created      ${c.header.meta.createdAt}`);
    console.log(`  unlocks      ${st.unlockTime.toISOString()}`);
    console.log(`  status       ${st.unlocked ? "UNLOCKED" : `locked: ${fmtDuration(st.secondsRemaining)} remaining`}`);
    console.log(`  time lock    ${st.timeLock}`);
    for (const l of c.header.unlock.locks) console.log(`               - ${l.network.name} round ${l.round}  [${l.network.chainHash.slice(0, 16)}…]`);
    if (st.unknownNetworks.length) {
      console.log(`  WARNING      unknown network(s): ${st.unknownNetworks.join(", ")}. Their keys come from the capsule itself;`);
      console.log(`               whoever runs them can open it early. Load their network.json with --network if you trust them.`);
    }
    console.log(`  policy       ${st.policy}`);
    const p2 = c.header.policy;
    if (p2.kind !== "public") {
      for (const [i, r] of p2.recipients.entries()) {
        console.log(`               - ${r}  [${fingerprint(r)}]  ${c.slots[i] && "kem" in c.slots[i]! ? c.slots[i]!.kem : "?"}`);
      }
    }
    console.log(
      `  quantum      ${p2.kind === "public" ? "public capsule" : "recipient slots post-quantum (X25519 + ML-KEM-768)"}; time lock is not (BLS12-381)`,
    );
    console.log(`  commitment   ${c.header.commitment.value} (${c.header.commitment.mode})`);
    console.log(`  payload      ${c.payload.size} bytes${c.payload.data ? "" : ` detached${c.payload.uri ? ` @ ${c.payload.uri}` : ""}`}`);
    console.log(`  author       ${c.author ? `${c.author.publicKey} [${fingerprint(c.author.publicKey)}]` : "anonymous"}`);
    console.log(`  integrity    id:${ok(st.integrity.idValid)} payload:${ok(st.integrity.payloadValid)} signature:${ok(st.integrity.authorVerified)}`);
  });

program
  .command("open")
  .description("decrypt a capsule (only possible after its unlock time)")
  .argument("<capsule>")
  .option("-k, --key <identity>", "identity file (repeatable)", collect)
  .option("--share <share>", "share received from a co-recipient, or a file containing it (repeatable)", collect)
  .option("--ciphertext <file>", "detached ciphertext (default <capsule>.bin if present)")
  .option("-o, --output <file>", "output file (default: original filename, - for stdout)")
  .action(async (p: string, o: { key?: string[]; share?: string[]; ciphertext?: string; output?: string }) => {
    const c = parseCapsule(readText(p));
    const ctPath = o.ciphertext ?? (!c.payload.data && existsSync(`${p}.bin`) ? `${p}.bin` : undefined);
    const shares = (o.share ?? []).map((s) => (existsSync(s) ? readText(s).trim() : s));
    const identities: Identity[] = [];
    for (const k of o.key ?? []) identities.push(await loadIdentity(k));
    const common = { identities, shares, client: client() };
    const report = (salt: Uint8Array, revealData: Uint8Array, authorVerified: boolean) => {
      log(`  author signature: ${c.author ? (authorVerified ? "verified" : "INVALID") : "none"}`);
      log(`  reveal for on-chain registry: salt=0x${toHex(salt)} revealData=0x${toHex(revealData).slice(0, 80)}${revealData.length > 40 ? "…" : ""}`);
    };
    const target = (filename?: string) => {
      // the name stored in a capsule is chosen by whoever sealed it: it may name a file, never a place
      const out = o.output ?? safeName(filename) ?? `${c.id.slice(0, 12)}.out`;
      if (out !== "-" && existsSync(out)) throw new ChronosError("INVALID_ARGUMENT", `${out} exists; choose another --output`);
      return out;
    };

    if (ctPath && !c.payload.data) {
      // detached: stream, writing to a temporary file that only gets its final name once everything verified
      let out = "";
      let ws: ReturnType<typeof createWriteStream> | undefined;
      const part = () => `${out}.part`;
      try {
        const res = await openCapsuleStream(c, {
          ...common,
          ciphertext: createReadStream(ctPath, { highWaterMark: 1 << 20 }),
          onInfo: (info) => {
            out = target(info.filename);
            if (out !== "-") ws = createWriteStream(part());
          },
          sink: async (chunk) => {
            if (!ws) process.stdout.write(chunk);
            else if (!ws.write(chunk)) await once(ws, "drain");
          },
        });
        if (ws) {
          ws.end();
          await once(ws, "finish");
          renameSync(part(), out);
          log(`opened ${res.size} bytes → ${out}`);
        }
        report(res.salt, res.revealData, res.authorVerified);
      } catch (e) {
        if (ws) {
          ws.destroy();
          rmSync(part(), { force: true });
        }
        throw e;
      }
      return;
    }

    const res = await openCapsule(c, { ...common, ciphertext: ctPath ? new Uint8Array(readFileSync(ctPath)) : undefined });
    const out = target(res.filename);
    if (out === "-") process.stdout.write(res.data);
    else {
      writeFileSync(out, res.data);
      log(`opened ${res.data.length} bytes → ${out}`);
    }
    report(res.salt, res.revealData, res.authorVerified);
  });

program
  .command("share")
  .description("export your Shamir share of a threshold capsule to give to a co-recipient (keep it secret)")
  .argument("<capsule>")
  .requiredOption("-k, --key <identity>", "your identity file")
  .action(async (p: string, o: { key: string }) => {
    console.log(extractShare(parseCapsule(readText(p)), await loadIdentity(o.key)));
  });

program
  .command("networks")
  .description("list the beacon networks this command knows (quicknet plus every --network)")
  .action(() => {
    loadNetworks();
    console.log(JSON.stringify(knownNetworks(), null, 2));
  });

program
  .command("round")
  .description("convert between wall-clock time and beacon rounds")
  .option("--at <datetime>")
  .option("--in <duration>")
  .option("--round <n>")
  .option("--on <network>", "network (default quicknet)")
  .action((o: { at?: string; in?: string; round?: string; on?: string }) => {
    const c = client(o.on);
    const net = c.network;
    const r = o.round ? Number(o.round) : o.at || o.in ? roundForUnlock(unlockMoment(o), net) : c.currentRound();
    console.log(JSON.stringify({ network: net.name, round: r, time: new Date(roundTime(r, net)).toISOString() }, null, 2));
  });

program
  .command("beacon")
  .description("fetch and BLS-verify a beacon (latest by default)")
  .argument("[round]")
  .option("--on <network>", "network (default quicknet)")
  .option("--evm", "include EIP-2537 encodings for BeaconOracle.submitBeacon")
  .action(async (r: string | undefined, o: { evm?: boolean; on?: string }) => {
    const c = client(o.on);
    const b = r ? await c.get(Number(r)) : await c.latest();
    const evm = o.evm ? beaconToEvm(b) : undefined;
    console.log(
      JSON.stringify({ ...b, verified: true, ...(evm && { evm: { ...evm, round: evm.round.toString() } }) }, null, 2),
    );
  });

const bid = program.command("bid").description("sealed bids for ChronosSealedBidAuction");
bid
  .command("seal")
  .requiredOption("--bidder <address>")
  .requiredOption("--amount <wei>")
  .requiredOption("--round <endRound>")
  .option("--on <network>", "network of the auction oracle (default quicknet)")
  .action((o: { bidder: string; amount: string; round: string; on?: string }) => {
    const b = sealBid(o.bidder, BigInt(o.amount), Number(o.round), client(o.on).network);
    console.log(JSON.stringify({ ...b, amount: b.amount.toString() }, null, 2));
    log("keep `amount` and `salt`: if nobody reveals your bid inside the reveal window, its deposit is forfeited");
  });
bid
  .command("open")
  .argument("<ciphertextHex>")
  .action(async (ct: string) => {
    const b = await openBid(ct, client());
    console.log(JSON.stringify({ ...b, amount: b.amount.toString() }, null, 2));
  });

program.parseAsync().catch((e: unknown) => {
  if (e instanceof ChronosError) {
    const extra = e.code === "LOCKED" && e.details?.unlockTime ? ` (opens at ${String(e.details.unlockTime)})` : "";
    log(`chronos: [${e.code}] ${e.message}${extra}`);
    if (Array.isArray(e.details?.errors)) for (const line of e.details.errors as string[]) log(`  - ${line}`);
    process.exit(e.code === "LOCKED" ? 3 : 1);
  }
  log(`chronos: ${(e as Error).message ?? String(e)}`);
  process.exit(1);
});

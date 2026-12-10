#!/usr/bin/env node
/**
 * chronos-beacon: create and run your own beacon network (a time authority for GMG Chronos).
 *
 *   chronos-beacon ceremony new    agree on members, threshold and clock        → ceremony.json
 *   chronos-beacon ceremony deal   each member contributes their part            → deal-<i>.json
 *   chronos-beacon ceremony finish each member derives their key share           → node-<i>.json + network.json
 *   chronos-beacon serve           run a member node
 *
 * Identity passphrases come from CHRONOS_PASSPHRASE. The node share is encrypted
 * with CHRONOS_NODE_PASSPHRASE when it is set.
 */
import { Command } from "commander";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { ChronosError, decodePublicKey, isChronosError, parseDuration, randomBytes, toHex, unlockIdentity, type Identity } from "@guiamia/chronos-core";
import { ceremonyHash, createDeal, finishCeremony, validateCeremony, type Ceremony, type Deal, type Member } from "./dkg.js";
import { createNodeFile, networkOf, openNodeFile } from "./files.js";
import { BeaconNode } from "./node.js";

const log = (...a: unknown[]) => console.error(...a);
const readJson = <T>(p: string): T => JSON.parse(readFileSync(p, "utf8")) as T;
const collect = (v: string, prev: string[] = []): string[] => [...prev, v];

function writeNew(path: string, value: unknown, force?: boolean, mode?: number): void {
  if (existsSync(path) && !force) throw new ChronosError("INVALID_ARGUMENT", `${path} exists (use --force)`);
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n", mode ? { mode } : undefined);
}

const identity = (path: string): Promise<Identity> => unlockIdentity(readFileSync(path, "utf8"), process.env.CHRONOS_PASSPHRASE);

const program = new Command().name("chronos-beacon").description("Run your own threshold beacon network for GMG Chronos");
const ceremony = program.command("ceremony").description("distributed key generation: no member, and no dealer, ever knows the group key");

ceremony
  .command("new")
  .description("write the ceremony file every member must agree on")
  .requiredOption("--name <name>", "name of the network")
  .requiredOption("-m, --member <pubkey[@url]>", "member Chronos public key, optionally with the URL of their node (repeatable, in order)", collect)
  .requiredOption("-t, --threshold <t>", "members needed to produce a beacon")
  .option("--period <seconds>", "seconds between rounds", "3")
  .option("--genesis <when>", "time of round 1: ISO date-time, or a delay such as 1h", "10m")
  .option("-o, --output <file>", "ceremony file", "ceremony.json")
  .option("-f, --force", "overwrite")
  .action((o: { name: string; member: string[]; threshold: string; period: string; genesis: string; output: string; force?: boolean }) => {
    const members: Member[] = o.member.map((m, i) => {
      const at = m.indexOf("@");
      const key = at < 0 ? m : m.slice(0, at);
      // members are named by short key; a recipient key would add nothing here, since the BLS group key
      // the ceremony produces is not post-quantum either
      return { index: i + 1, identity: decodePublicKey(key).id, ...(at < 0 ? {} : { url: m.slice(at + 1) }) };
    });
    const iso = Date.parse(o.genesis);
    const genesisMs = Number.isNaN(iso) ? Date.now() + parseDuration(o.genesis) : iso;
    const c: Ceremony = {
      type: "chronos-dkg-ceremony",
      name: o.name,
      period: Number(o.period),
      genesisTime: Math.ceil(genesisMs / 1000),
      threshold: Number(o.threshold),
      members,
      nonce: toHex(randomBytes(16)),
    };
    validateCeremony(c);
    writeNew(o.output, c, o.force);
    log(`ceremony ${ceremonyHash(c).slice(0, 16)}…: ${c.threshold} of ${members.length}, round 1 at ${new Date(c.genesisTime * 1000).toISOString()}`);
    log("send this file to every member; each one runs `chronos-beacon ceremony deal`");
    console.log(o.output);
  });

ceremony
  .command("deal")
  .description("contribute your part of the key (publish the result to all members)")
  .requiredOption("-c, --ceremony <file>")
  .requiredOption("-i, --identity <file>", "your Chronos identity")
  .option("-o, --output <file>")
  .option("-f, --force", "overwrite")
  .action(async (o: { ceremony: string; identity: string; output?: string; force?: boolean }) => {
    const c = readJson<Ceremony>(o.ceremony);
    const deal = createDeal(c, await identity(o.identity));
    const out = o.output ?? `deal-${deal.dealer}.json`;
    writeNew(out, deal, o.force);
    log(`deal of member ${deal.dealer} written; it holds no secret anyone but its recipients can read`);
    console.log(out);
  });

ceremony
  .command("finish")
  .description("combine every member deal into your key share and the public network file")
  .requiredOption("-c, --ceremony <file>")
  .requiredOption("-i, --identity <file>", "your Chronos identity")
  .requiredOption("-d, --deal <file>", "a deal file (repeatable; one per member, yours included)", collect)
  .option("-o, --output <file>", "your node file (secret)")
  .option("--network-out <file>", "public network description", "network.json")
  .option("-f, --force", "overwrite")
  .action(async (o: { ceremony: string; identity: string; deal: string[]; output?: string; networkOut: string; force?: boolean }) => {
    const c = readJson<Ceremony>(o.ceremony);
    const { share, keys, fingerprint } = finishCeremony(c, await identity(o.identity), o.deal.map((d) => readJson<Deal>(d)));
    const pass = process.env.CHRONOS_NODE_PASSPHRASE;
    const out = o.output ?? `node-${share.index}.json`;
    writeNew(out, await createNodeFile(c, keys, share, pass), o.force, 0o600);
    const network = networkOf(c, keys);
    writeNew(o.networkOut, network, true);
    log(`member ${share.index}: key share written to ${out} (${pass ? "encrypted" : "NOT encrypted: set CHRONOS_NODE_PASSPHRASE to protect it"})`);
    log(`network id         ${network.chainHash}`);
    log(`group fingerprint  ${fingerprint}`);
    log("compare the GROUP FINGERPRINT with every other member, over a channel you trust, before using the network.");
    log("If it differs for anyone, a dealer cheated or files were mixed up: discard everything and run the ceremony again.");
    console.log(fingerprint);
  });

program
  .command("serve")
  .description("run a member node")
  .requiredOption("-n, --node <file>", "node file from `ceremony finish`")
  .option("-p, --port <port>", "port to listen on", "8080")
  .option("--host <host>", "address to bind")
  .action(async (o: { node: string; port: string; host?: string }) => {
    const cfg = await openNodeFile(readFileSync(o.node, "utf8"), process.env.CHRONOS_NODE_PASSPHRASE);
    const node = new BeaconNode({ ...cfg, log: (m) => log(`[beacon] ${m}`) });
    await node.listen(Number(o.port), o.host);
    const i = node.info();
    log(`[beacon] ${i.name} (${i.chainHash.slice(0, 16)}…) member ${i.member} of ${i.members}, threshold ${i.threshold}, port ${o.port}`);
    const round = node.currentRound();
    log(`[beacon] ${round === 0 ? "waiting for genesis" : `current round ${round}`}; peers: ${cfg.peers.map((p) => p.url).join(", ") || "none"}`);
    log(`[beacon] group fingerprint ${i.fingerprint}`);
    const { mismatched, unreachable } = await node.checkPeers();
    for (const line of unreachable) log(`[beacon] could not check ${line}`);
    if (mismatched.length) {
      for (const line of mismatched) log(`[beacon] FINGERPRINT MISMATCH: ${line}`);
      log("[beacon] this committee does not hold consistent shares. Stopping: do not use this network.");
      process.exit(2);
    }
  });

program.parseAsync().catch((e: unknown) => {
  log(`chronos-beacon: ${isChronosError(e) ? `[${e.code}] ` : ""}${(e as Error).message ?? String(e)}`);
  process.exit(1);
});

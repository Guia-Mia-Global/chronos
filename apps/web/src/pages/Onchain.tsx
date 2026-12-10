import { useState } from "react";
import { isAddress, isHex, type Address, type Hex } from "viem";
import { fromUtf8, hex0x, openCapsule, parseCapsule, serializeCapsule, unlockTimeOf, type Capsule } from "@guiamia/chronos-core";
import { Select } from "../components/Select";
import { VaultUnlock } from "../components/VaultUnlock";
import { Badge, Dropzone, KV, Label, Notice, PageHeader, useNow } from "../components/ui";
import { REGISTRY_ABI, ZERO_ADDRESS, configuredRegistry, connectWallet, injectedProvider } from "../lib/chain";
import { downloadBytes, readFileBytes, slugify } from "../lib/files";
import { explainError, formatDate, groupDigits } from "../lib/format";
import { useIdentities } from "../lib/identities";
import { registryRound } from "../lib/networks";

type Wallet = Awaited<ReturnType<typeof connectWallet>>;

export function OnchainPage({ initial }: { initial: Capsule | null }) {
  const { identities, locked } = useIdentities();
  const now = useNow(1000);
  const [capsule, setCapsule] = useState<Capsule | null>(initial);
  const [registry, setRegistry] = useState<string>(configuredRegistry() ?? "");
  const [uri, setUri] = useState("");
  const [hook, setHook] = useState("");
  const [oracleNetwork, setOracleNetwork] = useState("");
  const [wallet, setWallet] = useState<Wallet | null>(null);
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState<"connect" | "seal" | "reveal" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [log, setLog] = useState<{ label: string; hash: Hex }[]>([]);

  // A registry follows one oracle, and an oracle one beacon network: see `registryRound`.
  const locks = capsule?.header.unlock.locks ?? [];
  const lock = locks.find((l) => l.network.chainHash === oracleNetwork) ?? locks[0];
  const unlockTime = capsule ? unlockTimeOf(capsule.header.unlock) : 0;
  const anchorRound = capsule && lock ? registryRound(capsule.header.unlock, lock.network) : 0;
  const unlocked = capsule ? now >= unlockTime : false;
  // Revealing means opening the capsule here, which needs the user's keys unless it is public.
  const needsVault = locked && !!capsule && capsule.header.policy.kind !== "public";
  const registryOk = isAddress(registry);
  const hookOk = hook === "" || isAddress(hook);

  async function run<T>(kind: NonNullable<typeof busy>, fn: () => Promise<T>) {
    setBusy(kind);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      const m = e as { shortMessage?: string };
      setError(m.shortMessage ?? explainError(e));
    } finally {
      setBusy(null);
    }
  }

  const connect = () => run("connect", async () => setWallet(await connectWallet()));

  const anchor = () =>
    run("seal", async () => {
      if (!capsule || !wallet) return;
      const args = [
        `0x${capsule.id}` as Hex,
        BigInt(anchorRound),
        capsule.header.commitment.value as Hex,
        uri,
        (hook || ZERO_ADDRESS) as Address,
        "0x" as Hex,
      ] as const;
      const sim = await wallet.publicClient.simulateContract({
        address: registry as Address,
        abi: REGISTRY_ABI,
        functionName: "seal",
        args,
        account: wallet.account,
      });
      const hash = await wallet.wallet.writeContract({ ...sim.request, chain: null });
      setLog((l) => [{ label: "Anchor", hash }, ...l]);
      await wallet.publicClient.waitForTransactionReceipt({ hash });
      const capsuleKey = sim.result as Hex;
      setKey(capsuleKey);
      const updated: Capsule = {
        ...capsule,
        anchors: [...(capsule.anchors ?? []), { chainId: wallet.chainId, registry, capsuleKey, txHash: hash }],
      };
      setCapsule(updated);
    });

  const reveal = () =>
    run("reveal", async () => {
      if (!capsule || !wallet) return;
      const opened = await openCapsule(capsule, { identities });
      const hash = await wallet.wallet.writeContract({
        address: registry as Address,
        abi: REGISTRY_ABI,
        functionName: "reveal",
        args: [key as Hex, hex0x(opened.salt), hex0x(opened.revealData)],
        account: wallet.account,
        chain: null,
      });
      setLog((l) => [{ label: "Reveal", hash }, ...l]);
      await wallet.publicClient.waitForTransactionReceipt({ hash });
    });

  return (
    <div>
      <PageHeader
        title="On-chain anchoring"
        lede="Register the commitment of a capsule in ChronosRegistry. The registration proves the content already existed at that block. Once the round arrives, anyone can reveal it and the contract runs its hook."
      />

      {!injectedProvider() && (
        <div className="mb-6">
          <Notice>No wallet detected in this browser. You can prepare the data, but sending transactions needs MetaMask or another injected wallet.</Notice>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
        <section className="panel rise rise-1 space-y-6 p-6 md:p-8">
          {!capsule ? (
            <Dropzone
              accept=".chronos,application/json"
              onFile={async (f) => {
                try {
                  setCapsule(parseCapsule(fromUtf8(await readFileBytes(f))));
                } catch (e) {
                  setError(explainError(e));
                }
              }}
            >
              <div className="font-display text-2xl text-fg-muted">Drop a .chronos file or click to choose one</div>
            </Dropzone>
          ) : (
            <>
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="font-display text-2xl text-fg">{capsule.header.meta.title ?? "Untitled"}</div>
                </div>
                <button className="btn !px-3 !py-1.5" onClick={() => (setCapsule(null), setKey(""), setOracleNetwork(""))}>
                  Change
                </button>
              </div>
              <dl>
                <KV k="clientId">0x{capsule.id}</KV>
                <KV k="Round">
                  {lock?.network.name} · {groupDigits(anchorRound)}
                </KV>
                {locks.length > 1 && lock && (
                  <KV k="Oracle network" mono={false}>
                    <Select
                      aria-label="Network of the registry oracle"
                      value={lock.network.chainHash}
                      onChange={setOracleNetwork}
                      options={locks.map((l) => ({ value: l.network.chainHash, label: l.network.name }))}
                    />
                    <p className="mt-2 text-xs leading-relaxed text-fg-faint">
                      This capsule depends on {capsule.header.unlock.threshold} of {locks.length} networks, but each registry follows the oracle of
                      one. Choose that oracle's network: its first round at or after the unlock time is registered.
                    </p>
                  </KV>
                )}
                <KV k="Unlocks" mono={false}>
                  {formatDate(unlockTime)}
                </KV>
                <KV k="Commitment">{capsule.header.commitment.value}</KV>
                <KV k="Mode" mono={false}>
                  {capsule.header.commitment.mode === "digest" ? "sha256 digest (the content stays off-chain)" : "Full content"}
                </KV>
              </dl>
            </>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <Label hint={registry && !registryOk ? <span className="text-danger">invalid address</span> : undefined}>
                ChronosRegistry
              </Label>
              <input className="field font-mono text-xs" placeholder="0x…" value={registry} onChange={(e) => setRegistry(e.target.value.trim())} />
            </div>
            <div>
              <Label hint="optional">File URI</Label>
              <input className="field text-xs" placeholder="ipfs://…" value={uri} onChange={(e) => setUri(e.target.value)} />
            </div>
            <div>
              <Label hint={hookOk ? "optional" : <span className="text-danger">invalid</span>}>Hook (contract)</Label>
              <input className="field font-mono text-xs" placeholder="0x…" value={hook} onChange={(e) => setHook(e.target.value.trim())} />
            </div>
          </div>
        </section>

        <aside className="rise rise-2 space-y-6">
          <div className="panel p-6 md:p-8">
            <Label>Wallet</Label>
            {wallet ? (
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="ok">connected</Badge>
                <span className="font-mono text-xs text-fg-muted">
                  {wallet.account.slice(0, 8)}…{wallet.account.slice(-6)} · chain {wallet.chainId}
                </span>
              </div>
            ) : (
              <button className="btn w-full" disabled={!injectedProvider() || busy !== null} onClick={connect}>
                {busy === "connect" ? "Connecting…" : "Connect wallet"}
              </button>
            )}

            <button
              className="btn btn-primary mt-6 w-full"
              disabled={!wallet || !capsule || !registryOk || !hookOk || busy !== null}
              onClick={anchor}
            >
              {busy === "seal" ? "Anchoring…" : "1 · Anchor commitment"}
            </button>

            <div className="mt-6">
              <Label>Registry key</Label>
              <input
                className="field font-mono text-xs"
                placeholder="0x… (filled in when anchoring)"
                value={key}
                onChange={(e) => setKey(e.target.value.trim())}
              />
            </div>
            {needsVault && (
              <div className="mt-4">
                <VaultUnlock>Unlock them to open this capsule and reveal its content.</VaultUnlock>
              </div>
            )}
            <button
              className="btn mt-4 w-full"
              disabled={!wallet || !capsule || !registryOk || !unlocked || needsVault || !(isHex(key) && key.length === 66) || busy !== null}
              onClick={reveal}
            >
              {busy === "reveal" ? "Revealing…" : unlocked ? "2 · Open and reveal on-chain" : "2 · Reveal (still sealed)"}
            </button>

            {capsule?.anchors?.length ? (
              <button
                className="btn mt-4 w-full"
                onClick={() =>
                  downloadBytes(serializeCapsule(capsule), `${slugify(capsule.header.meta.title ?? "capsule")}-${capsule.id.slice(0, 8)}.chronos`, "application/json")
                }
              >
                Download capsule with anchor
              </button>
            ) : null}

            {error && (
              <div className="mt-4">
                <Notice tone="bad">{error}</Notice>
              </div>
            )}
          </div>

          {log.length > 0 && (
            <div className="panel p-6">
              <Label>Transactions</Label>
              <ul className="space-y-2">
                {log.map((t) => (
                  <li key={t.hash} className="flex justify-between gap-3 font-mono text-[0.7rem]">
                    <span className="text-brand">{t.label}</span>
                    <span className="mono-break text-fg-muted">{t.hash}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

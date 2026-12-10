import { useEffect, useMemo, useRef, useState } from "react";
import {
  capsuleStatus,
  extractShare,
  fingerprint,
  fromUtf8,
  isChronosError,
  knownNetworks,
  openCapsule,
  parseCapsule,
  roundTime,
  type Capsule,
  type OpenResult,
  type UnlockLock,
} from "@guiamia/chronos-core";
import { Countdown } from "../components/Dial";
import { VaultUnlock } from "../components/VaultUnlock";
import { Badge, CopyButton, Dropzone, KV, Label, Notice, PageHeader, useNow } from "../components/ui";
import { downloadBytes, previewKind, readFileBytes } from "../lib/files";
import { explainError, formatBytes, formatDate, groupDigits, shortHex } from "../lib/format";
import { useIdentities } from "../lib/identities";
import { parseNetworks, rememberNetwork, useAddedNetworks } from "../lib/networks";

export function OpenPage({ initial }: { initial: Capsule | null }) {
  const { identities, locked } = useIdentities();
  const addedNetworks = useAddedNetworks();
  const now = useNow(1000);
  const [capsule, setCapsule] = useState<Capsule | null>(initial);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [ciphertext, setCiphertext] = useState<Uint8Array | null>(null);
  const [sharesText, setSharesText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [opened, setOpened] = useState<OpenResult | null>(null);
  const [shareOut, setShareOut] = useState<string | null>(null);

  // `addedNetworks` is a dependency because loading a network.json changes which networks are known.
  const status = useMemo(() => (capsule ? capsuleStatus(capsule, now) : null), [capsule, now, addedNetworks]);
  const locks = capsule?.header.unlock.locks ?? [];
  // The locks behind `status.unknownNetworks`, matched by chainHash because a network name is free text.
  const unknownLocks = useMemo(() => {
    const known = new Set(knownNetworks().map((n) => n.chainHash));
    return (capsule?.header.unlock.locks ?? []).filter((l) => !known.has(l.network.chainHash));
  }, [capsule, addedNetworks]);
  const policy = capsule?.header.policy;
  const myRecipientIds = useMemo(
    () => (policy && policy.kind !== "public" ? identities.filter((i) => policy.recipients.includes(i.publicKey)) : []),
    [policy, identities],
  );
  const detached = capsule && !capsule.payload.data;
  // An "any of" capsule only opens with a key of the user; a threshold one may also open with shares received from others.
  const needsVault = locked && policy?.kind === "anyOf";

  async function loadFile(f: File) {
    setLoadError(null);
    setOpened(null);
    setError(null);
    setShareOut(null);
    setCiphertext(null);
    try {
      setCapsule(parseCapsule(fromUtf8(await readFileBytes(f))));
    } catch (e) {
      setCapsule(null);
      setLoadError(explainError(e));
    }
  }

  async function doOpen() {
    if (!capsule) return;
    setBusy(true);
    setError(null);
    try {
      const shares = sharesText
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      setOpened(await openCapsule(capsule, { identities, shares, ciphertext: ciphertext ?? undefined }));
    } catch (e) {
      if (isChronosError(e, "NETWORK") && status?.unknownNetworks.length) {
        setError(`Could not get the required beacons. The network.json is missing for: ${status.unknownNetworks.join(", ")}.`);
      } else if (locked && (isChronosError(e, "NOT_RECIPIENT") || isChronosError(e, "THRESHOLD_NOT_MET"))) {
        setError(`${explainError(e)} Your identities are locked: unlock them if you are a recipient.`);
      } else setError(explainError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader title="Open a capsule" />

      {!capsule ? (
        <div className="rise rise-1">
          <Dropzone onFile={loadFile} accept=".chronos,application/json">
            <div className="font-display text-3xl text-fg-muted">Drop a .chronos file or click to choose one</div>
          </Dropzone>
          {loadError && (
            <div className="mt-4">
              <Notice tone="bad">{loadError}</Notice>
            </div>
          )}
        </div>
      ) : (
        status && (
          <div className="grid gap-6 lg:grid-cols-[1.2fr_1fr]">
            <section className="panel rise rise-1 p-6 md:p-8">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <h2 className="font-display text-3xl text-fg">{status.title ?? <em className="text-fg-muted">Untitled</em>}</h2>
                  {capsule.header.meta.description && <p className="mt-2 text-sm text-fg-muted">{capsule.header.meta.description}</p>}
                </div>
                <button className="btn !px-3 !py-1.5" onClick={() => (setCapsule(null), setOpened(null), setError(null))}>
                  Another capsule
                </button>
              </div>

              <div className="my-8 border-y border-line/60 py-8">
                {status.unlocked ? (
                  <div>
                    <div className="font-display text-4xl text-ok">Ready to open</div>
                    <div className="mt-2 text-sm text-fg-muted">Since {formatDate(status.unlockTime)}</div>
                  </div>
                ) : (
                  <div>
                    <div className="eyebrow mb-4">Opens in</div>
                    <Countdown seconds={status.secondsRemaining} />
                    <div className="mt-4 text-sm text-fg-muted">{formatDate(status.unlockTime)}</div>
                  </div>
                )}
              </div>

              <div className="mb-5 flex flex-wrap gap-2">
                <Badge tone={status.integrity.idValid ? "ok" : "bad"}>{status.integrity.idValid ? "id intact" : "id altered"}</Badge>
                <Badge tone={status.integrity.payloadValid === null ? "warn" : status.integrity.payloadValid ? "ok" : "bad"}>
                  {status.integrity.payloadValid === null ? "detached payload" : status.integrity.payloadValid ? "payload intact" : "payload altered"}
                </Badge>
                <Badge tone={status.integrity.authorVerified === null ? "neutral" : status.integrity.authorVerified ? "ok" : "bad"}>
                  {status.integrity.authorVerified === null ? "no author signature" : status.integrity.authorVerified ? "author verified" : "invalid signature"}
                </Badge>
              </div>

              {status.unknownNetworks.length > 0 && <UnknownNetworks locks={unknownLocks} />}

              <dl>
                <KV k="ID">{status.id}</KV>
                <KV k="Time lock">
                  {status.timeLock}
                  {locks.length > 1 && (
                    <ul className="mt-2 space-y-1 text-[0.72rem] text-fg-muted">
                      {locks.map((l) => (
                        <li key={l.network.chainHash}>
                          {l.network.name} · round {groupDigits(l.round)} · {formatDate(roundTime(l.round, l.network))}
                          {unknownLocks.includes(l) && <span className="text-warn"> · unknown</span>}
                        </li>
                      ))}
                    </ul>
                  )}
                </KV>
                <KV k="Policy" mono={false}>
                  {status.policy}
                </KV>
                <KV k="Quantum" mono={false}>
                  {policy?.kind === "public"
                    ? "Public capsule. The time lock (BLS12-381) is not post-quantum."
                    : "Post-quantum recipient slots (X25519 + ML-KEM-768). The time lock (BLS12-381) is not post-quantum."}
                </KV>
                {capsule.author && <KV k="Author">{fingerprint(capsule.author.publicKey)}</KV>}
                <KV k="Commitment">{capsule.header.commitment.value}</KV>
                <KV k="Size" mono={false}>
                  {formatBytes(capsule.payload.size)}
                  {capsule.payload.uri && <span className="text-fg-faint"> · {capsule.payload.uri}</span>}
                </KV>
                <KV k="Created" mono={false}>
                  {formatDate(capsule.header.meta.createdAt)}
                </KV>
              </dl>
            </section>

            <aside className="rise rise-2 space-y-6">
              <div className="panel p-6 md:p-8">
                <Label>Permission keys</Label>
                {policy?.kind === "public" ? (
                  <p className="text-sm text-fg-muted">Public capsule: it only needs the round to arrive.</p>
                ) : (
                  <>
                    {locked ? (
                      <VaultUnlock>Unlock them to check whether you are a recipient of this capsule.</VaultUnlock>
                    ) : (
                      <p className="text-sm text-fg-muted">
                        {myRecipientIds.length > 0
                          ? `You have ${myRecipientIds.length} recipient identit${myRecipientIds.length === 1 ? "y" : "ies"} in this browser.`
                          : "None of your local identities is a recipient."}
                      </p>
                    )}
                    <ul className="mt-3 space-y-1.5">
                      {policy?.recipients.map((r) => {
                        const mine = identities.find((i) => i.publicKey === r);
                        return (
                          <li key={r} className="flex items-center justify-between gap-3 font-mono text-[0.72rem]">
                            <span className={mine ? "text-brand-strong" : "text-fg-faint"}>{fingerprint(r)}</span>
                            {mine && <span className="eyebrow !text-brand">{mine.label || "you"}</span>}
                          </li>
                        );
                      })}
                    </ul>
                  </>
                )}

                {policy?.kind === "threshold" && (
                  <div className="mt-6 space-y-3">
                    <Label hint={`threshold ${policy.threshold} of ${policy.recipients.length}`}>Shares received</Label>
                    <textarea
                      className="field min-h-20 font-mono text-[0.7rem]"
                      placeholder="chronosshare1.… (one per line)"
                      value={sharesText}
                      onChange={(e) => setSharesText(e.target.value)}
                    />
                    {myRecipientIds.map((id) => (
                      <button
                        key={id.publicKey}
                        className="btn w-full"
                        onClick={() => {
                          try {
                            setShareOut(extractShare(capsule, id));
                          } catch (e) {
                            setError(explainError(e));
                          }
                        }}
                      >
                        Export my share ({id.label || fingerprint(id.publicKey).slice(0, 9)})
                      </button>
                    ))}
                    {shareOut && (
                      <div className="space-y-2">
                        <Notice>
                          This share is sensitive: give it only to another recipient, over a private channel. On its own it opens nothing before
                          the date.
                        </Notice>
                        <div className="mono-break rounded-xl border border-line bg-surface p-3 text-[0.66rem] text-fg-muted">{shareOut}</div>
                        <CopyButton text={shareOut} label="Copy share" />
                      </div>
                    )}
                  </div>
                )}

                {detached && (
                  <div className="mt-6">
                    <Label>Detached encrypted payload</Label>
                    <Dropzone onFile={async (f) => setCiphertext(await readFileBytes(f))}>
                      <div className="text-sm text-fg-muted">
                        {ciphertext ? `${formatBytes(ciphertext.length)} loaded` : "This capsule keeps its content separately. Drop the encrypted file."}
                      </div>
                    </Dropzone>
                  </div>
                )}

                <button className="btn btn-primary mt-7 w-full" disabled={busy || !status.unlocked || needsVault} onClick={doOpen}>
                  {busy ? "Fetching beacons…" : !status.unlocked ? "Sealed" : needsVault ? "Unlock your identities" : "Open capsule"}
                </button>
                {error && (
                  <div className="mt-4">
                    <Notice tone="bad">{error}</Notice>
                  </div>
                )}
              </div>

              {opened && <Opened result={opened} />}
            </aside>
          </div>
        )
      )}
    </div>
  );
}

function Opened({ result }: { result: OpenResult }) {
  const kind = previewKind(result.mime, result.data);
  const [url, setUrl] = useState<string | null>(null);
  useEffect(() => {
    if (kind !== "image") return;
    const u = URL.createObjectURL(new Blob([new Uint8Array(result.data)], { type: result.mime }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [kind, result]);

  return (
    <div className="panel rise border-ok/40 p-6 md:p-8">
      <div className="flex items-center justify-between gap-3">
        <div className="font-display text-2xl text-ok">Content revealed</div>
        <Badge tone="ok">commitment verified</Badge>
      </div>
      <div className="mt-5">
        {kind === "text" && (
          <pre className="max-h-96 overflow-auto rounded-xl border border-line bg-surface p-4 font-sans text-[0.95rem] leading-relaxed whitespace-pre-wrap text-fg">
            {fromUtf8(result.data)}
          </pre>
        )}
        {kind === "image" && url && <img src={url} alt={result.filename ?? "content"} className="max-h-96 rounded-xl border border-line" />}
        {kind === "binary" && <p className="text-sm text-fg-muted">Binary content ({formatBytes(result.data.length)}).</p>}
      </div>
      <div className="mt-5 flex flex-wrap gap-2">
        <button
          className="btn btn-primary"
          onClick={() => downloadBytes(result.data, result.filename ?? "capsule.txt", result.mime ?? "application/octet-stream")}
        >
          Download {result.filename ?? "content"}
        </button>
      </div>
      {result.authorVerified && <p className="mt-3 text-xs text-ok">Signed by its author and unaltered.</p>}
    </div>
  );
}

/**
 * Shown when a capsule is locked to networks this app does not know. Their parameters come from the capsule
 * itself and carry no relays, so the user has to supply the network description to fetch their beacons.
 */
function UnknownNetworks({ locks }: { locks: UnlockLock[] }) {
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async (files: File[]) => {
    setError(null);
    try {
      const wanted = new Set(locks.map((l) => l.network.chainHash));
      const nets = (await Promise.all(files.map(async (f) => parseNetworks(fromUtf8(await readFileBytes(f)))))).flat();
      const matching = nets.filter((n) => wanted.has(n.chainHash));
      if (matching.length === 0) throw new Error("That network.json does not describe any of the unknown networks of this capsule.");
      matching.forEach(rememberNetwork);
    } catch (e) {
      setError(explainError(e));
    }
  };

  return (
    <div className="mb-5">
      <Notice tone="warn">
        <b>
          {locks.length === 1 ? "Unknown beacon network: " : "Unknown beacon networks: "}
          {locks.map((l) => `${l.network.name} (${shortHex(l.network.chainHash, 6)})`).join(", ")}.
        </b>{" "}
        This app does not know {locks.length === 1 ? "it" : "them"}: the parameters (public key, period and genesis) come from the capsule itself.
        The unlock date depends on whoever runs {locks.length === 1 ? "that network" : "those networks"}, so check that you trust them. Fetching
        the beacon needs the <code className="font-mono">network.json</code>, which lists the relays.
        <div className="mt-3">
          <button type="button" className="btn !px-3 !py-1.5" onClick={() => input.current?.click()}>
            Load network.json…
          </button>
          <input
            ref={input}
            type="file"
            accept=".json,application/json"
            multiple
            className="hidden"
            onChange={(e) => {
              const files = [...(e.target.files ?? [])];
              e.target.value = "";
              if (files.length) void load(files);
            }}
          />
        </div>
        {error && <p className="mt-2 text-danger">{error}</p>}
      </Notice>
    </div>
  );
}

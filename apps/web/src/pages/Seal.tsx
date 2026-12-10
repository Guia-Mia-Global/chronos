import { useMemo, useState } from "react";
import {
  QUICKNET,
  capsuleStatus,
  decodePublicKey,
  fingerprint,
  roundForUnlock,
  roundTime,
  sealCapsule,
  serializeCapsule,
  unlockTimeOf,
  utf8,
  type Capsule,
  type RevealMode,
} from "@guiamia/chronos-core";
import { DateTimePicker } from "../components/DateTimePicker";
import { NetworkPicker, majority } from "../components/NetworkPicker";
import { Select } from "../components/Select";
import { VaultUnlock } from "../components/VaultUnlock";
import { CopyButton, Dropzone, KV, Label, Notice, PageHeader } from "../components/ui";
import { downloadBytes, readFileBytes, slugify } from "../lib/files";
import { explainError, formatBytes, formatDate, groupDigits } from "../lib/format";
import { useIdentities } from "../lib/identities";
import { useAddedNetworks } from "../lib/networks";

const PRESETS = [
  { label: "1 minute", ms: 60_000 },
  { label: "1 hour", ms: 3_600_000 },
  { label: "1 day", ms: 86_400_000 },
  { label: "1 week", ms: 604_800_000 },
  { label: "1 month", ms: 2_629_800_000 },
  { label: "1 year", ms: 31_557_600_000 },
  { label: "10 years", ms: 315_576_000_000 },
];

type PolicyKind = "public" | "anyOf" | "threshold";
const MAX_INLINE = 50 * 1024 * 1024;

function toLocalInput(d: Date) {
  const off = d.getTimezoneOffset() * 60_000;
  return new Date(d.getTime() - off).toISOString().slice(0, 16);
}

export function SealPage({ onSealed }: { onSealed: (c: Capsule) => void }) {
  const { identities, locked } = useIdentities();
  const addedNetworks = useAddedNetworks();
  const [mode, setMode] = useState<"text" | "file">("text");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [when, setWhen] = useState<"preset" | "date">("preset");
  const [preset, setPreset] = useState(2);
  const [date, setDate] = useState(() => toLocalInput(new Date(Date.now() + 7 * 86_400_000)));
  const [extraNetworks, setExtraNetworks] = useState<string[]>([]);
  const [timeThreshold, setTimeThreshold] = useState<number | null>(null);
  const [policy, setPolicy] = useState<PolicyKind>("public");
  const [recipientsText, setRecipientsText] = useState("");
  const [threshold, setThreshold] = useState(2);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [reveal, setReveal] = useState<RevealMode>("digest");
  const [author, setAuthor] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ capsule: Capsule; json: string } | null>(null);

  const recipients = useMemo(
    () =>
      recipientsText
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    [recipientsText],
  );
  const shortKeys = useMemo(
    () =>
      recipients.filter((r) => {
        try {
          return !decodePublicKey(r).kemKey;
        } catch {
          return false;
        }
      }).length,
    [recipients],
  );
  const recipientErrors = useMemo(
    () =>
      recipients.filter((r) => {
        try {
          decodePublicKey(r);
          return false;
        } catch {
          return true;
        }
      }),
    [recipients],
  );

  const unlockAt = when === "preset" ? null : new Date(date);
  const previewTime =
    when === "preset" ? new Date(Date.now() + PRESETS[preset]!.ms) : unlockAt && !isNaN(unlockAt.getTime()) ? unlockAt : null;
  const previewRound = previewTime && previewTime.getTime() > Date.now() ? roundForUnlock(previewTime) : null;

  // Time lock: quicknet alone unless the advanced control added networks.
  const networks = [QUICKNET, ...addedNetworks.filter((n) => extraNetworks.includes(n.chainHash))];
  const networksNeeded = Math.min(timeThreshold ?? majority(networks.length), networks.length);
  const previewUnlock =
    previewRound && previewTime && networks.length > 1
      ? unlockTimeOf({ threshold: networksNeeded, locks: networks.map((network) => ({ network, round: roundForUnlock(previewTime, network) })) })
      : null;

  const contentSize = mode === "text" ? utf8(text).length : (file?.size ?? 0);
  const hasContent = mode === "text" ? text.length > 0 : !!file;
  const policyOk =
    policy === "public" ||
    (recipients.length > 0 &&
      recipientErrors.length === 0 &&
      shortKeys === 0 &&
      (policy === "anyOf" || (threshold >= 2 && threshold <= recipients.length)));
  const canSeal = hasContent && !!previewRound && policyOk && contentSize <= MAX_INLINE && !busy;

  const addRecipient = (pk: string) => {
    if (!recipients.includes(pk)) setRecipientsText((t) => (t.trim() ? `${t.trim()}\n${pk}` : pk));
  };

  async function doSeal() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const data = mode === "text" ? utf8(text) : await readFileBytes(file!);
      const target = when === "preset" ? Date.now() + PRESETS[preset]!.ms : new Date(date).getTime();
      const authorId = identities.find((i) => i.publicKey === author);
      const { capsule } = await sealCapsule({
        data,
        unlockAt: target,
        ...(networks.length > 1 && { networks, timeThreshold: networksNeeded }),
        recipients: policy === "public" ? [] : recipients,
        threshold: policy === "threshold" ? threshold : undefined,
        title: title.trim() || undefined,
        description: description.trim() || undefined,
        filename: mode === "file" ? file!.name : undefined,
        mime: mode === "file" ? file!.type || undefined : "text/plain;charset=utf-8",
        reveal,
        author: authorId,
      });
      const json = serializeCapsule(capsule);
      setResult({ capsule, json });
      onSealed(capsule);
    } catch (e) {
      setError(explainError(e));
    } finally {
      setBusy(false);
    }
  }

  const download = (c: Capsule, json: string) =>
    downloadBytes(json, `${slugify(c.header.meta.title ?? "capsule")}-${c.id.slice(0, 8)}.chronos`, "application/json");

  return (
    <div>
      <PageHeader
        title="Seal a capsule"
        lede="The content is encrypted in your browser and never sent to a server. Nobody, you included, can open it before the date you choose."
      />

      <div className="grid gap-6 lg:grid-cols-[1.35fr_1fr]">
        <section className="panel rise rise-1 space-y-7 p-6 md:p-8">
          <div>
            <Label hint={contentSize ? formatBytes(contentSize) : undefined}>Content</Label>
            <div className="mb-3 flex gap-2">
              <button className="chip" data-on={mode === "text"} onClick={() => setMode("text")}>
                Text
              </button>
              <button className="chip" data-on={mode === "file"} onClick={() => setMode("file")}>
                File
              </button>
            </div>
            {mode === "text" ? (
              <textarea
                className="field min-h-40 font-sans leading-relaxed"
                placeholder="Write what can only be read in the future…"
                value={text}
                onChange={(e) => setText(e.target.value)}
              />
            ) : (
              <Dropzone onFile={setFile}>
                {file ? (
                  <>
                    <div className="font-display text-2xl text-fg">{file.name}</div>
                    <div className="eyebrow mt-2">{formatBytes(file.size)}</div>
                  </>
                ) : (
                  <>
                    <div className="font-display text-2xl text-fg-muted">Drop a file or click to choose one</div>
                    <div className="eyebrow mt-2">50 MB maximum</div>
                  </>
                )}
              </Dropzone>
            )}
            {contentSize > MAX_INLINE && <p className="mt-2 text-sm text-danger">The file is larger than 50 MB.</p>}
          </div>

          <div>
            <Label>Unlock time</Label>
            <div className="mb-3 flex gap-2">
              <button className="chip" data-on={when === "preset"} onClick={() => setWhen("preset")}>
                In…
              </button>
              <button className="chip" data-on={when === "date"} onClick={() => setWhen("date")}>
                Exact date
              </button>
            </div>
            {when === "preset" ? (
              <div className="flex flex-wrap gap-2">
                {PRESETS.map((p, i) => (
                  <button key={p.label} className="chip" data-on={preset === i} onClick={() => setPreset(i)}>
                    {p.label}
                  </button>
                ))}
              </div>
            ) : (
              <DateTimePicker value={date} onChange={setDate} />
            )}
            <NetworkPicker selected={extraNetworks} onSelected={setExtraNetworks} threshold={networksNeeded} onThreshold={setTimeThreshold} />
          </div>

          <div>
            <Label>Who can open it</Label>
            <div className="grid gap-2 sm:grid-cols-3">
              {(
                [
                  ["public", "Public", "Anyone, once the date arrives"],
                  ["anyOf", "Recipients", "Any of the listed keys"],
                  ["threshold", "m-of-n threshold", "Several must cooperate"],
                ] as const
              ).map(([k, t, d]) => (
                <button
                  key={k}
                  onClick={() => setPolicy(k)}
                  className={`rounded-xl border p-3 text-left transition-colors ${
                    policy === k ? "border-brand bg-brand/5" : "border-line hover:border-brand/50"
                  }`}
                >
                  <div className={`text-base font-semibold ${policy === k ? "text-brand-strong" : "text-fg"}`}>{t}</div>
                  <div className="text-xs text-fg-faint">{d}</div>
                </button>
              ))}
            </div>

            {policy !== "public" && (
              <div className="mt-4 space-y-3">
                <textarea
                  className="field min-h-24 font-mono text-xs"
                  placeholder="Recipient keys chronospq1… (one per line)"
                  value={recipientsText}
                  onChange={(e) => setRecipientsText(e.target.value)}
                />
                <VaultUnlock>Unlock them to add your own keys as recipients.</VaultUnlock>
                {identities.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="eyebrow">Add mine:</span>
                    {identities.map((i) => (
                      <button key={i.publicKey} className="chip" onClick={() => addRecipient(i.pqPublicKey)}>
                        + {i.label || fingerprint(i.publicKey).slice(0, 9)}
                      </button>
                    ))}
                  </div>
                )}
                {recipientErrors.length > 0 && (
                  <p className="text-sm text-danger">
                    {recipientErrors.length} invalid key(s) (check the chronospq1 or chronos1 prefix and the checksum).
                  </p>
                )}
                {shortKeys > 0 && (
                  <p className="text-sm text-danger">
                    {shortKeys} short key(s) chronos1…: a short key names a person but cannot receive a capsule. Ask for their recipient key
                    chronospq1… (in Identities, "Copy recipient key").
                  </p>
                )}
                {policy === "threshold" && (
                  <div className="flex items-center gap-3">
                    <span className="text-sm text-fg-muted">Require</span>
                    <Select
                      aria-label="Recipients required"
                      className="w-20"
                      listClassName="!min-w-0"
                      value={String(threshold)}
                      onChange={(v) => setThreshold(Number(v))}
                      options={Array.from({ length: Math.max(1, recipients.length - 1) }, (_, i) => ({ value: String(i + 2), label: String(i + 2) }))}
                    />
                    <span className="text-sm text-fg-muted">of {recipients.length || "n"} recipients.</span>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <Label hint="public">Title</Label>
              <input className="field" placeholder="Letter for 2035" value={title} onChange={(e) => setTitle(e.target.value)} />
            </div>
            <div className="sm:col-span-2">
              <Label hint="public">Description</Label>
              <input className="field" value={description} onChange={(e) => setDescription(e.target.value)} />
            </div>
            <div>
              <Label>On-chain commitment</Label>
              <Select<RevealMode>
                aria-label="On-chain commitment"
                value={reveal}
                onChange={setReveal}
                options={[
                  { value: "digest", label: "Digest (sha256 of the content)" },
                  { value: "full", label: "Full content" },
                ]}
              />
            </div>
            <div>
              <Label hint={locked ? "identities locked" : undefined}>Author signature</Label>
              <Select
                aria-label="Author signature"
                value={author}
                onChange={setAuthor}
                options={[
                  { value: "", label: "Unsigned" },
                  ...identities.map((i) => ({ value: i.publicKey, label: i.label || fingerprint(i.publicKey) })),
                ]}
              />
            </div>
            {policy === "public" && (
              <div className="empty:hidden sm:col-span-2">
                <VaultUnlock>Unlock them to sign the capsule as its author.</VaultUnlock>
              </div>
            )}
          </div>
          {reveal === "full" && contentSize > 4096 && (
            <Notice>"Full content" publishes the data on-chain at reveal: use it only for small content.</Notice>
          )}
        </section>

        <aside className="rise rise-2 space-y-6 lg:sticky lg:top-6 lg:self-start">
          <div className="panel p-6 md:p-8">
            <div className="eyebrow">Opens</div>
            <div className="mt-2 text-2xl font-medium leading-snug text-fg">
              {previewTime ? formatDate(previewTime) : <span className="text-danger">Invalid date</span>}
            </div>
            {previewRound ? (
              <div className="mt-2 font-mono text-xs text-fg-faint">
                {previewUnlock
                  ? `${networksNeeded} of ${networks.length} networks (${networks.map((n) => n.name).join(", ")}) · condition met ${formatDate(previewUnlock)}`
                  : `quicknet · round ${groupDigits(previewRound)} · emitted ${formatDate(roundTime(previewRound))}`}
              </div>
            ) : (
              previewTime && <div className="mt-2 text-sm text-danger">The date must be in the future.</div>
            )}
            <p className="mt-6 text-sm text-fg-muted">
              {policy === "public"
                ? "Anyone will be able to open it from that date."
                : policy === "anyOf"
                  ? `It will take 1 of ${recipients.length || "n"} keys.`
                  : `It will take ${threshold} of ${recipients.length || "n"} keys.`}
            </p>
            <button className="btn btn-primary mt-7 w-full" disabled={!canSeal} onClick={doSeal}>
              {busy ? "Sealing…" : "Seal capsule"}
            </button>
            {error && (
              <div className="mt-4">
                <Notice tone="bad">{error}</Notice>
              </div>
            )}
          </div>

          {result && (
            <div className="panel rise border-brand/40 p-6 md:p-8">
              <div className="font-display text-2xl text-brand-strong">Capsule sealed</div>
              <dl className="mt-4">
                <KV k="ID">{result.capsule.id}</KV>
                <KV k="Time lock">{capsuleStatus(result.capsule).timeLock}</KV>
                <KV k="Unlocks" mono={false}>
                  {formatDate(unlockTimeOf(result.capsule.header.unlock))}
                </KV>
                <KV k="Commitment">{result.capsule.header.commitment.value}</KV>
              </dl>
              <div className="mt-5 flex flex-wrap gap-2">
                <button className="btn btn-primary" onClick={() => download(result.capsule, result.json)}>
                  Download .chronos
                </button>
                <CopyButton text={result.capsule.header.commitment.value} label="Copy commitment" />
                <a className="btn" href="#/onchain">
                  Anchor on-chain →
                </a>
              </div>
              <p className="mt-4 text-xs leading-relaxed text-fg-faint">
                Keep the file: it is the capsule. You can share it, since nobody can read it before the date.
              </p>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

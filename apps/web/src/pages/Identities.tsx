import { useState, type FormEvent } from "react";
import {
  exportIdentity,
  fingerprint,
  fromUtf8,
  generateIdentity,
  isEncryptedIdentity,
  lockIdentity,
  unlockIdentity,
  type Identity,
} from "@guiamia/chronos-core";
import { VaultUnlock } from "../components/VaultUnlock";
import { Badge, CopyButton, Dropzone, Label, Notice, PageHeader, nextPaint } from "../components/ui";
import { downloadBytes, readFileBytes, slugify } from "../lib/files";
import { explainError } from "../lib/format";
import { useIdentities } from "../lib/identities";

type Msg = { tone: "ok" | "bad"; text: string } | null;
const MIN_PASSPHRASE = 8;

export function IdentitiesPage() {
  const { identities, status, locked, persisted, vault } = useIdentities();
  const [label, setLabel] = useState("");
  const [msg, setMsg] = useState<Msg>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [backup, setBackup] = useState<string | null>(null);
  const [encryptedFile, setEncryptedFile] = useState<{ name: string; text: string } | null>(null);
  const [filePassphrase, setFilePassphrase] = useState("");

  /** Runs a vault operation; with a passphrase each one derives a key, which takes a moment. */
  const run = async (fn: () => Promise<Msg | void>) => {
    setBusy(true);
    setMsg(null);
    try {
      await nextPaint();
      const m = await fn();
      if (m) setMsg(m);
    } catch (e) {
      setMsg({ tone: "bad", text: explainError(e) });
    } finally {
      setBusy(false);
    }
  };

  const create = () =>
    run(async () => {
      await vault.add(generateIdentity(label.trim() || undefined));
      setLabel("");
      return {
        tone: "ok",
        text: "Identity created. Download a backup: if you lose it, you will not be able to open the capsules sealed to it.",
      };
    });

  const store = async (id: Identity): Promise<Msg> =>
    (await vault.add(id)) ? { tone: "ok", text: "Identity imported." } : { tone: "bad", text: "That identity was already stored." };

  const importFile = (f: File) =>
    run(async () => {
      setEncryptedFile(null);
      setFilePassphrase("");
      const text = fromUtf8(await readFileBytes(f));
      if (isEncryptedIdentity(text)) {
        setEncryptedFile({ name: f.name, text });
        return;
      }
      return store(await unlockIdentity(text));
    });

  const importEncrypted = (e: FormEvent) => {
    e.preventDefault();
    if (!encryptedFile) return;
    void run(async () => {
      const m = await store(await unlockIdentity(encryptedFile.text, filePassphrase));
      setEncryptedFile(null);
      setFilePassphrase("");
      return m;
    });
  };

  return (
    <div>
      <PageHeader
        title="Identities"
        lede="Share your recipient key to receive capsules. The secret key stays in this browser."
      />

      <div className="mb-6 space-y-3 empty:hidden">
        {!persisted && (
          <Notice tone="bad">This browser does not allow local data to be saved. Export your identities or they will be lost when the tab closes.</Notice>
        )}
        {status === "plain" && (
          <Notice tone="warn">
            <b>Secret keys are stored unencrypted in this browser.</b> Anyone or any program with access to this profile can copy them.
            Protect the vault with a passphrase (the "Protection" panel).
          </Notice>
        )}
      </div>

      <div className="grid gap-6 lg:grid-cols-[1fr_1.5fr]">
        <section className="rise rise-1 space-y-6">
          {!locked && (
            <>
              <div className="panel p-6 md:p-8">
                <Label>New identity</Label>
                <input className="field" placeholder="Label, e.g. Ana's estate" value={label} onChange={(e) => setLabel(e.target.value)} />
                <button className="btn btn-primary mt-4 w-full" disabled={busy} onClick={create}>
                  Generate identity
                </button>
              </div>
              <div className="panel p-6 md:p-8">
                <Label hint="encrypted or not">Import</Label>
                <Dropzone onFile={importFile} accept=".key,application/json">
                  <div className="text-sm text-fg-muted">Drop a .key file</div>
                </Dropzone>
                {encryptedFile && (
                  <form onSubmit={importEncrypted} className="mt-4 space-y-2">
                    <p className="text-sm text-fg-muted">
                      <span className="mono-break text-fg">{encryptedFile.name}</span> is encrypted. Enter the passphrase it was exported with.
                    </p>
                    <div className="flex gap-2">
                      <input
                        type="password"
                        className="field !py-1.5 text-sm"
                        placeholder="File passphrase"
                        aria-label="Passphrase of the file"
                        autoComplete="off"
                        autoFocus
                        value={filePassphrase}
                        onChange={(e) => setFilePassphrase(e.target.value)}
                      />
                      <button type="submit" className="btn !py-1.5" disabled={busy || !filePassphrase}>
                        {busy ? "Decrypting…" : "Import"}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </>
          )}
          <VaultPanel />
          {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
        </section>

        <section className="rise rise-2 space-y-4">
          {locked ? (
            <div className="panel p-10 text-center">
              <div className="font-display text-2xl text-fg-muted">Vault locked.</div>
              <p className="mt-2 text-sm text-fg-faint">Your identities are encrypted. Enter the passphrase to see and use them.</p>
            </div>
          ) : (
            identities.length === 0 && (
              <div className="panel p-10 text-center">
                <div className="font-display text-2xl text-fg-muted">No identities yet.</div>
                <p className="mt-2 text-sm text-fg-faint">Public capsules do not need one; capsules with recipients do.</p>
              </div>
            )
          )}
          {identities.map((id) => (
            <article key={id.publicKey} className="panel p-6">
              <div className="flex flex-wrap items-baseline justify-between gap-3">
                <h3 className="font-display text-2xl text-fg">{id.label || <em className="text-fg-muted">No label</em>}</h3>
                <span className="font-mono text-xs text-brand">{fingerprint(id.publicKey)}</span>
              </div>
              <div className="mono-break mt-3 rounded-xl border border-line bg-surface p-3 text-[0.72rem] text-fg-muted">{id.publicKey}</div>
              <p className="mt-2 text-xs text-fg-faint">
                To receive capsules, share your recipient key (chronospq1…, about 1700 characters). It includes an X25519 + ML-KEM-768 key
                that keeps your access protected against a quantum computer as well.
              </p>
              <div className="mt-4 flex flex-wrap gap-2">
                <CopyButton text={id.pqPublicKey} label="Copy recipient key" />
                <CopyButton text={id.publicKey} label="Copy short key" />
                <button className="btn !px-3 !py-1.5" onClick={() => setBackup(backup === id.publicKey ? null : id.publicKey)}>
                  Backup (.key)
                </button>
                {confirm === id.publicKey ? (
                  <>
                    <button
                      className="btn !border-danger !px-3 !py-1.5 !text-danger"
                      disabled={busy}
                      onClick={() => run(() => vault.remove(id.publicKey)).then(() => setConfirm(null))}
                    >
                      Confirm deletion
                    </button>
                    <button className="btn !px-3 !py-1.5" onClick={() => setConfirm(null)}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <button className="btn !px-3 !py-1.5" onClick={() => setConfirm(id.publicKey)}>
                    Delete
                  </button>
                )}
              </div>
              {backup === id.publicKey && <BackupForm id={id} onClose={() => setBackup(null)} />}
            </article>
          ))}
        </section>
      </div>
    </div>
  );
}

/** Two passphrase fields that must match. */
function NewPassphrase({ value, repeat, onValue, onRepeat }: { value: string; repeat: string; onValue: (v: string) => void; onRepeat: (v: string) => void }) {
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      <input
        type="password"
        className="field !py-1.5 text-sm"
        placeholder={`Passphrase (min. ${MIN_PASSPHRASE} characters)`}
        aria-label="New passphrase"
        autoComplete="new-password"
        value={value}
        onChange={(e) => onValue(e.target.value)}
      />
      <input
        type="password"
        className="field !py-1.5 text-sm"
        placeholder="Repeat passphrase"
        aria-label="Repeat the passphrase"
        autoComplete="new-password"
        value={repeat}
        onChange={(e) => onRepeat(e.target.value)}
      />
    </div>
  );
}

const passphraseOk = (value: string, repeat: string) => value.length >= MIN_PASSPHRASE && value === repeat;

/** Set, change or remove the vault passphrase; lock the session; reset a vault whose passphrase was forgotten. */
function VaultPanel() {
  const { status, persisted, vault } = useIdentities();
  const [mode, setMode] = useState<"idle" | "change" | "remove" | "reset">("idle");
  const [value, setValue] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await nextPaint();
      await fn();
      setMode("idle");
      setValue("");
      setRepeat("");
    } catch (e) {
      setError(explainError(e));
    } finally {
      setBusy(false);
    }
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    if (passphraseOk(value, repeat)) void run(() => vault.setPassphrase(value));
  };
  const mismatch = repeat.length > 0 && value !== repeat;

  return (
    <div className="panel p-6 md:p-8">
      <Label>Protection</Label>

      {status === "plain" && (
        <form onSubmit={save} className="space-y-3">
          <p className="text-sm text-fg-muted">
            With a passphrase, keys are stored encrypted (scrypt + AES-256-GCM) and the passphrase is asked once per session.
          </p>
          <NewPassphrase value={value} repeat={repeat} onValue={setValue} onRepeat={setRepeat} />
          {mismatch && <p className="text-xs text-danger">The two passphrases do not match.</p>}
          <button type="submit" className="btn btn-primary w-full" disabled={busy || !passphraseOk(value, repeat)}>
            {busy ? "Encrypting…" : "Protect with passphrase"}
          </button>
          <p className="text-xs leading-relaxed text-fg-faint">
            The passphrase cannot be recovered. If you forget it, only your .key backups remain.
          </p>
        </form>
      )}

      {status === "locked" && (
        <div className="space-y-3">
          <VaultUnlock>Enter the passphrase to see, create or import identities.</VaultUnlock>
          {mode === "reset" ? (
            <div className="space-y-2">
              <p className="text-sm text-danger">
                Every encrypted identity will be deleted from this browser. Without the passphrase they cannot be recovered, and this cannot be undone.
              </p>
              <div className="flex flex-wrap gap-2">
                <button className="btn !border-danger !px-3 !py-1.5 !text-danger" disabled={busy} onClick={() => run(() => vault.reset())}>
                  Empty vault
                </button>
                <button className="btn !px-3 !py-1.5" onClick={() => setMode("idle")}>
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <button className="text-xs text-fg-faint underline hover:text-fg" onClick={() => setMode("reset")}>
              I forgot the passphrase
            </button>
          )}
        </div>
      )}

      {status === "unlocked" && (
        <div className="space-y-3">
          <Badge tone="ok">encrypted · open in this session</Badge>
          {mode === "idle" && (
            <div className="flex flex-wrap gap-2">
              {persisted && (
                <button className="btn !px-3 !py-1.5" onClick={() => vault.lock()}>
                  Lock now
                </button>
              )}
              <button className="btn !px-3 !py-1.5" onClick={() => setMode("change")}>
                Change passphrase
              </button>
              <button className="btn !px-3 !py-1.5" onClick={() => setMode("remove")}>
                Remove passphrase
              </button>
            </div>
          )}
          {mode === "change" && (
            <form onSubmit={save} className="space-y-3">
              <NewPassphrase value={value} repeat={repeat} onValue={setValue} onRepeat={setRepeat} />
              {mismatch && <p className="text-xs text-danger">The two passphrases do not match.</p>}
              <div className="flex flex-wrap gap-2">
                <button type="submit" className="btn btn-primary !px-3 !py-1.5" disabled={busy || !passphraseOk(value, repeat)}>
                  {busy ? "Encrypting…" : "Save new passphrase"}
                </button>
                <button type="button" className="btn !px-3 !py-1.5" onClick={() => setMode("idle")}>
                  Cancel
                </button>
              </div>
            </form>
          )}
          {mode === "remove" && (
            <div className="space-y-2">
              <p className="text-sm text-fg-muted">Secret keys will be stored unencrypted in this browser again.</p>
              <div className="flex flex-wrap gap-2">
                <button className="btn !border-danger !px-3 !py-1.5 !text-danger" disabled={busy} onClick={() => run(() => vault.removePassphrase())}>
                  Remove passphrase
                </button>
                <button className="btn !px-3 !py-1.5" onClick={() => setMode("idle")}>
                  Cancel
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {error && <p className="mt-3 text-xs text-danger">{error}</p>}
    </div>
  );
}

/** Backup of one identity to a .key file, encrypted with its own passphrase or in the clear. */
function BackupForm({ id, onClose }: { id: Identity; onClose: () => void }) {
  const [value, setValue] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = (file: object) => {
    downloadBytes(JSON.stringify(file, null, 2), `${slugify(id.label ?? "identity")}.key`, "application/json");
    onClose();
  };
  const encrypted = async (e: FormEvent) => {
    e.preventDefault();
    if (!passphraseOk(value, repeat)) return;
    setBusy(true);
    setError(null);
    try {
      await nextPaint();
      save(await lockIdentity(id, value));
    } catch (err) {
      setError(explainError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={encrypted} className="mt-4 space-y-3 rounded-xl border border-line bg-surface-2 p-4">
      <p className="text-sm text-fg-muted">
        Encrypt the file with a passphrase (it can differ from the vault passphrase). It will be needed to import it.
      </p>
      <NewPassphrase value={value} repeat={repeat} onValue={setValue} onRepeat={setRepeat} />
      {repeat.length > 0 && value !== repeat && <p className="text-xs text-danger">The two passphrases do not match.</p>}
      <div className="flex flex-wrap gap-2">
        <button type="submit" className="btn btn-primary !px-3 !py-1.5" disabled={busy || !passphraseOk(value, repeat)}>
          {busy ? "Encrypting…" : "Download encrypted"}
        </button>
        <button type="button" className="btn !px-3 !py-1.5" onClick={() => save(exportIdentity(id))}>
          Download unencrypted
        </button>
        <button type="button" className="btn !px-3 !py-1.5" onClick={onClose}>
          Cancel
        </button>
      </div>
      {error && <p className="text-xs text-danger">{error}</p>}
    </form>
  );
}

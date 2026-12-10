import { useState, type FormEvent, type ReactNode } from "react";
import { explainError } from "../lib/format";
import { useIdentities } from "../lib/identities";
import { nextPaint } from "./ui";

export function VaultUnlock({ children }: { children?: ReactNode }) {
  const { locked, vault } = useIdentities();
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!locked) return null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await nextPaint();
      await vault.unlock(passphrase);
      setPassphrase("");
    } catch (err) {
      setError(explainError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="rounded-xl border border-warn/50 bg-warn/5 p-4">
      <div className="text-sm font-medium text-fg">Identities locked</div>
      <p className="mt-1 text-xs leading-relaxed text-fg-muted">
        {children ?? "Your identities are encrypted with a passphrase."} It is asked once per session.
      </p>
      <div className="mt-3 flex gap-2">
        <input
          type="password"
          className="field !py-1.5 text-sm"
          placeholder="Passphrase"
          aria-label="Vault passphrase"
          autoComplete="current-password"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
        />
        <button type="submit" className="btn !py-1.5" disabled={busy || !passphrase}>
          {busy ? "Decrypting…" : "Unlock"}
        </button>
      </div>
      {error && <p className="mt-2 text-xs text-danger">{error}</p>}
    </form>
  );
}

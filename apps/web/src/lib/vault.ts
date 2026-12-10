/**
 * The identity vault: this browser's identities, kept in one storage entry.
 *
 * Stored value (key `chronos:identities:v1`):
 *   - without a passphrase: a JSON array of identity files with the secret in the clear;
 *   - with a passphrase: a `PassphraseBox` (scrypt + AES-256-GCM) whose plaintext is that same JSON array.
 *
 * Going from one form to the other is a single write of the same entry, so no clear-text copy is left behind.
 * With a passphrase the secret keys exist decrypted only in memory, from `unlock` until the page is closed
 * or `lock` is called. The passphrase is kept in memory for that time too, because every change to the list
 * has to encrypt it again.
 *
 * No React and no DOM in this file: it is tested in Node with an in-memory storage.
 */
import {
  ChronosError,
  exportIdentity,
  fromUtf8,
  importIdentity,
  passphraseDecrypt,
  passphraseEncrypt,
  utf8,
  type Identity,
  type IdentityFile,
  type PassphraseBox,
} from "@guiamia/chronos-core";

export const VAULT_KEY = "chronos:identities:v1";
/** Binds the ciphertext to this use, so an encrypted identity file cannot be passed off as a vault. */
const VAULT_AAD = utf8("chronos/web-vault/v1");

export type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem">;

/** `plain`: no passphrase. `locked`: encrypted and not opened in this session. `unlocked`: encrypted, keys in memory. */
export type VaultStatus = "plain" | "locked" | "unlocked";

export interface VaultSnapshot {
  status: VaultStatus;
  /** Empty while the vault is locked. */
  identities: Identity[];
  /** False when the last write to storage failed: the identities then live only in this tab. */
  persisted: boolean;
}

export class VaultLockedError extends Error {
  constructor() {
    super("The identity vault is locked. Unlock it with your passphrase.");
    this.name = "VaultLockedError";
  }
}

type Stored = { kind: "plain"; identities: Identity[] } | { kind: "box"; box: PassphraseBox };

const decodeList = (files: unknown[]): Identity[] =>
  files.flatMap((f) => {
    try {
      return [importIdentity(f as IdentityFile)];
    } catch {
      return [];
    }
  });

function parseStored(raw: string | null): Stored {
  if (!raw) return { kind: "plain", identities: [] };
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return { kind: "plain", identities: [] };
  }
  if (Array.isArray(value)) return { kind: "plain", identities: decodeList(value) };
  if (value && typeof value === "object" && (value as PassphraseBox).kdf === "scrypt") return { kind: "box", box: value as PassphraseBox };
  return { kind: "plain", identities: [] };
}

async function decryptList(box: PassphraseBox, passphrase: string): Promise<Identity[]> {
  const plain = await passphraseDecrypt(box, passphrase, VAULT_AAD);
  let files: unknown;
  try {
    files = JSON.parse(fromUtf8(plain));
  } catch {
    files = null;
  }
  if (!Array.isArray(files)) throw new ChronosError("INVALID_FORMAT", "the vault does not contain an identity list");
  return decodeList(files);
}

export class IdentityVault {
  private status: VaultStatus = "plain";
  private ids: Identity[] = [];
  private passphrase: string | null = null;
  /** The stored value the current state was read from or written as. Differs from storage after another tab writes. */
  private raw: string | null = null;
  private persisted = true;
  private snap!: VaultSnapshot;
  private readonly listeners = new Set<() => void>();
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly storage: StorageLike | null,
    private readonly opts: { scryptN?: number } = {},
  ) {
    this.raw = this.read();
    const stored = parseStored(this.raw);
    if (stored.kind === "box") this.status = "locked";
    else this.ids = stored.identities;
    this.publish();
  }

  readonly getSnapshot = (): VaultSnapshot => this.snap;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  /** Decrypts the vault into memory. Throws `WRONG_PASSPHRASE`. */
  unlock(passphrase: string): Promise<void> {
    return this.exclusive(async () => {
      const raw = this.read();
      const stored = parseStored(raw);
      if (stored.kind === "plain") {
        this.adopt(raw, "plain", stored.identities, null);
        return;
      }
      this.adopt(raw, "unlocked", await decryptList(stored.box, passphrase), passphrase);
    });
  }

  /** Forgets the decrypted keys. Refused (returns false) if they are not safely stored, since that would lose them. */
  lock(): boolean {
    if (this.status !== "unlocked" || !this.persisted) return false;
    this.adopt(this.raw, "locked", [], null);
    return true;
  }

  /** Picks up what another tab wrote. */
  sync(): Promise<void> {
    return this.exclusive(() => this.reconcile());
  }

  /** Sets the passphrase, or changes it. Existing clear-text data is replaced by its encrypted form. */
  setPassphrase(passphrase: string): Promise<void> {
    return this.exclusive(async () => {
      await this.reconcile();
      this.assertOpen();
      await this.commit(this.ids, passphrase, true);
    });
  }

  /** Goes back to storing the identities in the clear. */
  removePassphrase(): Promise<void> {
    return this.exclusive(async () => {
      await this.reconcile();
      this.assertOpen();
      await this.commit(this.ids, null, true);
    });
  }

  /** Deletes the stored vault, whatever its state. The way out of a forgotten passphrase. */
  reset(): Promise<void> {
    return this.exclusive(async () => {
      try {
        this.storage?.removeItem(VAULT_KEY);
      } catch {
        // nothing stored, or storage unavailable: the in-memory state is cleared either way
      }
      this.adopt(this.read(), "plain", [], null);
    });
  }

  /** Returns false if the identity was already in the vault. */
  add(id: Identity): Promise<boolean> {
    return this.exclusive(async () => {
      await this.reconcile();
      this.assertOpen();
      if (this.ids.some((x) => x.publicKey === id.publicKey)) return false;
      await this.commit([...this.ids, id], this.passphrase, false);
      return true;
    });
  }

  remove(publicKey: string): Promise<void> {
    return this.exclusive(async () => {
      await this.reconcile();
      this.assertOpen();
      await this.commit(
        this.ids.filter((x) => x.publicKey !== publicKey),
        this.passphrase,
        false,
      );
    });
  }

  /** Operations run one at a time: each one reads storage, derives a key and writes back. */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const result = this.queue.then(fn, fn);
    this.queue = result.catch(() => undefined);
    return result;
  }

  private read(): string | null {
    try {
      return this.storage?.getItem(VAULT_KEY) ?? null;
    } catch {
      return null;
    }
  }

  private assertOpen(): void {
    if (this.status === "locked") throw new VaultLockedError();
  }

  private adopt(raw: string | null, status: VaultStatus, ids: Identity[], passphrase: string | null): void {
    this.raw = raw;
    this.status = status;
    this.ids = ids;
    this.passphrase = passphrase;
    this.publish();
  }

  private publish(): void {
    this.snap = { status: this.status, identities: this.ids, persisted: this.persisted };
    this.listeners.forEach((l) => l());
  }

  /**
   * If storage no longer holds what this instance last saw (another tab changed it), reload from it,
   * so a change made here is applied on top of the other tab's and does not overwrite it.
   */
  private async reconcile(): Promise<void> {
    const raw = this.read();
    if (raw === this.raw || !this.persisted) return;
    const stored = parseStored(raw);
    if (stored.kind === "plain") {
      this.adopt(raw, "plain", stored.identities, null);
      return;
    }
    if (this.passphrase !== null) {
      try {
        this.adopt(raw, "unlocked", await decryptList(stored.box, this.passphrase), this.passphrase);
        return;
      } catch {
        // the passphrase was changed elsewhere: fall through and lock
      }
    }
    this.adopt(raw, "locked", [], null);
  }

  /**
   * Writes the list, encrypted when `passphrase` is given. With `strict`, a failed write throws and
   * changes nothing; otherwise the new list is kept in memory and `persisted` turns false.
   */
  private async commit(ids: Identity[], passphrase: string | null, strict: boolean): Promise<void> {
    const json = JSON.stringify(ids.map(exportIdentity));
    const value =
      passphrase === null ? json : JSON.stringify(await passphraseEncrypt(utf8(json), passphrase, VAULT_AAD, { n: this.opts.scryptN }));
    let written = false;
    try {
      if (this.storage) {
        this.storage.setItem(VAULT_KEY, value);
        written = true;
      }
    } catch {
      written = false;
    }
    if (!written && strict) throw new Error("This browser did not allow the vault to be saved. Nothing was changed.");
    this.persisted = written;
    this.adopt(written ? value : this.raw, passphrase === null ? "plain" : "unlocked", ids, passphrase);
  }
}

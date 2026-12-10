import { describe, expect, it } from "vitest";
import { exportIdentity, generateIdentity, isChronosError, lockIdentity, toHex, type Identity, type PassphraseBox } from "@guiamia/chronos-core";
import { IdentityVault, VAULT_KEY, VaultLockedError, type StorageLike } from "./vault";

/** localStorage stand-in. `failWrites` imitates a browser that refuses to store data. */
class MemoryStorage implements StorageLike {
  readonly data = new Map<string, string>();
  failWrites = false;
  getItem(key: string): string | null {
    return this.data.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    if (this.failWrites) throw new Error("QuotaExceededError");
    this.data.set(key, value);
  }
  removeItem(key: string): void {
    this.data.delete(key);
  }
}

// A small scrypt cost keeps the tests fast; the app uses the core default (2^17).
const FAST = { scryptN: 1 << 8 };
const open = (storage: StorageLike | null) => new IdentityVault(storage, FAST);
const keys = (ids: Identity[]) => ids.map((i) => i.publicKey);
const stored = (s: MemoryStorage) => s.getItem(VAULT_KEY)!;

describe("identity vault without a passphrase", () => {
  it("starts empty and stores identities as the plain list the app always used", async () => {
    const storage = new MemoryStorage();
    const vault = open(storage);
    expect(vault.getSnapshot()).toMatchObject({ status: "plain", identities: [], persisted: true });

    const ana = generateIdentity("Ana");
    expect(await vault.add(ana)).toBe(true);
    expect(await vault.add(ana)).toBe(false);

    const files = JSON.parse(stored(storage)) as { publicKey: string; secretKey: string }[];
    expect(files).toHaveLength(1);
    expect(files[0]).toMatchObject({ type: "chronos-identity", publicKey: ana.publicKey });
    expect(typeof files[0]!.secretKey).toBe("string");
  });

  it("loads a vault stored without a passphrase, skipping entries that are not identities", () => {
    const storage = new MemoryStorage();
    const ana = generateIdentity("Ana");
    const luis = generateIdentity();
    storage.setItem(VAULT_KEY, JSON.stringify([exportIdentity(ana), exportIdentity(luis), { type: "garbage" }]));

    const snap = open(storage).getSnapshot();
    expect(snap.status).toBe("plain");
    expect(keys(snap.identities)).toEqual([ana.publicKey, luis.publicKey]);
    expect(snap.identities[0]!.label).toBe("Ana");
    expect(toHex(snap.identities[0]!.secretKey)).toBe(toHex(ana.secretKey));
  });

  it("treats unreadable stored data as an empty vault", () => {
    const storage = new MemoryStorage();
    storage.setItem(VAULT_KEY, "{not json");
    expect(open(storage).getSnapshot()).toMatchObject({ status: "plain", identities: [] });
  });

  it("removes identities and notifies subscribers", async () => {
    const vault = open(new MemoryStorage());
    const ana = generateIdentity("Ana");
    let calls = 0;
    const unsubscribe = vault.subscribe(() => calls++);
    await vault.add(ana);
    await vault.remove(ana.publicKey);
    expect(vault.getSnapshot().identities).toEqual([]);
    expect(calls).toBe(2);
    unsubscribe();
    await vault.add(ana);
    expect(calls).toBe(2);
  });

  it("keeps working in memory when the browser refuses to store data", async () => {
    const storage = new MemoryStorage();
    storage.failWrites = true;
    const vault = open(storage);
    const ana = generateIdentity("Ana");
    await vault.add(ana);
    expect(vault.getSnapshot()).toMatchObject({ status: "plain", persisted: false });
    expect(keys(vault.getSnapshot().identities)).toEqual([ana.publicKey]);
    expect(storage.getItem(VAULT_KEY)).toBeNull();

    // with no storage at all (blocked site data) it behaves the same way
    const detached = open(null);
    await detached.add(ana);
    expect(detached.getSnapshot().persisted).toBe(false);
  });
});

describe("identity vault with a passphrase", () => {
  async function protectedVault() {
    const storage = new MemoryStorage();
    const ana = generateIdentity("Ana");
    storage.setItem(VAULT_KEY, JSON.stringify([exportIdentity(ana)])); // existing clear-text data
    const vault = open(storage);
    await vault.setPassphrase("correct horse");
    return { storage, vault, ana };
  }

  it("migrates clear-text data into a PassphraseBox and leaves no secret in storage", async () => {
    const { storage, vault, ana } = await protectedVault();
    expect(vault.getSnapshot().status).toBe("unlocked");
    expect(keys(vault.getSnapshot().identities)).toEqual([ana.publicKey]);

    const raw = stored(storage);
    const box = JSON.parse(raw) as PassphraseBox;
    expect(box).toMatchObject({ kdf: "scrypt", n: FAST.scryptN, r: 8, p: 1 });
    expect(Object.keys(box).sort()).toEqual(["ct", "iv", "kdf", "n", "p", "r", "salt"]);
    expect(raw).not.toContain("secretKey");
    expect(raw).not.toContain(ana.publicKey);
    expect(storage.data.size).toBe(1); // the clear-text entry was replaced, not kept next to the box
  });

  it("is locked in a new session until the right passphrase is given", async () => {
    const { storage, ana } = await protectedVault();
    const vault = open(storage);
    expect(vault.getSnapshot()).toMatchObject({ status: "locked", identities: [] });

    const wrong = await vault.unlock("wrong horse").catch((e: unknown) => e);
    expect(isChronosError(wrong, "WRONG_PASSPHRASE")).toBe(true);
    expect(vault.getSnapshot()).toMatchObject({ status: "locked", identities: [] });

    await vault.unlock("correct horse");
    const snap = vault.getSnapshot();
    expect(snap.status).toBe("unlocked");
    expect(snap.identities[0]!.label).toBe("Ana");
    expect(toHex(snap.identities[0]!.secretKey)).toBe(toHex(ana.secretKey));
  });

  it("refuses changes while locked", async () => {
    const { storage, ana } = await protectedVault();
    const before = stored(storage);
    const vault = open(storage);
    await expect(vault.add(generateIdentity())).rejects.toBeInstanceOf(VaultLockedError);
    await expect(vault.remove(ana.publicKey)).rejects.toBeInstanceOf(VaultLockedError);
    await expect(vault.setPassphrase("another one")).rejects.toBeInstanceOf(VaultLockedError);
    await expect(vault.removePassphrase()).rejects.toBeInstanceOf(VaultLockedError);
    expect(stored(storage)).toBe(before);
  });

  it("re-encrypts on every change and keeps the list across sessions", async () => {
    const { storage, vault, ana } = await protectedVault();
    const luis = generateIdentity("Luis");
    const first = stored(storage);
    await vault.add(luis);
    expect(stored(storage)).not.toBe(first);
    expect(stored(storage)).not.toContain("secretKey");
    await vault.remove(ana.publicKey);

    const again = open(storage);
    await again.unlock("correct horse");
    expect(keys(again.getSnapshot().identities)).toEqual([luis.publicKey]);
  });

  it("locks the session on demand", async () => {
    const { vault } = await protectedVault();
    expect(vault.lock()).toBe(true);
    expect(vault.getSnapshot()).toMatchObject({ status: "locked", identities: [] });
    expect(vault.lock()).toBe(false);
    await vault.unlock("correct horse");
    expect(vault.getSnapshot().identities).toHaveLength(1);
  });

  it("changes the passphrase", async () => {
    const { storage, vault, ana } = await protectedVault();
    await vault.setPassphrase("battery staple");
    expect(vault.getSnapshot().status).toBe("unlocked");

    const again = open(storage);
    expect(isChronosError(await again.unlock("correct horse").catch((e: unknown) => e), "WRONG_PASSPHRASE")).toBe(true);
    await again.unlock("battery staple");
    expect(keys(again.getSnapshot().identities)).toEqual([ana.publicKey]);
  });

  it("removes the passphrase and goes back to the plain format", async () => {
    const { storage, vault, ana } = await protectedVault();
    await vault.removePassphrase();
    expect(vault.getSnapshot().status).toBe("plain");
    expect(Array.isArray(JSON.parse(stored(storage)))).toBe(true);
    expect(keys(open(storage).getSnapshot().identities)).toEqual([ana.publicKey]);
  });

  it("rejects an empty passphrase and a failed write without changing anything", async () => {
    const storage = new MemoryStorage();
    const vault = open(storage);
    await vault.add(generateIdentity("Ana"));
    const before = stored(storage);

    expect(isChronosError(await vault.setPassphrase("").catch((e: unknown) => e), "INVALID_ARGUMENT")).toBe(true);
    storage.failWrites = true;
    await expect(vault.setPassphrase("correct horse")).rejects.toThrow(/did not allow the vault to be saved/);

    expect(vault.getSnapshot()).toMatchObject({ status: "plain", persisted: true });
    expect(stored(storage)).toBe(before);
  });

  it("does not lock away keys that could not be stored", async () => {
    const { storage, vault } = await protectedVault();
    storage.failWrites = true;
    await vault.add(generateIdentity("Luis"));
    expect(vault.getSnapshot()).toMatchObject({ status: "unlocked", persisted: false });
    expect(vault.lock()).toBe(false);
    expect(vault.getSnapshot().identities).toHaveLength(2);
  });

  it("empties a vault whose passphrase was forgotten", async () => {
    const { storage } = await protectedVault();
    const vault = open(storage);
    await vault.reset();
    expect(vault.getSnapshot()).toMatchObject({ status: "plain", identities: [] });
    expect(storage.getItem(VAULT_KEY)).toBeNull();
  });

  it("does not open a box encrypted for something else", async () => {
    // an encrypted identity file is also a PassphraseBox, but bound to another purpose
    const storage = new MemoryStorage();
    const file = await lockIdentity(generateIdentity(), "correct horse", { n: FAST.scryptN });
    storage.setItem(VAULT_KEY, JSON.stringify(file.encrypted));
    const vault = open(storage);
    expect(vault.getSnapshot().status).toBe("locked");
    expect(isChronosError(await vault.unlock("correct horse").catch((e: unknown) => e), "WRONG_PASSPHRASE")).toBe(true);
  });
});

describe("identity vault shared by two tabs", () => {
  it("applies a change on top of what the other tab stored", async () => {
    const storage = new MemoryStorage();
    const a = open(storage);
    const b = open(storage);
    const ana = generateIdentity("Ana");
    const luis = generateIdentity("Luis");
    await a.add(ana);
    await b.add(luis); // b had read an empty vault
    expect(keys(b.getSnapshot().identities)).toEqual([ana.publicKey, luis.publicKey]);
    await a.sync();
    expect(keys(a.getSnapshot().identities)).toEqual([ana.publicKey, luis.publicKey]);
  });

  it("follows an encrypted vault changed by another unlocked tab", async () => {
    const storage = new MemoryStorage();
    const a = open(storage);
    await a.setPassphrase("correct horse");
    const b = open(storage);
    await b.unlock("correct horse");

    const ana = generateIdentity("Ana");
    const luis = generateIdentity("Luis");
    await a.add(ana);
    await b.add(luis);
    expect(keys(b.getSnapshot().identities)).toEqual([ana.publicKey, luis.publicKey]);
  });

  it("locks when the other tab set or changed the passphrase", async () => {
    const storage = new MemoryStorage();
    const a = open(storage);
    const b = open(storage);
    await a.setPassphrase("correct horse");

    await expect(b.add(generateIdentity())).rejects.toBeInstanceOf(VaultLockedError);
    expect(b.getSnapshot().status).toBe("locked");
    await b.unlock("correct horse");

    await a.setPassphrase("battery staple");
    await b.sync();
    expect(b.getSnapshot()).toMatchObject({ status: "locked", identities: [] });
  });

  it("runs concurrent operations one after another", async () => {
    const storage = new MemoryStorage();
    const vault = open(storage);
    await vault.setPassphrase("correct horse");
    const ids = [generateIdentity("a"), generateIdentity("b"), generateIdentity("c")];
    await Promise.all(ids.map((id) => vault.add(id)));

    const again = open(storage);
    await again.unlock("correct horse");
    expect(keys(again.getSnapshot().identities)).toEqual(keys(ids));
  });
});

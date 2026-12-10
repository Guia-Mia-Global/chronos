import { useEffect, useSyncExternalStore } from "react";
import { browserStorage } from "./files";
import { IdentityVault, VAULT_KEY } from "./vault";

/** One vault per tab. Its decrypted keys live in this module's memory and are gone on reload. */
export const vault = new IdentityVault(browserStorage());

/**
 * The identities of this browser and the state of their vault.
 * `identities` is empty while `status` is "locked": callers should then offer `<VaultUnlock />`.
 */
export function useIdentities() {
  const snap = useSyncExternalStore(vault.subscribe, vault.getSnapshot);

  useEffect(() => {
    // another tab added an identity or changed the passphrase
    const onStorage = (e: StorageEvent) => {
      if (e.key === VAULT_KEY || e.key === null) void vault.sync();
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  return { ...snap, locked: snap.status === "locked", vault };
}

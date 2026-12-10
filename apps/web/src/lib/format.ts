import { isChronosError } from "@guiamia/chronos-core";

/** Splits a remaining duration (seconds) into calendar-ish parts. */
export function splitDuration(totalSeconds: number) {
  const s = Math.max(0, Math.floor(totalSeconds));
  return {
    days: Math.floor(s / 86400),
    hours: Math.floor((s % 86400) / 3600),
    minutes: Math.floor((s % 3600) / 60),
    seconds: s % 60,
  };
}

export const pad2 = (n: number) => String(n).padStart(2, "0");

export function formatDate(d: Date | string | number): string {
  return new Intl.DateTimeFormat("en-GB", {
    dateStyle: "long",
    timeStyle: "medium",
  }).format(new Date(d));
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export const shortHex = (h: string, n = 8) => (h.length > n * 2 + 3 ? `${h.slice(0, n + 2)}…${h.slice(-n)}` : h);

export const groupDigits = (n: number) => n.toLocaleString("en-GB").replace(/,/g, " ");

const MESSAGES: Record<string, string> = {
  LOCKED: "Not yet. The capsule is sealed until its unlock round; nobody can open it before then.",
  NOT_RECIPIENT: "None of your identities is a recipient of this capsule.",
  THRESHOLD_NOT_MET: "Not enough shares: more recipients need to cooperate to open this capsule.",
  TAMPERED: "Integrity check failed: the capsule was modified or the data does not match.",
  INVALID_FORMAT: "Invalid format.",
  INVALID_ARGUMENT: "Invalid parameters.",
  WRONG_PASSPHRASE: "Wrong passphrase (or the encrypted data was modified).",
  NETWORK: "Could not get the required beacons from any relay. Check your connection.",
};

/** Plain-language explanation of an error (keeps the technical detail as a suffix). */
export function explainError(e: unknown): string {
  if (isChronosError(e)) {
    const base = MESSAGES[e.code] ?? "Error.";
    return e.code === "LOCKED" || e.code === "NETWORK" || e.code === "WRONG_PASSPHRASE" ? base : `${base} (${e.message})`;
  }
  return e instanceof Error ? e.message : String(e);
}

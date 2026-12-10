export type ChronosErrorCode =
  | "LOCKED" // unlock round not reached yet
  | "NOT_RECIPIENT" // none of the supplied identities can open a key slot
  | "THRESHOLD_NOT_MET" // fewer shares than the policy threshold
  | "TAMPERED" // integrity / authenticity check failed
  | "INVALID_FORMAT" // malformed capsule, key or share
  | "INVALID_ARGUMENT"
  | "WRONG_PASSPHRASE" // an encrypted identity could not be unlocked
  | "NETWORK"; // no beacon relay could serve the request

export class ChronosError extends Error {
  readonly code: ChronosErrorCode;
  readonly details?: Record<string, unknown>;
  constructor(code: ChronosErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "ChronosError";
    this.code = code;
    this.details = details;
  }
}

export const isChronosError = (e: unknown, code?: ChronosErrorCode): e is ChronosError =>
  e instanceof ChronosError && (code === undefined || e.code === code);

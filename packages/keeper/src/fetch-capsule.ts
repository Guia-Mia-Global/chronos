import { ChronosError, fromBase64, fromUtf8, parseCapsule, type Capsule } from "@guiamia/chronos-core";

export interface FetchOptions {
  ipfsGateway?: string;
  arweaveGateway?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  /** Max bytes accepted from remote URIs. */
  maxBytes?: number;
}

/** Resolves a capsule URI (data:, https://, ipfs://, ar://) and parses the capsule JSON. */
export async function fetchCapsule(uri: string, opts: FetchOptions = {}): Promise<Capsule> {
  return parseCapsule(fromUtf8(await fetchUri(uri, opts)));
}

export async function fetchUri(uri: string, opts: FetchOptions = {}): Promise<Uint8Array> {
  if (uri.startsWith("data:")) return decodeDataUri(uri);
  const url = resolveUrl(uri, opts);
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), opts.timeoutMs ?? 15_000);
  try {
    const res = await (opts.fetch ?? fetch)(url, { signal: ctl.signal });
    if (!res.ok) throw new ChronosError("NETWORK", `GET ${url} -> HTTP ${res.status}`);
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length > (opts.maxBytes ?? 50 * 1024 * 1024)) throw new ChronosError("INVALID_ARGUMENT", "capsule too large");
    return buf;
  } finally {
    clearTimeout(timer);
  }
}

export function resolveUrl(uri: string, opts: FetchOptions = {}): string {
  if (uri.startsWith("ipfs://")) {
    const gw = (opts.ipfsGateway ?? "https://ipfs.io/ipfs/").replace(/\/?$/, "/");
    return gw + uri.slice("ipfs://".length).replace(/^ipfs\//, "");
  }
  if (uri.startsWith("ar://")) {
    const gw = (opts.arweaveGateway ?? "https://arweave.net/").replace(/\/?$/, "/");
    return gw + uri.slice("ar://".length);
  }
  if (uri.startsWith("https://") || uri.startsWith("http://")) return uri;
  throw new ChronosError("INVALID_ARGUMENT", `unsupported capsule URI scheme: ${uri.slice(0, 16)}`);
}

export function decodeDataUri(uri: string): Uint8Array {
  const comma = uri.indexOf(",");
  if (comma < 0) throw new ChronosError("INVALID_FORMAT", "malformed data: URI");
  const meta = uri.slice(5, comma);
  const body = uri.slice(comma + 1);
  return meta.endsWith(";base64") ? fromBase64(body) : new TextEncoder().encode(decodeURIComponent(body));
}

/** Convenience for capsule creators: inline a capsule as a data: URI (small capsules only). */
export function toDataUri(capsuleJson: string): string {
  const bytes = new TextEncoder().encode(capsuleJson);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `data:application/json;base64,${btoa(bin)}`;
}

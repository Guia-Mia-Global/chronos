export function downloadBytes(data: Uint8Array | string, filename: string, mime = "application/octet-stream") {
  const blob = new Blob([typeof data === "string" ? data : new Uint8Array(data)], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/**
 * This browser's localStorage, or null where there is none: outside a browser, or when site data is
 * blocked (some browsers then throw on the mere access).
 */
export function browserStorage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null;
  }
}

export async function readFileBytes(file: File): Promise<Uint8Array> {
  return new Uint8Array(await file.arrayBuffer());
}

export function slugify(s: string): string {
  return (
    s
      .normalize("NFD")
      .replace(/[̀-ͯ]/g, "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 48) || "capsule"
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

/** Decides how to preview opened content. */
export function previewKind(mime: string | undefined, data: Uint8Array): "text" | "image" | "binary" {
  if (mime?.startsWith("image/")) return "image";
  if (mime && (mime.startsWith("text/") || mime === "application/json")) return "text";
  if (!mime) {
    // heuristic: valid UTF-8 without NULs is text
    try {
      const s = new TextDecoder("utf-8", { fatal: true }).decode(data.subarray(0, 4096));
      return s.includes("\u0000") ? "binary" : "text";
    } catch {
      return "binary";
    }
  }
  return "binary";
}

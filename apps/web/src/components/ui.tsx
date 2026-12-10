import { useEffect, useRef, useState, type ReactNode } from "react";
import { copyText } from "../lib/files";

export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export const nextPaint = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 30));

export function PageHeader({ title, lede }: { title: ReactNode; lede?: ReactNode }) {
  return (
    <header className="rise mb-10">
      <h1 className="font-display text-4xl leading-tight text-fg md:text-5xl">{title}</h1>
      {lede && <p className="mt-3 max-w-2xl text-[0.98rem] leading-relaxed text-fg-muted">{lede}</p>}
    </header>
  );
}

export function Label({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="mb-2 flex items-baseline justify-between gap-4">
      <span className="eyebrow">{children}</span>
      {hint && <span className="text-xs text-fg-faint">{hint}</span>}
    </div>
  );
}

export function Badge({ tone, children }: { tone: "ok" | "bad" | "neutral" | "warn"; children: ReactNode }) {
  const tones = {
    ok: "border-ok/50 text-ok",
    bad: "border-danger/60 text-danger",
    warn: "border-brand/50 text-brand",
    neutral: "border-line text-fg-faint",
  } as const;
  const dot = { ok: "bg-ok", bad: "bg-danger", warn: "bg-brand", neutral: "bg-fg-faint" }[tone];
  return (
    <span className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 font-mono text-[0.66rem] tracking-wider ${tones[tone]}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
      {children}
    </span>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="btn !px-3 !py-1.5"
      onClick={async () => {
        if (await copyText(text)) {
          setDone(true);
          setTimeout(() => setDone(false), 1400);
        }
      }}
    >
      {done ? "Copied ✓" : label}
    </button>
  );
}

export function Notice({ tone = "neutral", children }: { tone?: "neutral" | "bad" | "ok" | "warn"; children: ReactNode }) {
  const c = {
    neutral: "border-line text-fg-muted",
    bad: "border-danger/50 text-danger bg-danger/5",
    warn: "border-warn/50 text-warn bg-warn/5",
    ok: "border-ok/50 text-ok bg-ok/5",
  }[tone];
  return <div className={`rounded-xl border-l-2 border px-4 py-3 text-sm leading-relaxed ${c}`}>{children}</div>;
}

export function KV({ k, children, mono = true }: { k: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="grid gap-1 border-b border-line/60 py-3 last:border-0 sm:grid-cols-[10rem_1fr] sm:gap-6">
      <dt className="eyebrow pt-0.5">{k}</dt>
      <dd className={mono ? "mono-break text-[0.8rem] text-fg" : "text-sm text-fg"}>{children}</dd>
    </div>
  );
}

export function Dropzone({
  onFile,
  accept,
  children,
}: {
  onFile: (f: File) => void;
  accept?: string;
  children: ReactNode;
}) {
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  return (
    <div
      role="button"
      tabIndex={0}
      onClick={() => input.current?.click()}
      onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && input.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        const f = e.dataTransfer.files[0];
        if (f) onFile(f);
      }}
      className={`group relative flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-6 py-10 text-center transition-colors ${
        over ? "border-brand bg-brand/5" : "border-line hover:border-brand/60"
      }`}
    >
      <input
        ref={input}
        type="file"
        accept={accept}
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) onFile(f);
          e.target.value = "";
        }}
      />
      {children}
    </div>
  );
}

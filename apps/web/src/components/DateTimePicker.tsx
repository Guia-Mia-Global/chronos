import { useMemo, useRef, useState } from "react";
import { Select, useDismiss } from "./Select";

/** Value format matches <input type="datetime-local">: "YYYY-MM-DDTHH:mm" in local time. */
const pad = (n: number) => String(n).padStart(2, "0");
const toValue = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
const parse = (v: string) => {
  const d = new Date(v);
  return isNaN(d.getTime()) ? new Date() : d;
};
const sameDay = (a: Date, b: Date) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

const WEEKDAYS = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const monthFmt = new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric" });
const displayFmt = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeStyle: "short" });
const dayFmt = new Intl.DateTimeFormat("en-GB", { dateStyle: "full" });

const HOURS = Array.from({ length: 24 }, (_, h) => ({ value: pad(h), label: pad(h) }));
const MINUTES = Array.from({ length: 60 }, (_, m) => ({ value: pad(m), label: pad(m) }));

const Arrow = ({ dir }: { dir: "left" | "right" }) => (
  <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
    <path d={dir === "left" ? "M10 4L6 8l4 4" : "M6 4l4 4-4 4"} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

const CalendarIcon = () => (
  <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true" className="shrink-0 text-fg-faint">
    <rect x="2.5" y="3.5" width="13" height="12" rx="2" fill="none" stroke="currentColor" strokeWidth="1.4" />
    <path d="M2.5 7.5h13M6 2v3M12 2v3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
  </svg>
);

export function DateTimePicker({ value, onChange, id }: { value: string; onChange: (v: string) => void; id?: string }) {
  const current = parse(value);
  const [open, setOpen] = useState(false);
  const [view, setView] = useState(() => new Date(current.getFullYear(), current.getMonth(), 1));
  const root = useRef<HTMLDivElement>(null);
  useDismiss(open, () => setOpen(false), root);

  const today = new Date();
  const startOfToday = new Date(today.getFullYear(), today.getMonth(), today.getDate());

  const days = useMemo(() => {
    const first = new Date(view.getFullYear(), view.getMonth(), 1);
    const offset = (first.getDay() + 6) % 7; // Monday-first
    return Array.from({ length: 42 }, (_, i) => new Date(view.getFullYear(), view.getMonth(), 1 - offset + i));
  }, [view]);

  const setPart = (patch: { date?: Date; h?: string; m?: string }) => {
    const d = new Date(current);
    if (patch.date) d.setFullYear(patch.date.getFullYear(), patch.date.getMonth(), patch.date.getDate());
    if (patch.h) d.setHours(Number(patch.h));
    if (patch.m) d.setMinutes(Number(patch.m));
    onChange(toValue(d));
  };

  const canGoBack = new Date(view.getFullYear(), view.getMonth(), 1) > new Date(today.getFullYear(), today.getMonth(), 1);

  return (
    <div ref={root} className="relative">
      <button
        type="button"
        id={id}
        aria-haspopup="dialog"
        aria-expanded={open}
        onClick={() => {
          setView(new Date(current.getFullYear(), current.getMonth(), 1));
          setOpen((o) => !o);
        }}
        className={`field flex items-center justify-between gap-3 text-left ${open ? "!border-brand" : ""}`}
      >
        <span>{displayFmt.format(current)}</span>
        <CalendarIcon />
      </button>

      {open && (
        <div role="dialog" aria-label="Choose date and time" className="absolute z-50 mt-1.5 w-[19rem] rounded-xl border border-line bg-surface p-4 shadow-soft">
          <div className="mb-3 flex items-center justify-between">
            <button
              type="button"
              aria-label="Previous month"
              disabled={!canGoBack}
              onClick={() => setView(new Date(view.getFullYear(), view.getMonth() - 1, 1))}
              className="rounded-lg p-1.5 text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg disabled:opacity-30"
            >
              <Arrow dir="left" />
            </button>
            <div className="text-sm font-semibold text-fg first-letter:uppercase">{monthFmt.format(view)}</div>
            <button
              type="button"
              aria-label="Next month"
              onClick={() => setView(new Date(view.getFullYear(), view.getMonth() + 1, 1))}
              className="rounded-lg p-1.5 text-fg-muted transition-colors hover:bg-surface-2 hover:text-fg"
            >
              <Arrow dir="right" />
            </button>
          </div>

          <div className="grid grid-cols-7 gap-1 text-center">
            {WEEKDAYS.map((w) => (
              <div key={w} className="pb-1 text-[0.7rem] font-semibold text-fg-faint">
                {w}
              </div>
            ))}
            {days.map((d) => {
              const inMonth = d.getMonth() === view.getMonth();
              const past = d < startOfToday;
              const isSel = sameDay(d, current);
              const isToday = sameDay(d, today);
              return (
                <button
                  key={d.toISOString()}
                  type="button"
                  disabled={past}
                  aria-label={dayFmt.format(d)}
                  aria-pressed={isSel}
                  onClick={() => setPart({ date: d })}
                  className={`h-9 rounded-lg text-sm transition-colors disabled:cursor-not-allowed disabled:opacity-30 ${
                    isSel
                      ? "bg-brand-strong font-semibold text-white"
                      : `${inMonth ? "text-fg" : "text-fg-faint"} hover:bg-brand-soft ${isToday ? "font-semibold text-brand-strong ring-1 ring-brand/40 ring-inset" : ""}`
                  }`}
                >
                  {d.getDate()}
                </button>
              );
            })}
          </div>

          <div className="mt-4 flex items-center gap-2 border-t border-line pt-4">
            <span className="mr-auto text-sm text-fg-muted">Time</span>
            <Select aria-label="Hour" value={pad(current.getHours())} options={HOURS} onChange={(h) => setPart({ h })} className="w-20" listClassName="!min-w-0 bottom-full mb-1.5" />
            <span className="text-fg-faint">:</span>
            <Select aria-label="Minutes" value={pad(current.getMinutes())} options={MINUTES} onChange={(m) => setPart({ m })} className="w-20" listClassName="!min-w-0 bottom-full mb-1.5" />
          </div>

          <button type="button" onClick={() => setOpen(false)} className="btn btn-primary mt-4 w-full">
            Done
          </button>
        </div>
      )}
    </div>
  );
}

import { useEffect, useId, useRef, useState, type ReactNode } from "react";

export interface SelectOption<T extends string> {
  value: T;
  label: ReactNode;
}

/** Closes a popover on outside click or Escape. */
export function useDismiss(open: boolean, close: () => void, ref: React.RefObject<HTMLElement | null>) {
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) close();
    };
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && close();
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open, close, ref]);
}

export const Chevron = ({ open }: { open?: boolean }) => (
  <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" className={`shrink-0 text-fg-faint transition-transform duration-150 ${open ? "rotate-180" : ""}`}>
    <path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

const Check = () => (
  <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true" className="shrink-0">
    <path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

/** Accessible single-select listbox styled like the rest of the form fields. */
export function Select<T extends string>({
  value,
  onChange,
  options,
  id,
  className = "",
  listClassName = "",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledby,
}: {
  value: T;
  onChange: (v: T) => void;
  options: SelectOption<T>[];
  id?: string;
  className?: string;
  listClassName?: string;
  "aria-label"?: string;
  "aria-labelledby"?: string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const listId = useId();
  const selectedIndex = Math.max(
    0,
    options.findIndex((o) => o.value === value),
  );
  const selected = options[selectedIndex];

  useDismiss(open, () => setOpen(false), root);

  useEffect(() => {
    if (!open) return;
    setActive(selectedIndex);
    // keep the selected option in view for long lists (hours, minutes)
    requestAnimationFrame(() => list.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" }));
  }, [open, selectedIndex]);

  const commit = (i: number) => {
    const o = options[i];
    if (o) onChange(o.value);
    setOpen(false);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) {
        e.preventDefault();
        setOpen(true);
      }
      return;
    }
    const move = (i: number) => {
      e.preventDefault();
      const n = Math.min(options.length - 1, Math.max(0, i));
      setActive(n);
      list.current?.children[n]?.scrollIntoView({ block: "nearest" });
    };
    if (e.key === "ArrowDown") move(active + 1);
    else if (e.key === "ArrowUp") move(active - 1);
    else if (e.key === "Home") move(0);
    else if (e.key === "End") move(options.length - 1);
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      commit(active);
    } else if (e.key === "Tab") setOpen(false);
  };

  return (
    <div ref={root} className={`relative ${className}`}>
      <button
        type="button"
        id={id}
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-activedescendant={open ? `${listId}-${active}` : undefined}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledby}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={onKeyDown}
        className={`field flex items-center justify-between gap-3 text-left ${open ? "!border-brand" : ""}`}
      >
        <span className="truncate">{selected?.label}</span>
        <Chevron open={open} />
      </button>
      {open && (
        <ul
          ref={list}
          id={listId}
          role="listbox"
          className={`absolute z-50 mt-1.5 max-h-64 w-full min-w-max overflow-auto rounded-xl border border-line bg-surface p-1 shadow-soft ${listClassName}`}
        >
          {options.map((o, i) => {
            const isSel = o.value === value;
            return (
              <li
                key={o.value}
                id={`${listId}-${i}`}
                role="option"
                aria-selected={isSel}
                onPointerEnter={() => setActive(i)}
                onClick={() => commit(i)}
                className={`flex cursor-pointer items-center justify-between gap-4 rounded-lg px-3 py-2 text-sm transition-colors ${
                  isSel ? "text-brand-strong font-medium" : "text-fg"
                } ${i === active ? "bg-brand-soft" : ""}`}
              >
                <span>{o.label}</span>
                {isSel && <Check />}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

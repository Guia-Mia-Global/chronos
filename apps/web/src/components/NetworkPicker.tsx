import { useRef, useState } from "react";
import { MAX_TIME_LOCKS, QUICKNET, fromUtf8, type BeaconNetwork } from "@guiamia/chronos-core";
import { readFileBytes } from "../lib/files";
import { explainError, shortHex } from "../lib/format";
import { forgetNetwork, parseNetworks, rememberNetwork, useAddedNetworks } from "../lib/networks";
import { Chevron, Select } from "./Select";

/** Default of the core when no threshold is given: a majority of the networks. */
export const majority = (n: number) => Math.floor(n / 2) + 1;

/**
 * Optional control of the Seal page: lock the capsule to more beacon networks than quicknet,
 * and choose how many of them must emit their round. Closed and untouched, it changes nothing.
 */
export function NetworkPicker({
  selected,
  onSelected,
  threshold,
  onThreshold,
}: {
  /** chainHash of the networks chosen in addition to quicknet. */
  selected: string[];
  onSelected: (next: string[]) => void;
  /** Networks required to open, already clamped to the number chosen. */
  threshold: number;
  onThreshold: (n: number) => void;
}) {
  const added = useAddedNetworks();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);

  const chosen = added.filter((n) => selected.includes(n.chainHash));
  const total = 1 + chosen.length;

  const addFrom = (sources: string[]) => {
    setError(null);
    try {
      const nets = sources.flatMap(parseNetworks).filter((n) => n.chainHash !== QUICKNET.chainHash);
      if (nets.length === 0) throw new Error("That network is already included: it is quicknet, the default network.");
      const next = [...new Set([...selected, ...nets.map((n) => n.chainHash)])];
      if (1 + next.length > MAX_TIME_LOCKS) throw new Error(`A capsule can be locked to at most ${MAX_TIME_LOCKS} networks.`);
      nets.forEach(rememberNetwork);
      onSelected(next);
      setText("");
    } catch (e) {
      setError(explainError(e));
    }
  };

  const toggle = (net: BeaconNetwork) => {
    setError(null);
    if (selected.includes(net.chainHash)) onSelected(selected.filter((h) => h !== net.chainHash));
    else if (total >= MAX_TIME_LOCKS) setError(`A capsule can be locked to at most ${MAX_TIME_LOCKS} networks.`);
    else onSelected([...selected, net.chainHash]);
  };

  return (
    <div className="mt-4 rounded-xl border border-line">
      <button type="button" className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left" aria-expanded={open} onClick={() => setOpen(!open)}>
        <span className="text-sm text-fg-muted">
          <span className="eyebrow mr-2">Advanced</span>
          {total === 1 ? "Locked to quicknet, the default public network" : `Locked to ${threshold} of ${total} beacon networks`}
        </span>
        <Chevron open={open} />
      </button>

      {open && (
        <div className="space-y-3 border-t border-line px-4 py-4">
          <p className="text-xs leading-relaxed text-fg-faint">
            You can also require the round of other beacon networks. Paste or load the <code className="font-mono">network.json</code> each
            network publishes; its parameters travel inside the capsule.
          </p>

          <div className="flex flex-wrap items-center gap-2">
            <span className="chip cursor-default" data-on="true" title={QUICKNET.chainHash}>
              quicknet
            </span>
            {added.map((n) => (
              <span key={n.chainHash} className="inline-flex items-center">
                <button
                  type="button"
                  className="chip !rounded-r-none"
                  data-on={selected.includes(n.chainHash)}
                  title={`${shortHex(n.chainHash, 6)} · one round every ${n.period} s · ${n.relays.length} relay(s)`}
                  onClick={() => toggle(n)}
                >
                  {n.name || shortHex(n.chainHash, 4)}
                </button>
                <button
                  type="button"
                  className="chip !rounded-l-none !border-l-0 !px-2"
                  aria-label={`Forget network ${n.name}`}
                  title="Forget this network"
                  onClick={() => {
                    onSelected(selected.filter((h) => h !== n.chainHash));
                    forgetNetwork(n.chainHash);
                  }}
                >
                  ×
                </button>
              </span>
            ))}
          </div>

          <textarea
            className="field min-h-16 font-mono text-[0.7rem]"
            placeholder='{"name": "…", "chainHash": "…", "publicKey": "…", "period": 30, "genesisTime": …, "scheme": "bls12381-g1sig-rfc9380", "relays": ["https://…"]}'
            aria-label="network.json of a beacon network"
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <div className="flex flex-wrap gap-2">
            <button type="button" className="btn !px-3 !py-1.5" disabled={!text.trim()} onClick={() => addFrom([text])}>
              Add network
            </button>
            <button type="button" className="btn !px-3 !py-1.5" onClick={() => file.current?.click()}>
              Load network.json…
            </button>
            <input
              ref={file}
              type="file"
              accept=".json,application/json"
              multiple
              className="hidden"
              onChange={async (e) => {
                const files = [...(e.target.files ?? [])];
                e.target.value = "";
                if (files.length) addFrom(await Promise.all(files.map(async (f) => fromUtf8(await readFileBytes(f)))));
              }}
            />
          </div>
          {error && <p className="text-xs text-danger">{error}</p>}

          {total > 1 && (
            <>
              <div className="flex items-center gap-3">
                <span className="text-sm text-fg-muted">Require</span>
                <Select
                  aria-label="Networks required to open"
                  className="w-20"
                  listClassName="!min-w-0"
                  value={String(threshold)}
                  onChange={(v) => onThreshold(Number(v))}
                  options={Array.from({ length: total }, (_, i) => ({ value: String(i + 1), label: String(i + 1) }))}
                />
                <span className="text-sm text-fg-muted">of {total} networks.</span>
              </div>
              <p className="text-xs leading-relaxed text-fg-faint">
                The capsule opens once {threshold} of the {total} networks have emitted their round. Opening it early would take compromising{" "}
                {threshold === 1 ? "just one" : `${threshold}`} of them; making it impossible to open would take {total - threshold + 1} of them
                stopping for good.
              </p>
            </>
          )}
        </div>
      )}
    </div>
  );
}

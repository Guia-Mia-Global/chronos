import { currentRound, QUICKNET, roundTime } from "@guiamia/chronos-core";
import { groupDigits } from "../lib/format";
import { useNow } from "./ui";

export function Dial({ size = 280 }: { size?: number }) {
  const now = useNow(250);
  const round = currentRound(QUICKNET, now);
  const into = (now - roundTime(round)) / (QUICKNET.period * 1000); // 0..1 progress within the round
  const handAngle = ((round % 20) / 20) * 360;
  const r = 120;
  const ticks = Array.from({ length: 60 }, (_, i) => i);

  return (
    <figure className="relative mx-auto flex w-fit flex-col items-center md:mx-0" aria-label={`Current quicknet round: ${round}`}>
      <svg width={size} height={size} viewBox="-150 -150 300 300" className="overflow-visible">
        <circle r={142} fill="#ffffff" stroke="#d6dccd" strokeWidth="1" />
        <g className="spin-slow">
          <circle r={136} fill="none" stroke="#80a43e" strokeOpacity=".35" strokeDasharray="1 7" strokeWidth="6" />
        </g>
        <circle r={r} fill="#1b2433" />
        {ticks.map((i) => {
          const major = i % 3 === 0; // every 3 ticks = 1 quicknet round (20 rounds per turn)
          const a = (i / 60) * Math.PI * 2;
          const r1 = r - (major ? 16 : 8);
          return (
            <line
              key={i}
              x1={Math.sin(a) * r1}
              y1={-Math.cos(a) * r1}
              x2={Math.sin(a) * (r - 4)}
              y2={-Math.cos(a) * (r - 4)}
              stroke={major ? "#a3c769" : "#4a556a"}
              strokeWidth={major ? 1.8 : 0.9}
            />
          );
        })}
        {["XII", "III", "VI", "IX"].map((n, i) => {
          const a = (i / 4) * Math.PI * 2;
          return (
            <text
              key={n}
              x={Math.sin(a) * 82}
              y={-Math.cos(a) * 82 + 6}
              textAnchor="middle"
              fontFamily="Audiowide, sans-serif"
              fontSize="15"
              fill="#c5cdd9"
            >
              {n}
            </text>
          );
        })}
        <circle
          r={52}
          fill="none"
          stroke="#80a43e"
          strokeOpacity=".8"
          strokeWidth="2.5"
          strokeDasharray={`${Math.min(1, Math.max(0, into)) * 2 * Math.PI * 52} 999`}
          transform="rotate(-90)"
        />
        <g style={{ transform: `rotate(${handAngle}deg)`, transition: "transform .4s ease-out" }}>
          <line y1={18} y2={-104} stroke="#ffffff" strokeWidth="2.4" strokeLinecap="round" />
          <circle cy={-104} r={3.2} fill="#a3c769" />
        </g>
        <circle r={6} fill="#80a43e" />
        <circle r={2} fill="#1b2433" />
      </svg>
      <figcaption className="mt-3 text-center">
        <div className="eyebrow">quicknet round</div>
        <div className="mt-0.5 font-mono text-xl font-medium text-brand-strong tabular-nums">
          <span key={round} className="tick-pulse inline-block">
            {groupDigits(round)}
          </span>
        </div>
      </figcaption>
    </figure>
  );
}

export function Countdown({ seconds }: { seconds: number }) {
  const s = Math.max(0, Math.floor(seconds));
  const parts = [
    { v: Math.floor(s / 86400), l: "days" },
    { v: Math.floor((s % 86400) / 3600), l: "hours" },
    { v: Math.floor((s % 3600) / 60), l: "min" },
    { v: s % 60, l: "sec" },
  ];
  return (
    <div className="flex items-end gap-3 sm:gap-5" role="timer" aria-live="off">
      {parts.map((p, i) => (
        <div key={p.l} className="flex items-end gap-3 sm:gap-5">
          <div className="text-center">
            <div className="font-mono text-3xl font-medium text-fg tabular-nums sm:text-5xl">
              {i === 0 ? p.v : String(p.v).padStart(2, "0")}
            </div>
            <div className="eyebrow mt-1">{p.l}</div>
          </div>
          {i < parts.length - 1 && <span className="pb-6 font-mono text-3xl text-brand-bright">:</span>}
        </div>
      ))}
    </div>
  );
}

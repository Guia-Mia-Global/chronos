import { lazy, Suspense, useEffect, useState } from "react";
import type { Capsule } from "@guiamia/chronos-core";
import { Dial } from "./components/Dial";
import { SealPage } from "./pages/Seal";
import { OpenPage } from "./pages/Open";
import { IdentitiesPage } from "./pages/Identities";
import { ProtocolPage } from "./pages/Protocol";
const OnchainPage = lazy(() => import("./pages/Onchain").then((m) => ({ default: m.OnchainPage })));

const ROUTES = [
  { id: "seal", label: "Seal" },
  { id: "open", label: "Open" },
  { id: "identities", label: "Identities" },
  { id: "protocol", label: "Protocol" },
  { id: "onchain", label: "On-chain" },
] as const;
type Route = (typeof ROUTES)[number]["id"];

const readRoute = (): Route => {
  const h = window.location.hash.replace(/^#\/?/, "");
  return (ROUTES.find((r) => r.id === h)?.id ?? "seal") as Route;
};

export function App() {
  const [route, setRoute] = useState<Route>(readRoute);
  const [lastSealed, setLastSealed] = useState<Capsule | null>(null);

  useEffect(() => {
    const on = () => {
      setRoute(readRoute());
      window.scrollTo({ top: 0, behavior: "smooth" });
    };
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);

  return (
    <div className="mx-auto flex min-h-screen max-w-[1240px] flex-col px-4 sm:px-8">
      <header className="flex flex-col gap-6 pt-8 pb-6 md:flex-row md:items-center md:justify-between">
        <a href="#/seal" className="flex items-center gap-4" aria-label="GMG Chronos, home">
          <img src={`${import.meta.env.BASE_URL}gmg-logo.webp`} alt="GuíaMía Global" className="h-12 w-auto" />
          <span className="border-l border-line pl-4 font-display text-3xl text-fg md:text-4xl">Chronos</span>
        </a>
        <Dial size={140} />
      </header>

      <nav className="sticky top-0 z-40 -mx-4 mb-12 border-b border-line bg-surface px-4 sm:-mx-8 sm:px-8" aria-label="Sections">
        <ul className="flex gap-1 overflow-x-auto overflow-y-hidden">
          {ROUTES.map((r) => {
            const on = r.id === route;
            return (
              <li key={r.id}>
                <a
                  href={`#/${r.id}`}
                  aria-current={on ? "page" : undefined}
                  className={`relative block px-3 py-4 text-sm font-medium whitespace-nowrap transition-colors sm:px-4 ${
                    on ? "text-brand-strong" : "text-fg-muted hover:text-fg"
                  }`}
                >
                  {r.label}
                  {on && <span className="absolute inset-x-3 -bottom-px h-0.5 bg-brand-bright sm:inset-x-4" />}
                </a>
              </li>
            );
          })}
        </ul>
      </nav>

      <main key={route} className="w-full flex-1 pb-24">
        {route === "seal" && <SealPage onSealed={setLastSealed} />}
        {route === "open" && <OpenPage initial={lastSealed} />}
        {route === "identities" && <IdentitiesPage />}
        {route === "protocol" && <ProtocolPage />}
        {route === "onchain" && (
          <Suspense fallback={<div className="eyebrow">Loading…</div>}>
            <OnchainPage initial={lastSealed} />
          </Suspense>
        )}
      </main>
    </div>
  );
}

import { useEffect, useState } from "react";
import type { Health } from "./api";
import { Benchmark } from "./components/Benchmark";
import { Demo } from "./components/Demo";
import { useOperator } from "./operator";
import { type Live, useLive } from "./useLive";

const TABS = [
  ["#demo", "Live demo"],
  ["#benchmark", "Benchmark results"],
] as const;

function useHash(): string {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const update = () => setHash(location.hash);
    window.addEventListener("hashchange", update);
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return hash === "#benchmark" ? hash : "#demo";
}

function trouble(h: Health): string {
  const down = [
    [!h.database, "database"],
    [!h.mqtt, "message broker"],
    [!h.step_ca, "step-ca"],
    [!h.llm, "LLM"],
  ]
    .filter(([bad]) => bad)
    .map(([, name]) => name);
  return down.length > 0 ? `Not available: ${down.join(", ")}` : `ML model: ${h.ml_model}`;
}

function System({ live }: { live: Live }) {
  const h = live.health;
  const bad = live.problem || !h || h.status !== "ok";
  const text = !h || live.problem ? live.problem || "Connecting" : bad ? trouble(h) : "All services up";
  return (
    <span className="flex items-center gap-2">
      <span aria-hidden className={`size-2.5 rounded-full ${bad ? "bg-framing" : "bg-[#4cc38a]"}`} />
      {text}
      {!live.streaming && !live.problem && h && ", updates every 10 s"}
    </span>
  );
}

export function App() {
  const live = useLive();
  const tab = useHash();
  const { operator, openSignIn, signOut } = useOperator();
  return (
    <div className={`flex min-h-screen flex-col ${tab === "#demo" ? "xl:h-screen" : ""}`}>
      <header className="flex flex-wrap items-center gap-x-8 gap-y-2 bg-ink px-5 py-2.5 text-white">
        <h1 className="text-2xl font-bold">Frame or Evade?</h1>
        <nav className="flex gap-1">
          {TABS.map(([hash, name]) => (
            <a
              key={hash}
              href={hash}
              aria-current={tab === hash ? "page" : undefined}
              className={`rounded-md px-3 py-1 font-semibold ${tab === hash ? "bg-white text-ink" : "hover:bg-white/15"}`}
            >
              {name}
            </a>
          ))}
        </nav>
        <div className="ml-auto flex flex-wrap items-center gap-x-6 gap-y-1">
          <System live={live} />
          {operator ? (
            <button className="underline underline-offset-2" onClick={signOut}>
              Sign out {operator.name}
            </button>
          ) : (
            <button className="btn text-ink" onClick={openSignIn}>
              Operator sign-in
            </button>
          )}
        </div>
      </header>
      {tab === "#benchmark" ? <Benchmark /> : <Demo live={live} />}
    </div>
  );
}

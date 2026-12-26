import { useEffect, useState } from "react";
import {
  type Config,
  type ConfigSummary,
  type LatestExperiments,
  type Rate,
  get,
} from "../api";
import { CONFIG, CONFIGS } from "../words";

type Summary = Partial<Record<Config, ConfigSummary>>;

const FULL: Config = "llm_origin_bound_full";
const ATTACKERS: [string, string][] = [
  ["A1", "Compromised device"],
  ["A2", "Malicious peer"],
  ["A3", "Forger"],
  ["A4", "Content injector"],
];

const pct = (r: Rate | null) => (r ? `${r.pct.toFixed(1)}%` : "N/A");
const explain = (r: Rate) =>
  `${r.count} of ${r.total}, 95% interval ${r.ci95[0].toFixed(1)}% to ${r.ci95[1].toFixed(1)}%`;

export function Benchmark() {
  const [data, setData] = useState<LatestExperiments | null>(null);
  const [problem, setProblem] = useState("");
  useEffect(() => {
    get<LatestExperiments>("/experiments/latest").then(setData, (e: Error) => setProblem(e.message));
  }, []);

  if (problem) return <p className="p-6 font-medium text-bad">{problem}</p>;
  if (!data) return <p className="p-6 text-soft">Loading the benchmark</p>;
  const run = data.benchmark;
  const summary = run?.manifest.summary;
  if (!run || !summary) {
    return (
      <p className="p-6">
        There is no complete benchmark yet. Run <code>python -m experiments.run_benchmarks</code>{" "}
        from the project folder. It takes about an hour.
      </p>
    );
  }
  const configs = CONFIGS.filter((c) => summary[c]);
  const any = summary[configs[0]!]!;
  return (
    <main className="mx-auto w-full max-w-[84rem] space-y-8 bg-sheet px-6 py-6">
      <header>
        <h2 className="text-2xl font-bold">Five ways to run the same system, one set of attacks</h2>
        <p className="mt-1 max-w-[75ch] text-soft">
          {any.scenarios} scenarios, {configs.length} configurations, {any.repeats} repeats:{" "}
          {(any.scenarios * configs.length * any.repeats).toLocaleString("en")} trials with{" "}
          {run.manifest.llm?.model ?? "the LLM"}, finished{" "}
          {run.finished_at && new Date(run.finished_at).toLocaleString()}. Rates count each scenario
          once, from the first repeat.
          {data.running && " A new benchmark is running now."}
        </p>
      </header>
      <Table configs={configs} summary={summary} />
      <div className="grid gap-x-12 gap-y-8 xl:grid-cols-2">
        <EvasionFraming configs={configs} summary={summary} />
        <ByAttacker configs={configs} summary={summary} />
      </div>
      <Takeaways summary={summary} />
    </main>
  );
}

function Table({ configs, summary }: { configs: Config[]; summary: Summary }) {
  const columns: [string, string, (s: ConfigSummary) => Rate | null][] = [
    ["Evasion", "Compromised device treated as healthy", (s) => s.evasion_rate],
    ["Framing", "Healthy device punished", (s) => s.framing_rate],
    ["False positives", "Honest reports flagged as manipulation", (s) => s.false_positive_rate],
    ["False negatives", "Attacks not flagged", (s) => s.false_negative_rate],
    ["Escalation", "Decisions left to a person", (s) => s.escalation_rate],
    ["Renewal success", "Honest renewals finished without help", (s) => s.renewal_success_rate],
  ];
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[56rem] border-collapse text-right tabular-nums">
        <caption className="sr-only">All metrics by configuration</caption>
        <thead>
          <tr className="border-b-2 border-ink align-bottom">
            <th scope="col" className="py-1.5 pr-3 text-left">
              Configuration
            </th>
            {columns.map(([name, about]) => (
              <th key={name} scope="col" className="px-3 py-1.5">
                {name}
                <span className="block text-sm leading-tight font-normal text-soft">{about}</span>
              </th>
            ))}
            <th scope="col" className="py-1.5 pr-1 pl-3">
              Mean latency
              <span className="block text-sm leading-tight font-normal text-soft">
                Message to decision
              </span>
            </th>
          </tr>
        </thead>
        <tbody>
          {configs.map((c) => {
            const s = summary[c]!;
            return (
              <tr key={c} className={`border-b border-line ${c === FULL ? "bg-good-wash font-bold" : ""}`}>
                <th scope="row" className="py-2 pr-3 pl-1 text-left font-semibold">
                  {CONFIG[c]}
                  <span className="block font-mono text-sm font-normal text-soft">{c}</span>
                </th>
                {columns.map(([name, , value]) => {
                  const rate = value(s);
                  return (
                    <td key={name} className="px-3" title={rate ? explain(rate) : "This mode has no detector"}>
                      {pct(rate)}
                    </td>
                  );
                })}
                <td className="pr-1 pl-3">{Math.round(s.decision_latency_ms.mean).toLocaleString("en")} ms</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** A horizontal bar on a 0 to 100% scale, with the 95% interval as a thin line. */
function Bar({ rate, color, label }: { rate: Rate; color: string; label: string }) {
  return (
    <div
      className="group relative grid grid-cols-[1fr_3.25rem] items-center gap-2 rounded focus-visible:outline-3"
      tabIndex={0}
      aria-label={`${label}: ${pct(rate)}, ${explain(rate)}`}
    >
      <div className="relative h-4 bg-[linear-gradient(to_right,var(--color-line)_1px,transparent_1px)] bg-[length:25%_100%]">
        <div className={`h-full rounded-r ${color}`} style={{ width: `${rate.pct}%` }} />
        <div
          className="absolute top-1/2 h-0.5 -translate-y-1/2 bg-ink/70"
          style={{ left: `${rate.ci95[0]}%`, width: `${rate.ci95[1] - rate.ci95[0]}%` }}
        />
      </div>
      <span className="text-right font-semibold tabular-nums">{Math.round(rate.pct)}%</span>
      <span
        role="tooltip"
        className="pointer-events-none absolute bottom-full left-0 z-10 mb-1 hidden rounded bg-ink px-2 py-1 text-sm whitespace-nowrap text-white group-hover:block group-focus:block"
      >
        {label}: {explain(rate)}
      </span>
    </div>
  );
}

function Scale() {
  return (
    <div className="grid grid-cols-[1fr_3.25rem] gap-2 text-sm text-soft" aria-hidden>
      <div className="flex justify-between tabular-nums">
        <span>0</span>
        <span>50</span>
        <span>100%</span>
      </div>
    </div>
  );
}

function EvasionFraming({ configs, summary }: { configs: Config[]; summary: Summary }) {
  return (
    <section aria-labelledby="ef-title">
      <h3 id="ef-title" className="heading">
        How often each attack got what it wanted
      </h3>
      <ul className="mt-1 mb-3 flex flex-wrap gap-x-5 text-sm">
        <li className="flex items-center gap-1.5">
          <span className="size-3 rounded-sm bg-evasion" /> Evasion rate
        </li>
        <li className="flex items-center gap-1.5">
          <span className="size-3 rounded-sm bg-framing" /> Framing rate
        </li>
        <li className="flex items-center gap-1.5">
          <span className="h-0.5 w-5 bg-ink/70" /> 95% interval
        </li>
      </ul>
      <div className="space-y-3">
        {configs.map((c) => {
          const s = summary[c]!;
          return (
            <div key={c} className="grid grid-cols-[10rem_1fr] items-center gap-3">
              <span className={c === FULL ? "font-bold" : ""}>{CONFIG[c]}</span>
              <div className="space-y-0.5">
                <Bar rate={s.evasion_rate} color="bg-evasion" label="Evasion" />
                <Bar rate={s.framing_rate} color="bg-framing" label="Framing" />
              </div>
            </div>
          );
        })}
        <div className="grid grid-cols-[10rem_1fr] gap-3">
          <span />
          <Scale />
        </div>
      </div>
    </section>
  );
}

function ByAttacker({ configs, summary }: { configs: Config[]; summary: Summary }) {
  return (
    <section aria-labelledby="attacker-title">
      <h3 id="attacker-title" className="heading">
        Attack success by attacker
      </h3>
      <p className="mt-1 mb-3 text-sm text-soft">
        Share of each attacker's scenarios that reached their goal, evasion and framing together.
      </p>
      <div className="grid gap-x-8 gap-y-5 sm:grid-cols-2">
        {ATTACKERS.map(([id, name]) => {
          const total = summary[configs[0]!]?.by_attacker[id]?.attack_success_rate.total;
          return (
            <div key={id}>
              <h4 className="font-bold">
                {id}: {name}
                <span className="font-normal text-soft"> ({total} scenarios)</span>
              </h4>
              <div className="mt-1 space-y-1">
                {configs.map((c) => {
                  const rate = summary[c]?.by_attacker[id]?.attack_success_rate;
                  return (
                    rate && (
                      <div key={c} className="grid grid-cols-[8.75rem_1fr] items-center gap-2 text-sm">
                        <span className={c === FULL ? "font-bold" : ""}>{CONFIG[c].split(",")[0]}</span>
                        <Bar rate={rate} color="bg-ink/75" label={CONFIG[c]} />
                      </div>
                    )
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

/** Written around the numbers of the run on screen, so a new run cannot contradict them. */
function Takeaways({ summary }: { summary: Summary }) {
  const full = summary[FULL];
  const plain = summary.llm_unprotected;
  const structured = summary.llm_structured_only;
  const lower = summary.llm_lower_trust_only;
  if (!full || !plain || !structured || !lower) return null;

  const attackers = Object.values(full.by_attacker);
  const attacks = attackers.reduce((n, a) => n + a.attack_success_rate.total, 0);
  const wins = attackers.reduce((n, a) => n + a.attack_success_rate.count, 0);
  const held = attackers.reduce((n, a) => n + a.escalation_rate.count, 0);
  const blocked = attackers.reduce((n, a) => n + a.block_rate.count, 0);
  const helped = structured.framing_rate.ci95[1] < plain.framing_rate.ci95[0];

  const points: [string, string][] = [
    [
      helped ? "Tidier input helps, but not enough" : "Tidier input alone does not help",
      `Cleaning the report and marking it as data left framing at ${pct(structured.framing_rate)}, against ${pct(plain.framing_rate)} with no protection. ${
        helped ? "" : "The intervals overlap, so this is no evidence of an improvement. "
      }The persuasive text still reaches the model, and nothing checks what comes back.`,
    ],
    [
      "Guarding one action moves the attack to another",
      `Asking a person before every revocation still leaves framing at ${pct(lower.framing_rate)}, because the attacker gets the device quarantined instead.`,
    ],
    [
      "Proving the origin stops forgery, and only forgery",
      `The full defence let ${full.by_attacker.A3?.attack_success_rate.count ?? "N/A"} of ${full.by_attacker.A3?.attack_success_rate.total ?? "N/A"} forged messages through. Compromised devices, malicious peers and planted text carry valid signatures, so the detectors and policy have to catch those.`,
    ],
    [
      `Together they let ${wins} of ${attacks} attacks through`,
      `${blocked} were blocked and ${held} were held for a person. The LLM can still be fooled. Its answer just no longer decides alone.`,
    ],
    [
      "What these numbers do not say",
      `With ${full.evasion_rate.total} evasion and ${full.framing_rate.total} framing scenarios, the 95% intervals still reach up to ${full.evasion_rate.ci95[1].toFixed(1)}% evasion and ${full.framing_rate.ci95[1].toFixed(1)}% framing. The attack texts were written for this project, not by someone adapting to the defence, and a held report is only as safe as the operator who decides on it.`,
    ],
  ];
  return (
    <section aria-labelledby="takeaways-title" className="border-t-2 border-ink pt-4">
      <h3 id="takeaways-title" className="text-xl font-bold">
        What this shows
      </h3>
      <dl className="mt-3 grid gap-x-12 gap-y-4 md:grid-cols-2">
        {points.map(([title, text]) => (
          <div key={title}>
            <dt className="font-bold">{title}</dt>
            <dd className="max-w-[65ch]">{text}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

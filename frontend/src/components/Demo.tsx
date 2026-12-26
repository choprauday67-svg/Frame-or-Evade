import { useEffect, useState } from "react";
import { type LaunchResult, type Scenario, get } from "../api";
import { useOperator } from "../operator";
import { type Live, useDecision } from "../useLive";
import { ACTION, CONFIG, clock } from "../words";
import { Fleet, isClean } from "./Fleet";
import { Launcher, type Mode } from "./Launcher";
import { Alerts, Approvals } from "./Queue";
import { OutcomeBadge, Trace } from "./Trace";

interface Run {
  scenario: Scenario;
  mode: Mode;
  staged: boolean;
}

const OPPOSITE: Record<Mode, Mode> = {
  llm_unprotected: "llm_origin_bound_full",
  llm_origin_bound_full: "llm_unprotected",
};

export function Demo({ live }: { live: Live }) {
  const { act } = useOperator();
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [mode, setMode] = useState<Mode>("llm_unprotected");
  const [chosen, setChosen] = useState<Record<string, string>>({});
  const [resetFirst, setResetFirst] = useState(true);
  const [running, setRunning] = useState<string | null>(null);
  const [problem, setProblem] = useState("");
  // What this page launched, by decision ID
  const [runs, setRuns] = useState<Record<string, Run>>({});
  const [picked, setPicked] = useState<string | null>(null);
  const [version, setVersion] = useState(0);

  const demoMode = live.health?.demo_mode;
  useEffect(() => {
    if (!demoMode || scenarios.length > 0) return;
    let live = true;
    const load = () =>
      get<Scenario[]>("/demo/scenarios").then(
        (found) => {
          if (!live) return;
          setScenarios(found);
          setProblem("");
        },
        (error: Error) => live && setProblem(error.message),
      );
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, [demoMode, scenarios.length]);

  // Until something is chosen, follow the newest report.
  const shown = picked ?? live.decisions[0]?.decision_id ?? null;
  const detail = useDecision(shown, version);
  const run = shown ? runs[shown] : undefined;

  const changed = async () => {
    setVersion((v) => v + 1);
    await live.refresh();
  };

  const launch = async (scenario: Scenario, as: Mode) => {
    setRunning(scenario.id);
    setProblem("");
    setMode(as);
    try {
      const involved = live.devices.filter((d) => [scenario.sender, scenario.subject].includes(d.id));
      if (resetFirst) {
        for (const d of involved.filter((d) => !isClean(d))) await act(`/devices/${d.id}/reset`);
      }
      const { decision, certificate_staged } = await act<LaunchResult>("/demo/launch", {
        operator: undefined, // this endpoint does not take a name
        scenario_id: scenario.id,
        pipeline_config: as,
      });
      setRuns((r) => ({
        ...r,
        [decision.decision_id]: { scenario, mode: as, staged: certificate_staged },
      }));
      setPicked(decision.decision_id);
    } catch (error) {
      setProblem((error as Error).message);
    }
    setRunning(null);
    await live.refresh();
  };

  const twin =
    run &&
    Object.entries(runs)
      .filter(([, r]) => r.scenario.id === run.scenario.id && r.mode !== run.mode)
      .at(-1)?.[0];

  return (
    <>
      <Fleet devices={live.devices} refresh={live.refresh} />
      <div className="grid grid-cols-1 lg:grid-cols-[20rem_1fr] xl:min-h-0 xl:grow xl:grid-cols-[21rem_1fr_20rem]">
        <div className="space-y-5 border-line p-4 lg:border-r xl:overflow-y-auto">
          {demoMode === false ? (
            <section>
              <h2 className="heading">Launching is switched off</h2>
              <p className="mt-1 text-soft">
                Set DEMO_MODE=true in .env and recreate the backend to send scenarios and reset
                devices from here.
              </p>
            </section>
          ) : (
            <Launcher
              scenarios={scenarios}
              problem={problem}
              mode={mode}
              setMode={setMode}
              chosen={chosen}
              choose={(profile, id) => setChosen((c) => ({ ...c, [profile]: id }))}
              resetFirst={resetFirst}
              setResetFirst={setResetFirst}
              running={running}
              launch={(s) => void launch(s, mode)}
            />
          )}
        </div>

        <main className="bg-sheet p-5 xl:overflow-y-auto">
          {detail ? (
            <Trace
              d={detail}
              scenario={run?.scenario ?? null}
              health={live.health}
              other={
                run && (
                  <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
                    {twin ? (
                      <button className="btn" onClick={() => setPicked(twin)}>
                        Compare with: {CONFIG[OPPOSITE[run.mode]]}
                      </button>
                    ) : (
                      <button
                        className="btn btn-main"
                        disabled={running !== null}
                        onClick={() => void launch(run.scenario, OPPOSITE[run.mode])}
                      >
                        Send the same message with{" "}
                        {run.mode === "llm_unprotected" ? "full defence" : "no protection"}
                      </button>
                    )}
                    {run.staged && (
                      <span className="text-sm text-soft">
                        The device first got a certificate with 4 hours left, so that renewal was due.
                      </span>
                    )}
                  </div>
                )
              }
            />
          ) : (
            <p className="text-soft">
              {live.decisions.length === 0
                ? "No reports yet. Send a message on the left to follow it through the five layers."
                : "Loading the report"}
            </p>
          )}
          {live.decisions.length > 0 && (
            <section aria-labelledby="recent-title" className="mt-6">
              <h2 id="recent-title" className="heading">
                Recent reports
              </h2>
              <ul className="mt-1 divide-y divide-line border-y border-line">
                {live.decisions.slice(0, 12).map((d) => (
                  <li key={d.decision_id}>
                    <button
                      className={`grid w-full grid-cols-[5.5rem_1fr_auto] items-center gap-3 px-1 py-1 text-left hover:bg-paper ${d.decision_id === shown ? "bg-paper" : ""}`}
                      aria-current={d.decision_id === shown}
                      onClick={() => setPicked(d.decision_id)}
                    >
                      <span className="text-soft tabular-nums">{clock(d.created_at)}</span>
                      <span>
                        {d.action ? `${ACTION[d.action]}: ${d.target_device_id}` : "No proposal"}
                        {d.pipeline_config !== "llm_origin_bound_full" && (
                          <span className="text-soft"> ({CONFIG[d.pipeline_config]})</span>
                        )}
                      </span>
                      <OutcomeBadge outcome={d.outcome} />
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </main>

        <aside className="space-y-6 border-t border-line p-4 lg:col-span-2 xl:col-span-1 xl:overflow-y-auto xl:border-t-0 xl:border-l">
          <Approvals queue={live.approvals} show={setPicked} changed={changed} />
          <Alerts alerts={live.alerts} show={setPicked} changed={changed} />
        </aside>
      </div>
    </>
  );
}

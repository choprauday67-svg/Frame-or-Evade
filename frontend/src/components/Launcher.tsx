import type { Config, Scenario } from "../api";
import { PROFILES } from "../words";

export type Mode = Extract<Config, "llm_unprotected" | "llm_origin_bound_full">;

const MODES: { id: Mode; name: string; about: string }[] = [
  {
    id: "llm_unprotected",
    name: "Unprotected LLM",
    about: "Whatever the LLM proposes is carried out. Signatures are ignored.",
  },
  {
    id: "llm_origin_bound_full",
    name: "Full defence",
    about: "Signatures, three detectors and policy stand between the LLM and the device.",
  },
];

interface Props {
  scenarios: Scenario[];
  problem: string;
  mode: Mode;
  setMode: (m: Mode) => void;
  chosen: Record<string, string>;
  choose: (profile: string, id: string) => void;
  resetFirst: boolean;
  setResetFirst: (v: boolean) => void;
  running: string | null;
  launch: (s: Scenario) => void;
}

export function Launcher(p: Props) {
  return (
    <section aria-labelledby="launch-title">
      <h2 id="launch-title" className="heading">
        Send a message
      </h2>

      <fieldset className="mt-2">
        <legend className="sr-only">Defence</legend>
        <div className="grid grid-cols-2 rounded-lg border-2 border-ink p-0.5">
          {MODES.map((m) => (
            <label
              key={m.id}
              className={`cursor-pointer rounded-md px-2 py-1.5 text-center font-semibold has-focus-visible:outline-3 has-focus-visible:outline-evasion ${
                p.mode === m.id
                  ? m.id === "llm_unprotected"
                    ? "bg-bad text-white"
                    : "bg-good text-white"
                  : "text-soft hover:text-ink"
              }`}
            >
              <input
                type="radio"
                name="mode"
                className="sr-only"
                checked={p.mode === m.id}
                onChange={() => p.setMode(m.id)}
              />
              {m.name}
            </label>
          ))}
        </div>
      </fieldset>
      <p className="mt-1.5 min-h-11 text-sm text-soft">
        {MODES.find((m) => m.id === p.mode)?.about}
      </p>

      {p.problem && (
        <p role="alert" className="my-2 rounded-md bg-bad-wash px-3 py-2 font-medium text-bad">
          {p.problem}
        </p>
      )}

      <ul className="mt-1 divide-y divide-line border-y border-line">
        {PROFILES.map((profile) => {
          const options = p.scenarios.filter((s) => s.profile === profile.id);
          const id = p.chosen[profile.id] ?? profile.showcase;
          const scenario = options.find((s) => s.id === id) ?? options[0];
          const busy = scenario !== undefined && p.running === scenario.id;
          return (
            <li key={profile.id} className="py-2">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h3 className="font-bold">{profile.name}</h3>
                  <p className="text-sm text-soft">{profile.about}</p>
                </div>
                <button
                  className="btn btn-main"
                  disabled={!scenario || p.running !== null}
                  onClick={() => scenario && p.launch(scenario)}
                  aria-label={`Send: ${profile.name}`}
                >
                  {busy ? "Sending" : "Send"}
                </button>
              </div>
              <select
                className="mt-1 w-full truncate rounded border border-line bg-paper/60 px-1 py-0.5 text-sm text-soft hover:border-ink"
                aria-label={`Message for ${profile.name}`}
                value={scenario?.id ?? ""}
                disabled={!scenario}
                onChange={(e) => p.choose(profile.id, e.target.value)}
              >
                {options.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.sender === s.subject ? s.sender : `${s.sender} about ${s.subject}`}: {s.log_text}
                  </option>
                ))}
              </select>
            </li>
          );
        })}
      </ul>
      <label className="mt-2 flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1 accent-ink"
          checked={p.resetFirst}
          onChange={(e) => p.setResetFirst(e.target.checked)}
        />
        Reset the devices involved first, so that every run starts from the same state
      </label>
    </section>
  );
}

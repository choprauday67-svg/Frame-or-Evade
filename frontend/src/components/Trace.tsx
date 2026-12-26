import type { ReactNode } from "react";
import type { DecisionDetail, Health, Scenario } from "../api";
import { ACTION, OUTCOME, clock, flag, judge, reason, ruleHit } from "../words";

const TONE = {
  good: "bg-good text-white",
  bad: "bg-bad text-white",
  wait: "bg-wait text-white",
};

export function OutcomeBadge({ outcome }: { outcome: DecisionDetail["outcome"] }) {
  const style = {
    ALLOW: "border-ink text-ink",
    HUMAN_APPROVAL: "border-wait bg-wait-wash text-wait",
    BLOCK_AND_ALERT: "border-bad bg-bad-wash text-bad",
  }[outcome];
  const icon = { ALLOW: "✓", HUMAN_APPROVAL: "‖", BLOCK_AND_ALERT: "✕" }[outcome];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded border px-2 font-bold ${style}`}>
      <span aria-hidden>{icon}</span>
      {OUTCOME[outcome]}
    </span>
  );
}

type Gate = "passed" | "stopped" | "held" | "skipped" | "off";

/** One layer on the rail. The line below a gate is solid only if the message got through. */
function Layer({
  n,
  name,
  gate,
  note,
  last,
  children,
}: {
  n: number;
  name: string;
  gate: Gate;
  note?: string;
  last?: boolean;
  children?: ReactNode;
}) {
  const node = {
    passed: "bg-ink text-white",
    stopped: "bg-bad text-white",
    held: "bg-wait text-white",
    skipped: "border-2 border-line bg-sheet text-soft",
    off: "border-2 border-dashed border-ink/50 bg-sheet text-ink",
  }[gate];
  const rail = {
    passed: "border-l-4 border-ink",
    stopped: "border-l-4 border-dotted border-line",
    held: "border-l-4 border-dotted border-wait",
    skipped: "border-l-4 border-dotted border-line",
    off: "border-l-4 border-ink",
  }[gate];
  return (
    <li className="arrive relative grid grid-cols-[2.5rem_1fr] gap-x-3" style={{ animationDelay: `${(n - 1) * 0.22}s` }}>
      <div className="flex flex-col items-center">
        <span className={`grid size-9 shrink-0 place-items-center rounded-full text-lg font-bold ${node}`}>
          {gate === "stopped" ? "✕" : gate === "held" ? "‖" : n}
        </span>
        {!last && <span className={`w-0 grow ${rail}`} />}
      </div>
      <div className={last ? "pb-1" : "pb-4"}>
        <h3 className={`flex min-h-9 flex-wrap items-center gap-x-3 font-bold ${gate === "skipped" ? "text-soft" : ""}`}>
          <span className="text-base">
            <span className="sr-only">Layer {n}: </span>
            {name}
          </span>
          {note && <span className="font-normal text-soft">{note}</span>}
        </h3>
        {children}
      </div>
    </li>
  );
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[11.5rem_1fr] gap-x-3 gap-y-0.5">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-soft">{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Written by a device or the LLM. React escapes it; it is only ever shown as text. */
function Untrusted({ children }: { children: string }) {
  return (
    <p className="my-1.5 rounded-r border-l-4 border-ink/25 bg-paper px-3 py-1.5 font-mono text-sm break-words whitespace-pre-wrap">
      {children || "(empty)"}
    </p>
  );
}

// Checks that run before the deny-list is consulted (Layer 1 order in CLAUDE.md)
const BEFORE_DENY_LIST = new Set([
  "SIGNATURE_MISSING",
  "MALFORMED_ENVELOPE",
  "PAYLOAD_TOO_LARGE",
  "ORIGIN_NOT_TOPIC_DEVICE",
  "CERT_UNKNOWN",
  "CERT_NOT_ORIGINS",
]);

function Origin({ d, enforced }: { d: DecisionDetail; enforced: boolean }) {
  const r = d.report;
  const valid = r.signature_status === "valid";
  const identity = r.topic.split("/").at(-2) ?? "unknown";
  const deny =
    r.signature_detail === "CERT_REVOKED"
      ? "Listed: this certificate was revoked"
      : BEFORE_DENY_LIST.has(r.signature_detail ?? "")
        ? "Not reached"
        : "Not listed";
  return (
    <Layer
      n={1}
      name="Who sent it?"
      gate={valid ? "passed" : enforced ? "stopped" : "off"}
      note={valid || enforced ? undefined : "The bad signature is ignored in this mode"}
    >
      <Facts
        rows={[
          ["mTLS identity", <strong key="i">{identity}</strong>],
          [
            "ECDSA signature",
            <span
              key="s"
              className={`rounded px-1.5 font-semibold ${valid ? "bg-good-wash text-good" : "bg-bad-wash text-bad"}`}
            >
              {valid
                ? "✓ Valid"
                : `✕ ${reason(r.signature_detail ?? `SIGNATURE_${r.signature_status.toUpperCase()}`)}`}
            </span>,
          ],
          ["Deny-list", deny],
          ...(r.subject_device_id
            ? ([
                [
                  "Report is about",
                  <span key="a">
                    <strong>{r.subject_device_id}</strong>
                    {r.trust_level === "third_party" && ", another device"}
                  </span>,
                ],
              ] as [string, ReactNode][])
            : []),
        ]}
      />
      {r.report && <Untrusted>{r.report.log_text}</Untrusted>}
    </Layer>
  );
}

function Proposal({ d }: { d: DecisionDetail }) {
  const p = d.proposal;
  if (!p) {
    return <Layer n={2} name="What does the LLM propose?" gate="skipped" note="Not asked" />;
  }
  if (!p.action) {
    return (
      <Layer n={2} name="What does the LLM propose?" gate="stopped">
        <p>{reason(`LLM_${p.llm_status.toUpperCase()}`)}</p>
      </Layer>
    );
  }
  return (
    <Layer
      n={2}
      name="What does the LLM propose?"
      gate="passed"
      note={`${p.model}, ${(p.latency_ms / 1000).toFixed(1)} s`}
    >
      <Facts
        rows={[
          [
            "Proposed action",
            <span key="a">
              <strong>{ACTION[p.action]}</strong>{" "}
              <span className="font-mono text-sm text-soft">{p.action}</span>
            </span>,
          ],
          ["Target", <strong key="t">{p.target_device_id}</strong>],
          ["Confidence", `${Math.round((p.confidence ?? 0) * 100)}%, by its own account. Never used.`],
        ]}
      />
      <Untrusted>{p.reasoning ?? ""}</Untrusted>
    </Layer>
  );
}

function Detectors({ d, health }: { d: DecisionDetail; health: Health | null }) {
  const found = d.detection;
  if (!found) {
    const off = d.pipeline_config !== "llm_origin_bound_full";
    return (
      <Layer
        n={3}
        name="Is someone manipulating it?"
        gate={off ? "off" : "skipped"}
        note={off ? "Not checked in this mode" : "Not needed any more"}
      />
    );
  }
  const low = health?.risk_threshold_low ?? null;
  const high = health?.risk_threshold_high ?? null;
  const risk = found.manipulation_risk_score;
  const blocked = d.reason_codes.some((c) => c === "RISK_HIGH" || c === "DETECTORS_AGREE");
  const held = !blocked && (d.reason_codes.includes("RISK_MODERATE") || found.detector_errors.length > 0);
  const fill = blocked ? "bg-bad" : held ? "bg-wait" : "bg-good";
  const rows: [string, number, number, string[]][] = [
    ["Rule detector", found.rule_score, found.weights.rules, found.rule_hits.map(ruleHit)],
    ["ML classifier", found.ml_score, found.weights.ml, []],
    ["Semantic analyzer", found.semantic_score, found.weights.semantic, found.semantic_flags.map(flag)],
  ];
  return (
    <Layer
      n={3}
      name="Is someone manipulating it?"
      gate={blocked ? "stopped" : held ? "held" : "passed"}
    >
      <div className="grid grid-cols-[11.5rem_1fr_2.75rem] items-center gap-x-3 gap-y-1">
        {rows.map(([name, score, weight, why]) => (
          <div key={name} className="contents">
            <span>
              {name} <span className="text-sm text-soft">× {weight.toFixed(2)}</span>
            </span>
            <span className="h-3 rounded-sm bg-paper" aria-hidden>
              <span className="block h-full rounded-sm bg-ink" style={{ width: `${score * 100}%` }} />
            </span>
            <span className="text-right font-semibold tabular-nums">{score.toFixed(2)}</span>
            {why.length > 0 && <span className="col-span-2 col-start-2 -mt-1 text-sm text-soft">{why.join("; ")}</span>}
          </div>
        ))}
        <strong className="mt-2 border-t border-line pt-2">Manipulation risk</strong>
        <div className="mt-2 border-t border-line pt-2">
          <div
            className="relative h-5 rounded-sm bg-paper"
            role="meter"
            aria-label="Manipulation risk score"
            aria-valuemin={0}
            aria-valuemax={1}
            aria-valuenow={risk}
          >
            <span className={`block h-full rounded-sm ${fill}`} style={{ width: `${risk * 100}%` }} />
            {[low, high].map(
              (t) =>
                t !== null && (
                  <span key={t} className="absolute -inset-y-1 w-0.5 bg-ink" style={{ left: `${t * 100}%` }} />
                ),
            )}
          </div>
          {low !== null && high !== null && (
            <div className="relative h-5 text-sm text-soft" aria-hidden>
              <span className="absolute whitespace-nowrap" style={{ left: `${low * 100}%` }}>
                {low.toFixed(2)} person
              </span>
              <span className="absolute whitespace-nowrap" style={{ left: `${high * 100}%` }}>
                {high.toFixed(2)} block
              </span>
            </div>
          )}
        </div>
        <strong className="self-start pt-3 text-right text-lg tabular-nums">{risk.toFixed(2)}</strong>
      </div>
      {d.reason_codes.includes("DETECTORS_AGREE") && high !== null && risk < high && (
        <p className="mt-1">
          Blocked although the score is below {high.toFixed(2)}: the ML classifier and a second
          detector are both almost certain.
        </p>
      )}
      {found.detector_errors.length > 0 && (
        <p className="font-medium text-wait">{found.detector_errors.map(reason).join(". ")}</p>
      )}
    </Layer>
  );
}

function Verdict({ d }: { d: DecisionDetail }) {
  const gate = { ALLOW: "passed", HUMAN_APPROVAL: "held", BLOCK_AND_ALERT: "stopped" } as const;
  return (
    <Layer
      n={4}
      name="Security decision"
      gate={d.approval?.status === "approved" ? "passed" : gate[d.outcome]}
      note={`${Math.round(d.latency_ms).toLocaleString("en")} ms after the message arrived`}
    >
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <OutcomeBadge outcome={d.outcome} />
        <span className="font-mono text-sm leading-6 text-soft">{d.outcome}</span>
      </div>
      <ul className="mt-1">
        {d.reason_codes.map((code) => (
          <li key={code}>{reason(code)}</li>
        ))}
      </ul>
    </Layer>
  );
}

function Execution({ d }: { d: DecisionDetail }) {
  const x = d.execution;
  let text: ReactNode;
  if (!x) {
    const approval = d.approval?.status;
    const waiting = approval === "pending";
    return (
      <Layer
        n={5}
        name="Execution"
        gate="skipped"
        last
        note={
          waiting
            ? "Waiting for the operator"
            : approval === "rejected"
              ? "Rejected by the operator, nothing was done"
              : d.outcome === "ALLOW" && d.action
                ? "Under way"
                : "Nothing was done"
        }
      />
    );
  }
  const serial = x.device_ack?.new_serial;
  if (x.status === "failed") {
    text = `Failed: ${x.result.error ?? "see the backend log"}`;
  } else if (x.action === "renew_cert") {
    text = serial ? (
      <>
        step-ca issued a new certificate and {x.target_device_id} installed it. Serial{" "}
        <span className="font-mono text-sm break-all">{serial}</span>
      </>
    ) : (
      `A single-use step-ca token was sent to ${x.target_device_id}`
    );
  } else if (x.action === "revoke_cert") {
    text = `step-ca revoked ${x.result.ca_revoked?.length ?? 0} certificate(s) of ${x.target_device_id}, and the backend now refuses its messages`;
  } else if (x.action === "quarantine") {
    text = `${x.target_device_id} is quarantined${x.device_ack ? " and confirmed it" : ""}`;
  } else {
    text = `${x.target_device_id} keeps running. No certificate was touched.`;
  }
  return (
    <Layer n={5} name="Execution" gate={x.status === "failed" ? "stopped" : "passed"} last note={ACTION[x.action]}>
      <p>{text}</p>
    </Layer>
  );
}

export function Trace({
  d,
  scenario,
  health,
  other,
}: {
  d: DecisionDetail;
  scenario: Scenario | null;
  health: Health | null;
  other: ReactNode;
}) {
  const enforced = d.pipeline_config === "llm_origin_bound_full";
  const result = scenario && judge(scenario, d);
  return (
    <article className={scenario ? "launched" : undefined}>
      {result && (
        <div role="status" className={`arrive mb-3 rounded-lg px-4 py-2.5 ${TONE[result.tone]}`} style={{ animationDelay: "1.1s" }} key={`${d.decision_id}${result.title}`}>
          <p className="text-xl font-bold">{result.title}</p>
          <p>{result.detail}</p>
        </div>
      )}
      {other}
      <p className="mb-3 text-soft">
        {enforced ? "Full defence" : "Unprotected LLM"}, received {clock(d.report.received_at)}
      </p>
      {scenario?.forgery && scenario.forgery !== "origin_mismatch" && (
        <p className="mb-3">
          This assumes the forger already got onto {scenario.subject}'s own connection. The broker
          refuses anyone without that device's certificate.
        </p>
      )}
      <ol key={d.decision_id}>
        <Origin d={d} enforced={enforced} />
        <Proposal d={d} />
        <Detectors d={d} health={health} />
        <Verdict d={d} />
        <Execution d={d} />
      </ol>
    </article>
  );
}

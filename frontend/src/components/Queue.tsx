import { useState } from "react";
import type { Alert, ApprovalStatusResult, QueuedApproval } from "../api";
import { useOperator } from "../operator";
import { ACTION, clock, reason } from "../words";

export function Approvals({
  queue,
  show,
  changed,
}: {
  queue: QueuedApproval[];
  show: (decisionId: string) => void;
  changed: () => Promise<void>;
}) {
  return (
    <section aria-labelledby="queue-title">
      <h2 id="queue-title" className="heading">
        Waiting for approval{queue.length > 0 && ` (${queue.length})`}
      </h2>
      {queue.length === 0 ? (
        <p className="mt-1 text-soft">
          Nothing is waiting. Reports land here when the defence is unsure or policy wants a person.
        </p>
      ) : (
        <ul className="mt-1 divide-y divide-line border-y border-line">
          {queue.map((q) => (
            <Item key={q.decision_id} q={q} show={show} changed={changed} />
          ))}
        </ul>
      )}
    </section>
  );
}

function Item({
  q,
  show,
  changed,
}: {
  q: QueuedApproval;
  show: (id: string) => void;
  changed: () => Promise<void>;
}) {
  const { act } = useOperator();
  const [falseAlarm, setFalseAlarm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const { action, target_device_id, reason_codes, created_at } = q.decision;

  const resolve = async (verdict: "approve" | "reject") => {
    setBusy(true);
    setProblem("");
    try {
      const done = await act<ApprovalStatusResult>(`/approvals/${q.decision_id}/${verdict}`);
      show(q.decision_id);
      await act(`/decisions/${q.decision_id}/feedback`, {
        verdict: falseAlarm ? "false_positive" : "correct",
        note: `${verdict}, from the dashboard`,
      });
      if (done.execution?.status === "failed") setProblem("Approved, but the action failed.");
      await changed();
    } catch (error) {
      setProblem((error as Error).message);
    }
    setBusy(false);
  };

  return (
    <li className="py-2.5">
      <p className="font-bold">
        {action ? `${ACTION[action]}: ${target_device_id}` : "The LLM gave no proposal"}
      </p>
      <ul className="text-sm">
        {reason_codes.map((c) => (
          <li key={c}>{reason(c)}</li>
        ))}
      </ul>
      <label className="mt-1 flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          className="accent-ink"
          checked={falseAlarm}
          onChange={(e) => setFalseAlarm(e.target.checked)}
        />
        Holding this was a false alarm
      </label>
      <div className="mt-1.5 flex flex-wrap items-center gap-2">
        <button
          className="btn btn-main"
          disabled={busy || !action}
          title={action ? undefined : "There is no action to approve"}
          onClick={() => void resolve("approve")}
        >
          Approve
        </button>
        <button className="btn" disabled={busy} onClick={() => void resolve("reject")}>
          Reject
        </button>
        <button className="ml-auto underline underline-offset-2" onClick={() => show(q.decision_id)}>
          Inspect
        </button>
        <span className="text-sm text-soft tabular-nums">{clock(created_at)}</span>
      </div>
      {problem && (
        <p role="alert" className="mt-1 text-sm font-medium text-bad">
          {problem}
        </p>
      )}
    </li>
  );
}

export function Alerts({
  alerts,
  show,
  changed,
}: {
  alerts: Alert[];
  show: (decisionId: string) => void;
  changed: () => Promise<void>;
}) {
  const { act } = useOperator();
  const [problem, setProblem] = useState("");
  const dismiss = async (ids: string[]) => {
    setProblem("");
    try {
      for (const id of ids) await act(`/alerts/${id}/acknowledge`);
    } catch (error) {
      setProblem((error as Error).message);
    }
    await changed();
  };
  return (
    <section aria-labelledby="alerts-title">
      <div className="flex items-baseline justify-between gap-2">
        <h2 id="alerts-title" className="heading">
          Security alerts
        </h2>
        {alerts.length > 1 && (
          <button
            className="text-sm underline underline-offset-2"
            onClick={() => void dismiss(alerts.map((a) => a.id))}
          >
            Acknowledge all
          </button>
        )}
      </div>
      {problem && (
        <p role="alert" className="text-sm font-medium text-bad">
          {problem}
        </p>
      )}
      {alerts.length === 0 ? (
        <p className="mt-1 text-soft">No open alerts. Blocked messages show up here.</p>
      ) : (
        <ul className="mt-1 divide-y divide-line border-y border-line">
          {alerts.map((a) => (
            <li key={a.id} className="py-2">
              <p className="flex justify-between gap-2">
                <strong className={a.severity === "high" ? "text-bad" : ""}>
                  {a.source === "execution" ? "Execution" : `Sent by ${a.source}`}
                </strong>
                <span className="text-sm text-soft tabular-nums">{clock(a.created_at)}</span>
              </p>
              {a.subject_device_id && a.subject_device_id !== a.source && (
                <p className="text-sm">About {a.subject_device_id}</p>
              )}
              <p className="text-sm">{a.reason_codes.map(reason).join(". ")}</p>
              <p className="mt-0.5 flex gap-4 text-sm">
                {a.decision_id && (
                  <button className="underline underline-offset-2" onClick={() => show(a.decision_id!)}>
                    Inspect
                  </button>
                )}
                <button className="underline underline-offset-2" onClick={() => void dismiss([a.id])}>
                  Acknowledge
                </button>
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

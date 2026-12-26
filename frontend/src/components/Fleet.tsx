import { useState } from "react";
import type { Device } from "../api";
import { useOperator } from "../operator";
import { useNow } from "../useLive";
import { ROLE, timeLeft } from "../words";

const RENEWAL_DUE_MS = 8 * 3600_000;

function status(d: Device): { text: string; className: string } {
  if (d.state === "revoked") return { text: "Revoked", className: "bg-bad text-white" };
  if (d.state === "quarantined") return { text: "Quarantined", className: "bg-wait text-white" };
  if (d.under_review) return { text: "Under review", className: "bg-wait-wash text-wait" };
  return { text: "Active", className: "bg-good-wash text-good" };
}

export const isClean = (d: Device) => d.state === "active" && !d.under_review;

export function Fleet({ devices, refresh }: { devices: Device[]; refresh: () => Promise<void> }) {
  const now = useNow(15_000);
  const { act } = useOperator();
  const [busy, setBusy] = useState("");
  const [problem, setProblem] = useState("");

  const reset = async (id: string) => {
    setBusy(id);
    setProblem("");
    try {
      await act(`/devices/${id}/reset`);
      await refresh();
    } catch (error) {
      setProblem(`${id} was not reset: ${(error as Error).message}`);
    }
    setBusy("");
  };

  return (
    <section aria-label="Devices" className="border-b border-line bg-sheet">
      <ul className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6">
        {devices.map((d) => {
          const s = status(d);
          const left = d.cert_expires_at ? timeLeft(d.cert_expires_at, now) : null;
          const due = d.cert_expires_at && Date.parse(d.cert_expires_at) - now < RENEWAL_DUE_MS;
          return (
            <li key={d.id} className="border-r border-b border-line px-4 py-2.5 xl:border-b-0">
              <div className="flex items-baseline justify-between gap-2">
                <strong className="text-base">{d.id}</strong>
                <span className={`rounded px-1.5 text-sm font-semibold ${s.className}`}>{s.text}</span>
              </div>
              <div className="text-sm text-soft">{ROLE[d.id] ?? "Device"}</div>
              <div className="mt-1 flex items-center justify-between gap-2">
                <span className="text-sm tabular-nums" title="Time until the certificate expires">
                  {left ? `Certificate ${left}` : "No valid certificate"}
                  {due && left !== "expired" ? " (due)" : ""}
                </span>
                <button
                  className={`btn px-2 py-0 text-sm ${isClean(d) ? "" : "btn-main"}`}
                  disabled={busy !== ""}
                  onClick={() => void reset(d.id)}
                  aria-label={`Reset ${d.id}`}
                >
                  {busy === d.id ? "Resetting" : "Reset"}
                </button>
              </div>
            </li>
          );
        })}
      </ul>
      {problem && (
        <p role="alert" className="bg-bad-wash px-5 py-1.5 font-medium text-bad">
          {problem}
        </p>
      )}
    </section>
  );
}

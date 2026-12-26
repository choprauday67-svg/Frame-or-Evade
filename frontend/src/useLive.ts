import { useCallback, useEffect, useRef, useState } from "react";
import {
  type Alert,
  type Decision,
  type DecisionDetail,
  type Device,
  type Health,
  type QueuedApproval,
  get,
} from "./api";

const POLL_MS = 10_000;

export interface Live {
  health: Health | null;
  devices: Device[];
  decisions: Decision[];
  approvals: QueuedApproval[];
  alerts: Alert[];
  problem: string;
  streaming: boolean;
  refresh: () => Promise<void>;
}

/** Everything the demo page shows. The stream says when to look again; polling is the net
 *  below it, so a lost event or connection only costs a few seconds. */
export function useLive(): Live {
  const [data, setData] = useState<Omit<Live, "refresh" | "streaming">>({
    health: null,
    devices: [],
    decisions: [],
    approvals: [],
    alerts: [],
    problem: "",
  });
  const [streaming, setStreaming] = useState(false);
  const latest = useRef(0);

  const refresh = useCallback(async () => {
    const mine = ++latest.current;
    try {
      const [devices, decisions, approvals, alerts] = await Promise.all([
        get<Device[]>("/devices"),
        get<Decision[]>("/decisions?limit=30"),
        get<QueuedApproval[]>("/approvals"),
        get<Alert[]>("/alerts?unacknowledged=true&limit=30"),
      ]);
      if (mine !== latest.current) return; // a newer answer is on its way
      setData((d) => ({ ...d, devices, decisions, approvals, alerts, problem: "" }));
    } catch (error) {
      setData((d) => ({ ...d, problem: (error as Error).message }));
    }
  }, []);

  useEffect(() => {
    const checkHealth = () =>
      get<Health>("/health").then(
        (health) => setData((d) => ({ ...d, health })),
        () => setData((d) => ({ ...d, health: null })),
      );
    void refresh();
    void checkHealth();
    const timer = setInterval(() => {
      void refresh();
      void checkHealth();
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  useEffect(() => {
    let socket: WebSocket;
    let retry: ReturnType<typeof setTimeout>;
    let closed = false;
    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      socket = new WebSocket(`${scheme}://${location.host}/api/v1/stream`);
      socket.onopen = () => setStreaming(true);
      socket.onmessage = () => {
        void refresh();
        // The decision is announced before Layer 5 acts, so look once more.
        setTimeout(() => void refresh(), 1200);
      };
      socket.onclose = () => {
        setStreaming(false);
        if (!closed) retry = setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      closed = true;
      clearTimeout(retry);
      socket.close();
    };
  }, [refresh]);

  return { ...data, streaming, refresh };
}

const settled = (d: DecisionDetail) => {
  if (d.outcome === "BLOCK_AND_ALERT") return true;
  if (d.outcome === "HUMAN_APPROVAL" && d.approval?.status !== "approved") return true;
  if (!d.action) return true;
  return d.execution !== null && (d.execution.action !== "renew_cert" || !!d.execution.device_ack);
};

/** One decision in full, watched until its execution is finished. `version` reloads it. */
export function useDecision(id: string | null, version: unknown): DecisionDetail | null {
  const [detail, setDetail] = useState<DecisionDetail | null>(null);
  useEffect(() => {
    if (!id) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async (attempts: number) => {
      const found = await get<DecisionDetail>(`/decisions/${id}`).catch(() => null);
      if (!live) return;
      if (found) setDetail(found);
      if ((!found || !settled(found)) && attempts > 0) {
        timer = setTimeout(() => void load(attempts - 1), 600);
      }
    };
    void load(15);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [id, version]);
  return detail?.decision_id === id ? detail : null;
}

export function useNow(everyMs: number): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), everyMs);
    return () => clearInterval(timer);
  }, [everyMs]);
  return now;
}

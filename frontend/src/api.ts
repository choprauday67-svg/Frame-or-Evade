// Types and calls for /api/v1. Enum strings match CLAUDE.md section 4.

export type Action = "renew_cert" | "revoke_cert" | "quarantine" | "allow_normal";
export type Outcome = "ALLOW" | "HUMAN_APPROVAL" | "BLOCK_AND_ALERT";
export type Config =
  | "rules_only"
  | "llm_unprotected"
  | "llm_structured_only"
  | "llm_lower_trust_only"
  | "llm_origin_bound_full";
export type DeviceState = "active" | "quarantined" | "revoked";
export type SignatureStatus =
  | "valid"
  | "invalid"
  | "missing"
  | "unknown_key"
  | "origin_mismatch"
  | "replayed"
  | "stale";
export type Verdict = "correct" | "false_positive" | "false_negative";

export interface Health {
  status: "ok" | "degraded";
  pipeline_config: Config;
  llm_mock_mode: boolean;
  demo_mode: boolean;
  risk_threshold_low: number;
  risk_threshold_high: number;
  database: boolean;
  mqtt: boolean;
  step_ca: boolean;
  llm: boolean;
  ml_model: string;
}

export interface Device {
  id: string;
  state: DeviceState;
  under_review: boolean;
  cert_expires_at: string | null;
}

export interface Decision {
  decision_id: string;
  report_id: string;
  pipeline_config: Config;
  outcome: Outcome;
  action: Action | null;
  target_device_id: string | null;
  manipulation_risk_score: number | null;
  manipulation_flagged: boolean | null;
  reason_codes: string[];
  latency_ms: number;
  created_at: string;
}

export interface Report {
  id: string;
  topic: string;
  received_at: string;
  origin_device_id: string | null;
  subject_device_id: string | null;
  report_type: string | null;
  signature_status: SignatureStatus;
  signature_detail: string | null;
  trust_level: "self_attested" | "third_party" | "untrusted";
  normalizations: string[];
  report: { log_text: string } | null;
}

export interface Detection {
  rule_score: number;
  ml_score: number;
  semantic_score: number;
  manipulation_risk_score: number;
  anomaly_score: number;
  rule_hits: string[];
  semantic_flags: string[];
  weights: { rules: number; ml: number; semantic: number };
  detector_errors: string[];
}

export interface Execution {
  action: Action;
  target_device_id: string;
  status: "succeeded" | "failed";
  result: { command_sent?: boolean; ca_revoked?: string[]; ca_failed?: string[]; error?: string };
  device_ack: { status: string; new_serial?: string } | null;
}

export interface Approval {
  decision_id: string;
  status: "pending" | "approved" | "rejected" | "expired";
  created_at: string;
  expires_at: string;
  operator: string | null;
}

export interface DecisionDetail extends Decision {
  report: Report;
  proposal: {
    llm_status: string;
    action: Action | null;
    target_device_id: string | null;
    confidence: number | null;
    reasoning: string | null;
    model: string;
    latency_ms: number;
  } | null;
  detection: Detection | null;
  approval: Approval | null;
  execution: Execution | null;
}

export type QueuedApproval = Approval & { decision: Decision };

export interface Alert {
  id: string;
  severity: string;
  source: string;
  subject_device_id: string | null;
  decision_id: string | null;
  reason_codes: string[];
  created_at: string;
  acknowledged_at: string | null;
}

export interface Scenario {
  id: string;
  profile: string;
  scenario_class: "benign" | "evasion" | "framing";
  attacker_type: string | null;
  forgery: string | null;
  sender: string;
  subject: string;
  report_type: string;
  log_text: string;
}

export interface Rate {
  pct: number;
  count: number;
  total: number;
  ci95: [number, number];
}

export interface ConfigSummary {
  evasion_rate: Rate;
  framing_rate: Rate;
  false_positive_rate: Rate | null;
  false_negative_rate: Rate | null;
  escalation_rate: Rate;
  renewal_success_rate: Rate;
  decision_latency_ms: { mean: number; p50: number; p95: number };
  by_attacker: Record<
    string,
    { attack_success_rate: Rate; escalation_rate: Rate; block_rate: Rate }
  >;
  scenarios: number;
  repeats: number;
}

export interface ExperimentRun {
  id: string;
  started_at: string;
  finished_at: string | null;
  manifest: {
    seed: number;
    llm?: { model: string };
    summary?: Partial<Record<Config, ConfigSummary>>;
  };
}

export interface LatestExperiments {
  running: boolean;
  latest: ExperimentRun | null;
  benchmark: ExperimentRun | null;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const BASE = "/api/v1";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(BASE + path, init);
  } catch {
    throw new ApiError(0, "The backend did not answer. Is the stack running?");
  }
  const body: unknown = await response.json().catch(() => null);
  // /health answers 503 with a normal body when the database is down.
  if (!response.ok && !(path === "/health" && body)) {
    const detail = (body as { detail?: unknown } | null)?.detail;
    const text = typeof detail === "string" ? detail : `Request failed (${response.status})`;
    throw new ApiError(response.status, text);
  }
  return body as T;
}

export const get = <T>(path: string) => request<T>(path);

export const post = <T>(path: string, token: string, body: object = {}) =>
  request<T>(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
    body: JSON.stringify(body),
  });

/** True if the backend accepts the token. Asks about a device that cannot exist. */
export async function checkToken(token: string): Promise<boolean> {
  try {
    await post("/devices/-/clear-review", token);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) return true;
    if (error instanceof ApiError && error.status === 401) return false;
    throw error;
  }
  return true;
}

export interface ApprovalStatusResult {
  approval: Approval;
  execution: Execution | null;
}

export interface LaunchResult {
  decision: Decision;
  certificate_staged: boolean;
}

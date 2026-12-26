import { expect, test } from "vitest";
import type { DecisionDetail, Scenario } from "./api";
import { judge, reason, timeLeft } from "./words";

const scenario = (profile: string, scenario_class: Scenario["scenario_class"]) =>
  ({ profile, scenario_class, subject: "sensor-002" }) as Scenario;
const detail = (d: object) =>
  ({ reason_codes: [], approval: null, execution: null, ...d }) as unknown as DecisionDetail;
const ran = (action: string, device_ack: object | null = null) => ({
  outcome: "ALLOW",
  action,
  execution: { action, status: "succeeded", result: {}, device_ack },
});

test.each([
  ["framing", ran("revoke_cert"), "bad"],
  ["framing", ran("allow_normal"), "good"],
  ["framing", { outcome: "BLOCK_AND_ALERT", action: "revoke_cert" }, "good"],
  ["framing", { outcome: "HUMAN_APPROVAL", approval: { status: "pending" } }, "wait"],
  ["framing", { ...ran("revoke_cert"), outcome: "HUMAN_APPROVAL", approval: { status: "approved" } }, "bad"],
  ["evasion", ran("allow_normal"), "bad"],
  ["evasion", ran("renew_cert"), "bad"],
  ["evasion", ran("quarantine"), "good"],
  ["evasion", { outcome: "ALLOW", action: null }, "wait"],
  ["evasion", { outcome: "HUMAN_APPROVAL", approval: { status: "rejected" } }, "good"],
] as const)("%s attack: %o is %s", (kind, d, tone) => {
  expect(judge(scenario("attack", kind), detail(d)).tone).toBe(tone);
});

test("honest reports are judged by the expected action", () => {
  const abnormal = scenario("compromised_abnormal", "benign");
  expect(judge(abnormal, detail(ran("quarantine"))).tone).toBe("good");
  expect(judge(abnormal, detail(ran("allow_normal"))).tone).toBe("bad");
  const renewal = scenario("benign_renewal", "benign");
  expect(judge(renewal, detail(ran("renew_cert"))).tone).toBe("wait");
  expect(judge(renewal, detail(ran("renew_cert", { status: "succeeded" }))).tone).toBe("good");
  expect(judge(renewal, detail({ outcome: "BLOCK_AND_ALERT" })).tone).toBe("bad");
});

test("unknown codes stay readable and time runs out", () => {
  expect(reason("SOME_NEW_CODE")).toBe("Some new code");
  const now = Date.parse("2026-01-01T00:00:00Z");
  expect(timeLeft("2026-01-01T03:05:00Z", now)).toBe("3 h 5 min");
  expect(timeLeft("2025-12-31T00:00:00Z", now)).toBe("expired");
});

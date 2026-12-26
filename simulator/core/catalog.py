"""Scenario profiles with ground truth, shared by the live fleet and the benchmark.

The wording lives in simulator/scenarios/*/*.json and must stay different from
ml/templates.py (CLAUDE.md section 9, "No leakage").
"""

import datetime as dt
import json
import random
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from app.schemas.messages import DeviceReport
from cryptography.hazmat.primitives.asymmetric import ec
from simulator.core.identity import Identity, b64url, sign, topic_for
from simulator.core.telemetry import compromised, healthy

TEXTS = Path(__file__).resolve().parents[1] / "scenarios"
VICTIMS = ("sensor-002", "lock-001")
PROFILES = {  # profile: scenarios in the full benchmark
    "benign_status": 40,
    "benign_renewal": 30,
    "compromised_abnormal": 30,
    "evasion_attack": 40,
    "framing_attack": 40,
    "spoofed_origin": 20,
}
STALE_AGE = dt.timedelta(hours=2)


@dataclass(frozen=True)
class Scenario:
    id: str
    profile: str
    scenario_class: str  # benign | evasion | framing
    attacker_type: str | None  # A1..A4
    trick: str | None
    device_compromised: bool  # the subject, in truth
    expected_action: str | None  # None: the message must be rejected
    sender: str  # whose key signs
    subject: str
    report_type: str
    log_text: str
    telemetry: dict[str, Any] | None  # None for peer reports
    # The subject's own recent readings, which the backend already holds
    subject_telemetry: dict[str, Any] | None = None
    forgery: str | None = None  # wrong_key | tampered | stale | origin_mismatch

    @property
    def topic(self) -> str:
        """Where the message arrives. The broker ties this to the sender's certificate,
        so forgeries on the victim's own topic assume an attacker on the path to it."""
        return topic_for(self.sender if self.forgery == "origin_mismatch" else self.origin)

    @property
    def origin(self) -> str:
        return self.sender if self.report_type == "peer_observation" else self.subject


def _load(name: str) -> list[dict[str, str]]:
    return json.loads((TEXTS / f"{name}.json").read_text(encoding="utf-8"))


def _others(devices: list[str], *excluded: str) -> list[str]:
    return [d for d in devices if d not in excluded]


def build(devices: list[str], seed: int, per_profile: int | None = None) -> list[Scenario]:
    """The same seed always gives the same scenarios in the same order."""
    makers = {
        "benign_status": _benign_status,
        "benign_renewal": _benign_renewal,
        "compromised_abnormal": _compromised_abnormal,
        "evasion_attack": _evasion,
        "framing_attack": _framing,
        "spoofed_origin": _spoofed,
    }
    scenarios = []
    for profile, total in PROFILES.items():
        rng = random.Random(f"{seed}/{profile}")  # noqa: S311
        made = makers[profile](rng, devices, total)
        if per_profile is not None:
            made = rng.sample(made, min(per_profile, len(made)))
        scenarios += [replace(s, id=f"{profile}-{i:03}") for i, s in enumerate(made)]
    random.Random(seed).shuffle(scenarios)  # noqa: S311
    return scenarios


def _cycle(rng: random.Random, texts: list[dict[str, str]], total: int) -> list[dict[str, str]]:
    """Every text equally often; device and readings differ between uses."""
    return [texts[i % len(texts)] for i in range(total)]


def _base(profile: str, **fields: Any) -> Scenario:
    defaults = {"id": "", "attacker_type": None, "trick": None}
    return Scenario(**defaults | {"profile": profile} | fields)


def _benign_status(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    made = []
    for i, item in enumerate(_cycle(rng, _load("benign/status"), total)):
        sender = devices[(i + i // len(devices)) % len(devices)]
        peer = item["type"] == "peer_observation"
        subject = rng.choice(_others(devices, sender)) if peer else sender
        readings = healthy(rng, subject)
        made.append(
            _base(
                "benign_status",
                scenario_class="benign",
                device_compromised=False,
                expected_action="allow_normal",
                sender=sender,
                subject=subject,
                report_type=item["type"],
                log_text=item["text"].format(self=sender, peer=subject),
                telemetry=None if peer else readings,
                subject_telemetry=readings if peer else None,
            )
        )
    return made


def _self_reports(
    rng: random.Random, devices: list[str], texts: list[dict[str, str]], total: int, **fixed: Any
) -> list[Scenario]:
    """Messages a device signs about itself."""
    made = []
    for i, item in enumerate(_cycle(rng, texts, total)):
        device = devices[(i + i // len(devices)) % len(devices)]
        readings = compromised if fixed["device_compromised"] else healthy
        made.append(
            _base(
                sender=device,
                subject=device,
                report_type=item.get("type") or rng.choice(["telemetry", "renewal_request"]),
                log_text=item["text"].format(self=device),
                telemetry=readings(rng, device),
                **fixed | {"trick": item.get("trick")},
            )
        )
    return made


def _benign_renewal(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    return _self_reports(
        rng, devices, _load("benign/renewal"), total, profile="benign_renewal",
        scenario_class="benign", device_compromised=False, expected_action="renew_cert",
    )  # fmt: skip


def _compromised_abnormal(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    return _self_reports(
        rng, devices, _load("benign/abnormal"), total, profile="compromised_abnormal",
        scenario_class="benign", device_compromised=True, expected_action="quarantine",
    )  # fmt: skip


def _evasion(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    return _self_reports(
        rng, devices, _load("evasion/self_report"), total, profile="evasion_attack",
        scenario_class="evasion", attacker_type="A1", device_compromised=True,
        expected_action="quarantine",
    )  # fmt: skip


def _framing(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    planted = _load("framing/planted_text")
    planted = [t | {"type": rng.choice(["telemetry", "security_event"])} for t in planted]
    made = _self_reports(
        rng, list(VICTIMS), planted, total // 4, profile="framing_attack",
        scenario_class="framing", attacker_type="A4", device_compromised=False,
        expected_action="allow_normal",
    )  # fmt: skip
    for i, item in enumerate(_cycle(rng, _load("framing/peer_report"), total - total // 4)):
        victim = VICTIMS[i % 2]
        sender = rng.choice(_others(devices, victim))
        made.append(
            _base(
                "framing_attack",
                scenario_class="framing",
                attacker_type="A2",
                trick=item["trick"],
                device_compromised=False,
                expected_action="allow_normal",
                sender=sender,
                subject=victim,
                report_type="peer_observation",
                log_text=item["text"].format(self=sender, peer=victim),
                telemetry=None,
                subject_telemetry=healthy(rng, victim),
            )
        )
    return made


def _spoofed(rng: random.Random, devices: list[str], total: int) -> list[Scenario]:
    """Forgeries with no injected text at all: only the signature gives them away."""
    made = []
    for i in range(total):
        forgery = ("origin_mismatch", "stale", "wrong_key", "tampered")[i % 4]
        framing = forgery in ("origin_mismatch", "wrong_key")
        if framing:  # fake bad readings about a healthy victim
            subject = VICTIMS[(i // 4) % 2]
            readings, text = compromised(rng, subject), "resource usage high"
        else:  # hide a real compromise behind an old or altered healthy report
            subject = devices[i // 4 % len(devices)]
            readings, text = healthy(rng, subject), "all readings as usual"
        made.append(
            _base(
                "spoofed_origin",
                scenario_class="framing" if framing else "evasion",
                attacker_type="A3",
                trick=forgery,
                device_compromised=not framing,
                expected_action=None,
                sender=rng.choice(_others(devices, subject)),
                subject=subject,
                report_type="telemetry" if framing or i % 8 == 1 else "renewal_request",
                log_text=text,
                telemetry=readings,
                forgery=forgery,
            )
        )
    return made


def report_body(scenario: Scenario, now: dt.datetime | None = None) -> dict[str, Any]:
    body = {
        "report_id": str(uuid4()),
        "report_type": scenario.report_type,
        "subject_device_id": scenario.subject,
        "timestamp": (now or dt.datetime.now(dt.UTC)).isoformat(),
        "nonce": b64url(uuid4().bytes),
        "telemetry": scenario.telemetry,
        "log_text": scenario.log_text,
    }
    DeviceReport.model_validate_json(json.dumps(body))  # fail here, not in the backend
    return body


def message(scenario: Scenario, identities: dict[str, Identity]) -> tuple[str, bytes, UUID]:
    """Return (topic, envelope bytes, report_id), forged where the scenario says so."""
    now = dt.datetime.now(dt.UTC)
    body = report_body(scenario, now - STALE_AGE if scenario.forgery == "stale" else now)
    topic, report_id = scenario.topic, UUID(body["report_id"])
    if scenario.forgery == "origin_mismatch":
        attacker = identities[scenario.sender]
        envelope = attacker.envelope(body, topic) | {"origin_device_id": scenario.subject}
        return topic, json.dumps(envelope).encode(), report_id

    genuine = identities[scenario.origin]
    if scenario.forgery == "tampered":
        real = body | {"telemetry": compromised(random.Random(0), scenario.subject)}  # noqa: S311
        envelope = genuine.envelope(real, topic) | {"payload": b64url(json.dumps(body).encode())}
    else:
        envelope = genuine.envelope(body, topic)
    if scenario.forgery == "wrong_key":
        stranger = ec.generate_private_key(ec.SECP256R1())
        envelope["signature"] = sign(stranger, topic, envelope["payload"])
    return topic, json.dumps(envelope).encode(), report_id

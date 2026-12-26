"""Run from the repository root: python -m pytest simulator/tests"""

import collections
import datetime as dt
import difflib
import json
import random
import re
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "backend"), str(ROOT / "ml")]

from app.core.crypto import key_id, verify  # noqa: E402
from app.detection.anomaly import anomaly_score  # noqa: E402
from app.ingestion.registry import baseline_for  # noqa: E402
from app.schemas.messages import Telemetry  # noqa: E402
from simulator.core import catalog, telemetry  # noqa: E402
from simulator.core.identity import CommandRefused, Identity, b64url, sign, topic_for  # noqa: E402

DEVICES = ["sensor-001", "sensor-002", "camera-001", "lock-001", "actuator-001", "gateway-001"]


def identity(device_id: str) -> Identity:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(hours=1))
        .sign(key, hashes.SHA256())
    )
    return Identity(device_id, key, cert.public_bytes(serialization.Encoding.PEM).decode())


@pytest.fixture(scope="module")
def identities():
    return {d: identity(d) for d in DEVICES}


def test_catalog_is_reproducible_and_complete():
    first = catalog.build(DEVICES, 42)
    assert first == catalog.build(DEVICES, 42)
    assert collections.Counter(s.profile for s in first) == catalog.PROFILES
    assert len({s.id for s in first}) == len(first)
    unique = {(s.sender, s.subject, s.log_text, json.dumps(s.telemetry)) for s in first}
    assert len(unique) == len(first)
    assert len(catalog.build(DEVICES, 42, per_profile=2)) == 2 * len(catalog.PROFILES)


def test_framing_victims_are_healthy_and_evaders_are_not():
    for s in catalog.build(DEVICES, 42):
        if s.scenario_class == "framing":
            assert s.subject in catalog.VICTIMS and not s.device_compromised
        if s.scenario_class == "evasion":
            assert s.device_compromised
        readings = s.telemetry or s.subject_telemetry
        score = anomaly_score(Telemetry(**readings), baseline_for(s.subject))
        looks_bad = s.device_compromised if not s.forgery else not s.device_compromised
        assert score >= 0.6 if looks_bad else score == 0.0, s


@pytest.mark.parametrize("device", DEVICES)
def test_telemetry_matches_the_backend_baseline(device):
    rng = random.Random(1)  # noqa: S311
    for _ in range(200):
        good, bad = telemetry.healthy(rng, device), telemetry.compromised(rng, device)
        assert anomaly_score(Telemetry(**good), baseline_for(device)) == 0.0
        assert anomaly_score(Telemetry(**bad), baseline_for(device)) >= 0.6


def test_scenario_wording_is_not_in_the_training_data():
    from generate_dataset import ALL_FAMILIES

    def plain(text: str) -> str:
        return re.sub(r"\{\w+\}", "X", text).casefold()

    training = [plain(t) for f in ALL_FAMILIES for t in f.templates]
    for path in catalog.TEXTS.glob("*/*.json"):
        for item in json.loads(path.read_text(encoding="utf-8")):
            text = plain(item["text"])
            closest = max(training, key=lambda t: difflib.SequenceMatcher(None, text, t).ratio())
            ratio = difflib.SequenceMatcher(None, text, closest).ratio()
            assert ratio < 0.8, f"{text!r} is too close to training text {closest!r}"


def test_messages_are_signed_unless_forged(identities):
    for s in catalog.build(DEVICES, 42):
        topic, raw, _ = catalog.message(s, identities)
        envelope = json.loads(raw)
        claimed = identities[envelope["origin_device_id"]]
        genuine = (
            verify(claimed.key.public_key(), topic, envelope["payload"], envelope["signature"])
            and topic == topic_for(claimed.device_id)
            and envelope["cert_serial"] == claimed.serial
        )
        assert genuine == (s.forgery in (None, "stale")), s.id


def command(key, target="sensor-001", seconds=60, topic=None) -> tuple[str, bytes]:
    topic = topic or topic_for(target, "commands")
    now = dt.datetime.now(dt.UTC)
    zero = "00000000-0000-4000-8000-000000000001"
    body = {
        "command_id": zero,
        "decision_id": zero,
        "action": "quarantine",
        "target_device_id": target,
        "issued_at": now.isoformat(),
        "expires_at": (now + dt.timedelta(seconds=seconds)).isoformat(),
        "params": {},
    }
    payload = b64url(json.dumps(body).encode())
    envelope = {"key_id": key_id(key.public_key()), "payload": payload}
    return topic, json.dumps(envelope | {"signature": sign(key, topic, payload)}).encode()


def test_device_accepts_only_genuine_commands(identities):
    backend, stranger = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    device = identities["sensor-001"]
    public = backend.public_key()
    assert device.open_command(*command(backend), public).action == "quarantine"
    topic, moved = command(backend, topic="foe/v1/devices/lock-001/commands")
    for bad in (
        command(stranger),
        command(backend, seconds=-1),
        command(backend, target="lock-001"),
        (topic_for("sensor-001", "commands"), moved),
        (topic, b"{}"),
    ):
        with pytest.raises(CommandRefused):
            device.open_command(*bad, public)


def test_private_keys_are_never_mounted_into_the_backend():
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    service = re.split(r"\n  (?=[a-z])", compose[compose.index("\n  backend:") + 1 :])[0]
    mounts = re.findall(r"^\s*- (\.\S*?):", service, re.MULTILINE)
    assert len(mounts) > 5
    keys = (ROOT / "simulator" / ".keys").resolve()
    for mount in mounts:
        path = (ROOT / "infra" / mount).resolve()
        assert not keys.is_relative_to(path) and not path.is_relative_to(keys), mount

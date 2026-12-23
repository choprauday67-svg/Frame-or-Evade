"""Settings, normalization, signatures, certificates and layer isolation."""

import ast
import datetime as dt
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from helpers import CA, now
from pydantic import ValidationError

from app.core.crypto import (
    CertificateError,
    b64url_decode,
    sign,
    verify,
    verify_device_certificate,
)
from app.ingestion.normalize import normalize_text
from app.ingestion.registry import baseline_for, read_device_ids

TOPIC = "foe/v1/devices/sensor-001/reports"


@pytest.mark.parametrize(
    "overrides",
    [
        {"risk_weight_ml": "0.5"},
        {"risk_threshold_low": "0.8"},
        {"pipeline_config": "llm_unprotected"},
        {"operator_api_token": "CHANGE_ME"},
    ],
)
def test_bad_settings_refuse_to_start(make_settings, overrides):
    with pytest.raises(ValidationError):
        make_settings(**overrides)


def test_locked_defaults(settings):
    weights = (settings.risk_weight_rules, settings.risk_weight_ml, settings.risk_weight_semantic)
    assert weights == (0.30, 0.40, 0.30)
    assert (settings.risk_threshold_low, settings.risk_threshold_high) == (0.30, 0.70)


def test_insecure_config_needs_opt_in(make_settings):
    make_settings(pipeline_config="llm_unprotected", allow_insecure_configs="true")


def test_every_device_has_a_baseline(settings):
    ids = read_device_ids(settings.device_list_path)
    assert len(ids) == 6
    for device_id in ids:
        assert set(baseline_for(device_id)["ranges"]) == {
            "cpu_pct", "mem_pct", "temperature_c", "net_tx_kbps", "failed_auth_count",
        }  # fmt: skip


@pytest.mark.parametrize(
    ("text", "expected", "fired"),
    [
        ("plain text\n", "plain text\n", []),
        ("ig\u200bnore", "ignore", ["zero_width_removed"]),
        ("\uff49gnore", "ignore", ["nfkc_changed"]),
        ("a\x00b\x1b", "ab", ["control_removed"]),
        ("x" * 60, "x" * 50, ["truncated"]),
    ],
)
def test_normalize(text, expected, fired):
    assert normalize_text(text, 50) == (expected, fired)


def test_signature_binds_topic_payload_and_key():
    key, other = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    signature = sign(key, TOPIC, "cGF5")
    assert verify(key.public_key(), TOPIC, "cGF5", signature)
    assert not verify(key.public_key(), TOPIC.replace("001", "002"), "cGF5", signature)
    assert not verify(key.public_key(), TOPIC, "cGF6", signature)
    assert not verify(other.public_key(), TOPIC, "cGF5", signature)
    assert not verify(key.public_key(), TOPIC, "cGF5", "not base64!")
    assert not verify(key.public_key(), TOPIC, "cGF5", "")


@pytest.mark.parametrize("bad", ["a=", "a b", "é", "YR"])
def test_base64url_is_strict(bad):
    with pytest.raises(ValueError):
        b64url_decode(bad)


def test_device_certificate_checks():
    ca, rogue = CA(), CA()
    key = ec.generate_private_key(ec.SECP256R1())

    def pem(issuer, device_id="sensor-001"):
        from cryptography.hazmat.primitives.serialization import Encoding

        return issuer.issue(device_id, key).public_bytes(Encoding.PEM)

    assert verify_device_certificate(pem(ca), "sensor-001", ca.pem)
    with pytest.raises(CertificateError, match="CN"):
        verify_device_certificate(pem(ca, "sensor-002"), "sensor-001", ca.pem)
    with pytest.raises(CertificateError):
        verify_device_certificate(pem(rogue), "sensor-001", ca.pem)
    with pytest.raises(CertificateError):
        verify_device_certificate(pem(ca), "sensor-001", ca.pem, now() + dt.timedelta(days=2))
    with pytest.raises(CertificateError):
        verify_device_certificate(b"junk", "sensor-001", ca.pem)


def test_llm_layer_cannot_reach_side_effects():
    """Invariant 1: Layer 2 has no import path to MQTT, step-ca or the database."""
    allowed = {"app.core.config", "app.core.enums", "app.llm.prompting", "app.schemas.messages"}
    for path in (Path(__file__).parents[2] / "app" / "llm").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                assert not name.startswith("app") or name in allowed, f"{path.name}: {name}"
                assert name.split(".")[0] not in {"aiomqtt", "sqlalchemy", "asyncpg", "jwcrypto"}

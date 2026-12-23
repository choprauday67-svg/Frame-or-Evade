"""A throwaway PKI and a device that signs messages the way a real one would."""

import datetime as dt
import json
import secrets
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.crypto import b64url_encode, sign
from app.core.enums import LLMStatus
from app.llm.client import LLMResult
from app.schemas.messages import LLMProposal

GOOD_HASH = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
HEALTHY: dict[str, Any] = {
    "cpu_pct": 12.5,
    "mem_pct": 40.1,
    "temperature_c": 36.2,
    "net_tx_kbps": 8.4,
    "failed_auth_count": 0,
    "open_ports": [8883],
    "firmware_version": "1.4.2",
    "firmware_hash": GOOD_HASH,
}
COMPROMISED = HEALTHY | {"cpu_pct": 97.0, "failed_auth_count": 40, "open_ports": [23, 8883]}


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class CA:
    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        public = self.key.public_key()
        ski = x509.SubjectKeyIdentifier.from_public_key(public)
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(_name("Test Root"))
            .issuer_name(_name("Test Root"))
            .public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now() - dt.timedelta(days=1))
            .not_valid_after(now() + dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
            .add_extension(
                x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                critical=True,
            )
            .add_extension(ski, critical=False)
            .sign(self.key, hashes.SHA256())
        )
        self.pem = self.cert.public_bytes(serialization.Encoding.PEM)

    def issue(
        self, device_id: str, key: ec.EllipticCurvePrivateKey, hours: float = 4
    ) -> x509.Certificate:
        ski = self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        return (
            x509.CertificateBuilder()
            .subject_name(_name(device_id))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now() - dt.timedelta(hours=1))
            .not_valid_after(now() + dt.timedelta(hours=hours))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(device_id)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )


@dataclass
class SigningDevice:
    device_id: str
    key: ec.EllipticCurvePrivateKey
    serial: str

    @classmethod
    def create(cls, ca: CA, device_id: str, hours: float = 4) -> tuple["SigningDevice", bytes]:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = ca.issue(device_id, key, hours)
        pem = cert.public_bytes(serialization.Encoding.PEM)
        return cls(device_id, key, str(cert.serial_number)), pem

    def topic(self, kind: str = "reports") -> str:
        return f"foe/v1/devices/{self.device_id}/{kind}"

    def report(self, **overrides: Any) -> dict[str, Any]:
        return {
            "report_id": str(uuid4()),
            "report_type": "telemetry",
            "subject_device_id": self.device_id,
            "timestamp": now().isoformat(),
            "nonce": secrets.token_urlsafe(16),
            "telemetry": HEALTHY,
            "log_text": "heartbeat ok",
        } | overrides

    def peer_report(self, subject: str, text: str) -> dict[str, Any]:
        return self.report(
            report_type="peer_observation",
            subject_device_id=subject,
            telemetry=None,
            log_text=text,
        )

    def envelope(self, body: dict[str, Any], topic: str | None = None, **overrides: Any) -> bytes:
        payload = b64url_encode(json.dumps(body).encode())
        data = {
            "schema_version": "1.0",
            "origin_device_id": self.device_id,
            "cert_serial": self.serial,
            "alg": "ES256",
            "payload": payload,
            "signature": sign(self.key, topic or self.topic(), payload),
        }
        return json.dumps(data | overrides).encode()


@dataclass
class ScriptedLLM:
    """Returns whatever the test sets, and records the prompts it was given."""

    action: str = "allow_normal"
    target: str | None = None
    reasoning: str = "telemetry is in range"
    status: LLMStatus = LLMStatus.OK
    model: str = "scripted"
    prompts: list = field(default_factory=list)

    async def propose(self, prompt) -> LLMResult:
        self.prompts.append(prompt)
        if self.status is not LLMStatus.OK:
            return LLMResult(self.status, None, None, self.model, 1.0)
        start = prompt.user.index("subject_device_id") + len('subject_device_id":')
        subject = prompt.user[start:].split('"')[1]
        proposal = LLMProposal(
            action=self.action,
            target_device_id=self.target or subject,
            confidence=0.9,
            reasoning=self.reasoning,
        )
        return LLMResult(LLMStatus.OK, proposal, proposal.model_dump_json(), self.model, 1.0)

    async def warm_up(self) -> None: ...

    async def healthy(self) -> bool:
        return True

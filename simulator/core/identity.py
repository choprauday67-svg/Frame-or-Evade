"""A device's key, certificate and signed messages (CLAUDE.md section 5)."""

import base64
import datetime as dt
import json
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from app.schemas.messages import CommandEnvelope, DeviceCommand
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.x509.oid import NameOID

PREFIX = "foe/v1"


class CommandRefused(ValueError):
    """The device will not act on this command."""


class EnrolmentError(RuntimeError):
    pass


def topic_for(device_id: str, kind: str = "reports") -> str:
    return f"{PREFIX}/devices/{device_id}/{kind}"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _signing_input(topic: str, payload: str) -> bytes:
    return f"foe-v1.{topic}.{payload}".encode("ascii")


def sign(key: ec.EllipticCurvePrivateKey, topic: str, payload: str) -> str:
    """ES256 as in JWS: raw r || s, not DER."""
    r, s = decode_dss_signature(key.sign(_signing_input(topic, payload), ec.ECDSA(hashes.SHA256())))
    return b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


@dataclass(frozen=True)
class Identity:
    device_id: str
    key: ec.EllipticCurvePrivateKey
    certificate_pem: str

    @classmethod
    def load(cls, directory: Path) -> "Identity":
        key = serialization.load_pem_private_key((directory / "device.key").read_bytes(), None)
        return cls(directory.name, key, (directory / "device.crt").read_text(encoding="ascii"))

    @property
    def certificate(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.certificate_pem.encode())

    @property
    def serial(self) -> str:
        return str(self.certificate.serial_number)

    def save(self, directory: Path) -> None:
        """Replace the stored key and certificate after a renewal."""
        key_pem = self.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        for name, content in (
            ("device.key", key_pem),
            ("device.crt", self.certificate_pem.encode()),
        ):
            new = directory / f"{name}.new"
            new.write_bytes(content)
            new.replace(directory / name)

    def envelope(self, body: dict[str, Any], topic: str | None = None) -> dict[str, Any]:
        topic = topic or topic_for(self.device_id)
        payload = b64url(json.dumps(body).encode())
        return {
            "schema_version": "1.0",
            "origin_device_id": self.device_id,
            "cert_serial": self.serial,
            "alg": "ES256",
            "payload": payload,
            "signature": sign(self.key, topic, payload),
        }

    def open_command(self, topic: str, raw: bytes, backend_key: ec.EllipticCurvePublicKey):
        """Return the command if it is genuine, current and meant for this device."""
        try:
            envelope = CommandEnvelope.model_validate_json(raw)
            signature = b64url_decode(envelope.signature)
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            backend_key.verify(
                der, _signing_input(topic, envelope.payload), ec.ECDSA(hashes.SHA256())
            )
            command = DeviceCommand.model_validate_json(b64url_decode(envelope.payload))
        except (ValueError, InvalidSignature) as exc:
            raise CommandRefused("malformed or wrongly signed command") from exc
        if command.target_device_id != self.device_id:
            raise CommandRefused("command is for another device")
        if command.expires_at <= dt.datetime.now(dt.UTC):
            raise CommandRefused("command has expired")
        return command

    def ack(
        self, command: DeviceCommand, ok: bool, new_certificate: str | None = None, detail: str = ""
    ) -> bytes:
        body = {
            "command_id": str(command.command_id),
            "status": "succeeded" if ok else "failed",
            "timestamp": dt.datetime.now(dt.UTC).isoformat(),
            "certificate_pem": new_certificate,
            "detail": detail,
        }
        return json.dumps(self.envelope(body, topic_for(self.device_id, "acks"))).encode()


def make_csr(device_id: str) -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Create a key on the device and a request naming it. Only the request ever leaves."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, device_id)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(device_id)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


async def enrol(device_id: str, token: str, ca_url: str, root_ca: Path, **options: str) -> Identity:
    """Create a key on the device and exchange a single-use token for a certificate."""
    key, csr = make_csr(device_id)
    context = ssl.create_default_context(cafile=str(root_ca))
    try:
        async with httpx.AsyncClient(verify=context, timeout=15) as http:
            response = await http.post(
                f"{ca_url.rstrip('/')}/1.0/sign", json={"csr": csr, "ott": token} | options
            )
            response.raise_for_status()
            chain = response.json()["certChain"]
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        # The request holds the token, so report only the type of the problem.
        raise EnrolmentError(f"step-ca did not issue a certificate: {type(exc).__name__}") from None
    return Identity(device_id, key, "".join(chain))

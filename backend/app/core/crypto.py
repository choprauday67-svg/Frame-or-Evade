"""Envelope signatures and device certificate checks, built on `cryptography`."""

import base64
import binascii
import datetime as dt
import hashlib

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

COORD_BYTES = 32


class CertificateError(ValueError):
    pass


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    """Strict unpadded base64url. Raises ValueError on anything else."""
    try:
        padded = (text + "=" * (-len(text) % 4)).encode("ascii")
        data = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64url") from exc
    if b64url_encode(data) != text:
        raise ValueError("non-canonical base64url")
    return data


def signing_input(topic: str, payload_b64: str) -> bytes:
    return f"foe-v1.{topic}.{payload_b64}".encode()


def sign(key: ec.EllipticCurvePrivateKey, topic: str, payload_b64: str) -> str:
    """ES256 as in JWS: the signature is raw r || s, not DER."""
    der = key.sign(signing_input(topic, payload_b64), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return b64url_encode(r.to_bytes(COORD_BYTES, "big") + s.to_bytes(COORD_BYTES, "big"))


def verify(key: ec.EllipticCurvePublicKey, topic: str, payload_b64: str, signature: str) -> bool:
    try:
        raw = b64url_decode(signature)
        if len(raw) != 2 * COORD_BYTES:
            return False
        der = encode_dss_signature(
            int.from_bytes(raw[:COORD_BYTES], "big"), int.from_bytes(raw[COORD_BYTES:], "big")
        )
        key.verify(der, signing_input(topic, payload_b64), ec.ECDSA(hashes.SHA256()))
    except (ValueError, InvalidSignature):
        return False
    return True


def common_name(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if len(names) == 1 else ""


def verify_device_certificate(
    pem: bytes, device_id: str, root_pem: bytes, now: dt.datetime | None = None
) -> x509.Certificate:
    """Check that a PEM bundle (leaf first) chains to our root and names this device."""
    try:
        leaf, *intermediates = x509.load_pem_x509_certificates(pem)
        verifier = (
            PolicyBuilder()
            .store(Store(x509.load_pem_x509_certificates(root_pem)))
            .time(now or dt.datetime.now(dt.UTC))
            .build_client_verifier()
        )
        verifier.verify(leaf, intermediates)
    except (ValueError, VerificationError, x509.UnsupportedGeneralNameType) as exc:
        raise CertificateError(f"certificate does not verify: {exc}") from exc
    if common_name(leaf) != device_id:
        raise CertificateError("certificate CN is not the device ID")
    key = leaf.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise CertificateError("certificate key is not P-256")
    return leaf


def load_private_key(pem: bytes) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected a P-256 private key")
    return key


def key_id(key: ec.EllipticCurvePublicKey) -> str:
    """Short identifier of a public key: SHA-256 of its DER form."""
    der = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()[:32]

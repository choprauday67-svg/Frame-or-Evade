"""End-to-end check of the broker's mutual TLS and topic ACLs.

Run from the host with the stack up:
    python infra/scripts/test_mtls.py

It connects as foe-backend, so do not run it while a real backend is connected:
the broker allows one session per identity.
"""

import argparse
import datetime as dt
import queue
import secrets
import socket
import ssl
import sys
import tempfile
from pathlib import Path

import paho.mqtt.client as mqtt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT / "infra" / "certs" / "backend"
DEVICE_DIR = ROOT / "simulator" / ".keys"
CA = BACKEND_DIR / "root_ca.crt"
TIMEOUT = 5.0
PUBACK_NOT_AUTHORIZED = 135
# MQTT 3.1.1 CONNECT, client ID "probe", clean session
RAW_CONNECT = b"\x10\x11\x00\x04MQTT\x04\x02\x00\x3c\x00\x05probe"


def device_ids() -> list[str]:
    lines = (ROOT / "infra" / "devices.txt").read_text(encoding="utf-8").splitlines()
    return [s for line in lines if (s := line.strip()) and not s.startswith("#")]


def device_pair(device_id: str) -> tuple[Path, Path]:
    return DEVICE_DIR / device_id / "device.crt", DEVICE_DIR / device_id / "device.key"


class Client:
    """Minimal synchronous wrapper around a paho MQTT v5 client."""

    def __init__(self, host: str, port: int, client_id: str, cert: Path, key: Path):
        self.connected: queue.Queue = queue.Queue()
        self.subscribed: queue.Queue = queue.Queue()
        self.acks: queue.Queue = queue.Queue()
        self.messages: queue.Queue = queue.Queue()
        c = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5
        )
        c.tls_set(ca_certs=str(CA), certfile=str(cert), keyfile=str(key))
        c.on_connect = lambda _c, _u, _f, reason, _p: self.connected.put(reason)
        c.on_subscribe = lambda _c, _u, _m, reasons, _p: self.subscribed.put(reasons)
        c.on_publish = lambda _c, _u, _m, reason, _p: self.acks.put(reason)
        c.on_message = lambda _c, _u, msg: self.messages.put((msg.topic, msg.payload))
        self.client, self.address = c, (host, port)

    def __enter__(self) -> "Client":
        self.client.connect(*self.address, keepalive=30)
        self.client.loop_start()
        try:
            reason = self.connected.get(timeout=TIMEOUT)
            if reason.is_failure:
                raise ConnectionError(f"broker refused connection: {reason}")
        except BaseException:
            self.client.loop_stop()
            raise
        return self

    def __exit__(self, *_exc) -> None:
        self.client.disconnect()
        self.client.loop_stop()

    def subscribe(self, topic: str) -> None:
        self.client.subscribe(topic, qos=1)
        reasons = self.subscribed.get(timeout=TIMEOUT)
        if any(r.is_failure for r in reasons):
            raise PermissionError(f"subscribe refused: {reasons}")

    def publish(self, topic: str, payload: bytes) -> int:
        """Publish at QoS 1 and return the broker's PUBACK reason code."""
        self.client.publish(topic, payload, qos=1, properties=Properties(PacketTypes.PUBLISH))
        return self.acks.get(timeout=TIMEOUT).value


def probe(host: str, port: int, pair: tuple[Path, Path] | None, tls: bool = True) -> str:
    """Attempt a raw MQTT CONNECT. Return 'accepted' or 'rejected: <reason>'.

    A timeout is neither, so it propagates and fails the check. With TLS 1.3 the
    server rejects a client certificate after the client's side of the handshake
    has finished, so the read is part of the test.
    """
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
        sock: socket.socket = raw
        try:
            if tls:
                ctx = ssl.create_default_context(cafile=str(CA))
                if pair:
                    ctx.load_cert_chain(*map(str, pair))
                sock = ctx.wrap_socket(raw, server_hostname=host)
            sock.sendall(RAW_CONNECT)
            reply = sock.recv(4)
        except ssl.SSLCertVerificationError:
            raise  # we rejected the broker, which is a different failure
        except ssl.SSLError as exc:
            return f"rejected: {exc.reason}"
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
            return f"rejected: {type(exc).__name__}"
        if not reply:
            return "rejected: connection closed"
        if reply[0] == 0x20:
            return "accepted" if reply[3] == 0 else f"rejected: CONNACK code {reply[3]}"
        # A TLS alert record sent in reply to plaintext
        return f"rejected: non-MQTT reply {reply.hex()}"


def forge(directory: Path, name: str, common_name: str, rogue_ca: bool) -> tuple[Path, Path]:
    """Make a certificate that claims a real device ID but is not from our CA."""
    now = dt.datetime.now(dt.UTC)

    def dn(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    key = ec.generate_private_key(ec.SECP256R1())
    issuer, signer = dn(common_name), key
    if rogue_ca:
        # Same issuer name as the real intermediate, different key
        signer = ec.generate_private_key(ec.SECP256R1())
        issuer = x509.load_pem_x509_certificate(device_pair(common_name)[0].read_bytes()).issuer
    cert = (
        x509.CertificateBuilder()
        .subject_name(dn(common_name))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .sign(signer, hashes.SHA256())
    )
    crt_path, key_path = directory / f"{name}.crt", directory / f"{name}.key"
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return crt_path, key_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="localhost")
    parser.add_argument("--port", type=int, default=8883)
    args = parser.parse_args()
    addr = (args.host, args.port)
    ids = device_ids()
    first, second = ids[0], ids[1]
    failures = 0

    def check(name: str, test) -> None:
        nonlocal failures
        try:
            detail = test()
            print(f"PASS  {name}" + (f"  [{detail}]" if detail else ""))
        except Exception as exc:  # report every check, whatever went wrong
            failures += 1
            print(f"FAIL  {name}  [{type(exc).__name__}: {exc}]")

    def certs_ok() -> str:
        for device_id in ids:
            cert = x509.load_pem_x509_certificate(device_pair(device_id)[0].read_bytes())
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
            assert cn == device_id, f"CN {cn} != {device_id}"
            assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey), "not an EC key"
            # step-ca backdates notBefore by one minute
            assert lifetime <= dt.timedelta(hours=24, minutes=2), f"lifetime {lifetime}"
        return f"{len(ids)} devices"

    def delivered() -> str:
        with Client(*addr, "foe-backend", BACKEND_DIR / "backend.crt", BACKEND_DIR / "backend.key") as backend:
            backend.subscribe("foe/v1/devices/+/reports")
            for device_id in ids:
                topic, payload = f"foe/v1/devices/{device_id}/reports", secrets.token_bytes(16)
                with Client(*addr, device_id, *device_pair(device_id)) as device:
                    code = device.publish(topic, payload)
                assert code == 0, f"{device_id}: PUBACK {code}"
                got = backend.messages.get(timeout=TIMEOUT)
                assert got == (topic, payload), f"{device_id}: wrong message on {got[0]}"
        return f"{len(ids)} messages received by foe-backend"

    def foreign_topic() -> str:
        with Client(*addr, first, *device_pair(first)) as device:
            code = device.publish(f"foe/v1/devices/{second}/reports", b"spoof")
            assert code == PUBACK_NOT_AUTHORIZED, f"PUBACK {code}"
        return f"{first} -> {second}: not authorized"

    def control() -> str:
        result = probe(*addr, device_pair(first))
        assert result == "accepted", result
        return "the probe below can succeed"

    def rejected(pair: tuple[Path, Path] | None, tls: bool = True):
        def run() -> str:
            result = probe(*addr, pair, tls)
            assert result.startswith("rejected"), result
            return result

        return run

    with tempfile.TemporaryDirectory() as tmp:
        check("device certificates: CN, EC key, lifetime <= 24h", certs_ok)
        check("valid device certs connect, publish and are delivered", delivered)
        check("device cannot publish to another device's topic", foreign_topic)
        check("control: raw probe with a valid cert is accepted", control)
        check("no client certificate is rejected", rejected(None))
        check(
            "self-signed cert with a real device CN is rejected",
            lambda: rejected(forge(Path(tmp), "self", first, rogue_ca=False))(),
        )
        check(
            "rogue-CA cert with a real device CN is rejected",
            lambda: rejected(forge(Path(tmp), "rogue", first, rogue_ca=True))(),
        )
        check("plaintext MQTT is rejected", rejected(None, tls=False))

    print(f"\n{'FAILED: ' + str(failures) if failures else 'All checks passed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

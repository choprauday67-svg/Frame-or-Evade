"""One simulated device: its own mTLS session, signed reports and verified commands."""

import asyncio
import logging
import ssl
from contextlib import suppress
from pathlib import Path

import aiomqtt
from cryptography.hazmat.primitives import serialization
from simulator.core.identity import CommandRefused, EnrolmentError, Identity, enrol, topic_for

log = logging.getLogger("simulator")
RECONNECT_SECONDS = 3


class FleetDevice:
    def __init__(self, directory: Path, broker: tuple[str, int], ca_url: str):
        self.directory = directory
        self.identity = Identity.load(directory)
        self.id = self.identity.device_id
        self.state = "active"
        self.connected = asyncio.Event()
        self._broker, self._ca_url = broker, ca_url
        self._root_ca = directory / "root_ca.crt"
        self._backend_key = serialization.load_pem_public_key(
            (directory / "command_signing.pub").read_bytes()
        )
        self._client: aiomqtt.Client | None = None

    async def run(self) -> None:
        """Stay connected, reconnecting after errors and after each renewal."""
        while True:
            tls = ssl.create_default_context(cafile=str(self._root_ca))
            tls.load_cert_chain(self.directory / "device.crt", self.directory / "device.key")
            try:
                async with aiomqtt.Client(*self._broker, identifier=self.id, tls_context=tls) as c:
                    await c.subscribe(topic_for(self.id, "commands"), qos=1)
                    self._client = c
                    self.connected.set()
                    async for message in c.messages:
                        if await self._handle(str(message.topic), bytes(message.payload)):
                            break
                    continue  # reconnect at once, with the new certificate
            except (aiomqtt.MqttError, OSError) as exc:
                log.warning("%s: connection lost: %s", self.id, exc)
            finally:
                self._client = None
                self.connected.clear()
            await asyncio.sleep(RECONNECT_SECONDS)

    async def publish(self, topic: str, payload: bytes) -> None:
        await self.connected.wait()
        assert self._client is not None  # noqa: S101
        await self._client.publish(topic, payload, qos=1)

    async def _handle(self, topic: str, raw: bytes) -> bool:
        """Act on one command. True means the certificate changed."""
        try:
            command = self.identity.open_command(topic, raw, self._backend_key)
        except CommandRefused as exc:
            log.warning("%s: refused a command: %s", self.id, exc)
            return False
        log.info("%s: command %s", self.id, command.action)
        old, renewed, ok, detail = self.identity, None, True, ""
        if command.action == "renew_cert":
            try:
                token = command.params["step_ca_token"]
                renewed = await enrol(self.id, token, self._ca_url, self._root_ca)
            except (EnrolmentError, KeyError) as exc:
                ok, detail = False, str(exc)
        elif command.action == "quarantine":
            self.state = "quarantined"
        elif command.action == "revoke_cert":
            self.state = "revoked"
        # The backend knows only the old certificate until this ack arrives.
        pem = renewed.certificate_pem if renewed else None
        with suppress(aiomqtt.MqttError):
            await self.publish(topic_for(self.id, "acks"), old.ack(command, ok, pem, detail))
        if renewed:
            renewed.save(self.directory)
            self.identity = renewed
            log.info("%s: renewed, serial %s", self.id, renewed.serial)
        return renewed is not None

"""The backend's single mTLS connection to the broker."""

import asyncio
import logging
import ssl
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import aiomqtt

from app.core.config import Settings

log = logging.getLogger(__name__)
RECONNECT_SECONDS = 3
QUEUE_SIZE = 1000


class PublishError(RuntimeError):
    pass


@dataclass(frozen=True)
class Incoming:
    topic: str
    payload: bytes
    received: float  # time.perf_counter() at arrival, for decision latency


Handler = Callable[[Incoming], Awaitable[None]]


class MqttLink:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._client: aiomqtt.Client | None = None
        self._queue: asyncio.Queue[Incoming] = asyncio.Queue(QUEUE_SIZE)

    @property
    def connected(self) -> bool:
        return self._client is not None

    async def receive_forever(self) -> None:
        s = self._settings
        prefix = f"{s.mqtt_topic_prefix}/devices/+"
        while True:
            try:
                tls = ssl.create_default_context(cafile=str(s.mqtt_ca_cert_path))
                tls.load_cert_chain(str(s.mqtt_client_cert_path), str(s.mqtt_client_key_path))
                async with aiomqtt.Client(
                    s.mqtt_host, s.mqtt_port, identifier=s.mqtt_client_id, tls_context=tls
                ) as client:
                    await client.subscribe([(f"{prefix}/reports", 1), (f"{prefix}/acks", 1)])
                    self._client = client
                    log.info("connected to broker")
                    async for message in client.messages:
                        payload = message.payload
                        await self._queue.put(
                            Incoming(
                                str(message.topic),
                                payload if isinstance(payload, bytes) else b"",
                                time.perf_counter(),
                            )
                        )
            except (aiomqtt.MqttError, OSError) as exc:
                log.warning("broker connection lost: %s", exc)
            finally:
                self._client = None
            await asyncio.sleep(RECONNECT_SECONDS)

    async def handle_forever(self, handler: Handler) -> None:
        """Process messages one at a time, so per-device history stays in order."""
        while True:
            message = await self._queue.get()
            try:
                await handler(message)
            except Exception:  # one bad message must not stop the pipeline
                log.exception("unhandled error for a message on %s", message.topic)

    async def publish(self, topic: str, payload: bytes) -> None:
        if self._client is None:
            raise PublishError("not connected to the broker")
        try:
            await self._client.publish(topic, payload, qos=1, timeout=5)
        except aiomqtt.MqttError as exc:
            raise PublishError(str(exc)) from exc

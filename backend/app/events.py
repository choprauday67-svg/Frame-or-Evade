"""In-memory fan-out of decisions and alerts to dashboard WebSockets."""

import asyncio
from typing import Any


class EventBus:
    def __init__(self, max_backlog: int = 100):
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._max_backlog = max_backlog

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(self._max_backlog)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def publish(self, event: dict[str, Any]) -> None:
        for queue in self._subscribers:
            if not queue.full():  # a slow dashboard loses events, never blocks us
                queue.put_nowait(event)

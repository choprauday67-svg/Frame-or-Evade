"""The running fleet: honest periodic reports, and scenarios on request."""

import asyncio
import datetime as dt
import json
import random
import time
from pathlib import Path

from simulator.core.catalog import Scenario, message
from simulator.core.env import read_env
from simulator.core.telemetry import healthy
from simulator.device import FleetDevice

ROOT = Path(__file__).resolve().parents[1]
# A refused renewal is asked for again, but not at every report
RENEWAL_RETRY_SECONDS = 1800


def device_ids() -> list[str]:
    path = ROOT / read_env(ROOT).get("SIM_DEVICE_LIST", "infra/devices.txt")
    lines = path.read_text(encoding="utf-8").splitlines()
    return [s for line in lines if (s := line.strip()) and not s.startswith("#")]


def status(device_id: str, renewal_due: bool) -> Scenario:
    return Scenario(
        id="live",
        profile="live",
        scenario_class="benign",
        attacker_type=None,
        trick=None,
        device_compromised=False,
        expected_action=None,
        sender=device_id,
        subject=device_id,
        report_type="renewal_request" if renewal_due else "telemetry",
        log_text="certificate renewal due" if renewal_due else "periodic status report",
        telemetry=healthy(random.Random(), device_id),  # noqa: S311
    )


async def send(devices: dict[str, FleetDevice], scenario: Scenario) -> None:
    topic, payload, report_id = message(scenario, {d: v.identity for d, v in devices.items()})
    # A device can only publish on its own topics, so its own connection carries it.
    sender = devices[topic.split("/")[-2]]
    await sender.publish(topic, payload)
    print(json.dumps({"report_id": str(report_id), "from": sender.id, "about": scenario.subject,
                      "profile": scenario.profile, "type": scenario.report_type,
                      "log_text": scenario.log_text}), flush=True)  # fmt: skip


class Honest:
    """Every device reports each interval and asks for renewal when it is due."""

    def __init__(self, devices: dict[str, FleetDevice], interval: float, window: dt.timedelta):
        self._devices, self._interval, self._window = devices, interval, window
        self._asked: dict[str, float] = {}
        self._quiet_until = 0.0

    def pause(self, seconds: float) -> None:
        self._quiet_until = time.monotonic() + seconds

    def renewal_asked(self, device_id: str) -> None:
        self._asked[device_id] = time.monotonic()

    def forget(self, device_id: str) -> None:
        self._asked.pop(device_id, None)

    def _renewal_due(self, device: FleetDevice) -> bool:
        left = device.identity.certificate.not_valid_after_utc - dt.datetime.now(dt.UTC)
        asked = self._asked.get(device.id)
        recently = asked is not None and time.monotonic() - asked < RENEWAL_RETRY_SECONDS
        return left < self._window and device.state == "active" and not recently

    async def run(self) -> None:
        while True:
            for device in self._devices.values():
                # Spread out, so the reports never queue up in front of the LLM.
                await asyncio.sleep(self._interval / len(self._devices))
                while (left := self._quiet_until - time.monotonic()) > 0:  # noqa: ASYNC110
                    await asyncio.sleep(left)
                if device.state == "revoked" or not device.connected.is_set():
                    continue
                due = self._renewal_due(device)
                if due:
                    self.renewal_asked(device.id)
                await send(self._devices, status(device.id, due))

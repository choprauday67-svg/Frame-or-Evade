"""Run the live fleet over mTLS, from the repository root:

    python -m simulator                                     # honest devices
    python -m simulator --profile evasion_attack --count 3  # one kind of scenario
    python -m simulator --profile mixed --count 20

Each device renews its certificate by itself inside the renewal window. Attack profiles
act on the live backend: a blocked self-report puts the device under review, and
compromised_abnormal really quarantines it.
"""

import argparse
import asyncio
import datetime as dt
import json
import logging
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from simulator.core.catalog import PROFILES, Scenario, build, message  # noqa: E402
from simulator.core.env import read_env  # noqa: E402
from simulator.core.telemetry import healthy  # noqa: E402
from simulator.device import FleetDevice  # noqa: E402

log = logging.getLogger("simulator")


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


async def honest(devices: dict[str, FleetDevice], interval: float, window: dt.timedelta) -> None:
    """Every device reports each interval and asks for renewal when it is due."""
    asked: dict[str, str] = {}
    while True:
        for device in devices.values():
            if device.state == "revoked" or not device.connected.is_set():
                continue
            left = device.identity.certificate.not_valid_after_utc - dt.datetime.now(dt.UTC)
            due = left < window and device.state == "active"
            due = due and asked.get(device.id) != device.identity.serial
            if due:
                asked[device.id] = device.identity.serial
            await send(devices, status(device.id, due))
        await asyncio.sleep(interval)


async def scenarios(
    devices: dict[str, FleetDevice], profile: str, count: int, interval: float, seed: int
) -> None:
    chosen = [s for s in build(list(devices), seed) if profile in ("mixed", s.profile)]
    for scenario in chosen[:count]:
        if scenario.report_type == "peer_observation":
            # The backend judges a peer report by the subject's own recent readings.
            await send(devices, status(scenario.subject, renewal_due=False))
        await send(devices, scenario)
        await asyncio.sleep(interval)


async def main() -> None:
    env = read_env(ROOT)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--profile", choices=["honest", "mixed", *PROFILES], default="honest")
    parser.add_argument("--count", type=int, default=10, help="scenarios to send")
    parser.add_argument("--interval", type=float,
                        default=float(env.get("SIM_REPORT_INTERVAL_SECONDS", "5")))  # fmt: skip
    parser.add_argument("--duration", type=float, help="stop the honest fleet after N seconds")
    parser.add_argument("--seed", type=int, default=random.SystemRandom().randint(0, 10**6))
    parser.add_argument("--broker", default="localhost:8883")
    parser.add_argument("--ca-url", default="https://localhost:9000")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)

    keys = ROOT / env.get("SIM_KEY_DIR", "simulator/.keys")
    host, port = args.broker.rsplit(":", 1)
    devices = {d: FleetDevice(keys / d, (host, int(port)), args.ca_url) for d in device_ids()}
    tasks = [asyncio.create_task(d.run()) for d in devices.values()]
    try:
        async with asyncio.timeout(20):
            await asyncio.gather(*(d.connected.wait() for d in devices.values()))
        log.info("%d devices connected", len(devices))
        if args.profile == "honest":
            window = dt.timedelta(hours=float(env.get("RENEW_WINDOW_HOURS", "8")))
            async with asyncio.timeout(args.duration):
                await honest(devices, args.interval, window)
        else:
            await scenarios(devices, args.profile, args.count, args.interval, args.seed)
            await asyncio.sleep(args.interval)  # leave time for late commands
    except TimeoutError:
        if not all(d.connected.is_set() for d in devices.values()):
            sys.exit("could not connect every device; are the certificates expired?")
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


if __name__ == "__main__":
    if sys.platform == "win32":  # aiomqtt needs add_reader
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

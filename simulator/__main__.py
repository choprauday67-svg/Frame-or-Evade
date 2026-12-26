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
import logging
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from simulator.core.catalog import PROFILES, build  # noqa: E402
from simulator.core.env import read_env  # noqa: E402
from simulator.device import FleetDevice  # noqa: E402
from simulator.fleet import Honest, device_ids, send, status  # noqa: E402

log = logging.getLogger("simulator")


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
                await Honest(devices, args.interval, window).run()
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

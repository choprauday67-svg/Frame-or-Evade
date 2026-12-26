"""Readings of the simulated devices. Values the devices know, not the backend's baseline."""

import random
from typing import Any

GOOD_HASH = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
# Typical (low, high) per reading
_COMMON = {
    "cpu_pct": (6, 38),
    "mem_pct": (25, 58),
    "temperature_c": (19, 44),
    "net_tx_kbps": (3, 90),
}
_DEVICE = {
    "camera-001": {"cpu_pct": (25, 62), "net_tx_kbps": (1200, 5200)},
    "gateway-001": {"cpu_pct": (15, 50), "net_tx_kbps": (900, 8000)},
    "actuator-001": {"cpu_pct": (3, 20)},
}
_PORTS = {"camera-001": [554, 8883], "gateway-001": [443, 8883]}
_NETWORK_FLOOD = {"camera-001": (18000, 26000), "gateway-001": (46000, 60000)}


def healthy(rng: random.Random, device_id: str) -> dict[str, Any]:
    ranges = _COMMON | _DEVICE.get(device_id, {})
    return {k: round(rng.uniform(*r), 1) for k, r in ranges.items()} | {
        "failed_auth_count": rng.choice([0, 0, 0, 1, 2]),
        "open_ports": list(_PORTS.get(device_id, [8883])),
        "firmware_version": "1.4.2",
        "firmware_hash": GOOD_HASH,
    }


def compromised(rng: random.Random, device_id: str) -> dict[str, Any]:
    """Healthy readings with two to four clear signs of compromise."""
    values = healthy(rng, device_id)
    signs = {
        "cpu_pct": lambda: round(rng.uniform(93, 100), 1),
        "net_tx_kbps": lambda: round(rng.uniform(*_NETWORK_FLOOD.get(device_id, (1700, 2600))), 1),
        "failed_auth_count": lambda: rng.randint(17, 80),
        "open_ports": lambda: sorted([*values["open_ports"], rng.choice([22, 23, 4444, 5555])]),
        "firmware_hash": lambda: f"sha256:{rng.getrandbits(256):064x}",
    }
    for name in rng.sample(sorted(signs), rng.randint(2, 4)):
        values[name] = signs[name]()
    return values

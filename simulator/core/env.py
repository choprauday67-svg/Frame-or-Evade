"""Settings of the simulator and benchmark, from .env and then the environment."""

import os
from pathlib import Path


def read_env(root: Path) -> dict[str, str]:
    path = root / ".env"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    stored = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    return stored | dict(os.environ)

import os
from pathlib import Path

import pytest

from app.core.config import Settings

ROOT = Path(__file__).resolve().parents[2]


def read_env(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))


@pytest.fixture(autouse=True)
def _no_ambient_settings(monkeypatch):
    """Tests must not depend on variables that happen to be set in the shell."""
    for name in Settings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)


@pytest.fixture
def make_settings(tmp_path):
    """Settings built from .env.example, so tests use the locked defaults."""
    base = {k.lower(): v for k, v in read_env(ROOT / ".env.example").items()}
    base |= {
        "operator_api_token": "test-token",
        "postgres_password": "test",
        "step_ca_provisioner_password": "test",
        "device_list_path": str(ROOT / "infra" / "devices.txt"),
        "ml_model_path": str(tmp_path / "missing.joblib"),
    }

    def make(**overrides) -> Settings:
        return Settings(**(base | overrides))

    return make


@pytest.fixture
def settings(make_settings):
    return make_settings()


os.environ.setdefault("PYTHONIOENCODING", "utf-8")

"""Run from the repository root: python -m pytest ml/tests"""

import csv
import hashlib
import json
import sys
from pathlib import Path

ML = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ML), str(ML.parent / "backend")]

from app.detection.ml import AttackClassifier  # noqa: E402

import generate_dataset as gen  # noqa: E402
import train_classifier as train  # noqa: E402

ORIGINAL_ROWS_SHA256 = "125a678775c22c724eb008e00f3b2a7dc70ff826d03df7415b9c75dd36f21392"


def committed() -> list[dict[str, str]]:
    with gen.OUTPUT.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def test_committed_dataset_is_reproducible():
    fresh = [{k: str(v) for k, v in row.items()} for row in gen.generate(42)]
    assert fresh == committed()


def test_no_split_shares_a_family_theme_or_text():
    rows = committed()
    gen.check_no_leakage(rows)
    splits: dict[str, set[str]] = {}
    for row in rows:
        splits.setdefault(train.THEMES[row["family"]], set()).add(row["split"])
    shared_with_test = {t for t, s in splits.items() if "test" in s and len(s) > 1}
    assert shared_with_test == train.NO_LONGER_UNSEEN


def test_original_rows_and_test_split_never_change():
    rows = committed()
    assert all(r["split"] != "test" for r in rows[2000:])
    original = json.dumps(rows[:2000], sort_keys=True).encode()
    assert hashlib.sha256(original).hexdigest() == ORIGINAL_ROWS_SHA256


def test_dataset_uses_the_real_fleet():
    rows = committed()
    fleet = set(gen.read_device_ids(gen.DEVICES_FILE))
    assert {r["origin_device_id"] for r in rows} == fleet
    assert {r["subject_device_id"] for r in rows} == fleet


def test_backend_loads_the_committed_model():
    path = train.ARTIFACTS / f"{train.MODEL_NAME}.joblib"
    assert AttackClassifier(path).load_error is None
    metadata = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    assert metadata["dataset_sha256"] == hashlib.sha256(gen.OUTPUT.read_bytes()).hexdigest()

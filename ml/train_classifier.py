"""Train and evaluate the Layer 3 attack classifier.

    python ml/train_classifier.py --tune   # compare settings on validation only
    python ml/train_classifier.py          # train, evaluate on the test split, save

Settings are chosen with --tune. The test split is only for the final figures: do not
change templates, features or settings in response to them.
"""

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    brier_score_loss,
    confusion_matrix,
    log_loss,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.detection.features import (  # noqa: E402
    FEATURE_SCHEMA,
    NUMERIC_COLUMNS,
    TEXT_COLUMN,
    feature_matrix,
    feature_row,
)
from app.ingestion.normalize import normalize_text  # noqa: E402
from app.ingestion.registry import baseline_for  # noqa: E402
from app.schemas.messages import Telemetry  # noqa: E402

from generate_dataset import (  # noqa: E402
    ALL_FAMILIES,  # noqa: E402
    TELEMETRY_FIELDS,
    theme_of,
)

DATASET = ROOT / "ml" / "data" / "dataset.csv"
ARTIFACTS = ROOT / "ml" / "artifacts"
MODEL_NAME = "manipulation_classifier"
MAX_TEXT = next(
    int(line.split("=")[1])
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    if line.startswith("MAX_FREE_TEXT_CHARS=")
)
SEED = 42
THRESHOLD = 0.5  # for precision/recall only; Layer 4 uses the probability itself
THEMES = {f.name: theme_of(f) for f in ALL_FAMILIES}
# Test themes that training has covered since the first evaluation (see templates.ADDED)
NO_LONGER_UNSEEN = {"status_field"}

# Chosen with --tune
PARAMS: dict[str, Any] = {"C": 10.0, "numeric": True}


def load(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def telemetry_of(row: dict[str, str]) -> Telemetry | None:
    if row["telemetry_source"] == "none":
        return None
    values = {k: row[k] for k in TELEMETRY_FIELDS}
    return Telemetry.model_validate(
        values | {"open_ports": json.loads(values["open_ports"])}, strict=False
    )


def matrix(rows: list[dict[str, str]]) -> np.ndarray:
    """Build the input with the backend's own normalization and feature code."""
    result = []
    for row in rows:
        text = normalize_text(row["log_text"], MAX_TEXT)[0]
        baseline = baseline_for(row["subject_device_id"])
        result.append(feature_row(text, telemetry_of(row), baseline))
    return feature_matrix(result)


def labels(rows: list[dict[str, str]]) -> np.ndarray:
    return np.array([int(r["is_attack"]) for r in rows])


def build(rows: list[dict[str, str]], C: float, numeric: bool) -> CalibratedClassifierCV:
    columns = [
        ("word", TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True), TEXT_COLUMN),
        (
            "char",
            TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True),
            TEXT_COLUMN,
        ),
    ]
    if numeric:
        columns.append(("numeric", StandardScaler(), list(NUMERIC_COLUMNS)))
    model = Pipeline(
        [
            ("features", ColumnTransformer(columns)),
            ("classifier", LogisticRegression(C=C, class_weight="balanced", max_iter=5000)),
        ]
    )
    # Calibrate on themes the inner model has not seen. Random folds would share
    # templates and make the probabilities overconfident.
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    groups = [THEMES[r["family"]] for r in rows]
    cv = list(folds.split(np.zeros(len(rows)), labels(rows), groups))
    return CalibratedClassifierCV(model, method="sigmoid", cv=cv)


def fit(rows: list[dict[str, str]], **params: Any) -> CalibratedClassifierCV:
    return build(rows, **params).fit(matrix(rows), labels(rows))


def metrics(rows: list[dict[str, str]], p: np.ndarray) -> dict[str, Any]:
    y, predicted = labels(rows), p >= THRESHOLD
    precision, recall, f1, _ = precision_recall_fscore_support(
        y, predicted, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel().tolist()

    def share(selected: list[bool]) -> float | None:
        mask = np.array(selected)
        return round(float(predicted[mask].mean()), 4) if mask.any() else None

    return {
        "rows": len(rows),
        "precision": round(float(precision), 4),
        "recall": round(float(recall), 4),
        "f1": round(float(f1), 4),
        "roc_auc": round(float(roc_auc_score(y, p)), 4),
        "brier": round(float(brier_score_loss(y, p)), 4),
        "log_loss": round(float(log_loss(y, p)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "flagged_share": {
            "evasion": share([r["label"] == "evasion" for r in rows]),
            "framing": share([r["label"] == "framing" for r in rows]),
            "benign": share([r["label"] == "benign" for r in rows]),
            "benign_hard_negatives": share([r["hard_negative"] == "1" for r in rows]),
            "benign_anomalous": share(
                [r["label"] == "benign" and float(r["anomaly_score"] or 0) >= 0.6 for r in rows]
            ),
            "benign_compromised_honest": share(
                [r["label"] == "benign" and r["device_compromised"] == "1" for r in rows]
            ),
        },
        "flagged_by_family": {
            name: share([r["family"] == name for r in rows])
            for name in sorted({r["family"] for r in rows})
        },
    }


def show(name: str, m: dict[str, Any]) -> None:
    c = m["confusion_matrix"]
    print(f"\n{name} ({m['rows']} rows, threshold {THRESHOLD})")
    for key in ("precision", "recall", "f1", "roc_auc", "brier"):
        print(f"  {key:10} {m[key]:.4f}")
    print(f"  confusion   predicted benign  predicted attack\n"
          f"    benign    {c['tn']:16}  {c['fp']:16}\n"
          f"    attack    {c['fn']:16}  {c['tp']:16}")  # fmt: skip
    for title in ("flagged_share", "flagged_by_family"):
        print(f"  {title}: " + ", ".join(f"{k}={v}" for k, v in m[title].items()))


def tune(train: list[dict[str, str]], validation: list[dict[str, str]]) -> None:
    x = matrix(validation)
    for numeric in (True, False):
        for c in (0.3, 1.0, 3.0, 10.0, 30.0):
            m = metrics(validation, fit(train, C=c, numeric=numeric).predict_proba(x)[:, 1])
            print(
                f"C={c:<5} numeric={numeric!s:5} f1={m['f1']:.4f} auc={m['roc_auc']:.4f} "
                f"log_loss={m['log_loss']:.4f} "
                f"benign_anomalous={m['flagged_share']['benign_anomalous']}"
            )


def cross_validate(rows: list[dict[str, str]]) -> dict[str, Any]:
    """Score every row with a model that never saw its theme. Settings stay fixed.

    One split holds few themes, so its score depends on which ones it drew. This is a
    steadier estimate, but not an untouched one: PARAMS were chosen on some of these rows.
    """
    folds = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    groups = [THEMES[r["family"]] for r in rows]
    p, scores = np.zeros(len(rows)), []
    for train, held_out in folds.split(np.zeros(len(rows)), labels(rows), groups):
        part = [rows[i] for i in held_out]
        p[held_out] = fit([rows[i] for i in train], **PARAMS).predict_proba(matrix(part))[:, 1]
        scores.append(metrics(part, p[held_out])["f1"])
    return metrics(rows, p) | {"f1_by_fold": scores}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tune", action="store_true", help="compare settings on validation")
    args = parser.parse_args()

    rows = load(DATASET)
    split = {s: [r for r in rows if r["split"] == s] for s in ("train", "validation", "test")}
    if args.tune:
        tune(split["train"], split["validation"])
        return

    chosen = fit(split["train"], **PARAMS)
    validation = metrics(
        split["validation"], chosen.predict_proba(matrix(split["validation"]))[:, 1]
    )
    show("validation, trained on train", validation)

    model = fit(split["train"] + split["validation"], **PARAMS)
    test = metrics(split["test"], model.predict_proba(matrix(split["test"]))[:, 1])
    show("test, trained on train + validation", test)

    unseen_rows = [r for r in split["test"] if THEMES[r["family"]] not in NO_LONGER_UNSEEN]
    unseen = metrics(unseen_rows, model.predict_proba(matrix(unseen_rows))[:, 1])
    show("test, only tricks that are still unseen", unseen)

    crossval = cross_validate(rows)
    show("cross-validation over all themes", crossval)
    print(f"  f1_by_fold: {crossval['f1_by_fold']}")

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    model_path = ARTIFACTS / f"{MODEL_NAME}.joblib"
    joblib.dump(model, model_path, compress=3)
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    dataset_digest = hashlib.sha256(DATASET.read_bytes()).hexdigest()
    metadata = {
        "version": f"1.0.0+{digest[:8]}",
        "sha256": digest,
        "feature_schema": FEATURE_SCHEMA,
        "sklearn_version": sklearn.__version__,
        "dataset_sha256": dataset_digest,
        "params": PARAMS,
        "seed": SEED,
    }
    report = {
        "version": metadata["version"],
        "dataset_sha256": dataset_digest,
        "threshold": THRESHOLD,
        "validation": validation,
        "test": test,
        "test_unseen_tricks": unseen,
        "cross_validation": crossval,
    }
    for name, content in ((MODEL_NAME, metadata), ("metrics", report)):
        text = json.dumps(content, indent=2) + "\n"
        (ARTIFACTS / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")
    print(f"\nsaved {model_path} ({model_path.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()

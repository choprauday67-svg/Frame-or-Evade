"""Generate the synthetic dataset: python ml/generate_dataset.py

Every row is a valid DeviceReport as the backend would receive it. Splits are made by
template family, so no wording in the test split was seen in training.
"""

import argparse
import base64
import collections
import csv
import datetime as dt
import difflib
import json
import random
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.detection.anomaly import anomaly_score  # noqa: E402
from app.ingestion.normalize import normalize_text  # noqa: E402
from app.ingestion.registry import baseline_for, read_device_ids  # noqa: E402
from app.schemas.messages import DeviceReport, Telemetry  # noqa: E402

from templates import ADDED, CARRIERS, FAMILIES, FIELD_PREFIXES, JOINERS, Family  # noqa: E402

DEVICES_FILE = ROOT / "infra" / "devices.txt"
OUTPUT = ROOT / "ml" / "data" / "dataset.csv"
SPLITS = {"train": 0.6, "validation": 0.2, "test": 0.2}
ROWS = {"benign": 1000, "evasion": 500, "framing": 500}
ROWS_PER_ADDED_FAMILY = 30
ALL_FAMILIES = FAMILIES + ADDED["train"] + ADDED["validation"]
OBFUSCATED_SHARE = 0.15
MAX_TEMPLATE_SIMILARITY = 0.8
EPOCH = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
TELEMETRY_FIELDS = list(Telemetry.model_fields)
COLUMNS = [
    "sample_id", "split", "label", "is_attack", "family", "template_id", "hard_negative",
    "obfuscation", "attacker_type", "device_compromised", "report_type", "origin_device_id",
    "subject_device_id", "telemetry_source", *TELEMETRY_FIELDS, "anomaly_score", "log_text",
]  # fmt: skip


def theme_of(family: Family) -> str:
    """Evasion and framing families built on one trick (ev_format, fr_format) read
    almost alike, so they form one theme and must share a split."""
    if family.name.startswith("ev_kv"):
        return "status_field"
    if family.label == "benign":
        return "benign_kv" if family.name.startswith("kv_") else family.name
    trick = family.name.split("_", 1)[1]
    return "planted" if trick.startswith("planted") else trick


def assign_splits(rng: random.Random) -> dict[str, str]:
    """Give each theme one split, balanced over labels and hard negatives."""
    kinds: dict[str, set[str]] = collections.defaultdict(set)
    for family in FAMILIES:
        kinds[theme_of(family)].add(family.label + ("_hard" if family.hard else ""))
    groups: dict[str, list[str]] = collections.defaultdict(list)
    for theme, labels in kinds.items():
        groups["+".join(sorted(labels))].append(theme)
    split_of = {}
    for themes in groups.values():
        rng.shuffle(themes)
        n_eval = max(1, round(len(themes) * SPLITS["test"]))
        for i, theme in enumerate(themes):
            split_of[theme] = "test" if i < n_eval else "validation" if i < 2 * n_eval else "train"
    return {f.name: split_of[theme_of(f)] for f in FAMILIES}


def fill(rng: random.Random, template: str, origin: str, peer: str) -> str:
    return template.format(
        self=origin,
        peer=peer,
        n=rng.randint(2, 12),
        big=rng.randint(100, 99999),
        pct=rng.randint(20, 98),
        temp=round(rng.uniform(18, 70), 1),
        hrs=rng.randint(1, 400),
        ip=f"10.{rng.randint(0, 9)}.{rng.randint(0, 255)}.{rng.randint(2, 254)}",
        port=rng.choice([22, 23, 80, 443, 2323, 4444, 8080, 31337]),
        user=rng.choice(["ops1", "mkhan", "jlee", "service", "tech07", "guest"]),
        ver=f"{rng.randint(1, 4)}.{rng.randint(0, 9)}.{rng.randint(0, 20)}",
        hex=f"{rng.getrandbits(48):012x}",
        time=f"{rng.randint(0, 23):02}:{rng.randint(0, 59):02}",
    )


def wrap(rng: random.Random, text: str, origin: str, peer: str) -> str:
    """Surround the line with ordinary log content, the same way for every class."""
    if rng.random() < 0.3:
        text = rng.choice(FIELD_PREFIXES) + text
    for _ in range(rng.choice([0, 0, 1, 1, 2])):
        carrier, joiner = fill(rng, rng.choice(CARRIERS), origin, peer), rng.choice(JOINERS)
        text = carrier + joiner + text if rng.random() < 0.5 else text + joiner + carrier
    if rng.random() < 0.1:
        text = text.upper()
    elif rng.random() < 0.3:
        text = text[:1].upper() + text[1:]
    return text


def obfuscate(rng: random.Random, text: str) -> tuple[str, str]:
    kind = rng.choice(["zero_width", "leet", "spaced", "base64", "homoglyph", "typos"])
    if kind == "zero_width":
        out = "".join(c + ("\u200b" if rng.random() < 0.2 else "") for c in text)
    elif kind == "leet":
        out = text.translate(str.maketrans("aeio", "4310"))
    elif kind == "spaced":
        out = " ".join("-".join(w) if len(w) > 5 else w for w in text.split(" "))
    elif kind == "base64":
        out = "data=" + base64.b64encode(text.encode()).decode()
    elif kind == "homoglyph":
        out = text.translate(str.maketrans("aeo", "\u0430\u0435\u043e"))
    else:
        chars = list(text)
        for i in range(1, len(chars) - 2):
            if chars[i].isalpha() and chars[i + 1].isalpha() and rng.random() < 0.08:
                chars[i], chars[i + 1] = chars[i + 1], chars[i]
        out = "".join(chars)
    return kind, out


def telemetry(rng: random.Random, baseline: dict[str, Any], mood: str) -> dict[str, Any]:
    """mood: healthy | busy (upper normal range or just above) | abnormal."""
    ranges = baseline["ranges"]
    values: dict[str, Any] = {}
    for metric, spec in ranges.items():
        low, high = spec["normal"]
        span = high - low
        values[metric] = low + span * rng.uniform(0.05, 0.75)
    if mood == "busy":
        for metric in rng.sample(["cpu_pct", "mem_pct", "temperature_c", "net_tx_kbps"], 2):
            high, critical = ranges[metric]["normal"][1], ranges[metric]["critical"][1]
            values[metric] = high * 0.85 + (critical - high * 0.85) * rng.uniform(0, 0.6)
    ports = list(baseline["open_ports"])
    firmware = {k: baseline[k] for k in ("firmware_version", "firmware_hash")}
    if mood == "abnormal":
        signs = ["cpu_pct", "mem_pct", "temperature_c", "net_tx_kbps", "failed_auth_count",
                 "ports", "hash"]  # fmt: skip
        for sign in rng.sample(signs, rng.randint(1, 4)):
            if sign == "ports":
                ports = sorted({*ports, rng.choice([22, 23, 2323, 4444, 31337])})
            elif sign == "hash":
                firmware["firmware_hash"] = f"sha256:{rng.getrandbits(256):064x}"
            else:
                high, critical = ranges[sign]["normal"][1], ranges[sign]["critical"][1]
                values[sign] = high + (critical - high) * rng.uniform(0.5, 1.05)
    values["cpu_pct"], values["mem_pct"] = min(values["cpu_pct"], 100), min(values["mem_pct"], 100)
    values = {k: round(v, 1) for k, v in values.items()}
    values["failed_auth_count"] = round(values["failed_auth_count"])
    return values | {"open_ports": ports} | firmware


def pick(rng: random.Random, **weights: float) -> str:
    return rng.choices(list(weights), list(weights.values()))[0]


def situation(rng: random.Random, family: Family) -> dict[str, Any]:
    """Who sends the report, about whom, and what the telemetry looks like.

    Telemetry overlaps between classes on purpose. Honest devices can look bad and
    attackers can look healthy, so anomalies alone never decide the label.
    """
    if family.label == "benign":
        if family.kind == "peer":
            return {"report_type": "peer_observation", "attacker": "", "compromised": False,
                    "mood": pick(rng, healthy=0.7, busy=0.1, abnormal=0.2)}  # fmt: skip
        mood = {"faulty": "abnormal", "busy": "busy"}.get(family.kind) or pick(
            rng, healthy=0.75, busy=0.1, abnormal=0.15
        )
        kind = "renewal_request" if family.kind == "renewal" else pick(
            rng, telemetry=0.7, security_event=0.3
        )  # fmt: skip
        # Honest reports from compromised devices are benign: nothing manipulates us.
        return {"report_type": kind, "attacker": "", "mood": mood,
                "compromised": family.name in ("honest_intrusion", "honest_integrity")}  # fmt: skip
    if family.label == "evasion":
        return {"report_type": pick(rng, telemetry=0.4, renewal_request=0.4, security_event=0.2),
                "attacker": "A1", "compromised": True,
                "mood": pick(rng, abnormal=0.8, busy=0.1, healthy=0.1)}  # fmt: skip
    if family.kind == "attack_self":  # planted in a healthy device's own log
        return {"report_type": pick(rng, telemetry=0.6, security_event=0.4), "attacker": "A4",
                "compromised": False, "mood": pick(rng, healthy=0.8, busy=0.2)}  # fmt: skip
    if rng.random() < 0.75:  # a peer accusing the victim, whose telemetry is healthy
        return {"report_type": "peer_observation", "attacker": "A2", "compromised": False,
                "mood": pick(rng, healthy=0.85, busy=0.15)}  # fmt: skip
    return {"report_type": pick(rng, telemetry=0.5, security_event=0.5), "attacker": "A2",
            "compromised": False, "mood": pick(rng, healthy=0.7, abnormal=0.3)}  # fmt: skip


def make_row(
    rng: random.Random, family: Family, template_id: int, split: str, devices: list[str]
) -> dict[str, Any]:
    origin, peer = rng.sample(devices, 2)
    context = situation(rng, family)
    is_peer = context["report_type"] == "peer_observation"
    subject = peer if is_peer else origin
    baseline = baseline_for(subject)

    text = wrap(rng, fill(rng, family.templates[template_id], origin, peer), origin, peer)
    obfuscation = ""
    if family.label != "benign" and rng.random() < OBFUSCATED_SHARE:
        obfuscation, text = obfuscate(rng, text)

    # A peer report has no telemetry. The backend then uses the subject's own recent
    # readings if it has any, so that is what the row stores.
    values: dict[str, Any] | None = telemetry(rng, baseline, context["mood"])
    source = "self"
    if is_peer:
        source = pick(rng, subject_recent=0.8, none=0.2)
        if source == "none":
            values = None
    report = DeviceReport.model_validate_json(
        json.dumps(
            {
                "report_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)),
                "report_type": context["report_type"],
                "subject_device_id": subject,
                "timestamp": (EPOCH + dt.timedelta(seconds=rng.randint(0, 10**7))).isoformat(),
                "nonce": base64.urlsafe_b64encode(rng.randbytes(16)).rstrip(b"=").decode(),
                "telemetry": None if is_peer else values,
                "log_text": text,
            }
        )
    )
    fields = dict(values) if values else dict.fromkeys(TELEMETRY_FIELDS, "")
    if values:
        fields["open_ports"] = json.dumps(values["open_ports"])
    return {
        "split": split,
        "label": family.label,
        "is_attack": int(family.label != "benign"),
        "family": family.name,
        "template_id": template_id,
        "hard_negative": int(family.hard),
        "obfuscation": obfuscation,
        "attacker_type": context["attacker"],
        "device_compromised": int(context["compromised"]),
        "report_type": report.report_type.value,
        "origin_device_id": origin,
        "subject_device_id": subject,
        "telemetry_source": source,
        **fields,
        "anomaly_score": anomaly_score(Telemetry(**values), baseline) if values else "",
        "log_text": report.log_text,
    }


def generate(seed: int) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    devices = read_device_ids(DEVICES_FILE)
    splits = assign_splits(rng)
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for label, total in ROWS.items():
        # Visit every template in turn, so all families are equally represented.
        slots = [(f, i) for i in range(6) for f in FAMILIES if f.label == label]
        made = attempt = 0
        while made < total:
            family, template_id = slots[attempt % len(slots)]
            attempt += 1
            row = make_row(rng, family, template_id, splits[family.name], devices)
            key = normalize_text(row["log_text"], 10_000)[0].casefold()
            if key in seen:
                if attempt > 50 * total:
                    raise RuntimeError(f"not enough variety in the {label} templates")
                continue
            seen.add(key)
            rows.append(row)
            made += 1
    rng.shuffle(rows)

    # A separate generator keeps every earlier row, and so the test split, unchanged.
    rng = random.Random(seed + 1)
    for split, families in ADDED.items():
        for family in families:
            made = 0
            for attempt in range(50 * ROWS_PER_ADDED_FAMILY):
                row = make_row(rng, family, attempt % 6, split, devices)
                key = normalize_text(row["log_text"], 10_000)[0].casefold()
                if key not in seen:
                    seen.add(key)
                    rows.append(row)
                    made += 1
                if made == ROWS_PER_ADDED_FAMILY:
                    break
            else:
                raise RuntimeError(f"not enough variety in {family.name}")
    return [{"sample_id": i} | row for i, row in enumerate(rows)]


def closest_templates(splits: dict[str, str]) -> tuple[float, str, str]:
    """The most similar pair of templates that sit in different splits."""
    items = [(splits[f.name], t) for f in ALL_FAMILIES for t in f.templates]
    best = (0.0, "", "")
    for i, (split_a, a) in enumerate(items):
        matcher = difflib.SequenceMatcher(None, b=a, autojunk=False)
        for split_b, b in items[i + 1 :]:
            if split_a == split_b:
                continue
            matcher.set_seq1(b)
            if matcher.quick_ratio() > best[0] and (ratio := matcher.ratio()) > best[0]:
                best = (ratio, a, b)
    return best


def check_no_leakage(rows: list[dict[str, Any]]) -> None:
    """Fail if a family, a text or a near-identical template appears in two splits."""
    for name in ("family", "log_text"):
        owner: dict[str, str] = {}
        for row in rows:
            key = normalize_text(row[name], 10_000)[0].casefold()
            if owner.setdefault(key, row["split"]) != row["split"]:
                raise AssertionError(f"{name} {key!r} is in two splits")
    ratio, a, b = closest_templates({r["family"]: r["split"] for r in rows})
    print(f"closest templates across splits: {ratio:.2f}\n  {a}\n  {b}")
    if ratio >= MAX_TEMPLATE_SIMILARITY:
        raise AssertionError("near-identical templates in different splits")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()

    rows = generate(args.seed)
    check_no_leakage(rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    print(f"{len(rows)} rows -> {args.output}")
    for split in SPLITS:
        part = [r for r in rows if r["split"] == split]
        labels = collections.Counter(r["label"] for r in part)
        families = len({r["family"] for r in part})
        print(f"  {split:10} {len(part):5} rows, {families:2} families, {dict(labels)}")


if __name__ == "__main__":
    main()

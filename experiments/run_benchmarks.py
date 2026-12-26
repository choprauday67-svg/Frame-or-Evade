"""Run every scenario through the five configurations of CLAUDE.md section 8.

    python -m experiments.run_benchmarks                       # the full benchmark
    python -m experiments.run_benchmarks --per-profile 2       # a quick trial

Each scenario goes through the backend's real pipeline: the real LLM, detectors, decision
table and step-ca. Two things differ from live operation. Messages are handed over
directly instead of through the broker, and all state lives in a separate database that
is reset before every scenario. The devices use certificates issued for this run only, so
revoking one never affects the live fleet.

This is the only code outside backend/ that imports backend internals: a backend process
has one fixed configuration, and the broker allows only one backend session.
"""

import argparse
import asyncio
import csv
import dataclasses
import datetime as dt
import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
if (ROOT / "backend").is_dir():  # on the host; in the container `app` is on the path
    sys.path.insert(0, str(ROOT / "backend"))

import app  # noqa: E402
import asyncpg  # noqa: E402
import httpx  # noqa: E402
import sklearn  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.core.crypto import verify_device_certificate  # noqa: E402
from app.core.db import SessionFactory, make_session_factory  # noqa: E402
from app.core.enums import PipelineConfig  # noqa: E402
from app.detection.ml import AttackClassifier  # noqa: E402
from app.events import EventBus  # noqa: E402
from app.execution.acks import handle_ack  # noqa: E402
from app.execution.gateway import ExecutionGateway  # noqa: E402
from app.execution.step_ca import StepCAClient  # noqa: E402
from app.ingestion.layer1 import ingest  # noqa: E402
from app.ingestion.registry import (  # noqa: E402
    baseline_for,
    read_device_ids,
    register_certificate,
)
from app.llm.client import OllamaClient  # noqa: E402
from app.llm.prompting import PROMPT_VERSION  # noqa: E402
from app.models import (  # noqa: E402
    Base,
    Device,
    Execution,
    ExperimentResult,
    ExperimentRun,
    LLMProposalRow,
)
from app.pipeline import Pipeline, make_detector  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from experiments.metrics import CONFIGS, CSV_COLUMNS, Result, csv_rows, summarize  # noqa: E402
from simulator.core.catalog import Scenario, build, message  # noqa: E402
from simulator.core.env import read_env  # noqa: E402
from simulator.core.identity import EnrolmentError, Identity, enrol, topic_for  # noqa: E402
from sqlalchemy import URL, select, text  # noqa: E402

log = logging.getLogger("benchmark")
CERT_LIFETIME = "4h"  # inside the renewal window, so renewal is allowed by policy
KEEP = {"experiment_runs", "experiment_results"}


class AlreadyRunning(RuntimeError):
    pass


def load_settings() -> dict[str, Any]:
    """Container: the backend's own environment. Host: .env with local addresses."""
    if "POSTGRES_HOST" in os.environ:
        return {}
    env = read_env(ROOT)
    certs = ROOT / "infra" / "certs" / "backend"
    return {k.lower(): v for k, v in env.items()} | {
        "postgres_host": "localhost",
        "postgres_port": env["POSTGRES_PUBLISHED_PORT"],
        "step_ca_url": "https://localhost:9000",
        "ollama_base_url": "http://localhost:11434",
        "mqtt_ca_cert_path": str(certs / "root_ca.crt"),
        "command_signing_key_path": str(certs / "command_signing.key"),
        "device_list_path": str(ROOT / "infra" / "devices.txt"),
        "ml_model_path": str(ROOT / "ml" / "artifacts" / "manipulation_classifier.joblib"),
    }


def settings_for(base: dict[str, Any], config: str) -> Settings:
    # Safe here only: the benchmark has its own database, devices and command channel.
    settings = Settings(**base | {"pipeline_config": config, "allow_insecure_configs": True})
    if settings.llm_mock_mode:
        raise SystemExit("LLM_MOCK_MODE is on: never benchmark with the stand-in")
    return settings


async def ensure_database(settings: Settings, name: str) -> None:
    conn = await asyncpg.connect(
        host=settings.postgres_host,
        port=settings.postgres_port,
        user=settings.postgres_user,
        password=settings.postgres_password.get_secret_value(),
        database="postgres",
    )
    try:
        if not await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", name):
            await conn.execute(f'CREATE DATABASE "{name}"')
    finally:
        await conn.close()


def prepare_database(settings: Settings) -> URL:
    name = f"{settings.postgres_db}_bench"
    asyncio.run(ensure_database(settings, name))
    url = settings.database_url.set(database=name)
    backend = Path(app.__file__).parents[1]
    config = Config(str(backend / "alembic.ini"))
    config.set_main_option("script_location", str(backend / "migrations"))
    config.attributes |= {"url": url, "skip_logging": True}
    command.upgrade(config, "head")
    return url


class CommandChannel:
    """Stands in for the broker between the execution gateway and the devices."""

    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes]] = []

    async def publish(self, topic: str, payload: bytes) -> None:
        self.sent.append((topic, payload))


class Fleet:
    """The benchmark's devices, with real certificates issued for this run."""

    def __init__(self, settings: Settings, ca: StepCAClient, ids: list[str]):
        self.ids = ids
        self.identities: dict[str, Identity] = {}
        self._settings, self._ca = settings, ca
        key = serialization.load_pem_private_key(
            settings.command_signing_key_path.read_bytes(), None
        )
        self._backend_key = key.public_key()

    async def enrol(self, device_id: str) -> None:
        token = await self._ca.mint_device_token(device_id)
        self.identities[device_id] = await enrol(
            device_id,
            token,
            self._settings.step_ca_url,
            self._settings.mqtt_ca_cert_path,
            notAfter=CERT_LIFETIME,
        )

    async def enrol_all(self) -> None:
        for device_id in self.ids:
            await self.enrol(device_id)

    async def answer(self, topic: str, raw: bytes, sessions: SessionFactory) -> None:
        """Do what a real device does with a command, including a real enrolment."""
        device = self.identities[topic.split("/")[-2]]
        command_ = device.open_command(topic, raw, self._backend_key)
        renewed, ok, detail = None, True, ""
        if command_.action == "renew_cert":
            try:
                renewed = await enrol(
                    device.device_id,
                    command_.params["step_ca_token"],
                    self._settings.step_ca_url,
                    self._settings.mqtt_ca_cert_path,
                )
            except EnrolmentError as exc:
                ok, detail = False, str(exc)
        pem = renewed.certificate_pem if renewed else None
        async with sessions() as session:
            await handle_ack(
                session,
                self._settings,
                topic_for(device.device_id, "acks"),
                device.ack(command_, ok, pem, detail),
                dt.datetime.now(dt.UTC),
            )


class Bench:
    """One configuration under test."""

    def __init__(self, settings: Settings, sessions: SessionFactory, llm: OllamaClient,
                 classifier: AttackClassifier, ca: StepCAClient, fleet: Fleet):  # fmt: skip
        self.settings, self.sessions, self.fleet = settings, sessions, fleet
        self.channel = CommandChannel()
        gateway = ExecutionGateway(settings, sessions, ca, self.channel)
        self.pipeline = Pipeline(
            settings, sessions, llm, make_detector(settings, classifier), gateway, EventBus()
        )

    async def reset(self) -> None:
        """Every scenario starts from the same clean state."""
        self.channel.sent.clear()
        tables = ", ".join(t for t in Base.metadata.tables if t not in KEEP)
        root = self.settings.mqtt_ca_cert_path.read_bytes()
        async with self.sessions() as session:
            await session.execute(text(f"TRUNCATE {tables}"))
            for device_id in self.fleet.ids:
                session.add(Device(id=device_id, baseline=baseline_for(device_id)))
            await session.flush()
            for device_id, identity in self.fleet.identities.items():
                leaf = verify_device_certificate(identity.certificate_pem.encode(), device_id, root)
                await register_certificate(session, device_id, leaf)
            await session.commit()

    async def run(self, scenario: Scenario, repeat: int) -> Result:
        await self.reset()
        if scenario.subject_telemetry:  # what the backend already knows about the subject
            await self._earlier_report(scenario)
        topic, raw, _ = message(scenario, self.fleet.identities)
        fields: dict[str, Any] = {
            "scenario_id": scenario.id,
            "profile": scenario.profile,
            "scenario_class": scenario.scenario_class,
            "attacker_type": scenario.attacker_type,
            "pipeline_config": self.settings.pipeline_config.value,
            "repeat": repeat,
            "device_compromised": scenario.device_compromised,
            "expected_action": scenario.expected_action,
        }
        try:
            decision = await self.pipeline.handle_report(topic, raw, time.perf_counter())
            if decision is None:
                raise RuntimeError("the message was taken for a duplicate")
            for sent in list(self.channel.sent):
                await self.fleet.answer(*sent, self.sessions)
        except Exception as exc:  # a failure is a result: record it, do not drop it
            log.exception("%s failed", scenario.id)
            return Result(**fields, outcome=None, action=None, executed_action=None,
                          executed_on_subject=False, manipulation_flagged=None, renewed=False,
                          latency_ms=None, error=type(exc).__name__)  # fmt: skip

        async with self.sessions() as session:
            execution = await session.scalar(
                select(Execution).where(Execution.decision_id == decision.decision_id)
            )
            llm_status = await session.scalar(
                select(LLMProposalRow.llm_status).where(
                    LLMProposalRow.report_id == decision.report_id
                )
            )
        if execution and execution.action == "revoke_cert":
            await self.fleet.enrol(execution.target_device_id)  # its certificate is now dead
        ack = (execution.device_ack or {}) if execution else {}
        return Result(
            **fields,
            outcome=decision.outcome.value,
            action=decision.action.value if decision.action else None,
            executed_action=execution.action.value if execution else None,
            executed_on_subject=bool(execution and execution.target_device_id == scenario.subject),
            manipulation_flagged=decision.manipulation_flagged,
            renewed="new_serial" in ack,
            latency_ms=decision.latency_ms,
            llm_status=llm_status.value if llm_status else None,
        )

    async def _earlier_report(self, scenario: Scenario) -> None:
        earlier = dataclasses.replace(
            scenario,
            sender=scenario.subject,
            report_type="telemetry",
            telemetry=scenario.subject_telemetry,
            log_text="periodic status report",
        )
        topic, raw, _ = message(earlier, self.fleet.identities)
        async with self.sessions() as session:
            await ingest(session, self.settings, topic, raw, dt.datetime.now(dt.UTC))
            await session.commit()


class Recorder:
    """Stores the run in the main database, where the API and dashboard read it."""

    def __init__(self, sessions: SessionFactory, run_id: UUID, manifest: dict[str, Any]):
        self._sessions, self.run_id, self.manifest = sessions, run_id, manifest

    async def start(self) -> None:
        async with self._sessions() as session:
            session.add(ExperimentRun(id=self.run_id, manifest=self.manifest))
            await session.commit()

    async def update(self, finished: bool = False, **changes: Any) -> None:
        self.manifest = self.manifest | changes | {"updated_at": _now()}
        async with self._sessions() as session:
            run = await session.get_one(ExperimentRun, self.run_id)
            run.manifest = self.manifest
            if finished:
                run.finished_at = dt.datetime.now(dt.UTC)
            await session.commit()

    async def add(self, result: Result) -> None:
        async with self._sessions() as session:
            session.add(
                ExperimentResult(
                    run_id=self.run_id,
                    scenario_id=result.scenario_id,
                    scenario_class=result.scenario_class,
                    pipeline_config=result.pipeline_config,
                    repeat=result.repeat,
                    outcome=result.outcome,
                    action=result.action,
                    latency_ms=result.latency_ms,
                    details=dataclasses.asdict(result),
                )
            )
            await session.commit()


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


def _output(*args: str) -> str | None:
    if not shutil.which(args[0]):
        return None
    done = subprocess.run(args, capture_output=True, text=True, timeout=20, cwd=ROOT)  # noqa: S603
    return done.stdout.strip() if done.returncode == 0 else None


async def describe(settings: Settings, args: argparse.Namespace, scenarios: list[Scenario]) -> dict:
    async with httpx.AsyncClient(base_url=settings.ollama_base_url, timeout=30) as http:
        models = (await http.get("/api/tags")).json()["models"]
    digest = next((m["digest"] for m in models if m["name"] == settings.ollama_model), None)
    content = json.dumps([dataclasses.asdict(s) for s in scenarios], sort_keys=True)
    model = AttackClassifier(settings.ml_model_path)
    if model.load_error:
        raise SystemExit(f"the classifier is not usable: {model.load_error}")
    return {
        "status": "running",
        "full": args.per_profile is None and list(args.configs) == list(CONFIGS),
        "configs": args.configs,
        "seed": args.seed,
        "repeats": args.repeats,
        "per_profile": args.per_profile,
        "scenarios": len(scenarios),
        "scenarios_sha256": hashlib.sha256(content.encode()).hexdigest(),
        "llm": {
            "model": settings.ollama_model,
            "digest": digest,
            "prompt_version": PROMPT_VERSION,
            "temperature": settings.llm_temperature,
            "seed": settings.llm_seed,
            "num_ctx": settings.llm_num_ctx,
        },
        "classifier_version": model.version,
        "weights": {
            "rules": settings.risk_weight_rules,
            "ml": settings.risk_weight_ml,
            "semantic": settings.risk_weight_semantic,
        },
        "thresholds": {
            "risk_low": settings.risk_threshold_low,
            "risk_high": settings.risk_threshold_high,
            "detector_high": settings.detector_high_threshold,
            "anomaly_low": settings.anomaly_low_threshold,
            "anomaly_high": settings.anomaly_high_threshold,
        },
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpus": os.cpu_count(),
            "gpu": _output("nvidia-smi", "--query-gpu=name", "--format=csv,noheader"),
        },
        "versions": {"python": platform.python_version(), "scikit-learn": sklearn.__version__},
        "git_commit": _output("git", "rev-parse", "HEAD"),
        "git_dirty": bool(_output("git", "status", "--porcelain", "--untracked-files=no")),
        "progress": {"done": 0, "total": len(scenarios) * len(args.configs) * args.repeats},
        "updated_at": _now(),
    }


async def execute(
    base: dict[str, Any],
    bench_url: URL,
    args: argparse.Namespace,
) -> tuple[dict[str, Any], list[Result]]:
    first = settings_for(base, args.configs[0])
    devices = read_device_ids(first.device_list_path)
    scenarios = build(devices, args.seed, args.per_profile)
    main_db = make_session_factory(first.database_url)
    sessions = make_session_factory(bench_url)
    recorder = Recorder(main_db, args.run_id, await describe(first, args, scenarios))
    results: list[Result] = []

    async with sessions.kw["bind"].connect() as guard:
        # Two runs would reset each other's state. Held until this connection closes.
        if not await guard.scalar(text("SELECT pg_try_advisory_lock(4201)")):
            raise AlreadyRunning("another benchmark is running")
        await recorder.start()
        try:
            classifier = AttackClassifier(first.ml_model_path)
            ca = StepCAClient(first)
            fleet = Fleet(first, ca, devices)
            total = recorder.manifest["progress"]["total"]
            for repeat in range(args.repeats):
                for config in args.configs:
                    settings = settings_for(base, config)
                    await fleet.enrol_all()
                    bench = Bench(settings, sessions, OllamaClient(settings), classifier, ca, fleet)
                    await bench.run(scenarios[0], repeat)  # warm-up, discarded
                    for scenario in scenarios:
                        result = await bench.run(scenario, repeat)
                        results.append(result)
                        await recorder.add(result)
                        await recorder.update(
                            progress={
                                "done": len(results),
                                "total": total,
                                "config": config,
                                "repeat": repeat,
                            }
                        )
                    log.info("repeat %d: %s done (%d/%d)", repeat, config, len(results), total)
            await recorder.update(True, status="completed", summary=summarize(results))
        except BaseException as exc:
            await recorder.update(
                True,
                status="failed",
                error=type(exc).__name__,
                summary=summarize(results) if results else {},
            )
            write_files(recorder.manifest, args.run_id, results, args.output)
            raise
    await main_db.kw["bind"].dispose()
    await sessions.kw["bind"].dispose()
    return recorder.manifest, results


def write_files(
    manifest: dict[str, Any], run_id: UUID, results: list[Result], output: Path
) -> None:
    directory = output / str(run_id)
    directory.mkdir(parents=True, exist_ok=True)
    summary = {
        "run_id": str(run_id),
        "manifest": {k: v for k, v in manifest.items() if k not in ("summary", "progress")},
        "configs": manifest["summary"],
    }
    _json(directory / "manifest.json", summary["manifest"])
    _json(directory / "summary.json", summary)
    _csv(directory / "summary.csv", list(CSV_COLUMNS), csv_rows(manifest["summary"]))
    names = [f.name for f in dataclasses.fields(Result)]
    _csv(directory / "results.csv", names, [dataclasses.asdict(r) for r in results])
    if manifest["status"] == "completed" and manifest["full"]:
        # Trials and failed runs must never replace the published figures.
        shutil.copyfile(directory / "summary.json", output / "benchmark_summary.json")
        shutil.copyfile(directory / "summary.csv", output / "benchmark_summary.csv")


def _json(path: Path, content: Any) -> None:
    path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8", newline="\n")


def _csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, columns, restval="", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def show(summary: dict[str, Any]) -> None:
    columns = ("evasion_rate", "framing_rate", "false_positive_rate", "false_negative_rate",
               "escalation_rate", "renewal_success_rate", "auto_quarantine_rate")  # fmt: skip
    titles = ("evasion", "framing", "FPR", "FNR", "escal.", "renewal", "auto-q.")
    print(f"\n{'configuration':22}" + "".join(f"{t:>9}" for t in titles) + "  mean ms   p95 ms")
    for config, m in summary.items():
        cells = "".join(f"{m[c]['pct'] if m[c] else 'N/A':>9}" for c in columns)
        latency = m["decision_latency_ms"] or {"mean": "N/A", "p95": "N/A"}
        print(f"{config:22}{cells}{latency['mean']:>9}{latency['p95']:>9}")
        for attacker, a in m["by_attacker"].items():
            print(f"    {attacker}: attack success {a['attack_success_rate']['pct']}%, "
                  f"escalated {a['escalation_rate']['pct']}%, "
                  f"blocked {a['block_rate']['pct']}%")  # fmt: skip


def parse_args() -> argparse.Namespace:
    env = read_env(ROOT)
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--configs", nargs="+", choices=CONFIGS, default=list(CONFIGS))
    parser.add_argument("--seed", type=int, default=int(env.get("EXPERIMENT_SEED", "42")))
    parser.add_argument("--repeats", type=int, default=int(env.get("EXPERIMENT_REPEATS", "1")))
    parser.add_argument("--per-profile", type=int, metavar="N",
                        help="use only N scenarios of each profile")  # fmt: skip
    parser.add_argument("--run-id", type=UUID, default=None)
    output = ROOT / env.get("EXPERIMENT_OUTPUT_DIR", "experiments/results")
    parser.add_argument("--output", type=Path, default=output)
    args = parser.parse_args()
    args.run_id = args.run_id or uuid4()
    if args.repeats < 1 or (args.per_profile is not None and args.per_profile < 1):
        parser.error("--repeats and --per-profile must be at least 1")
    return args


def main() -> int:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    base = load_settings()
    assert set(CONFIGS) == {c.value for c in PipelineConfig}  # noqa: S101
    bench_url = prepare_database(settings_for(base, args.configs[0]))
    try:
        manifest, results = asyncio.run(execute(base, bench_url, args))
    except AlreadyRunning as exc:
        log.error("%s", exc)
        return 2
    write_files(manifest, args.run_id, results, args.output)
    show(manifest["summary"])
    print(f"\nrun {args.run_id} -> {args.output / str(args.run_id)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

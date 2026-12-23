"""Application wiring."""

import asyncio
import datetime as dt
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.core.config import Settings, get_settings
from app.core.db import make_session_factory
from app.detection.engine import DetectionEngine
from app.detection.ml import AttackClassifier
from app.events import EventBus
from app.execution.acks import handle_ack
from app.execution.gateway import ExecutionGateway
from app.execution.step_ca import StepCAClient
from app.ingestion.mqtt import Incoming, MqttLink
from app.ingestion.registry import seed_registry
from app.llm.client import LLMClient, MockLLMClient, OllamaClient
from app.pipeline import Pipeline
from app.schemas.messages import RiskWeights

log = logging.getLogger(__name__)


async def _warm_up(llm: LLMClient) -> None:
    try:
        await llm.warm_up()
        log.info("LLM %s is loaded", llm.model)
    except httpx.HTTPError as exc:
        log.warning("LLM warm-up failed: %s", type(exc).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    sessions = make_session_factory(settings.database_url)
    async with sessions() as session:
        await seed_registry(session, settings)

    mqtt, ca, events = MqttLink(settings), StepCAClient(settings), EventBus()
    llm: LLMClient = MockLLMClient() if settings.llm_mock_mode else OllamaClient(settings)
    if settings.llm_mock_mode:
        log.warning("LLM_MOCK_MODE is on: proposals do not come from a real model")
    classifier = AttackClassifier(settings.ml_model_path)
    detector = DetectionEngine(
        RiskWeights(
            rules=settings.risk_weight_rules,
            ml=settings.risk_weight_ml,
            semantic=settings.risk_weight_semantic,
        ),
        classifier,
        settings.anomaly_low_threshold,
        settings.anomaly_high_threshold,
    )
    gateway = ExecutionGateway(settings, sessions, ca, mqtt)
    pipeline = Pipeline(settings, sessions, llm, detector, gateway, events)

    async def handle(message: Incoming) -> None:
        if message.topic.endswith("/acks"):
            async with sessions() as session:
                await handle_ack(
                    session, settings, message.topic, message.payload, dt.datetime.now(dt.UTC)
                )
        else:
            await pipeline.handle_report(message.topic, message.payload, message.received)

    state = app.state
    state.sessions, state.mqtt, state.ca, state.events = sessions, mqtt, ca, events
    state.llm, state.classifier, state.gateway = llm, classifier, gateway

    tasks = [
        asyncio.create_task(_warm_up(llm)),
        asyncio.create_task(mqtt.receive_forever()),
        asyncio.create_task(mqtt.handle_forever(handle)),
    ]
    log.info("pipeline running as %s", settings.pipeline_config)
    yield
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    await sessions.kw["bind"].dispose()


def create_app(settings: Settings) -> FastAPI:
    logging.basicConfig(
        level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    app = FastAPI(title="Frame or Evade?", lifespan=lifespan)
    app.state.settings = settings
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.include_router(router)
    return app


def __getattr__(name: str) -> FastAPI:
    """Build `app` on first access, so importing this module needs no environment."""
    if name == "app":
        globals()["app"] = create_app(get_settings())
        return globals()["app"]
    raise AttributeError(name)

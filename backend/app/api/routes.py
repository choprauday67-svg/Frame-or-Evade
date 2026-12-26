"""REST and WebSocket API (CLAUDE.md section 7).

Nothing here submits a proposal or triggers a certificate action directly: the
only path to execution is approving a decision Layer 4 has already queued. The one
exception is POST /devices/{id}/reset, which exists only in demo mode.
"""

import asyncio
import datetime as dt
import secrets
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.benchmark import BenchmarkBusy, BenchmarkUnavailable
from app.core.enums import ApprovalStatus, Outcome
from app.decision import approvals
from app.demo import DemoConflict, DemoController, DemoError, current_certificate
from app.execution.gateway import NotExecutable
from app.models import (
    Alert,
    Approval,
    Certificate,
    DecisionRow,
    DetectionResultRow,
    Device,
    Execution,
    ExperimentResult,
    ExperimentRun,
    Feedback,
    LLMProposalRow,
    Report,
)
from app.pipeline import make_policy
from app.schemas import api as out

router = APIRouter(prefix="/api/v1")
_bearer = HTTPBearer(auto_error=False)
Limit = Annotated[int, Query(ge=1, le=500)]
# The runner updates its row after every scenario; silence means it was killed.
BENCHMARK_SILENCE = dt.timedelta(minutes=5)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.sessions() as session:
        yield session


def require_operator(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> None:
    expected = request.app.state.settings.operator_api_token.get_secret_value()
    given = credentials.credentials if credentials else ""
    if not secrets.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "operator token required",
            headers={"WWW-Authenticate": "Bearer"},
        )


Session = Annotated[AsyncSession, Depends(get_session)]
OPERATOR = [Depends(require_operator)]


@router.get("/health", response_model=out.Health)
async def health(request: Request, session: Session, response: Response) -> out.Health:
    state = request.app.state
    try:
        await session.execute(text("SELECT 1"))
        database = True
    except (SQLAlchemyError, OSError):
        database = False
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    step_ca, llm = await asyncio.gather(state.ca.healthy(), state.llm.healthy())
    classifier = state.classifier
    healthy = all((database, state.mqtt.connected, step_ca, llm, not classifier.load_error))
    return out.Health(
        status="ok" if healthy else "degraded",
        pipeline_config=state.settings.pipeline_config,
        llm_mock_mode=state.settings.llm_mock_mode,
        demo_mode=state.settings.demo_mode,
        risk_threshold_low=state.settings.risk_threshold_low,
        risk_threshold_high=state.settings.risk_threshold_high,
        database=database,
        mqtt=state.mqtt.connected,
        step_ca=step_ca,
        llm=llm,
        ml_model=classifier.load_error or classifier.version,
    )


@router.get("/devices", response_model=list[out.DeviceOut])
async def list_devices(session: Session):
    devices = (await session.scalars(select(Device).order_by(Device.id))).all()
    return [await _device_out(session, d) for d in devices]


@router.get("/devices/{device_id}", response_model=out.DeviceDetail)
async def get_device(device_id: str, session: Session, limit: Limit = 50):
    device = await _get_or_404(session, Device, device_id)
    certs = await session.scalars(
        select(Certificate)
        .where(Certificate.device_id == device_id)
        .order_by(Certificate.not_after.desc())
    )
    reports = await session.scalars(
        select(Report)
        .where(Report.subject_device_id == device_id)
        .order_by(Report.received_at.desc())
        .limit(limit)
    )
    return out.DeviceDetail(
        **(await _device_out(session, device)).model_dump(),
        baseline=device.baseline,
        certificates=[out.CertificateOut.model_validate(c) for c in certs],
        recent_reports=[out.ReportOut.model_validate(r) for r in reports],
    )


@router.post(
    "/devices/{device_id}/clear-review", response_model=out.DeviceOut, dependencies=OPERATOR
)
async def clear_review(device_id: str, session: Session):
    device = await _get_or_404(session, Device, device_id)
    device.under_review = False
    await session.commit()
    await session.refresh(device)
    return await _device_out(session, device)


@router.post("/devices/{device_id}/reset", response_model=out.DeviceOut, dependencies=OPERATOR)
async def reset_device(
    request: Request, device_id: str, body: out.OperatorAction, session: Session
):
    """Demo mode: make a quarantined, revoked or reviewed device active again."""
    with _demo_errors():
        await _demo(request).reset(device_id, body.operator)
    return await _device_out(session, await _get_or_404(session, Device, device_id))


@router.get("/demo/scenarios", response_model=list[out.DemoScenario])
async def demo_scenarios(request: Request):
    with _demo_errors():
        return await _demo(request).scenarios()


@router.post("/demo/launch", response_model=out.LaunchResult, dependencies=OPERATOR)
async def demo_launch(request: Request, body: out.LaunchRequest):
    """Demo mode: have the simulator publish one scenario, and wait for the decision."""
    with _demo_errors():
        decision, staged = await _demo(request).launch(body.scenario_id, body.pipeline_config)
    return out.LaunchResult(
        decision=out.DecisionOut.model_validate(decision.model_dump()), certificate_staged=staged
    )


@router.get("/reports", response_model=list[out.ReportOut])
async def list_reports(session: Session, limit: Limit = 50):
    return (
        await session.scalars(select(Report).order_by(Report.received_at.desc()).limit(limit))
    ).all()


@router.get("/decisions", response_model=list[out.DecisionOut])
async def list_decisions(
    session: Session,
    limit: Limit = 50,
    outcome: Outcome | None = None,
    report_id: UUID | None = None,
):
    query = select(DecisionRow).order_by(DecisionRow.created_at.desc()).limit(limit)
    if outcome:
        query = query.where(DecisionRow.outcome == outcome)
    if report_id:
        query = query.where(DecisionRow.report_id == report_id)
    return (await session.scalars(query)).all()


@router.get("/decisions/{decision_id}", response_model=out.DecisionDetail)
async def get_decision(decision_id: UUID, session: Session):
    decision = await _get_or_404(session, DecisionRow, decision_id)

    async def for_report(model):  # noqa: ANN001, ANN202
        return await session.scalar(
            select(model).where(
                model.report_id == decision.report_id,
                model.pipeline_config == decision.pipeline_config,
            )
        )

    def optional(schema, row):  # noqa: ANN001, ANN202
        return schema.model_validate(row) if row else None

    feedback = await session.scalars(
        select(Feedback).where(Feedback.decision_id == decision_id).order_by(Feedback.created_at)
    )
    return out.DecisionDetail(
        **out.DecisionOut.model_validate(decision).model_dump(),
        report=out.ReportOut.model_validate(await session.get_one(Report, decision.report_id)),
        proposal=optional(out.ProposalOut, await for_report(LLMProposalRow)),
        detection=optional(out.DetectionOut, await for_report(DetectionResultRow)),
        approval=optional(out.ApprovalOut, await session.get(Approval, decision_id)),
        execution=optional(out.ExecutionOut, await _execution(session, decision_id)),
        feedback=[out.FeedbackOut.model_validate(f) for f in feedback],
    )


@router.post(
    "/decisions/{decision_id}/feedback",
    response_model=out.FeedbackOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=OPERATOR,
)
async def add_feedback(decision_id: UUID, body: out.FeedbackIn, session: Session):
    """Log an operator's judgement for later review. It never retrains the model."""
    await _get_or_404(session, DecisionRow, decision_id)
    row = Feedback(
        decision_id=decision_id, verdict=body.verdict, operator=body.operator, note=body.note
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


@router.get("/approvals", response_model=list[out.QueuedApproval])
async def list_approvals(
    session: Session, limit: Limit = 50, state: ApprovalStatus = ApprovalStatus.PENDING
):
    await approvals.expire_old(session, dt.datetime.now(dt.UTC))
    await session.commit()
    rows = await session.execute(
        select(Approval, DecisionRow)
        .join(DecisionRow, DecisionRow.decision_id == Approval.decision_id)
        .where(Approval.status == state)
        .order_by(Approval.created_at.desc())
        .limit(limit)
    )
    return [
        out.QueuedApproval(
            **out.ApprovalOut.model_validate(a).model_dump(),
            decision=out.DecisionOut.model_validate(d),
        )
        for a, d in rows
    ]


async def _resolve(
    request: Request, session: AsyncSession, decision_id: UUID, body: out.OperatorAction, ok: bool
) -> Approval:
    settings = request.app.state.settings
    try:
        return await approvals.resolve(
            session,
            settings,
            make_policy(settings),
            decision_id,
            approve=ok,
            operator=body.operator,
            note=body.note,
        )
    except approvals.ApprovalNotFound as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except approvals.ApprovalConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.post(
    "/approvals/{decision_id}/approve", response_model=out.ApprovalResult, dependencies=OPERATOR
)
async def approve(request: Request, decision_id: UUID, body: out.OperatorAction, session: Session):
    approval = await _resolve(request, session, decision_id, body, ok=True)
    try:
        execution = await request.app.state.gateway.execute(decision_id)
    except NotExecutable as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return out.ApprovalResult(
        approval=out.ApprovalOut.model_validate(approval),
        execution=out.ExecutionOut.model_validate(execution),
    )


@router.post(
    "/approvals/{decision_id}/reject", response_model=out.ApprovalResult, dependencies=OPERATOR
)
async def reject(request: Request, decision_id: UUID, body: out.OperatorAction, session: Session):
    approval = await _resolve(request, session, decision_id, body, ok=False)
    return out.ApprovalResult(approval=out.ApprovalOut.model_validate(approval), execution=None)


@router.get("/alerts", response_model=list[out.AlertOut])
async def list_alerts(session: Session, limit: Limit = 50, unacknowledged: bool = False):
    query = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
    if unacknowledged:
        query = query.where(Alert.acknowledged_at.is_(None))
    return (await session.scalars(query)).all()


@router.post("/alerts/{alert_id}/acknowledge", response_model=out.AlertOut, dependencies=OPERATOR)
async def acknowledge(alert_id: UUID, body: out.OperatorAction, session: Session):
    alert = await _get_or_404(session, Alert, alert_id)
    if alert.acknowledged_at is None:
        alert.acknowledged_at, alert.acknowledged_by = dt.datetime.now(dt.UTC), body.operator
        await session.commit()
    return alert


@router.get("/experiments", response_model=list[out.ExperimentRunOut])
async def list_experiments(session: Session, limit: Limit = 50):
    return (
        await session.scalars(
            select(ExperimentRun).order_by(ExperimentRun.started_at.desc()).limit(limit)
        )
    ).all()


def _is_running(run: ExperimentRun | None) -> bool:
    if run is None or run.finished_at is not None:
        return False
    updated = dt.datetime.fromisoformat(run.manifest["updated_at"])
    return dt.datetime.now(dt.UTC) - updated < BENCHMARK_SILENCE


async def _latest_run(session: AsyncSession) -> ExperimentRun | None:
    return await session.scalar(
        select(ExperimentRun).order_by(ExperimentRun.started_at.desc()).limit(1)
    )


@router.post(
    "/experiments/run",
    response_model=out.ExperimentStarted,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=OPERATOR,
)
async def run_experiment(request: Request, body: out.ExperimentRequest, session: Session):
    """Start a benchmark in the background. Follow it with GET /experiments/latest."""
    if _is_running(await _latest_run(session)):  # perhaps started from the command line
        raise HTTPException(status.HTTP_409_CONFLICT, "a benchmark is already running")
    try:
        return out.ExperimentStarted(run_id=await request.app.state.benchmark.start(body))
    except BenchmarkBusy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except BenchmarkUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


# Declared before /experiments/{run_id}, which would otherwise match "latest".
@router.get("/experiments/latest", response_model=out.LatestExperiments)
async def latest_experiments(request: Request, session: Session):
    latest = await _latest_run(session)
    benchmark = await session.scalar(
        select(ExperimentRun)
        .where(
            ExperimentRun.manifest["status"].astext == "completed",
            ExperimentRun.manifest["full"].astext == "true",
        )
        .order_by(ExperimentRun.started_at.desc())
        .limit(1)
    )
    running = request.app.state.benchmark.running or _is_running(latest)
    return out.LatestExperiments(running=running, latest=latest, benchmark=benchmark)


@router.get("/experiments/{run_id}", response_model=out.ExperimentDetail)
async def get_experiment(run_id: UUID, session: Session):
    run = await _get_or_404(session, ExperimentRun, run_id)
    results = await session.scalars(
        select(ExperimentResult)
        .where(ExperimentResult.run_id == run_id)
        .order_by(
            ExperimentResult.pipeline_config, ExperimentResult.scenario_id, ExperimentResult.repeat
        )
    )
    return out.ExperimentDetail(
        **out.ExperimentRunOut.model_validate(run).model_dump(),
        results=[out.ExperimentResultOut.model_validate(r) for r in results],
    )


@router.websocket("/stream")
async def stream(websocket: WebSocket) -> None:
    state = websocket.app.state
    # Browsers do not apply CORS to WebSockets, so check the origin ourselves.
    origin = websocket.headers.get("origin")
    if origin and origin not in state.settings.cors_origin_list:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return
    await websocket.accept()
    queue = state.events.subscribe()

    async def send() -> None:
        while True:
            await websocket.send_json(await queue.get())

    sender = asyncio.create_task(send())
    try:
        while True:  # only to notice the disconnect
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        sender.cancel()
        state.events.unsubscribe(queue)


def _demo(request: Request) -> DemoController:
    demo = request.app.state.demo
    if demo is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "DEMO_MODE is off")
    return demo


@contextmanager
def _demo_errors() -> Iterator[None]:
    try:
        yield
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except DemoConflict as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except DemoError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


async def _device_out(session: AsyncSession, device: Device) -> out.DeviceOut:
    certificate = await current_certificate(session, device.id)
    found = out.DeviceOut.model_validate(device)
    found.cert_expires_at = certificate.not_after if certificate else None
    return found


async def _execution(session: AsyncSession, decision_id: UUID) -> Execution | None:
    return await session.scalar(select(Execution).where(Execution.decision_id == decision_id))


async def _get_or_404(session: AsyncSession, model, key):  # noqa: ANN001, ANN202
    row = await session.get(model, key)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "not found")
    return row

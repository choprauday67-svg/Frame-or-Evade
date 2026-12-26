"""Starts the experiment runner (experiments/run_benchmarks.py) as a separate process.

The runner uses its own database, short-lived device certificates and an in-process
command channel. It never changes this backend's configuration or the live fleet.
"""

import asyncio
import logging
import os
import sys
from pathlib import Path
from uuid import UUID, uuid4

from app.schemas.api import ExperimentRequest

log = logging.getLogger(__name__)


class BenchmarkUnavailable(RuntimeError):
    pass


class BenchmarkBusy(RuntimeError):
    pass


class BenchmarkLauncher:
    def __init__(self, directory: Path):
        self._directory = directory
        self._process: asyncio.subprocess.Process | None = None
        self._watcher: asyncio.Task | None = None
        self._lock = asyncio.Lock()

    @property
    def running(self) -> bool:
        return self._process is not None and self._process.returncode is None

    async def start(self, request: ExperimentRequest) -> UUID:
        async with self._lock:
            if self.running:
                raise BenchmarkBusy("a benchmark is already running")
            if not (self._directory / "experiments" / "run_benchmarks.py").is_file():
                raise BenchmarkUnavailable("the experiment runner is not mounted")
            run_id = uuid4()
            # No shell, and every value has been validated by ExperimentRequest.
            args = ["--run-id", str(run_id), "--repeats", str(request.repeats)]
            args += ["--seed", str(request.seed)]
            if request.per_profile is not None:
                args += ["--per-profile", str(request.per_profile)]
            if request.configs:
                args += ["--configs", *(c.value for c in request.configs)]
            path = os.pathsep.join([str(self._directory), str(Path(__file__).parents[1])])
            self._process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "experiments.run_benchmarks",
                *args,
                cwd=self._directory,
                env=os.environ | {"PYTHONPATH": path},
            )
            self._watcher = asyncio.create_task(self._watch(self._process, run_id))
            return run_id

    async def _watch(self, process: asyncio.subprocess.Process, run_id: UUID) -> None:
        code = await process.wait()
        log.log(
            logging.INFO if code == 0 else logging.ERROR, "benchmark %s exited: %s", run_id, code
        )

    async def stop(self) -> None:
        if self.running:
            self._process.terminate()
        if self._watcher:
            await self._watcher

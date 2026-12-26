import pytest
from pydantic import ValidationError

from app.benchmark import BenchmarkBusy, BenchmarkLauncher, BenchmarkUnavailable
from app.schemas.api import ExperimentRequest


@pytest.fixture
def runner(tmp_path):
    package = tmp_path / "experiments"
    package.mkdir()
    script = "import sys, time, pathlib\npathlib.Path('args').write_text(' '.join(sys.argv[1:]))\n"
    (package / "run_benchmarks.py").write_text(script + "time.sleep(60)\n")
    return tmp_path


async def test_only_one_run_at_a_time_and_stop_ends_it(runner):
    launcher = BenchmarkLauncher(runner)
    await launcher.start(ExperimentRequest(per_profile=2, configs=["rules_only"]))
    assert launcher.running
    with pytest.raises(BenchmarkBusy):
        await launcher.start(ExperimentRequest())
    await launcher.stop()
    assert not launcher.running


async def test_missing_runner_is_reported(tmp_path):
    with pytest.raises(BenchmarkUnavailable):
        await BenchmarkLauncher(tmp_path).start(ExperimentRequest())


@pytest.mark.parametrize(
    "body",
    [{"configs": ["--output=/x"]}, {"configs": []}, {"repeats": 0}, {"per_profile": 0}, {"x": 1}],
)
def test_requests_are_validated(body):
    with pytest.raises(ValidationError):
        ExperimentRequest.model_validate(body)

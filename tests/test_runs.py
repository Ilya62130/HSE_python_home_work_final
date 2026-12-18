"""Проверки изолированных каталогов истории."""

import json
from contextlib import closing

import pytest

from monitor.pipeline import connect
from monitor.runs import RunManager, verify
from monitor.settings import Settings


@pytest.fixture
def cfg(tmp_path):
    return Settings(
        output=str(tmp_path / "мои отчёты"),
        database=str(tmp_path / "state.sqlite"),
        log="data/demo.jsonl",
        charts=False,
        synthetic=True,
    )


@pytest.mark.parametrize("mode", ["OFFLINE", "CACHE_ONLY", "ONLINE", "REFRESH"])
def test_unique(cfg, mode, monkeypatch):
    cfg.mode = mode
    monkeypatch.setattr("monitor.runs.utc", lambda: "2026-12-18T12:00:00+00:00")
    cfg.template = "probe-secret"
    cfg.sensor = "probe-secret"
    with RunManager(cfg, "monitor", ("probe-secret",)).lifecycle() as a:
        assert json.loads((a.path / "run.json").read_bytes())["status"] == "RUNNING"
    with RunManager(cfg, "monitor").lifecycle() as b:
        assert a.path != b.path and mode in b.path.name
    assert "probe-secret" not in (a.path / "config.snapshot.json").read_text()
    with closing(connect(cfg)) as db:
        digest = db.execute(
            "select digest from run_catalog where id=?", (a.id,)
        ).fetchone()[0]
    assert verify(a.path, digest)
    (a.path / "run.json").write_text("bad")
    assert not verify(a.path, digest)


@pytest.mark.parametrize(
    "error,state",
    [(OSError(28, "disk"), "FAILED"), (KeyboardInterrupt(), "INTERRUPTED")],
)
def test_failure(cfg, error, state):
    run = RunManager(cfg, "analyze")
    with pytest.raises(type(error)), run.lifecycle():
        raise error
    assert json.loads((run.path / "run.json").read_bytes())["status"] == state


@pytest.mark.parametrize("bad", ["../other", "C:/other", "..", "a\\b"])
def test_invalid_directory(bad):
    with pytest.raises(ValueError):
        Settings(runs={"directory": bad})

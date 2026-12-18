"""Проверки изолированных каталогов истории."""

import json
from contextlib import closing
from pathlib import Path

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


def invoke(cfg, *args):
    from monitor.cli import cli

    p = Path(cfg.database).with_suffix(".json")
    p.write_text(cfg.model_dump_json(), encoding="utf8")
    return cli([*args, "--config", str(p), "--plain"])


def test_repeat(cfg):
    assert invoke(cfg, "analyze", "--threshold", "90") == 0
    first = next((Path(cfg.output) / "runs").iterdir())
    before = {f.name: f.read_bytes() for f in first.iterdir()}
    m = json.loads(before["run.json"])
    assert (
        m["event_count"] == 4
        and m["run_id"] == json.loads(before["analysis.json"])["run"]
    )
    assert (
        json.loads(before["config.snapshot.json"])["detectors"]["long_dns_names"][
            "threshold"
        ]
        == 90
    )
    assert invoke(cfg, "analyze") == 0
    assert len(list(first.parent.iterdir())) == 2
    assert before == {f.name: f.read_bytes() for f in first.iterdir()}


def test_watch_session(cfg):
    assert invoke(cfg, "monitor", "--once") == 0
    assert invoke(cfg, "monitor", "--once") == 0
    root = Path(cfg.output) / "runs"
    assert len(list(root.iterdir())) == 2
    assert len(list(root.glob("*/snapshots/*/analysis.json"))) == 1
    m = next(
        json.loads(f.read_bytes())
        for f in root.glob("*/run.json")
        if (f.parent / "snapshots").exists()
    )
    assert m["snapshots"][0]["end"] == Path(cfg.log).stat().st_size


def test_export_failure(cfg, monkeypatch):
    def fail(*args):
        raise OSError(28, "disk")

    monkeypatch.setattr("monitor.runs.export", fail)
    assert invoke(cfg, "analyze") == 2
    assert (
        json.loads(next(Path(cfg.output).glob("runs/*/run.json")).read_bytes())[
            "status"
        ]
        == "FAILED"
    )


def test_history(cfg, capsys):
    from monitor.runs import RunError, resolve

    with pytest.raises(RunError, match="Неоднозначный"):
        resolve([{"run_id": "aa"}, {"run_id": "ab"}], "a")
    assert invoke(cfg, "analyze") == 0
    root = next(Path(cfg.output).glob("runs/*"))
    rid = json.loads((root / "run.json").read_bytes())["run_id"]
    capsys.readouterr()
    assert (
        invoke(
            cfg,
            "runs",
            "--latest",
            "--synthetic",
            "--mode",
            "OFFLINE",
            "--since",
            "2000-01-01",
            "--status",
            "COMPLETED",
        )
        == 0
    )
    assert rid in capsys.readouterr().out
    assert invoke(cfg, "runs", "--no-synthetic") == 0
    assert rid not in capsys.readouterr().out
    assert invoke(cfg, "run", rid[:6], "--verify") == 0
    assert invoke(cfg, "report", "--run-id", rid) == 0
    assert (
        next(root.parent.parent.glob("exports/*/analysis.json")).read_bytes()
        == (root / "analysis.json").read_bytes()
    )
    assert invoke(cfg, "run", rid, "--verify") == 0
    (root / "incidents.csv").write_text("bad")
    assert invoke(cfg, "run", rid, "--verify") == 1
    assert invoke(cfg, "report", "--run-id", rid) == 2

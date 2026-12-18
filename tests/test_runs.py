from monitor.profiles import profile_json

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
    p.write_text(profile_json(cfg), encoding="utf8")
    return cli([*args, "--config", str(p), "--plain"])


def test_repeat(cfg):
    assert invoke(cfg, "analyze", "--threshold", "90") == 0
    first = next((Path(cfg.output) / "runs").iterdir())
    before = {
        str(f.relative_to(first)): f.read_bytes()
        for f in first.rglob("*")
        if f.is_file()
    }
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
    assert before == {
        str(f.relative_to(first)): f.read_bytes()
        for f in first.rglob("*")
        if f.is_file()
    }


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


def test_compare(cfg, tmp_path, capsys):
    from monitor.comparison import compare, summarize
    from monitor.pipeline import ApplicationPipeline
    from monitor.runs import load_results, records

    log = tmp_path / "вход.jsonl"
    log.write_text(Path(cfg.log).read_text().replace("192.0.2.1", "8.8.8.8"))
    cfg.log = str(log)
    cfg.allowlist = ["8.8.8.8"]

    def mock(*args):
        return json.loads(
            Path("data/mock-vt.json").read_text().replace("192.0.2.4", "8.8.8.8")
        )["ip:8.8.8.8"]

    for mode in ("OFFLINE", "ONLINE", "ONLINE"):
        cfg.mode = mode
        with RunManager(cfg, "analyze").lifecycle() as session:
            session.publish(
                ApplicationPipeline(cfg, {"vt": "dummy"}, mock).run(
                    identifier=session.id
                ),
                cfg,
            )
    with closing(connect(cfg)) as db:
        cached, b, a = records(db)
        assert cached["cache_statistics"]["hit"] == 1
        assert all(
            i["status"] == "Без изменений" for i in compare(db, a, a)["incidents"]
        )
        results = load_results(db, a)
        for i in results[0]["incidents"]:
            i["risk"]["score"] = None
        assert summarize(a, results)[0]["score.mean"] is None
    assert invoke(cfg, "compare", a["run_id"], b["run_id"], "--export") == 0
    data = json.loads(
        next(Path(cfg.output).glob("comparisons/*/comparison.json")).read_bytes()
    )
    assert data["metrics"]["api_requests.vt"] == [0, 1, 1]
    assert "mode" in data["warnings"] and any(
        "score" in i["fields"] for i in data["incidents"]
    )
    assert "\x1b" not in capsys.readouterr().out
    log.write_text(log.read_text().splitlines()[0] + "\n")
    assert invoke(cfg, "analyze", "--mode", "OFFLINE") == 0
    with closing(connect(cfg)) as db:
        diff = compare(db, a, records(db)[0])
        assert "input_sha256" in diff["warnings"]
        assert any(i["status"] == "Отсутствует" for i in diff["incidents"])


def test_cleanup(cfg, capsys):
    cfg.runs.max_saved_runs = 1
    assert invoke(cfg, "analyze") == 0
    root = next(Path(cfg.output).glob("runs/*"))
    rid = json.loads((root / "run.json").read_bytes())["run_id"]
    assert invoke(cfg, "analyze") == 0
    capsys.readouterr()
    assert invoke(cfg, "runs", "--cleanup") == 0
    assert rid in capsys.readouterr().out and root.exists()
    assert invoke(cfg, "runs", "--cleanup", "--confirm", rid[:6]) == 2
    private = root / "secret.txt"
    private.write_text("test")
    assert invoke(cfg, "runs", "--cleanup", "--confirm", rid) == 2
    assert private.read_text() == "test"
    private.unlink()
    assert invoke(cfg, "runs", "--cleanup", "--confirm", rid) == 0
    assert not root.exists() and Path(cfg.database).exists()
    assert invoke(cfg, "run", rid) == 2


def test_unfinished(cfg):
    from monitor.runs import integrity, records

    with RunManager(cfg, "monitor").lifecycle() as session, closing(connect(cfg)) as db:
        row = records(db)[0]
        assert "Незавершённый" in integrity(row)
        assert row["status"] == "RUNNING" and session.path.is_dir()


def test_profiles(cfg, tmp_path):
    from monitor.intelligence import RateLimiter

    cfg.vt.minute = 1
    with closing(connect(cfg)) as db:
        assert RateLimiter(db, "vt", cfg.vt, "sample-account").reserve()
    cfg.database = str(tmp_path / "second.sqlite")
    with closing(connect(cfg)) as db:
        assert not RateLimiter(db, "vt", cfg.vt, "sample-account").reserve()
        assert RateLimiter(db, "vt", cfg.vt, "another-account").reserve()
    assert b"sample-account" not in (tmp_path / "shared-quota.sqlite").read_bytes()
    assert invoke(cfg, "analyze") == 0
    cfg.synthetic = False
    assert invoke(cfg, "analyze") == 2


def test_legacy(cfg):
    from monitor.pipeline import ApplicationPipeline
    from monitor.runs import load_results, records

    r = ApplicationPipeline(cfg, {}).run()
    with closing(connect(cfg)) as db:
        old = records(db)[0]
        assert old["status"] == "LEGACY"
        assert load_results(db, old)[0]["run"] == r["run"]
    assert invoke(cfg, "analyze") == 0
    with closing(connect(cfg)) as db:
        assert len(records(db)) == 2


@pytest.mark.parametrize("provider", ["vt", "vulners"])
def test_account_windows(cfg, tmp_path, monkeypatch, provider):
    from concurrent.futures import ThreadPoolExecutor

    from monitor.intelligence import RateLimiter

    clock = [100000.0]
    monkeypatch.setattr("monitor.intelligence.time.time", lambda: clock[0])

    def reserve(n):
        profile = cfg.model_copy(update={"database": str(tmp_path / f"{n}.sqlite")})
        with closing(connect(profile)) as db:
            return RateLimiter(db, provider, profile.vt, "account").reserve()

    cfg.vt.minute = 1
    cfg.vt.day = 2
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sum(pool.map(reserve, [1, 2])) == 1
    cfg.vt.minute = 5
    cfg.vt.day = 10
    assert not reserve(3)
    clock[0] += 61
    assert reserve(4)
    assert not reserve(5)
    clock[0] += 86401
    assert reserve(6)


def test_crash(cfg):
    import subprocess
    import sys

    from monitor.runs import records

    source = """import os,sys
from monitor.runs import RunManager
from monitor.settings import Settings
with RunManager(Settings.model_validate_json(sys.argv[1]),"monitor").lifecycle():
    os._exit(17)
"""
    assert (
        subprocess.run(
            [sys.executable, "-c", source, cfg.model_dump_json()], check=False
        ).returncode
        == 17
    )
    with closing(connect(cfg)) as db:
        item = records(db)[0]
        assert item["status"] == "RUNNING"
        assert "аварийный" in item["activity"]
        assert invoke(cfg, "run", item["run_id"], "--verify") == 1


def test_concurrent(cfg):
    from concurrent.futures import ThreadPoolExecutor

    from monitor.runs import records

    def start(_):
        with RunManager(cfg, "monitor").lifecycle() as m:
            return m.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = set(pool.map(start, range(2)))
    with closing(connect(cfg)) as db:
        assert len(ids) == 2
        assert {m["run_id"] for m in records(db) if m["status"] == "COMPLETED"} == ids


def test_full_disk(cfg, monkeypatch):
    from monitor.runs import records

    def fail(_):
        raise OSError(28, "full")

    monkeypatch.setattr("monitor.runs.seal", fail)
    assert invoke(cfg, "analyze") == 2
    with closing(connect(cfg)) as db:
        m = records(db)[0]
        assert m["status"] == "FAILED" and not m["_digest"]
        assert (
            json.loads((Path(m["directory"]) / "run.json").read_bytes())["status"]
            == "FAILED"
        )


def test_batches(cfg, monkeypatch):
    def stop(_):
        raise KeyboardInterrupt

    monkeypatch.setattr("monitor.watch.time.sleep", stop)
    cfg.batch = 2
    assert invoke(cfg, "monitor") == 0
    root = next(Path(cfg.output).glob("runs/*"))
    m = json.loads((root / "run.json").read_bytes())
    assert len(m["snapshots"]) == 2 and m["status"] == "COMPLETED"
    assert m["snapshots"][0]["end"] == m["snapshots"][1]["begin"]
    assert invoke(cfg, "run", m["run_id"], "--verify") == 0
    assert invoke(cfg, "report", "--run-id", m["run_id"]) == 0
    assert len(list(Path(cfg.output).glob("exports/*/snapshots/*/analysis.json"))) == 2


def test_secret_snapshot(cfg, monkeypatch):
    values = ["private-value-" + str(n) for n in range(5)]
    for name, value in zip(
        (
            "VT_API_KEY",
            "VULNERS_API_KEY",
            "TELEGRAM_TOKEN",
            "TELEGRAM_CHAT",
            "WEBHOOK_URL",
        ),
        values,
        strict=True,
    ):
        monkeypatch.setenv(name, value)
    cfg.template = " ".join(values)
    cfg.webhook_host = "example.org"
    assert invoke(cfg, "analyze", "--mode", "CACHE_ONLY") == 0
    root = next(Path(cfg.output).glob("runs/*"))
    raw = (root / "config.snapshot.json").read_bytes()
    assert all(v.encode() not in raw for v in values)
    assert json.loads(raw)["mode"] == "CACHE_ONLY"
    assert "webhook_host" not in json.loads(raw)


def test_junction(cfg, monkeypatch):
    root = Path(cfg.output) / "runs"
    original = Path.is_junction
    monkeypatch.setattr(
        Path, "is_junction", lambda self: self == root or original(self)
    )
    with pytest.raises(ValueError):
        RunManager(cfg, "analyze")
    assert not root.exists()


def test_pending_policy(cfg):
    from monitor.retention import candidates

    cfg.runs.max_saved_runs = 1
    with RunManager(cfg, "monitor").lifecycle() as active:
        assert invoke(cfg, "analyze") == 0
        with closing(connect(cfg)) as db:
            assert not candidates(db, cfg)
        assert invoke(cfg, "runs", "--cleanup", "--confirm", active.id) == 2
        assert active.path.exists()


def test_history_immutable(cfg):
    from monitor.runs import load_results, records

    assert invoke(cfg, "analyze") == 0
    with closing(connect(cfg)) as db:
        m = records(db)[0]
        before = load_results(db, m)
        with db:
            db.execute("UPDATE incidents SET status='RESOLVED'")
        assert load_results(db, m) == before
        assert sum(m["outcome_statistics"].values()) == 4
    assert invoke(cfg, "runs", "--limit", "0") == 2
    assert invoke(cfg, "run", "../../outside") == 2

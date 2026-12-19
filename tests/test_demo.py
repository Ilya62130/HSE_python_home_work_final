"""Автономность демонстрации, история и воспроизводимость решений."""

import json
import shutil
from pathlib import Path

from monitor.cli import cli
from monitor.demo import prepare
from monitor.pipeline import ApplicationPipeline


def test_full(tmp_path, monkeypatch):
    shutil.copytree("data", tmp_path / "data")
    monkeypatch.chdir(tmp_path)
    Path("config.json").write_text("invalid")

    def forbidden():
        raise AssertionError("Чтение секретов")

    monkeypatch.setattr("monitor.cli.load_secrets", forbidden)
    assert cli(["demo", "--plain"]) == 0
    run = next(Path("output").glob("demos/*/runs/*"))
    r = json.loads((run / "analysis.json").read_bytes())
    assert r["count"] == 2400 and not r["errors"]
    assert r["mode"] == "OFFLINE" and r["synthetic"]
    assert len(r["detectors"]) == 10 and all(r["detectors"].values())
    assert len(list(run.glob("charts/*.png"))) == 10
    assert {x["risk"]["level"] for x in r["incidents"]} == {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }
    assert any(
        all(x["risk"]["factors"].get(k) for k in "STVACH") for x in r["incidents"]
    )
    assert all(
        not x.get("delivery") and x["response"]["dry_run"] for x in r["incidents"]
    )
    second = prepare("full")
    assert Path(second.output) != run.parent.parent

    def results(data):
        return [(x["id"], x["risk"]["score"], x["response"]) for x in data["incidents"]]

    assert results(ApplicationPipeline(second, {}).run()) == results(r)

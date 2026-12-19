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
    import os
    import webbrowser

    opened = []
    monkeypatch.setattr(os, "startfile", opened.append, raising=False)
    monkeypatch.setattr(webbrowser, "open", lambda addr: opened.append(addr) or True)
    assert cli(["demo", "--plain", "--open"]) == 0
    run = next(Path("output").glob("demos/*/runs/*"))
    report = (run / "analysis.html").resolve()
    assert opened in ([str(report)], [report.as_uri()])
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


def test_subsets(tmp_path, monkeypatch):
    """Проверяет выбор без повторного экспорта полноразмерных PNG."""
    shutil.copytree("data", tmp_path / "data")
    monkeypatch.chdir(tmp_path)
    for name, count in (
        ("dns", 234),
        ("scanning", 50),
        ("correlation", 240),
        ("vulnerabilities", 2),
    ):
        cfg = prepare(name)
        assert len(Path(cfg.log).read_bytes().splitlines()) == count
        assert not cfg.firewall_lab and not cfg.webhook and not cfg.telegram
    for name in ("training", "extended"):
        assert prepare(name).inventory.endswith("organization.json")


def test_transport_diagnostic(monkeypatch):
    """Транспорт не возвращает URL, содержащий токен, даже при прямом вызове."""
    import pytest
    import requests

    from monitor.notify import post
    from monitor.settings import Settings

    def fail(self, url, **kw):
        raise requests.ConnectionError(url)

    monkeypatch.setattr(requests.Session, "post", fail)
    with pytest.raises(requests.RequestException) as caught:
        post(
            "telegram",
            "test",
            Settings(),
            {"TELEGRAM_TOKEN": "1:example", "TELEGRAM_CHAT": "local"},
        )
    assert "example" not in str(caught.value) and caught.value.__context__ is None


def test_limit_scope():
    import pytest

    with pytest.raises(SystemExit) as exc:
        cli(["analyze", "--limit=1"])
    assert exc.value.code == 2

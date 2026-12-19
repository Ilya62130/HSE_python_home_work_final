"""Проверка представления на автономных данных с фиксированной шириной."""

import json
import logging
from copy import deepcopy
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from rich.text import Text

from monitor import VERSION
from monitor.cli import cli
from monitor.models import SourceStatus
from monitor.presentation import STATES, Diagnostics, Presentation
from monitor.profiles import profile_json
from monitor.settings import Settings


@pytest.fixture
def result(tmp_path):
    from monitor.pipeline import ApplicationPipeline

    c = Settings(
        log="data/demo.jsonl",
        synthetic=True,
        fixture="data/mock-vt.json",
        database=str(tmp_path / "db"),
    )
    return ApplicationPipeline(c, {}).run()


def screen(width=112, *secrets):
    out = StringIO()
    con = Console(file=out, width=width, force_terminal=False, color_system=None)
    return Presentation(con, secrets), out


def readable(s):
    for token in ("<SourceStatus.", "{'", '{"', "('", "\x1b", "\r"):
        assert token not in s


@pytest.mark.parametrize("width", [38, 64, 80, 96, 132])
def test_summary(result, width):
    view, out = screen(width)
    original = deepcopy(result)
    view.summary(result)
    assert result == original
    s = out.getvalue()
    readable(s)
    assert all(
        t in s
        for t in (
            "Событий 4",
            "Инцидентов 4",
            "VirusTotal",
            "Vulners",
            "DGA",
            "NXDOMAIN",
            "DNS Beaconing",
        )
    )
    assert max(map(len, s.splitlines())) <= width
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        assert level in s
    assert "Синтетические данные" in s
    assert "Демонстрационные данные" in s
    assert "Нет результатов" in s
    assert "Промахи" in s
    ids = [
        i["id"] for i in sorted(result["incidents"], key=lambda x: -x["risk"]["score"])
    ]
    assert [s.index(i[:10]) for i in ids] == sorted(s.index(i[:10]) for i in ids)
    assert all(i not in s for i in ids)


@pytest.mark.parametrize("status", list(SourceStatus))
def test_intelligence(status, result):
    view, out = screen()
    result["observations"] = {
        "probe": {
            "provider": "vt",
            "origin": "cache" if status == "STALE" else "local",
            "status": status,
        }
    }
    result["statistics"] = {
        "hit": 3,
        "miss": 7,
        "vt_requests": 2,
        "vulners_requests": 5,
    }
    view.intelligence(result)
    s = out.getvalue()
    assert STATES[status] in s
    assert "3 7 " + ("1" if status == "STALE" else "0") + " 2 5" in " ".join(s.split())
    if status == "STALE":
        assert "Устаревший кеш" in s
    if status == "SKIPPED":
        assert "OFFLINE" in s
    readable(s)


def test_separate_origins(result):
    view, out = screen(128)
    result["observations"] = {
        origin: {"provider": "vt", "status": SourceStatus.SUCCESS, "origin": origin}
        for origin in ("api", "synthetic", "cache")
    }
    result["observations"]["cache"]["refresh_error"] = SourceStatus.UNAUTHORIZED
    view.intelligence(result)
    s = out.getvalue()
    assert s.count("Успешно") == 3
    assert all(t in s for t in ("API", "Кеш", "Демонстрационные данные", "Нет доступа"))


@pytest.mark.parametrize("count", [0, 9])
def test_empty(result, count):
    view, out = screen()
    result.update(
        count=count,
        incidents=[],
        observations={},
        statistics={},
        indicators={},
        detectors={},
        errors={},
    )
    view.summary(result)
    s = out.getvalue()
    assert f"Событий {count}" in s and "Инцидентов нет" in s
    assert s.count("Нет результатов") == 2 and "Ошибок 0" in s
    readable(s)


def test_unknown_and_limit(result):
    view, out = screen()
    item = result["incidents"][0]
    item["risk"].update(score=None, confidence=None, completeness=None, level="UNKNOWN")
    view.incidents([item] * 21)
    s = out.getvalue()
    assert "20 из 21" in s and s.count("UNKNOWN") == 20 and s.count("—") >= 60
    assert "SQLite" in s


@pytest.mark.parametrize(
    "state,expected",
    [
        ("SENT", "Отправлено"),
        ("FAILED", "Ошибка отправки"),
        ("TIMEOUT", "Тайм-аут"),
        ("LIMIT", "Лимит отправки"),
        ("DUPLICATE", "Повтор пропущен"),
    ],
)
def test_delivery(result, state, expected):
    view, out = screen(120)
    cases = result["incidents"]
    view.incidents(cases)
    text = out.getvalue()
    assert "Решение зарегистрировано" in text
    assert "Имитация выполнена, блокировки нет" in text
    assert "Отправлено" not in text
    cases[0]["delivery"] = {"telegram": state}
    view.incidents(cases)
    assert "telegram: " + expected in out.getvalue()


def test_literal_untrusted_input(result):
    secret = "synthetic-placeholder"
    view, out = screen(90, secret)
    hostile = "[red]текст[/red]\x1b[2J\r\n\x07\u202e" + secret + "x" * 2000
    item = result["incidents"][0]
    item.update(id=hostile, asset=hostile, indicators=[hostile])
    view.detail(item, [], [])
    view.listing([(hostile, "OPEN", hostile)])
    view.header(Settings(log=hostile), False)
    s = out.getvalue()
    assert secret not in s and "x" * 161 not in s
    assert "[red]текст[/red]" in s and "…" in s
    assert "\x07" not in s and "\u202e" not in s
    readable(s)


def test_diagnostics():
    view, out = screen(90, "hidden-probe")
    h = Diagnostics(view, True)
    h.emit(
        logging.LogRecord(
            "monitor",
            logging.ERROR,
            "",
            1,
            "[bold]ошибка hidden-probe\x1b[0m",
            (),
            None,
        )
    )
    text = out.getvalue()
    assert "Ошибка" in text and "hidden-probe" not in text and "[bold]" in text
    readable(text)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("COLUMNS", "112")
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.chdir(tmp_path)
    for k in (
        "VT_API_KEY",
        "VULNERS_API_KEY",
        "TELEGRAM_TOKEN",
        "TELEGRAM_CHAT",
        "WEBHOOK_URL",
    ):
        monkeypatch.delenv(k, raising=False)
    root = Path(__file__).resolve().parents[1]
    Path("events.jsonl").write_bytes((root / "data/demo.jsonl").read_bytes())
    cfg = Settings(
        log="events.jsonl",
        output="results",
        database="state.sqlite",
        synthetic=True,
    )
    Path("config.json").write_text(profile_json(cfg), encoding="utf8")
    return Path("results")


def test_plain_and_log(workspace, capsys):
    workspace.mkdir()
    for old in ("risk.png", "obsolete.png", "analysis.pdf"):
        (workspace / old).touch()
    assert cli(["analyze", "--plain"]) == 0
    s, err = capsys.readouterr()
    readable(s + err)
    assert "SuricataLogAnalyzer" in s and VERSION in s and "OFFLINE" in s
    assert "Внешние действия не выполняются" in s
    assert "analysis.json" in s and "incidents.csv" in s and "SHA256SUMS" in s
    assert "Графики PNG 6" in " ".join(s.split())
    assert "events.png" in s and "obsolete.png" not in s and ".pdf" not in s
    r = json.loads(next((workspace / "runs").glob("*/analysis.json")).read_bytes())
    logs = [
        json.loads(line)
        for line in (workspace / "monitor.log").read_text(encoding="utf8").splitlines()
    ]
    assert all(
        any(e["incident_id"] == case["id"] and e["run_id"] == r["run"] for e in logs)
        for case in r["incidents"]
    )
    assert any(e["level"] == "WARNING" for e in logs)


def test_admin(workspace, capsys):
    assert cli(["analyze", "--plain"]) == 0
    iid = json.loads(next((workspace / "runs").glob("*/analysis.json")).read_bytes())[
        "incidents"
    ][0]["id"]
    for cmd, expected in [
        ("doctor", "Журнал доступен"),
        ("config", "Конфигурация корректна"),
        ("incidents", iid),
        ("incident", "История статусов"),
        ("cache", "Записей"),
        ("status", "Целостность"),
        ("response", "Проверка без изменений"),
    ]:
        capsys.readouterr()
        assert (
            cli([cmd, "--plain", "--id", iid, "--target", "192.0.2.4", "--port", "443"])
            == 0
        )
        out, err = capsys.readouterr()
        assert expected in out
        readable(out + err)


def test_monitor(workspace, monkeypatch, capsys):
    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr("monitor.watch.time.sleep", interrupt)
    assert cli(["monitor", "--plain"]) == 0
    out, err = capsys.readouterr()
    assert out.count("Событий 4") == 1 and "SHA256SUMS" in out
    assert "Внимание" in err
    readable(out + err)
    assert cli(["monitor", "--plain", "--once"]) == 0
    assert "Новых завершённых записей нет" in capsys.readouterr().out
    assert cli(["monitor", "--plain"]) == 0
    out, err = capsys.readouterr()
    assert "Сводка" not in out and "Внимание" not in err


def test_invalid(workspace, capsys):
    Path("events.jsonl").write_text("bad\n")
    assert cli(["analyze", "--plain"]) == 1
    out, err = capsys.readouterr()
    assert "Некорректная запись" in out and "Предупреждение" in err
    readable(out + err)
    with pytest.raises(SystemExit) as exc:
        cli(["analyze", "--plain", "--mode", "token-probe\x1b[0m"])
    assert exc.value.code == 2 and "token-probe" not in capsys.readouterr().err


@pytest.mark.parametrize("name,n,png", [("demo", 4, 7), ("demo-extended", 6, 10)])
def test_demo_redirected(tmp_path, monkeypatch, name, n, png):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setenv("COLUMNS", "120")
    c = {
        "log": "data/" + name + ".jsonl",
        "synthetic": True,
        "fixture": "data/mock-vt.json",
    }
    if name != "demo":
        c.update(fixture="data/mock-ti.json", inventory="data/assets.example.json")
    c.update(output=str(tmp_path / "out"), database=str(tmp_path / "db"))
    p = tmp_path / "settings.json"
    p.write_text(profile_json(Settings(**c)))
    with (tmp_path / "console.txt").open("w", encoding="utf8") as file:
        monkeypatch.setattr("sys.stdout", file)
        assert cli(["analyze", "--config", str(p)]) == 0
    output = (tmp_path / "console.txt").read_text(encoding="utf8")
    readable(output)
    assert f"Инцидентов {n}" in output
    assert f"Графики PNG {png}" in " ".join(output.split())
    assert ".pdf" not in output and ".xlsx" not in output


def test_color_and_theme(result):
    out = StringIO()
    con = Console(
        width=120,
        file=out,
        force_terminal=True,
        color_system="truecolor",
        no_color=False,
    )
    Presentation(con).summary(result)
    assert "\x1b[" in out.getvalue()
    assert "CRITICAL" in Text.from_ansi(out.getvalue()).plain

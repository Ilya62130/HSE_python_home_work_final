"""Испытания расширенного режима без изменения ОС и обращений к сети."""

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from monitor.cli import cli
from monitor.firewall import manual
from monitor.indicators import IOCExtractor, canonical
from monitor.intelligence import (
    HTTPFailure,
    RetryPolicy,
    ThreatIntelligenceManager,
    bounded,
)
from monitor.notify import Notifier, post
from monitor.pipeline import ApplicationPipeline, connect
from monitor.profiles import profile_json
from monitor.reporting import export
from monitor.risk import RiskScorer
from monitor.settings import Settings
from monitor.store import IncidentRepository
from monitor.vulners import VulnersClient, VulnersNormalizer
from monitor.watch import monitor, tick


@pytest.fixture
def cfg(tmp_path):
    return Settings(
        log=str(tmp_path / "events"),
        database=str(tmp_path / "state.sqlite"),
        output=str(tmp_path / "out"),
    )


def test_watch(cfg, tmp_path):
    p = Path(cfg.log)
    data = Path("data/demo.jsonl").read_bytes().splitlines(keepends=True)
    p.write_bytes(data[0] + data[1][:-2])
    app = ApplicationPipeline(cfg, {})
    first = tick(app)
    assert first["count"] == 1 and tick(app) is None
    with p.open("ab") as f:
        f.write(data[1][-2:])
    assert tick(ApplicationPipeline(cfg, {}))["count"] == 1
    p.write_bytes(data[2])
    assert monitor(app, True)["count"] == 1
    p.rename(tmp_path / "rotated")
    p.write_bytes(data[0])
    assert tick(app)["incidents"][0]["id"] != first["incidents"][0]["id"]
    with closing(connect(cfg)) as db:
        assert db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 4


def test_watch_interrupted_export(cfg):
    Path(cfg.log).write_bytes(Path("data/demo.jsonl").read_bytes())
    app = ApplicationPipeline(cfg, {})
    with pytest.raises(OSError):
        tick(app, Mock(side_effect=OSError()))
    assert tick(app)["count"] == 4
    with closing(connect(cfg)) as db:
        assert db.execute("SELECT COUNT(*) FROM incident_evidence").fetchone()[0] == 4
    assert tick(app) is None


def test_lifecycle_and_cli(cfg, tmp_path):
    cfg.log = "data/demo.jsonl"
    p = tmp_path / "config.json"
    p.write_text(profile_json(cfg))

    def command(cmd, *args):
        return cli([cmd, "--config", str(p), "--plain", *args])

    for cmd in (
        "config",
        "doctor",
        "analyze",
        "status",
        "incidents",
        "cache",
    ):
        assert command(cmd) == 0
    with closing(connect(cfg)) as db:
        repo = IncidentRepository(db, cfg)
        iid = repo.latest()["incidents"][0]["id"]
        with pytest.raises(ValueError):
            repo.change(iid, "CLOSED")
        for state in ("IN_PROGRESS", "RESOLVED", "CLOSED", "REOPENED"):
            assert command("incident", "--id", iid, "--set-status", state) == 0
        assert command("analyze") == 0
        assert db.execute("SELECT count(*) FROM incidents").fetchone() == (4,)
        assert db.execute(
            "SELECT status FROM incidents WHERE id=?", (iid,)
        ).fetchone() == ("REOPENED",)
        assert command("status", "--backup", str(tmp_path / "backup"), "--purge") == 0
        assert command("cache", "--purge") == 0
        assert command("incident", "--id", "' OR 1=1 --") == 2


def test_csv_safe(cfg):
    cfg.log = "data/demo.jsonl"
    r = ApplicationPipeline(cfg, {}).run()
    r["incidents"][0]["asset"] = "<script>alert(1)</script>"
    r["incidents"][1]["asset"] = "=SUM(1)"
    export(r, cfg)
    p = Path(cfg.output)
    html = (p / "analysis.html").read_text(encoding="utf8")
    assert "&lt;script&gt;" in html and "<script" not in html
    assert html.count("<h2") == 12 and html.count("<details") == len(r["incidents"])
    assert html.count("data:image/png") == len(list(p.glob("charts/*.png")))
    assert 'class="facts"' in html and "Тяжесть сигнатуры" in html
    assert "&quot;alert.severity&quot;:" not in html
    assert "Сигнатурные срабатывания Suricata" in html
    assert (p / "charts" / "events.png").is_file()
    assert "'=SUM(1)" in (p / "incidents.csv").read_text(encoding="utf-8-sig")


def test_firewall_only_mock(cfg):
    cfg.log = "data/demo.jsonl"
    cfg.synthetic = True
    cfg.fixture = "data/mock-vt.json"
    r = ApplicationPipeline(cfg, {}).run()
    case = r["incidents"][-1]
    with closing(connect(cfg)) as db:
        cfg.firewall_lab = True
        cfg.lab_networks = ["192.0.2.0/24"]
        cfg.min_confidence = 0
        cfg.min_completeness = 0
        fn = Mock()

        def do(
            action,
            real=True,
            confirm=lambda prompt: prompt.split("подтверждения ")[1].split(" >")[0],
        ):
            return manual(
                db, cfg, case["id"], action, "192.0.2.4", 443, real, confirm, fn
            )

        assert "DRY_RUN" in do("block", False)
        cfg.protected_assets = ["192.0.2.4"]
        with pytest.raises(PermissionError):
            do("block")
        cfg.protected_assets = []
        with pytest.raises(PermissionError):
            do("block", True, lambda _: "no")
        fn.assert_not_called()
        rid = do("block")
        with pytest.raises(ValueError):
            do("block")
        assert do("undo") == rid and fn.call_count == 2


def test_delivery(cfg):
    cfg.log = "data/demo.jsonl"
    cfg.synthetic = True
    cfg.fixture = "data/mock-vt.json"
    case = ApplicationPipeline(cfg, {}).run()["incidents"][-1]
    cfg.webhook = True
    cfg.telegram = True
    cfg.synthetic = False
    with closing(connect(cfg)) as db:
        send = Mock(return_value=200)
        notify = Notifier(db, cfg, {}, send)
        assert not notify.deliver(case)
        cfg.mode = "ONLINE"
        assert set(notify.deliver(case).values()) == {"SENT"}
        assert set(notify.deliver(case).values()) == {"DUPLICATE"}
        assert send.call_count == 2 and case["asset"] not in send.call_args.args[1]
        with pytest.raises(ValueError):
            post("webhook", "", cfg, {"WEBHOOK_URL": "http://bad"})
        with pytest.raises(ValueError):
            post("telegram", "", cfg, {"TELEGRAM_TOKEN": "fake"})


def test_vulners(cfg, monkeypatch):
    code = "CVE-2025-1234"
    obj = VulnersNormalizer.normalize(
        canonical("cve", code), {"result": {"cve": code, "affectedPackages": []}}
    )
    assert not obj.vulnerabilities[0].applicable
    item = canonical("software", "vendor:prod:1")
    product = {"vendor": "vendor", "product": "prod", "version": "1"}
    raw = [
        {
            "input": product,
            "matched_criteria": "cpe:2.3:a:vendor:prod:1",
            "vulnerabilities": [
                {
                    "id": code,
                    "cvss3": {"score": 8},
                    "epss": {"score": 0.4},
                    "knownExploited": False,
                    "exploits": [{}],
                }
            ],
        }
    ]
    stub = Mock(return_value=raw)
    monkeypatch.setattr("monitor.vulners.bounded", stub)
    assert VulnersClient.lookup(item, cfg, "fake", 0) == raw
    assert stub.call_args.kwargs["json"]["software"] == [product]
    cfg.mode = "ONLINE"
    cfg.allowlist = [item.value]
    with closing(connect(cfg)) as db:
        m = ThreatIntelligenceManager(cfg, db, {"vulners": "fake"})
        v = m.lookup(item)["data"]["vulnerabilities"][0]
        assert v["applicable"] and RiskScorer.vulnerability(v) == 65
    with pytest.raises(ValueError):
        VulnersNormalizer.normalize(canonical("software", "vendor:prod:2"), raw)


def test_retry_cache(cfg, monkeypatch):
    cfg.mode = "ONLINE"
    cfg.allowlist = ["8.8.8.8"]
    cfg.vt.run = 4
    i = canonical("ip", "8.8.8.8")
    sleep = Mock()
    monkeypatch.setattr("monitor.intelligence.time.sleep", sleep)
    send = Mock(side_effect=[HTTPFailure(429, "1"), None, requests.Timeout()])
    with closing(connect(cfg)) as db:
        m = ThreatIntelligenceManager(cfg, db, {"vt": "fake"}, send)
        assert m.lookup(i)["status"] == "NOT_FOUND"
        sleep.assert_called_once_with(1)
        db.execute("UPDATE intelligence_cache SET expires=0")
        cfg.retries = 0
        assert m.lookup(i)["status"] == "STALE"
        assert m.cache.purge() == 1
        assert RetryPolicy.delay(cfg, 1, "bad") == float("inf")
        cfg.vt.minute = 3
        assert (
            ThreatIntelligenceManager(cfg, db, {"vt": "fake"}, send).lookup(i)["status"]
            == "RATE_LIMITED"
        )


def test_breaker(cfg):
    cfg.failures = 1
    cfg.mode = "ONLINE"
    cfg.allowlist = ["8.8.8.8"]
    with closing(sqlite3.connect(":memory:")) as db:
        send = Mock(side_effect=requests.Timeout())
        m = ThreatIntelligenceManager(cfg, db, {"vt": "test"}, send)
        for _ in range(2):
            assert m.lookup(canonical("ip", "8.8.8.8"))["status"] == "UNAVAILABLE"
        send.assert_called_once()


def test_http_bounds(cfg):
    s = Mock()
    r = s.request.return_value.__enter__ = Mock()
    s.request.return_value.__exit__ = Mock(return_value=False)
    response = r.return_value
    response.status_code = 200
    response.iter_content.return_value = [b"{}"]
    assert bounded(s, "GET", "https://example.test", cfg, time.monotonic() + 2) == {}
    assert (
        s.request.call_args.kwargs["verify"]
        and not s.request.call_args.kwargs["allow_redirects"]
    )
    cfg.response_bytes = 1
    with pytest.raises(ValueError):
        bounded(s, "GET", "https://example.test", cfg, time.monotonic() + 2)
    with pytest.raises(requests.Timeout):
        bounded(s, "GET", "", cfg, 0)


def test_extract():
    row = {
        "dns.answers": [{"rrtype": "A", "rdata": "192.0.2.1"}],
        "fileinfo.sha256": "a" * 64,
        "tls.sni": "abc.example.org",
        "http.hostname": "ABC.EXAMPLE.ORG",
        "alert.signature": "Test CVE-2026-1234",
    }
    assert {i.kind for i in IOCExtractor.extract(row, {})} == {
        "domain",
        "hash",
        "ip",
        "cve",
    }


def test_invalid_config_and_log(cfg, tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"levels": [99, 99, 100]}))
    assert cli(["config", "--config", str(p)]) == 2
    Path(cfg.log).write_text(
        '{"event_type":"dns","timestamp":"2026-01-01T00:00:00Z","dns":{"version":4}}'
    )
    assert ApplicationPipeline(cfg, {}).run()["errors"] == {"dns_version": 1}
    cfg.max_line = 1
    assert ApplicationPipeline(cfg, {}).run()["errors"] == {"ValueError": 1}

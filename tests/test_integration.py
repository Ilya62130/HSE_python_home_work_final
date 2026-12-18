from monitor.profiles import profile_json

"""Сквозные регрессии на контролируемых EVE и транспортных ответах."""

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from monitor.cli import cli
from monitor.indicators import IOCPolicy, canonical
from monitor.intelligence import (
    HTTPFailure,
    ThreatIntelligenceManager,
    bounded,
    vt_lookup,
)
from monitor.notify import Notifier
from monitor.pipeline import ApplicationPipeline, connect
from monitor.settings import Settings, local
from monitor.vulners import VulnersNormalizer
from monitor.watch import tick


@pytest.fixture
def cfg(tmp_path):
    return Settings(
        log=str(tmp_path / "input"),
        output=str(tmp_path / "out"),
        database=str(tmp_path / "db"),
        charts=False,
    )


def test_all_detectors_and_replay(cfg):
    cfg.log = "data/eve_training_v3.json"
    app = ApplicationPipeline(cfg, {})
    first = app.run()
    assert all(first["detectors"].values()) and first["count"] == 15866
    assert first["detectors"]["dns_flood_sliding_window"] == 349
    assert first["detectors"]["alert"] == 190
    assert first["errors"] == {}
    assert {"CR-04", "CR-05", "CR-06", "CR-12"} <= set().union(
        *(i["correlations"] for i in first["incidents"])
    )
    for i in first["incidents"]:
        assert set(i["evidence"]) <= first["evidence"].keys()
        assert i["risk"]["score"] == pytest.approx(
            sum(i["risk"]["contributions"].values())
        )
    assert first["statistics"]["miss"] > 0 and not first["statistics"].get(
        "vt_requests"
    )


def test_cross_batch(cfg):
    cfg.batch = 1
    cfg.detectors = {"dns_flood_fixed_window": {"threshold": 2}}
    event = {
        "timestamp": "2026-01-01T10:00:00Z",
        "event_type": "dns",
        "src_ip": "192.0.2.1",
        "dns": {
            "version": 3,
            "type": "request",
            "queries": [{"rrname": "example.test"}],
        },
    }
    Path(cfg.log).write_text((json.dumps(event) + "\n") * 2)
    app = ApplicationPipeline(cfg, {})
    assert not tick(app)["incidents"]
    result = tick(ApplicationPipeline(cfg, {}))
    assert result["count"] == 1 and result["detectors"]["dns_flood_fixed_window"] == 1
    assert len(result["incidents"][0]["evidence"]) == 2


def test_inventory_and_flow_join(cfg, tmp_path):
    cfg.synthetic = True
    cfg.fixture = str(tmp_path / "mock")
    cfg.inventory = "data/assets.example.json"
    code = "CVE-2025-1111"
    src = "192.0.2.1"
    base = {
        "timestamp": "2026-01-01T10:00:00Z",
        "flow_id": 5,
        "src_ip": src,
        "dest_ip": "192.0.2.10",
    }
    rows = [
        base | {"event_type": "alert", "alert": {"signature": code, "severity": 2}},
        base | {"event_type": "fileinfo", "fileinfo": {"sha256": "a" * 64}},
    ]
    Path(cfg.log).write_text("\n".join(map(json.dumps, rows)))
    payload = {
        "data": {
            "type": "file",
            "id": "a" * 64,
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 2,
                    "harmless": 0,
                    "suspicious": 0,
                    "undetected": 2,
                }
            },
        }
    }
    Path(cfg.fixture).write_text(
        json.dumps(
            {
                "hash:" + "a" * 64: payload,
                "software:example:demo:1.0": [
                    {
                        "input": {
                            "vendor": "example",
                            "product": "demo",
                            "version": "1.0",
                        },
                        "matched_criteria": "cpe:2.3:a:example:demo:1.0:*:*:*:*:*:*:*",
                        "vulnerabilities": [{"id": code, "cvss": 9}],
                    }
                ],
            }
        )
    )
    app = ApplicationPipeline(cfg, {})
    item = app.run()["incidents"][0]
    assert {"CR-07", "CR-08", "CR-09", "CR-10", "CR-13"} <= item["correlations"].keys()
    assert item["risk"]["factors"]["A"] == 75 and item["risk"]["factors"]["V"] == 90
    assert item["risk"]["factors"]["T"] == pytest.approx(100 * 0.5**0.5)
    assert len(item["evidence"]) == 2
    assert app.run()["incidents"][0]["risk"]["factors"]["H"] == 0


@pytest.mark.parametrize(
    "kind,value,ok",
    [
        ("domain", "www.python.org", True),
        ("domain", "org", False),
        ("hash", "b" * 64, True),
        ("ip", "8.8.8.8", True),
        ("ip", "8.8.8.255", False),
    ],
)
def test_policy(cfg, kind, value, ok):
    i = canonical(kind, value)
    policy = IOCPolicy(cfg)
    assert not policy.allowed(i)
    cfg.allowlist = [value]
    assert policy.allowed(i) == ok
    cfg.denylist = [value]
    assert not policy.allowed(i)
    cfg.denylist = []
    cfg.trusted_networks = ["8.8.0.0/16"]
    cfg.trusted_domains = ["python.org"]
    if kind != "hash":
        assert not policy.allowed(i)


def test_http_transport(cfg, monkeypatch):
    i = canonical("ip", "8.8.8.8")
    response = Mock(status_code=200)
    response.iter_content.return_value = [b'{"data":{}}']
    session = Mock()
    session.__enter__ = Mock(return_value=response)
    session.__exit__ = Mock(return_value=False)
    send = Mock(return_value=session)
    monkeypatch.setattr(requests.Session, "request", send)
    assert vt_lookup(i, cfg, "test", time.monotonic() + 1) == {"data": {}}
    assert send.call_args.args[1].endswith("/ip_addresses/8.8.8.8")
    response.status_code = 404
    response.iter_content.return_value = [b'{"error":{"code":"NotFoundError"}}']
    assert vt_lookup(i, cfg, "test", time.monotonic() + 1) is None
    response.iter_content.return_value = [b"{}"]
    with pytest.raises(HTTPFailure):
        vt_lookup(i, cfg, "test", time.monotonic() + 1)
    response.status_code = 302
    with pytest.raises(HTTPFailure):
        bounded(requests.Session(), "GET", "", cfg, time.monotonic() + 1)


@pytest.mark.parametrize(
    "exc,status",
    [
        (requests.exceptions.SSLError(), "ERROR"),
        (HTTPFailure(400), "ERROR"),
        (ValueError(), "INVALID"),
        (HTTPFailure(429, "900"), "RATE_LIMITED"),
    ],
)
def test_failure_state(cfg, exc, status):
    i = canonical("ip", "8.8.8.8")
    cfg.allowlist = [i.value]
    cfg.mode = "ONLINE"
    with closing(sqlite3.connect(":memory:")) as db:
        m = ThreatIntelligenceManager(cfg, db, {}, Mock(side_effect=exc))
        assert m.lookup(i)["status"] == "DISABLED"
        m.keys = {"vt": "fake"}
        assert m.lookup(i)["status"] == status
        assert m.cache.get(i.key) == (False, None)


def test_invalid_records(cfg):
    p = Path(cfg.log)
    base = {"timestamp": "2026-01-01T10:00:00Z", "event_type": "alert"}
    records = [
        base,
        base | {"event_type": "flow", "proto": "TCP"},
        base | {"timestamp": "bad"},
        base | {"event_type": "dns", "dns": {"version": 3, "type": "bad"}},
        base | {"src_ip": "garbage"},
        base | {"alert": "bad"},
        base | {"value": float("inf")},
        base | {"alert": {"severity": -1}},
        base | {"a.b": 4},
        base,
    ]
    p.write_text("\n".join(map(json.dumps, records)) + '\n{"a":1,"a":2}\n\n')
    r = ApplicationPipeline(cfg, {}).run()
    assert r["count"] == 2 and sum(r["errors"].values()) == 9
    assert len(r["incidents"]) == 2
    for i in r["incidents"]:
        assert i["risk"]["level"] == "MEDIUM"
        assert i["risk"]["score"] == 35
        assert "S" in i["risk"]["missing"]
        assert i["response"]["decision"]["action"] == "RECOMMEND"
    with pytest.raises(ValueError):
        local("../input")


def test_notify_failures(cfg, monkeypatch):
    cfg.log = "data/demo.jsonl"
    items = ApplicationPipeline(cfg, {}).run()["incidents"]
    cfg.mode = "ONLINE"
    cfg.notify_min = "LOW"
    cfg.telegram = True
    cfg.webhook = True
    cfg.notify_limit = 1
    monkeypatch.setattr("monitor.notify.time.sleep", Mock())
    with closing(connect(cfg)) as db:
        notify = Notifier(
            db,
            cfg,
            {},
            Mock(side_effect=[503, 200, requests.ConnectTimeout(), requests.Timeout()]),
        )
        assert notify.deliver(items[0]) == {"telegram": "SENT", "webhook": "TIMEOUT"}
        assert set(notify.deliver(items[1]).values()) == {"LIMIT"}


def test_cli_modes(cfg, tmp_path):
    cfg.log = "data/demo.jsonl"
    p = tmp_path / "config.json"
    p.write_text(profile_json(cfg))
    assert cli(["monitor", "--config", str(p), "--once", "--plain"]) == 0
    assert cli(["analyze", "--config", str(p), "--threshold", "0"]) == 2
    assert (
        cli(
            [
                "analyze",
                "--config",
                str(p),
                "--threshold",
                "49",
                "--mode",
                "CACHE_ONLY",
                "--plain",
            ]
        )
        == 0
    )
    assert cli(["response", "--config", str(p)]) == 2
    assert (
        cli(
            [
                "response",
                "--config",
                str(p),
                "--id",
                "x",
                "--target",
                "192.0.2.1",
                "--port",
                "80",
            ]
        )
        == 0
    )


def test_cpe_validation():
    i = canonical("cpe", "cpe:2.3:a:example:demo:1.0:*:*:*:*:*:*:*")
    with pytest.raises(ValueError):
        VulnersNormalizer.normalize(i, [])
    with pytest.raises(ValueError):
        VulnersNormalizer.normalize(i, [{"input": "another"}])
    with pytest.raises(ValueError):
        VulnersNormalizer.normalize(
            i,
            [
                {
                    "input": i.value,
                    "vulnerabilities": [{"id": "CVE-2025-0001", "cvss": 11}],
                }
            ],
        )

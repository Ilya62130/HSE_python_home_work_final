"""Регрессии на независимых свидетельствах, без HTTP и системных действий."""

import json
import sqlite3
from datetime import UTC, datetime
from itertools import permutations
from unittest.mock import MagicMock

import pytest
import requests

from monitor.correlation import CorrelationEngine
from monitor.indicators import canonical
from monitor.intelligence import ThreatIntelligenceManager
from monitor.models import Detection, Evidence
from monitor.notify import post
from monitor.settings import Asset, Settings, inventory, read_json

LEFT, RIGHT = "192.0.2.10", "192.0.2.11"


def event(n, sec, kind="dns", src=LEFT, dst=RIGHT, flow="flow"):
    return Evidence(
        str(n), datetime.fromtimestamp(sec, UTC).isoformat(), flow, src, dst, kind, ()
    )


def alert(*ids):
    return Detection("alert", tuple(ids), {"alert.severity": 1}, {}, "alert")


def groups(*rows):
    ev = {e.id: e for e in rows}
    return {
        frozenset(d.evidence[0] for d in g)
        for g in CorrelationEngine(Settings(), {}).groups([alert(k) for k in ev], ev)
    }


@pytest.mark.parametrize("order", list(permutations((0, 1, 1200))))
def test_order(order):
    assert groups(*(event(x, x) for x in order)) == {
        frozenset(("0", "1")),
        frozenset(("1200",)),
    }


def test_window():
    assert len(groups(*(event(t, t, "alert") for t in (0, 240, 480)))) == 1
    a = event("a", 0)
    for gap in (600, 900, 901):
        b = event("b", gap, "alert", RIGHT, LEFT)
        assert len(groups(a, b)) == len(groups(b, a)) == 1 + int(gap > 900)
    for b in (
        event("b", 1, flow=""),
        event("b", 1, flow="2"),
        event("b", 1, dst="192.0.2.12"),
    ):
        assert len(groups(a, b)) == 2


@pytest.mark.parametrize("kind", ["alert", "dns", "mixed"])
def test_local(kind):
    signals = [] if kind == "dns" else [alert("x")]
    if kind != "alert":
        signals.append(
            Detection(
                "long_dns_names",
                ("x",),
                {"domain_length": 52},
                {"threshold": 50},
                "name",
            )
        )
    why = (
        CorrelationEngine(Settings(), {})
        .correlate(signals, {"x": event("x", 0)}, {})[0]
        .correlations["LOCAL"]
    )
    assert ("Python" in why) == (kind != "alert") and ("Suricata" in why) == (
        kind != "dns"
    )


@pytest.mark.parametrize("same,shared", [(True, True), (False, False), (False, True)])
def test_question(same, shared):
    name = "abcdefghijklmnop" * 3 + ".org"
    events = {"x": event("x", 0), "y": event("y", 1)}
    signals = [
        Detection(
            "long_dns_names",
            ("x",),
            {"dns.rrname": name, "domain_length": 52},
            {"threshold": 50},
            "name",
        ),
        Detection(
            "high_entropy_domains",
            ("x" if shared else "y",),
            {
                "dns.rrname": name if same else "abcdefghijklmnop.org",
                "domain_entropy": 4,
            },
            {"threshold": 4},
            "entropy",
        ),
    ]
    assert (
        "CR-04"
        in CorrelationEngine(Settings(), {})
        .correlate(signals, events, {})[0]
        .correlations
    ) == same


def test_assets_stable():
    assets = {
        k: Asset(ip=k, importance=v) for k, v in [(LEFT, "LOW"), (RIGHT, "CRITICAL")]
    }
    for i, j in [("x", "y"), ("y", "x")]:
        result = CorrelationEngine(Settings(), assets).correlate(
            [alert(i, j)],
            {i: event(i, 0, "alert", RIGHT, LEFT), j: event(j, 1, "alert")},
            {},
        )[0]
        assert result.risk.factors["A"] == 100 and result.asset == RIGHT


@pytest.mark.parametrize("second", [LEFT, "::ffff:192.0.2.10"])
def test_ip_collision(second, tmp_path):
    p = tmp_path / "a"
    p.write_text(json.dumps([{"ip": LEFT}, {"ip": second}]))
    with pytest.raises(ValueError):
        inventory(Settings(inventory=str(p)))


def test_mapped(tmp_path):
    p = tmp_path / "a"
    p.write_text('[{"ip":"::ffff:192.0.2.10"}]')
    assert LEFT in inventory(Settings(inventory=str(p)))


def test_duplicate(tmp_path):
    p = tmp_path / "a"
    p.write_text('{"a":{"x":1,"x":2}}')
    with pytest.raises(ValueError, match="x"):
        read_json(p)


def test_bad_template():
    with pytest.raises(ValueError):
        Settings(template="{level}}")


@pytest.mark.parametrize("limit", [10, 11, 12])
def test_response_budget(monkeypatch, limit):
    r = MagicMock()
    r.__enter__.return_value = r
    r.status_code = 200
    r.json.return_value = {"ok": True}
    r.iter_content.return_value = [b'{"ok":', b"true}"]
    monkeypatch.setattr(requests.Session, "post", lambda *a, **kw: r)
    status = post(
        "telegram",
        "test",
        Settings(response_bytes=limit),
        {"TELEGRAM_TOKEN": "1:test", "TELEGRAM_CHAT": "fixture"},
    )
    assert status == (200 if limit >= 11 else 400)


def test_local_quota(monkeypatch):
    m = ThreatIntelligenceManager(
        Settings(mode="ONLINE", allowlist=["8.8.8.8"]),
        sqlite3.connect(":memory:"),
        {"vt": "local"},
    )
    monkeypatch.setattr(m.limits["vt"], "reserve", lambda: False)
    assert m.lookup(canonical("ip", "8.8.8.8"))["status"] == "RATE_LIMITED"
    assert m.stats["local_quota"] == 1 and m.stats["vt_requests"] == 0


def test_sensor_boundary():
    from dataclasses import replace

    assert len(groups(event("a", 0), replace(event("b", 0), sensor="other"))) == 2


def test_invalid_message_not_reserved():
    from unittest.mock import Mock

    from monitor.notify import Notifier
    from monitor.store import SCHEMA

    db = sqlite3.connect(":memory:")
    db.executescript(SCHEMA)
    c = Settings(mode="ONLINE", telegram=True)
    c.template = "{bad}"
    send = Mock(return_value=200)
    n = Notifier(db, c, {}, send)
    item = {"id": "abc", "risk": {"level": "HIGH"}}
    assert n.deliver(item) == {"telegram": "FAILED"}
    send.assert_not_called()
    c.template = "{id}"
    assert n.deliver(item) == {"telegram": "SENT"}
    assert n.deliver(item) == {"telegram": "DUPLICATE"}
    send.assert_called_once()

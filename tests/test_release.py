from pathlib import Path

from monitor.profiles import profile_json

"""Приёмка двухисточникового конвейера только на локальных данных."""

import sqlite3
from collections import Counter
from contextlib import closing

import pandas as pd
import pytest
import requests
from PIL import Image

from monitor.cli import cli
from monitor.indicators import IOCPolicy, canonical
from monitor.intelligence import HTTPFailure, ThreatIntelligenceManager
from monitor.pipeline import ApplicationPipeline
from monitor.reporting import safe_cell
from monitor.risk import RiskScorer
from monitor.settings import Settings, read_json
from suricata import SuricataLogAnalyzer, SuricataLogNormalizer
from virustotal.normalizer import VirusTotalNormalizer


@pytest.fixture
def demo(tmp_path):
    return Settings(
        **(
            {
                "log": "data/demo.jsonl",
                "synthetic": True,
                "fixture": "data/mock-vt.json",
            }
            | {"output": str(tmp_path), "database": str(tmp_path / "test.sqlite")}
        )
    )


def test_cli_demo(demo, tmp_path):
    p = tmp_path / "settings.json"
    p.write_text(profile_json(demo))
    assert cli(["analyze", "--plain", "--config", str(p)]) == 0
    tmp_path = next((tmp_path / "runs").iterdir())
    r = read_json(tmp_path / "analysis.json")
    assert r["synthetic"] and r["count"] == 4
    assert {i["risk"]["level"] for i in r["incidents"]} == {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }
    assert all(i["response"]["dry_run"] for i in r["incidents"])
    assert (
        len((tmp_path / "incidents.csv").read_text(encoding="utf-8-sig").splitlines())
        == 5
    )
    for name in ("risk", "events"):
        Image.open(tmp_path / "charts" / (name + ".png")).verify()
    assert r["observations"]["ip:192.0.2.4"]["origin"] == "synthetic"


def test_partial(demo, tmp_path):
    p = tmp_path / "input"
    demo.log = str(p)
    assert ApplicationPipeline(demo, {}).run()["errors"] == {"FileNotFoundError": 1}
    event = Path("data/demo.jsonl").read_text().splitlines(keepends=True)[0]
    p.write_text(event + "bad\n" + event)
    r = ApplicationPipeline(demo, {}).run()
    assert r["count"] == 2 and r["errors"] == {"invalid": 1}
    assert len(r["evidence"]) == 2


@pytest.mark.parametrize(
    "kind,value",
    [
        ("ip", v)
        for v in (
            "127.0.0.1",
            "10.0.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "100.64.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        )
    ]
    + [
        ("domain", "host.local"),
        ("domain", "example.test"),
        ("domain", "internal.example.com"),
    ],
)
def test_private(kind, value):
    i = canonical(kind, value)
    assert not IOCPolicy(
        Settings(allowlist=[i.value], trusted_domains=["example.com"])
    ).allowed(i)


def test_idna_and_copy():
    assert (
        SuricataLogAnalyzer._normalize_domain_name("faß.de")
        == canonical("domain", "faß.de").value
    )
    df = pd.DataFrame([{"timestamp": 1, "event_type": "dns", "a": [1]}])
    x = SuricataLogAnalyzer(df)
    df.a[0].clear()
    x.get_events_by_type("dns").a[0].clear()
    assert x.get_events_by_type("dns").a[0] == [1]
    with pytest.raises(ValueError):
        SuricataLogNormalizer._flatten_dict({"a": {"b": 1}, "a.b": 2})


@pytest.mark.parametrize("length,alg", [(32, "md5"), (40, "sha1"), (64, "sha256")])
def test_hash(length, alg):
    i = canonical("hash", "a" * length)
    attrs = {alg: i.value}
    data = {"data": {"type": "file", "attributes": attrs, "id": "a" * 64}}
    assert VirusTotalNormalizer.normalize(i, data).successful is None
    attrs[alg] = "b" * length
    with pytest.raises(ValueError):
        VirusTotalNormalizer.normalize(i, data)


@pytest.mark.parametrize(
    "code,state",
    [
        (401, "UNAUTHORIZED"),
        (403, "UNAUTHORIZED"),
        (429, "RATE_LIMITED"),
        (500, "UNAVAILABLE"),
        (0, "UNAVAILABLE"),
    ],
)
def test_errors(code, state, demo):
    def send(*args):
        raise HTTPFailure(code) if code else requests.Timeout("private")

    demo.mode = "ONLINE"
    demo.allowlist = ["8.8.8.8"]
    demo.fixture = ""
    with closing(sqlite3.connect(":memory:")) as db:
        m = ThreatIntelligenceManager(demo, db, {"vt": "test"}, send)
        r = m.lookup(canonical("ip", "8.8.8.8"))
        assert r["status"] == state and "private" not in str(r)
        assert m.limits["vt"].used == 1


def test_manager_cache_and_wrong_object(demo):
    i = canonical("ip", "8.8.8.8")
    demo.fixture = ""
    demo.mode = "ONLINE"
    demo.allowlist = [i.value]
    data = read_json("data/mock-vt.json")["ip:192.0.2.4"]
    with pytest.raises(ValueError):
        VirusTotalNormalizer.normalize(i, data)
    data["data"]["id"] = i.value
    with closing(sqlite3.connect(":memory:")) as db:
        m = ThreatIntelligenceManager(demo, db, {"vt": "fake"}, lambda *args: data)
        assert m.lookup(i)["status"] == "SUCCESS"
        assert m.lookup(i)["origin"] == "cache"
        assert Counter(m.stats) == {"vt_requests": 1, "hit": 1, "miss": 1}


@pytest.mark.parametrize(
    "score,level",
    [
        (0, "LOW"),
        (24.99, "LOW"),
        (25, "MEDIUM"),
        (50, "HIGH"),
        (75, "CRITICAL"),
        (100, "CRITICAL"),
        (None, "UNKNOWN"),
    ],
)
def test_score(score, level):
    r = RiskScorer(Settings()).assess({"S": score}, {"S", "T"}, [100] * 5)
    assert r.level == level and r.score == score
    assert r.completeness == (0 if score is None else pytest.approx(3000 / 55))
    assert "T" in r.missing
    assert safe_cell(" =1").startswith("'")

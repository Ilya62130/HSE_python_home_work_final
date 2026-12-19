"""Приёмка конфигурации. Все значения и ответы синтетические."""

import json
import time
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest
import requests
from pydantic import ValidationError

from monitor.cli import API_KEYS, cli, load_secrets
from monitor.events import DEFAULTS
from monitor.indicators import canonical
from monitor.intelligence import vt_lookup
from monitor.profiles import load_profile, profile_json
from monitor.settings import Settings, read_json
from monitor.vulners import VulnersClient

ROOT = Path(__file__).resolve().parents[1]
MARK = "offline-probe#%$!456"
IP = "8.8.8.8"
CVE = "CVE-2021-44228"


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for key in (*API_KEYS.values(), "TELEGRAM_TOKEN", "TELEGRAM_CHAT", "WEBHOOK_URL"):
        monkeypatch.delenv(key, raising=False)
    raw = load_profile(ROOT / "config.full.example.json")
    event = json.loads((ROOT / "data/demo.jsonl").read_text().splitlines()[0])
    event["src_ip"] = IP
    event["alert"]["signature"] = CVE
    Path("event.jsonl").write_text(json.dumps(event) + "\n")
    raw.update(log="event.jsonl", allowlist=[IP, CVE], retries=0)
    Path("config.json").write_text(profile_json(Settings(**raw)))
    return raw


def test_cfg01_template(workspace):
    assert cli(["config", "--config", "config.json"]) == 0
    assert workspace.keys() == Settings.model_fields.keys()
    assert workspace["detectors"] == DEFAULTS


def test_cfg02_dotenv(workspace, capsys):
    Path(".env").write_text(
        f"VT_API_KEY='  {MARK}  '\nVULNERS_API_KEY='x${{Y}}'\n", encoding="utf-8-sig"
    )
    assert load_secrets() == {"VT_API_KEY": MARK, "VULNERS_API_KEY": "x${Y}"}
    assert cli(["doctor"]) == 0
    out = capsys.readouterr().out
    assert MARK not in out and "VT_API_KEY задан" in out


def test_cfg03_absent(workspace):
    assert load_secrets() == {}
    assert cli(["analyze", "--plain"]) == 0


@pytest.mark.parametrize("value", ["", "  ", "key with space", "abc\nxyz", "не-ascii"])
def test_cfg04_missing(workspace, monkeypatch, value):
    monkeypatch.setenv("VT_API_KEY", value)
    assert not load_secrets()


def test_cfg05_priority(workspace, monkeypatch):
    Path(".env").write_text("VULNERS_API_KEY=local")
    monkeypatch.setenv("VULNERS_API_KEY", MARK)
    assert load_secrets()["VULNERS_API_KEY"] == MARK
    monkeypatch.setenv("VULNERS_API_KEY", "")
    assert not load_secrets()


@pytest.mark.parametrize(
    "payload", ["{", "[]", '{"detectors":null}', '{"detectors":{"long_dns_names":[]}}']
)
def test_cfg06_json(workspace, payload):
    Path("config.json").write_text(payload)
    assert cli(["analyze", "--threshold", "22"]) == 2


@pytest.mark.parametrize("bad", [{"vt": {"run": "1"}}, {"charts": 1}, {"log": False}])
def test_cfg07_types(bad):
    with pytest.raises(ValidationError):
        Settings.model_validate(bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"vt": {"minute": 5}},
        {"levels": [50, 25, 75]},
        {"output": " "},
        {"read": 0},
        {"mode": "AUTO"},
    ],
)
def test_cfg08_limits(bad):
    with pytest.raises(ValidationError):
        Settings.model_validate(bad)


def test_cfg09_required():
    with pytest.raises(ValidationError):
        Settings(weights={"S": 10})
    with pytest.raises(ValidationError):
        Settings(log="")


def test_cfg10_defaults():
    c = Settings.model_validate({})
    assert c.mode == "OFFLINE" and c.log == "data/eve_training_v3.json"
    assert c.vt.run == c.vulners.run == 1


def test_cfg11_override(workspace):
    assert (
        cli(
            [
                "analyze",
                "--plain",
                "--log",
                str(ROOT / "data/demo.jsonl"),
                "--output",
                "other",
                "--mode",
                "CACHE_ONLY",
            ]
        )
        == 0
    )
    r = read_json(next(Path("other/runs").glob("*/analysis.json")))
    assert r["count"] == 4 and r["mode"] == "CACHE_ONLY"


def test_cfg12_cfg13_no_leaks(workspace, monkeypatch, capsys):
    for key in API_KEYS.values():
        monkeypatch.setenv(key, MARK)
    send = Mock(side_effect=requests.Timeout(MARK))
    monkeypatch.setattr(requests.Session, "request", send)
    assert cli(["analyze", "--mode", "ONLINE", "--plain"]) == 1
    assert send.call_count == 2
    r = read_json(next(Path("output/runs").glob("*/analysis.json")))
    assert r["errors"] == {"UNAVAILABLE": 2} and len(r["incidents"]) == 1
    out = capsys.readouterr()
    assert MARK not in out.out + out.err
    for name in ("monitor.log", "analysis.json", "incidents.csv", "state.sqlite"):
        assert (
            MARK.encode()
            not in (
                (
                    Path("output")
                    if name in ("monitor.log", "state.sqlite")
                    else next(Path("output/runs").iterdir())
                )
                / name
            ).read_bytes()
        )


def test_cfg14_secret_in_json(workspace, capsys):
    Path("config.json").write_text(json.dumps({"VT_API_KEY": MARK}))
    with pytest.raises(ValidationError) as error:
        Settings.model_validate(read_json("config.json"))
    assert MARK not in str(error.value)
    assert cli(["analyze"]) == 2
    out = capsys.readouterr()
    assert MARK not in out.out + out.err


@pytest.mark.parametrize("providers", [(), ("vt",), ("vulners",), ("vt", "vulners")])
def test_cfg15_independent(workspace, providers, monkeypatch):
    for provider in providers:
        monkeypatch.setenv(API_KEYS[provider], MARK)

    def reply(session, method, url, **kwargs):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code = 200
        if method == "GET":
            assert session.headers["x-apikey"] == MARK
            payload = read_json(ROOT / "data/mock-vt.json")["ip:192.0.2.4"]
            payload["data"]["id"] = IP
        else:
            assert kwargs["headers"]["X-Api-Key"] == MARK
            payload = {"result": {"cve": CVE}}
        response.iter_content.return_value = [json.dumps(payload).encode()]
        return response

    monkeypatch.setattr(requests.Session, "request", reply)
    assert cli(["analyze", "--mode", "ONLINE", "--plain"]) == 0
    r = read_json(next(Path("output/runs").glob("*/analysis.json")))
    assert len(r["incidents"]) == 1
    for provider, ioc in [("vt", "ip:" + IP), ("vulners", "cve:" + CVE)]:
        active = provider in providers
        assert r["observations"][ioc]["status"] == ("SUCCESS" if active else "DISABLED")
        assert r["statistics"].get(provider + "_requests", 0) == int(active)
        assert (API_KEYS[provider] in Path("output/monitor.log").read_text()) != active


def test_cfg16_demo(workspace):
    c = {
        "log": "data/demo.jsonl",
        "synthetic": True,
        "fixture": "data/mock-vt.json",
        "output": "output/demo",
    }
    for key in ("log", "fixture"):
        c[key] = str(ROOT / c[key])
    Path("demo.json").write_text(profile_json(Settings(**c)))
    assert cli(["analyze", "--config", "demo.json", "--plain"]) == 0
    assert (
        len(
            read_json(next(Path("output/demo/runs").glob("*/analysis.json")))[
                "incidents"
            ]
        )
        == 4
    )


def test_cfg17_migration(workspace):
    c = Settings.model_validate(load_profile(ROOT / "config.full.example.json"))
    assert c.log == "data/eve_training_v3.json" and (ROOT / c.log).exists()
    assert (ROOT / "data/eve_threat_intelligence_v3.json").exists()
    keys = {
        line.split("=")[0]
        for line in (ROOT / ".env.example").read_text(encoding="utf8").splitlines()
        if line.endswith("=")
    }
    assert keys == {
        "VT_API_KEY",
        "VULNERS_API_KEY",
        "TELEGRAM_TOKEN",
        "TELEGRAM_CHAT",
        "WEBHOOK_URL",
    }
    assert keys.isdisjoint(workspace) and "url_upload" not in workspace


@pytest.mark.parametrize(
    "kind,value,path",
    [
        ("ip", IP, "ip_addresses/" + IP),
        ("domain", "python.org", "domains/python.org"),
        ("hash", "a" * 64, "files/" + "a" * 64),
        ("cve", CVE, "cve"),
        ("software", "example:demo:1.0", "software"),
    ],
)
def test_cfg18_endpoints(kind, value, path, monkeypatch):
    vt = kind in ("ip", "domain", "hash")
    base = (
        "https://www.virustotal.com/api/v3/"
        if vt
        else "https://vulners.com/api/v4/audit/"
    )
    response = MagicMock()
    response.__enter__.return_value = response
    response.status_code = 200
    response.iter_content.return_value = [b"{}"]
    send = Mock(return_value=response)
    monkeypatch.setattr(requests.Session, "request", send)
    lookup = vt_lookup if vt else VulnersClient.lookup
    lookup(canonical(kind, value), Settings(), MARK, time.monotonic() + 10)
    assert send.call_args.args == ("GET" if vt else "POST", base + path)
    assert (
        send.call_args.kwargs["verify"] and not send.call_args.kwargs["allow_redirects"]
    )


def test_cfg19_cfg20_offline(workspace, monkeypatch):
    for key in API_KEYS.values():
        monkeypatch.setenv(key, MARK)
    send = Mock(side_effect=AssertionError("network"))
    monkeypatch.setattr(requests.Session, "request", send)
    assert cli(["analyze", "--plain"]) == 0
    send.assert_not_called()
    r = read_json(next(Path("output/runs").glob("*/analysis.json")))
    assert r["mode"] == "OFFLINE" and r["incidents"][0]["response"]["dry_run"]
    assert not any(
        workspace[k] for k in ("telegram", "webhook", "firewall_lab", "lab_networks")
    )


@pytest.mark.parametrize("provider", ["vt", "vulners"])
def test_cfg18_single_request_profile(workspace, monkeypatch, provider):
    for key in API_KEYS.values():
        monkeypatch.setenv(key, MARK)
    conf = Path("provider.json")
    params = {
        key: {"minute": 1, "day": 10, "run": 1, "enabled": key == provider}
        for key in API_KEYS
    }
    conf.write_text(
        profile_json(
            Settings(
                log="data/api-check.jsonl",
                synthetic=True,
                allowlist=[IP if provider == "vt" else CVE],
                retries=0,
                **params,
            )
        )
    )
    c = Settings.model_validate(load_profile(conf))
    assert c.mode == "OFFLINE" and c.retries == 0 and c.synthetic
    assert len(c.allowlist) == 1 and getattr(c, provider).run == 1
    assert getattr(c, provider).day <= 10
    Path("data").mkdir()
    Path(c.log).write_bytes((ROOT / c.log).read_bytes())
    send = Mock(side_effect=requests.Timeout())
    monkeypatch.setattr(requests.Session, "request", send)
    args = ["analyze", "--config", str(conf), "--plain"]
    assert cli(args) == 0
    send.assert_not_called()
    assert cli(args + ["--mode", "ONLINE"]) == 1
    send.assert_called_once()
    assert send.call_args.args[1] == (
        "https://www.virustotal.com/api/v3/ip_addresses/" + IP
        if provider == "vt"
        else "https://vulners.com/api/v4/audit/cve"
    )
    if provider == "vulners":
        assert send.call_args.kwargs["json"] == {"cve": CVE}

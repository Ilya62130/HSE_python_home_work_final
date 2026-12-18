import json
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest
import requests

from monitor.firewall import manual
from monitor.notify import post
from monitor.pipeline import ApplicationPipeline, connect
from monitor.settings import Settings
from monitor.watch import monitor


@pytest.mark.parametrize("ok,expected", [(True, 200), (False, 400), (None, 400)])
def test_telegram_requires_application_success(ok, expected, monkeypatch):
    resp = MagicMock()
    resp.__enter__.return_value = resp
    resp.status_code = 200
    resp.iter_content.return_value = [json.dumps({"ok": ok}).encode()]
    send = Mock(return_value=resp)
    monkeypatch.setattr(requests.Session, "post", send)
    env = {"TELEGRAM_TOKEN": "123:fixture", "TELEGRAM_CHAT": "local"}
    assert post("telegram", "test", Settings(), env) == expected
    assert not send.call_args.kwargs["allow_redirects"]


def test_firewall_scope_and_failure(tmp_path):
    c = Settings(
        log="data/demo.jsonl",
        database=str(tmp_path / "db"),
        fixture="data/mock-vt.json",
        synthetic=True,
        firewall_lab=True,
        min_confidence=0,
        min_completeness=0,
    )
    case = ApplicationPipeline(c, {}).run()["incidents"][-1]
    executor = Mock(side_effect=OSError())
    with closing(connect(c)) as db:

        def block():
            return manual(
                db,
                c,
                case["id"],
                "block",
                "192.0.2.4",
                443,
                True,
                lambda q: q.split("подтверждения ")[1].split(" >")[0],
                executor,
            )

        with pytest.raises(PermissionError):
            block()
        c.lab_networks = ["192.0.2.0/24"]
        c.trusted_networks = c.lab_networks
        with pytest.raises(PermissionError):
            block()
        c.trusted_networks = []
        assets = tmp_path / "assets.json"
        assets.write_text('[{"ip":"192.0.2.4"}]')
        c.inventory = str(assets)
        with pytest.raises(PermissionError):
            block()
        executor.assert_not_called()
        c.inventory = ""
        with pytest.raises(OSError, match="Firewall"):
            block()
        assert executor.call_args.args[2:] == ("192.0.2.4", 443)
        assert db.execute(
            "SELECT COUNT(*) FROM incident_responses WHERE outcome LIKE 'FAILED %'"
        ).fetchone() == (1,)
        assert not db.execute("SELECT 1 FROM firewall").fetchone()


def test_monitor_interrupt_after_commit(tmp_path, monkeypatch):
    p = tmp_path / "eve"
    p.write_bytes(Path("data/demo.jsonl").read_bytes())
    c = Settings(
        log=str(p),
        database=str(tmp_path / "db"),
        output=str(tmp_path / "out"),
        charts=False,
    )
    monkeypatch.setattr("monitor.watch.time.sleep", Mock(side_effect=KeyboardInterrupt))
    assert monitor(ApplicationPipeline(c, {})) is None
    assert monitor(ApplicationPipeline(c, {}), True) is None
    with closing(connect(c)) as db:
        assert db.execute("SELECT count(*) FROM incidents").fetchone() == (4,)

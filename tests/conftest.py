import socket

import pandas as pd
import pytest


@pytest.fixture(scope="session", autouse=True)
def forbid_network():
    def blocked(*args, **kwargs):
        pytest.fail("Тест попытался обратиться к сети")

    with pytest.MonkeyPatch.context() as monkeypatch:
        for operation in ("connect", "connect_ex", "sendto"):
            monkeypatch.setattr(socket.socket, operation, blocked)
        for operation in (
            "getaddrinfo",
            "gethostbyname",
            "gethostbyname_ex",
            "gethostbyaddr",
        ):
            monkeypatch.setattr(socket, operation, blocked)
        yield


@pytest.fixture
def dns_frame():
    """Создаёт нормализованные DNS-события с временем в секундах от эпохи UTC."""

    def build(*rows):
        defaults = {
            "event_type": "dns",
            "dns.version": 3,
            "dns.type": "request",
            "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.53",
            "timestamp": 0,
            "dns.queries": [{"rrname": "example.test", "rrtype": "A"}],
        }
        records = [{**defaults, **row} for row in rows]
        frame = pd.DataFrame(records) if records else pd.DataFrame(columns=defaults)
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], unit="s", utc=True)
        return frame

    return build


@pytest.fixture(autouse=True)
def isolated_quota(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "monitor.intelligence.quota_path", lambda: tmp_path / "shared-quota.sqlite"
    )

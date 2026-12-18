from dataclasses import FrozenInstanceError, asdict

import pytest

from configuration import VirusTotalConfiguration
from monitor.cli import API_KEYS, cli
from monitor.profiles import profile_json
from monitor.settings import Settings


def test_configuration_dataclass_defaults_and_immutability():
    config = VirusTotalConfiguration()
    assert set(asdict(config).values()) == {""}
    with pytest.raises(FrozenInstanceError, match="api_key"):
        config.api_key = "new value"
    assert "private-marker" not in repr(VirusTotalConfiguration("private-marker"))


@pytest.mark.parametrize("provider", ["vt", "vulners"])
def test_configuration_displays_key_presence_without_exposing_values(
    tmp_path, monkeypatch, capsys, provider
):
    monkeypatch.chdir(tmp_path)
    for k, name in API_KEYS.items():
        monkeypatch.setenv(name, "private-marker" if k == provider else "")
    path = tmp_path / "журналы" / "eve.json"
    path.parent.mkdir()
    path.touch()
    (tmp_path / "config.json").write_text(
        profile_json(Settings(log=str(path))), encoding="utf-8"
    )
    assert cli(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "private-marker" not in out
    for k, name in API_KEYS.items():
        assert name + (" задан" if k == provider else " отсутствует") in out


def test_configuration_reports_missing_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli(["config", "--config", "missing.json"]) == 2
    assert "FileNotFoundError" in capsys.readouterr().out

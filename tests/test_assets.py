"""Допуски входного реестра, ручная проверка и безопасное создание файлов."""

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from openpyxl import load_workbook

from monitor.assets import TEMPLATE, inspect_products
from monitor.cli import cli
from monitor.settings import Asset, Settings, inventory

BASE = TEMPLATE[0]
SW = BASE["software"][0]


@pytest.mark.parametrize(
    "extra",
    [
        {"ip_addresses": []},
        {"asset_id": " "},
        {"name": ""},
        {"type": ""},
        {"importance": "LOW"},
        {"ip_addresses": ["::1", "0::1"]},
        {"software": [SW, SW]},
        {"software": [SW | {"vendor": " "}]},
        {"software": [SW | {"category": "NO"}]},
        {"software": [SW | {"cpe": "cpe:2.3:a:x"}]},
        {"software": [SW | {"cpe": "bad"}]},
        {"software": [{"vendor": "a", "product": "b"}]},
    ],
)
def test_bad_entry(extra):
    with pytest.raises(ValueError):
        Asset(**(BASE | extra))


def test_ratings():
    a = Asset(**BASE)
    assert a.importance == "HIGH" and not a.rating["partial"]
    assert Asset(**(BASE | {"cia": {"A": "UNKNOWN"}})).importance == "UNKNOWN"
    assert Asset(**(BASE | {"cia": {"I": "LOW"}})).rating["partial"]
    assert (
        Asset(**(BASE | {"importance": "LOW", "importance_reason": "изоляция"})).rating[
            "source"
        ]
        == "Переопределение"
    )
    assert Asset(ip="::1", importance="MEDIUM").rating["source"] == "Вручную"
    assert (
        inventory(Settings(inventory="data/assets.example.json"))["192.0.2.10"]
        .software[0]
        .category
        == "OTHER"
    )


def test_cli_assets(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("config.json").write_text("{}")

    def command(s):
        return cli(["assets", *s.split(), "--plain"])

    assert command("template --format json") == 0
    assert command("template") == 2
    assert command("validate") == 0
    assert command("statistics") == 0
    assert command("list --importance HIGH") == 0
    assert command("show --id AST-0001") == 0
    assert command("software --id AST-0001") == 0
    assert command("audit --id AST-0001 --id AST-0001") == 0
    assert command("audit --all") == 0
    assert command("search --ip ::ffff:192.168.10.100") == 0
    assert command("search --ip ::1") == 2
    assert command("export --format xlsx") == 0
    assert command("export") == 2
    assert load_workbook("assets.xlsx").active["A2"].value == "AST-0001"
    assert "log4j" in capsys.readouterr().out
    Path("assets.json").write_text(json.dumps(TEMPLATE * 2))
    assert command("validate") == 2
    Path("assets.json").write_text("{}")
    assert command("validate") == 2


def test_versions(monkeypatch, tmp_path):
    lookup = Mock(return_value={"status": "SUCCESS"})
    monkeypatch.setattr("monitor.assets.ThreatIntelligenceManager.lookup", lookup)
    items = [
        Asset(
            **(
                BASE
                | {
                    "asset_id": str(i),
                    "ip_addresses": [f"192.0.2.{i}"],
                    "software": [SW, SW | {"version": ""}],
                }
            )
        )
        for i in range(1, 101)
    ]
    r = inspect_products(items, Settings(database=str(tmp_path / "db")), {})
    assert len(r) == 2 and r["apache:log4j:"]["status"] == "Нет версии"
    lookup.assert_called_once()

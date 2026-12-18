import json
import runpy
import sys
from pathlib import Path

import pytest

import main


@pytest.mark.parametrize("with_dns", [True, False], ids=["detections", "without-dns"])
def test_main_reads_local_log_and_prints_detector_results(
    tmp_path, monkeypatch, capsys, with_dns
):
    log_path = tmp_path / "eve.json"
    timestamp = "2026-01-01T00:00:00Z"
    domain = f"abcdefghijklmnopqrstuvwxyz012345.{'a' * 25}.test"
    records = [{"event_type": "alert", "timestamp": timestamp}]
    if with_dns:
        records.extend(
            {
                "event_type": "dns",
                "timestamp": timestamp,
                "src_ip": "192.0.2.1",
                "dest_ip": "192.0.2.53",
                "dns": {
                    "version": 3,
                    "type": direction,
                    "queries": [{"rrname": domain}],
                },
            }
            for direction in ("request", "response")
        )
    log_path.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    Path("config.json").write_text(json.dumps({"log": str(log_path), "charts": False}))
    assert main.main() == 0
    assert "Событий" in capsys.readouterr().out
    r = json.loads(next(Path("output/runs").glob("*/analysis.json")).read_bytes())
    assert r["count"] == len(records)
    assert r["events"].get("dns", 0) == 2 * int(with_dns)
    for rule in ("long_dns_names", "high_entropy_domains"):
        assert r["detectors"][rule] == int(with_dns)
    for rule in (
        "dns_flood_fixed_window",
        "dns_flood_sliding_window",
        "dns_dga",
        "dns_nxdomain",
        "dns_beaconing",
    ):
        assert r["detectors"][rule] == 0
    if with_dns:
        metrics = [d["metrics"] for i in r["incidents"] for d in i["detections"]]
        for field in ("domain_length", "domain_entropy"):
            assert any(field in m and m["dns.rrname"] == domain for m in metrics)


def test_main_script_guard_invokes_cli_with_local_config(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("eve.json").write_text(
        '{"event_type":"alert","timestamp":"2026-01-01T00:00:00Z"}'
    )
    Path("config.json").write_text('{"log":"eve.json","charts":false}')
    monkeypatch.setattr(sys, "argv", ["main.py", "analyze", "--plain"])
    with pytest.raises(SystemExit) as result:
        runpy.run_module("main", run_name="__main__")
    assert result.value.code == 0 and "Событий 1" in capsys.readouterr().out

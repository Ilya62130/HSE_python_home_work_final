import json
import runpy

import pytest

import main
from configuration import SuricataConfiguration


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

    class LocalConfiguration:
        suricata = SuricataConfiguration(str(log_path))

    monkeypatch.setattr(main, "Configuration", LocalConfiguration)
    assert main.main() is None

    output = capsys.readouterr().out
    expected_dns = int(with_dns)
    assert output.splitlines()[:3] == [
        f"Всего событий: {len(records)}",
        f"DNS-запросов: {expected_dns}",
        f"DNS-ответов: {expected_dns}",
    ]
    assert f"Длинные доменные имена: {expected_dns}" in output
    assert f"Высокая энтропия доменной метки: {expected_dns}" in output
    for detector in (
        "DNS Flood, фиксированное окно",
        "DNS Flood, скользящее окно",
        "DNS DGA",
        "DNS NXDOMAIN",
        "DNS Beaconing",
    ):
        assert f"{detector}: 0" in output
    if with_dns:
        assert domain in output
        assert "domain_length" in output
        assert "domain_entropy" in output


def test_main_script_guard_invokes_cli_with_local_config(tmp_path, monkeypatch, capsys):
    import configuration

    path = tmp_path / "eve.json"
    path.write_text(
        '{"event_type":"alert","timestamp":"2026-01-01T00:00:00Z"}', encoding="utf-8"
    )
    (tmp_path / "config.ini").write_text(
        "\n".join(
            [
                "[virustotal]",
                "API_KEY_VIRUS_TOTAL=",
                "URL_IP_VIRUS_TOTAL=",
                "URL_HASH_VIRUS_TOTAL=",
                "URL_DOMAIN_VIRUS_TOTAL=",
                "URL_UPLOAD_VIRUS_TOTAL=",
                "[vulners]",
                "API_KEY_VULNERS=",
                "URL_SEARCH_VULNERS=",
                "URL_CVE_AUDIT_VULNERS=",
                "URL_CVES_AUDIT_VULNERS=",
                "URL_SOFTWARE_AUDIT_VULNERS=",
                "URL_HOST_AUDIT_VULNERS=",
                "[suricata]",
                f"PATH_TO_EVE_LOG={path.as_posix()}",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(configuration, "__file__", str(tmp_path / "configuration.py"))

    runpy.run_module("main", run_name="__main__")

    assert capsys.readouterr().out.startswith("Всего событий: 1\n")

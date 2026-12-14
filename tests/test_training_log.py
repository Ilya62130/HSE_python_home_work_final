import json
from collections import Counter
from pathlib import Path

import pandas as pd
import pytest

from enums import EventType
from suricata import SuricataLogAnalyzer, SuricataLogNormalizer, SuricataLogReader

TRAINING_LOG = Path(__file__).resolve().parents[1] / "data" / "eve_training_v3.json"
EVENT_COUNTS = {
    "flow": 7347,
    "dns": 5674,
    "http": 1398,
    "tls": 1227,
    "alert": 190,
    "anomaly": 20,
    "fileinfo": 10,
}


@pytest.fixture(scope="module")
def training_reader():
    return SuricataLogReader(str(TRAINING_LOG))


@pytest.fixture(scope="module")
def normalized_training_log(training_reader):
    return SuricataLogNormalizer().normalize(training_reader.dataframe_log_copy)


@pytest.fixture(scope="module")
def training_analyzer(normalized_training_log):
    return SuricataLogAnalyzer(normalized_training_log)


@pytest.fixture(scope="module")
def dns_results(training_analyzer):
    return training_analyzer.detect_dns_anomalies()


@pytest.fixture(scope="module")
def scan_results(training_analyzer):
    return training_analyzer.detect_port_scanning()


def test_training_log_reader_counts_all_json_lines_and_preserves_raw_fields(
    training_reader,
):
    with TRAINING_LOG.open(encoding="utf-8") as file:
        counts = Counter(
            json.loads(line)["event_type"] for line in file if line.strip()
        )

    assert counts == EVENT_COUNTS
    assert sum(counts.values()) == training_reader.event_count == 15_866
    assert set(training_reader.event_types) == set(counts)
    assert {
        "timestamp",
        "event_type",
        "src_ip",
        "dest_ip",
        "proto",
        "flow",
        "dns",
        "alert",
    } <= set(
        training_reader.columns,
    )
    raw = training_reader.dataframe_log_copy
    assert raw.dtypes.eq(object).all()
    assert isinstance(raw["timestamp"].iloc[0], str)
    assert isinstance(raw.loc[raw["event_type"].eq("dns"), "dns"].iloc[0], dict)


def test_training_log_normalization_preserves_values_and_assigns_nullable_types(
    training_reader,
    normalized_training_log,
):
    normalized = normalized_training_log
    assert len(normalized) == 15_866
    expected_dtypes = {
        "event_type": "string",
        "src_ip": "string",
        "dest_ip": "string",
        "proto": "string",
        "flow_id": "UInt64",
        "tx_id": "UInt64",
        "src_port": "UInt16",
        "dest_port": "UInt16",
        "flow.pkts_toserver": "UInt64",
        "flow.bytes_toserver": "UInt64",
        "dns.version": "UInt8",
        "dns.opcode": "UInt8",
        "dns.id": "UInt16",
        "dns.tx_id": "UInt64",
        "dns.queries": "object",
        "dns.answers": "object",
        "dns.type": "string",
        "dns_client_ip": "string",
        "dns_server_ip": "string",
        "dns.rcode": "string",
        "http.status": "UInt16",
        "alert.signature_id": "UInt32",
        "alert.severity": "UInt8",
    }
    assert (
        normalized[list(expected_dtypes)].dtypes.astype(str).to_dict()
        == expected_dtypes
    )
    assert {"dns", "alert", "flow", "http"}.isdisjoint(normalized.columns)
    raw = training_reader.dataframe_log_copy
    sample_dns = normalized["event_type"].eq("dns")
    sample_flow = normalized["event_type"].eq("flow")
    assert normalized["timestamp"].notna().all()
    for column, source in [
        ("timestamp", raw["timestamp"]),
        ("flow.start", raw["flow"].dropna().map(lambda flow: flow["start"])),
        ("flow.end", raw["flow"].dropna().map(lambda flow: flow["end"])),
    ]:
        actual = normalized[column]
        assert str(actual.dt.tz) == "UTC"
        assert actual.loc[source.index].tolist() == [
            pd.Timestamp(value).tz_convert("UTC") for value in source
        ]
    assert normalized.loc[~sample_flow, "flow.start"].isna().all()
    assert 2**53 + 1 in normalized["flow.bytes_toserver"].dropna().tolist()
    assert normalized.loc[sample_dns, "dns.version"].eq(3).all()
    dns = normalized.loc[sample_dns]
    assert dns["dns.type"].value_counts().to_dict() == {
        "request": 2837,
        "response": 2837,
    }
    for direction, client, server in [
        ("request", "src_ip", "dest_ip"),
        ("response", "dest_ip", "src_ip"),
    ]:
        messages = dns.loc[dns["dns.type"].eq(direction)]
        pd.testing.assert_series_equal(
            messages["dns_client_ip"], messages[client], check_names=False
        )
        pd.testing.assert_series_equal(
            messages["dns_server_ip"], messages[server], check_names=False
        )
    assert dns["dns.queries"].dropna().map(lambda value: isinstance(value, list)).all()
    assert dns["dns.answers"].dropna().map(lambda value: isinstance(value, list)).all()


def test_training_log_analyzer_reports_event_types_counts_and_alerts(training_analyzer):
    assert training_analyzer.get_event_statistics() == EVENT_COUNTS
    alerts = training_analyzer.get_alerts()
    assert len(alerts) == EVENT_COUNTS["alert"]
    assert alerts["event_type"].eq("alert").all()
    assert training_analyzer.get_events_by_type("other").empty
    pd.testing.assert_frame_equal(
        training_analyzer.get_events_by_type(EventType.DNS),
        training_analyzer.get_events_by_type(EventType.DNS.value),
    )


@pytest.mark.parametrize(
    ("key", "columns", "metric", "minimum"),
    [
        (
            "long_dns_names",
            ["timestamp", "src_ip", "dns.rrname", "dns.rrtype"],
            "domain_length",
            50,
        ),
        (
            "high_entropy_domains",
            ["timestamp", "src_ip", "dns.rrname", "dns.rrtype", "dns_label"],
            "domain_entropy",
            4.0,
        ),
        ("dns_flood_fixed_window", ["src_ip", "timestamp"], "request_count", 100),
        ("dns_flood_sliding_window", ["src_ip", "timestamp"], "request_count", 100),
        (
            "dns_dga",
            [
                "src_ip",
                "timestamp",
                "request_count",
                "question_count",
                "unique_domain_ratio",
            ],
            "unique_domain_count",
            50,
        ),
        (
            "dns_nxdomain",
            ["dest_ip", "timestamp", "response_count", "nxdomain_ratio"],
            "nxdomain_count",
            20,
        ),
        (
            "dns_beaconing",
            [
                "src_ip",
                "dns.rrname",
                "interval_count",
                "mean_interval",
                "std_interval",
                "coefficient_variation",
            ],
            "request_count",
            10,
        ),
    ],
)
def test_training_log_dns_detector_results(dns_results, key, columns, metric, minimum):
    result = dns_results[key]
    assert isinstance(result, pd.DataFrame)
    assert {*columns, metric} <= set(result.columns)
    assert not result.empty
    assert result[metric].ge(minimum).all()
    assert pd.api.types.is_numeric_dtype(result[metric])
    if "timestamp" in columns:
        assert str(result["timestamp"].dt.tz) == "UTC"
    if key == "dns_flood_sliding_window":
        assert not result.duplicated(subset=["src_ip", "timestamp"]).any()
    if key == "dns_dga":
        assert result["request_count"].tolist() == [86, 120]


@pytest.mark.parametrize(
    ("key", "columns", "metric"),
    [
        (
            "vertical_port_scan",
            ["src_ip", "dest_ip", "flow.start", "flow_count"],
            "unique_port_count",
        ),
        (
            "horizontal_port_scan",
            ["src_ip", "dest_port", "flow.start", "flow_count"],
            "unique_host_count",
        ),
    ],
)
def test_training_log_port_scan_detector_results(scan_results, key, columns, metric):
    assert set(scan_results) == {"vertical_port_scan", "horizontal_port_scan"}
    result = scan_results[key]
    assert isinstance(result, pd.DataFrame)
    assert list(result) == [*columns, metric]
    assert not result.empty
    assert result[metric].ge(20).all()
    assert result["flow_count"].ge(result[metric]).all()
    assert pd.api.types.is_integer_dtype(result[metric])
    assert str(result["flow.start"].dt.tz) == "UTC"

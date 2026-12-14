import numpy as np
import pandas as pd
import pytest

from enums import TransportProtocol
from suricata import SuricataLogAnalyzer as Analyzer

VERTICAL_COLUMNS = [
    "src_ip",
    "dest_ip",
    "flow.start",
    "flow_count",
    "unique_port_count",
]
HORIZONTAL_COLUMNS = [
    "src_ip",
    "dest_port",
    "flow.start",
    "flow_count",
    "unique_host_count",
]


@pytest.fixture
def flow_frame():
    def build(*rows):
        defaults = {
            "event_type": "flow",
            "proto": "TCP",
            "src_ip": "192.0.2.1",
            "dest_ip": "198.51.100.1",
            "dest_port": 80,
            "flow.start": 0,
            "timestamp": pd.Timestamp("2026-01-02T00:00:00Z"),
        }
        records = [{**defaults, **row} for row in rows]
        frame = (
            pd.DataFrame(records, dtype=object)
            if records
            else pd.DataFrame(columns=defaults)
        )
        frame["flow.start"] = pd.to_datetime(frame["flow.start"], unit="s", utc=True)
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
        frame["dest_port"] = frame["dest_port"].astype("UInt16")
        return frame

    return build


def test_prepare_tcp_flows_filters_event_type_protocol_and_incomplete_rows(flow_frame):
    frame = flow_frame(
        {"flow.start": 61},
        {"src_ip": "2001:db8::1", "dest_ip": "2001:db8::2", "dest_port": 443},
        {"event_type": "dns"},
        {"event_type": pd.NA},
        {"proto": TransportProtocol.UDP},
        {"proto": "tcp"},
        {"proto": None},
        {"src_ip": ""},
        {"src_ip": " \t"},
        {"src_ip": None},
        {"dest_ip": ""},
        {"dest_ip": " "},
        {"dest_ip": np.nan},
        {"dest_ip": pd.NA},
        {"dest_port": pd.NA},
        {"flow.start": None},
    )
    pd.testing.assert_frame_equal(Analyzer._prepare_tcp_flows(frame), frame.iloc[:2])


def test_prepare_tcp_flows_excludes_non_string_ip_addresses(flow_frame):
    frame = flow_frame(
        {},
        {"src_ip": 123},
        {"dest_ip": 456},
    )
    pd.testing.assert_frame_equal(Analyzer._prepare_tcp_flows(frame), frame.iloc[:1])


@pytest.mark.parametrize("dtype", ["object", "string", "category"])
def test_prepare_tcp_flows_supports_text_dtypes_and_protocol_enum(flow_frame, dtype):
    frame = flow_frame(
        {"proto": TransportProtocol.TCP},
        {"dest_ip": " \t"},
        {"src_ip": ""},
    ).astype({"src_ip": dtype, "dest_ip": dtype})

    pd.testing.assert_frame_equal(Analyzer._prepare_tcp_flows(frame), frame.iloc[:1])


@pytest.mark.parametrize("data", [None, []])
def test_prepare_tcp_flows_rejects_non_dataframe(data):
    with pytest.raises(TypeError, match="pandas DataFrame"):
        Analyzer._prepare_tcp_flows(data)


@pytest.mark.parametrize(
    "column", ["event_type", "proto", "src_ip", "dest_ip", "dest_port", "flow.start"]
)
def test_prepare_tcp_flows_validates_columns_needed_for_tcp(flow_frame, column):
    frame = flow_frame({}).drop(columns=column)
    with pytest.raises(KeyError, match="Отсутствуют столбцы") as error:
        Analyzer._prepare_tcp_flows(frame)
    assert column in str(error.value)


@pytest.mark.parametrize(
    "case", ["empty", "no_flows", "udp_only", "filtered_tcp", "numeric_tcp"]
)
def test_port_detectors_return_empty_results_without_eligible_tcp(flow_frame, case):
    if case == "empty":
        frame = flow_frame().loc[:, ["event_type"]]
    elif case == "no_flows":
        frame = flow_frame({"event_type": "alert"}).loc[:, ["event_type"]]
    elif case == "udp_only":
        frame = flow_frame({"proto": "UDP"}).loc[:, ["event_type", "proto"]]
    elif case == "numeric_tcp":
        frame = flow_frame({"src_ip": 123, "dest_ip": 456})
    else:
        frame = flow_frame({"flow.start": None}, {"src_ip": ""})
    pd.testing.assert_frame_equal(Analyzer._prepare_tcp_flows(frame), frame.iloc[:0])
    for detector, columns in [
        (Analyzer._detect_vertical_port_scan, VERTICAL_COLUMNS),
        (Analyzer._detect_horizontal_port_scan, HORIZONTAL_COLUMNS),
    ]:
        result = detector(frame)
        assert isinstance(result, pd.DataFrame)
        assert result.empty
        assert list(result) == columns


@pytest.mark.parametrize(
    ("minimum", "expected_ports"), [(2, [3, 2]), (3, [3]), (4, [])]
)
def test_vertical_scan_counts_distinct_ports_by_source_destination_and_window(
    flow_frame,
    minimum,
    expected_ports,
):
    frame = flow_frame(
        {"dest_port": 80, "flow.start": 59},
        {"dest_port": 80, "flow.start": 57},
        {"dest_port": 81, "flow.start": 52},
        {"dest_port": 82, "flow.start": 50},
        {"dest_port": 83, "flow.start": 60},
        {"dest_port": 84, "flow.start": 62},
        {"dest_port": 85, "flow.start": 61, "proto": "UDP"},
        {"dest_port": 85, "flow.start": 62, "src_ip": "192.0.2.2"},
        {"dest_port": 85, "flow.start": 62, "dest_ip": "198.51.100.2"},
    )
    result = Analyzer._detect_vertical_port_scan(
        frame, min_unique_ports=minimum, window="1min"
    )
    assert list(result) == VERTICAL_COLUMNS
    expected = [
        (
            "192.0.2.1",
            "198.51.100.1",
            pd.Timestamp(time, unit="s", tz="UTC"),
            total,
            distinct,
        )
        for time, total, distinct in [(0, 4, 3), (60, 2, 2)]
        if distinct in expected_ports
    ]
    assert list(result.itertuples(index=False, name=None)) == expected
    assert pd.api.types.is_integer_dtype(result["unique_port_count"])
    assert pd.api.types.is_integer_dtype(result["flow_count"])
    assert str(result["flow.start"].dt.tz) == "UTC"


@pytest.mark.parametrize(
    ("minimum", "expected_hosts"), [(2, [3, 2]), (3, [3]), (4, [])]
)
def test_horizontal_scan_counts_distinct_hosts_by_source_port_and_window(
    flow_frame,
    minimum,
    expected_hosts,
):
    frame = flow_frame(
        {"dest_ip": "198.51.100.1", "flow.start": 59},
        {"dest_ip": "198.51.100.1", "flow.start": 57},
        {"dest_ip": "198.51.100.2", "flow.start": 52},
        {"dest_ip": "198.51.100.3", "flow.start": 50},
        {"dest_ip": "198.51.100.4", "flow.start": 60},
        {"dest_ip": "198.51.100.5", "flow.start": 61},
        {"dest_ip": "198.51.100.6", "flow.start": 62, "proto": "UDP"},
        {"dest_ip": "198.51.100.6", "flow.start": 62, "src_ip": "192.0.2.2"},
        {"dest_ip": "198.51.100.6", "flow.start": 62, "dest_port": 443},
    )
    result = Analyzer._detect_horizontal_port_scan(
        frame, min_unique_hosts=minimum, window="1min"
    )
    assert list(result) == HORIZONTAL_COLUMNS
    expected = [
        ("192.0.2.1", 80, pd.Timestamp(time, unit="s", tz="UTC"), total, distinct)
        for time, total, distinct in [(0, 4, 3), (60, 2, 2)]
        if distinct in expected_hosts
    ]
    assert list(result.itertuples(index=False, name=None)) == expected
    assert pd.api.types.is_integer_dtype(result["dest_port"])
    assert pd.api.types.is_integer_dtype(result["unique_host_count"])
    assert pd.api.types.is_integer_dtype(result["flow_count"])
    assert str(result["flow.start"].dt.tz) == "UTC"


@pytest.mark.parametrize(
    ("name", "parameter"),
    [
        ("_detect_horizontal_port_scan", "min_unique_hosts"),
        ("_detect_vertical_port_scan", "min_unique_ports"),
    ],
)
@pytest.mark.parametrize(
    ("value", "exception", "message"),
    [
        (1, ValueError, "равно 2"),
        (0, ValueError, "равно 2"),
        (-1, ValueError, "равно 2"),
        (True, TypeError, "целым числом"),
        ("2", TypeError, "целым числом"),
    ],
)
def test_port_detectors_reject_invalid_thresholds(
    flow_frame, name, parameter, value, exception, message
):
    with pytest.raises(exception, match=f"{parameter}.*{message}"):
        getattr(Analyzer, name)(flow_frame(), **{parameter: value})


@pytest.mark.parametrize(
    "name",
    ["_detect_vertical_port_scan", "_detect_horizontal_port_scan"],
)
@pytest.mark.parametrize(
    ("window", "exception"),
    [(None, TypeError), ("bad window", ValueError), ("0s", ValueError)],
)
def test_port_detectors_reject_invalid_intervals(flow_frame, name, window, exception):
    with pytest.raises(exception, match="window"):
        getattr(Analyzer, name)(flow_frame(), window=window)


@pytest.mark.parametrize(("size", "expected_matches"), [(19, 0), (20, 1), (21, 1)])
def test_detect_port_scanning_applies_both_default_thresholds(
    flow_frame, size, expected_matches
):
    vertical = [{"dest_port": 1000 + i} for i in range(size)]
    horizontal = [
        {"src_ip": "192.0.2.2", "dest_ip": f"198.51.100.{i + 1}", "dest_port": 443}
        for i in range(size)
    ]
    result = Analyzer(flow_frame(*vertical, *horizontal)).detect_port_scanning()

    assert set(result) == {"vertical_port_scan", "horizontal_port_scan"}
    for key, columns, client, count in [
        ("vertical_port_scan", VERTICAL_COLUMNS, "192.0.2.1", "unique_port_count"),
        ("horizontal_port_scan", HORIZONTAL_COLUMNS, "192.0.2.2", "unique_host_count"),
    ]:
        table = result[key]
        assert list(table) == columns
        assert len(table) == expected_matches
        if expected_matches:
            row = table.iloc[0]
            assert row["src_ip"] == client
            assert row[count] == row["flow_count"] == size


def test_detect_port_scanning_returns_empty_results_for_log_without_flows(flow_frame):
    frame = flow_frame({"event_type": "dns"})[["event_type", "timestamp"]]
    result = Analyzer(frame).detect_port_scanning()
    assert list(result["vertical_port_scan"]) == VERTICAL_COLUMNS
    assert list(result["horizontal_port_scan"]) == HORIZONTAL_COLUMNS
    assert all(table.empty for table in result.values())

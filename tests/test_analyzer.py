import re

import numpy as np
import pandas as pd
import pytest

from enums import DnsMessageType, EventType
from suricata import SuricataLogAnalyzer as Analyzer


@pytest.fixture
def event_frame():
    return pd.DataFrame(
        {
            "event_type": pd.Series(
                ["dns", "alert", "dns", "flow", pd.NA], dtype="string"
            ),
            "timestamp": pd.date_range("2026-01-01", periods=5, freq="s", tz="UTC"),
            "src_ip": ["192.0.2.1", "192.0.2.1", "192.0.2.2", None, "192.0.2.1"],
            "dest_ip": ["192.0.2.53", "192.0.2.2", "192.0.2.53", pd.NA, "192.0.2.2"],
            "alert.signature": [None, "Synthetic", None, None, None],
        },
    )


def test_analyzer_copies_table_and_counts_event_types(event_frame):
    analyzer = Analyzer(event_frame)
    event_frame.at[0, "event_type"] = "alert"
    counts = analyzer.get_event_statistics()
    assert counts == {"dns": 2, "alert": 1, "flow": 1}
    assert all(type(count) is int for count in counts.values())


def test_get_event_statistics_returns_empty_mapping_for_missing_types(event_frame):
    event_frame["event_type"] = pd.NA
    assert Analyzer(event_frame).get_event_statistics() == {}


def test_get_events_by_type_and_get_alerts_return_independent_selections(event_frame):
    analyzer = Analyzer(event_frame)
    dns_events = analyzer.get_events_by_type("dns")
    pd.testing.assert_frame_equal(dns_events, event_frame.loc[[0, 2]])
    dns_events.at[0, "src_ip"] = "changed"
    assert analyzer.get_events_by_type("dns").at[0, "src_ip"] == "192.0.2.1"
    pd.testing.assert_frame_equal(analyzer.get_alerts(), event_frame.loc[[1]])


@pytest.mark.parametrize("dtype", ["object", "string", "str", "category"])
def test_get_events_by_type_accepts_string_and_enum_member(event_frame, dtype):
    event_frame["event_type"] = event_frame["event_type"].astype(dtype)
    analyzer = Analyzer(event_frame)
    expected = event_frame.loc[[0, 2]]
    for event_type in ("dns", EventType.DNS, EventType.DNS.value):
        pd.testing.assert_frame_equal(analyzer.get_events_by_type(event_type), expected)


def test_analyzer_returns_empty_selections_for_missing_events(event_frame):
    frame = event_frame.drop(index=1)
    analyzer = Analyzer(frame)
    for selection in (
        analyzer.get_events_by_type(""),
        analyzer.get_events_by_type("unknown"),
        analyzer.get_events_by_type("DNS"),
        analyzer.get_alerts(),
    ):
        pd.testing.assert_frame_equal(selection, frame.iloc[:0])


@pytest.mark.parametrize("event_type", [None, pd.NA, 42, ["alert"]])
def test_get_events_by_type_rejects_non_string(event_frame, event_type):
    with pytest.raises(TypeError, match="event_type должен быть строкой"):
        Analyzer(event_frame).get_events_by_type(event_type)


def test_analyzer_rejects_empty_log():
    with pytest.raises(ValueError, match="DataFrame пуст"):
        Analyzer(pd.DataFrame(columns=["event_type", "timestamp"]))


@pytest.mark.parametrize("column", ["event_type", "timestamp"])
def test_analyzer_requires_core_columns(event_frame, column):
    with pytest.raises(KeyError, match=f"Отсутствуют столбцы: {column}"):
        Analyzer(event_frame.drop(columns=column))


@pytest.mark.parametrize(
    ("method", "expected"),
    [
        ("get_top_source_ips", {"192.0.2.1": 3, "192.0.2.2": 1}),
        ("get_top_destination_ips", {"192.0.2.53": 2, "192.0.2.2": 2}),
    ],
)
def test_top_ips_counts_present_addresses_and_applies_limit(
    event_frame, method, expected
):
    top = getattr(Analyzer(event_frame), method)
    assert top() == expected
    assert top(limit=1) == dict(list(expected.items())[:1])


def test_get_top_values_ignores_missing_values_and_sorts_by_frequency(event_frame):
    analyzer = Analyzer(event_frame)
    assert list(analyzer._get_top_values("event_type", 2).values()) == [2, 1]
    assert analyzer._get_top_values("alert.signature", 5) == {"Synthetic": 1}
    assert Analyzer(event_frame.assign(src_ip=None)).get_top_source_ips() == {}


@pytest.mark.parametrize(
    ("method", "column"),
    [("get_top_source_ips", "src_ip"), ("get_top_destination_ips", "dest_ip")],
)
def test_top_ips_reports_missing_column(event_frame, method, column):
    with pytest.raises(KeyError, match=f"Отсутствуют столбцы: {column}"):
        getattr(Analyzer(event_frame.drop(columns=column)), method)()


@pytest.mark.parametrize(
    ("limit", "exception", "message"),
    [
        (0, ValueError, "Минимальное значение limit равно 1"),
        (-1, ValueError, "Минимальное значение limit равно 1"),
        (True, TypeError, "limit должен быть целым числом"),
        (1.5, TypeError, "limit должен быть целым числом"),
    ],
)
def test_get_top_values_reports_invalid_limit(event_frame, limit, exception, message):
    with pytest.raises(exception, match=message):
        Analyzer(event_frame)._get_top_values("src_ip", limit)


@pytest.mark.parametrize("value", [None, [], {}, pd.Series(dtype=object)])
def test_validate_dataframe_checks_type(value):
    with pytest.raises(TypeError, match="pandas DataFrame"):
        Analyzer._validate_dataframe(value)


def test_validate_dataframe_accepts_empty_table_and_validate_columns_reports_all_missing():
    empty = pd.DataFrame(columns=["timestamp"])
    Analyzer._validate_dataframe(empty)
    Analyzer._validate_columns(empty, "timestamp")
    with pytest.raises(
        KeyError, match="Отсутствуют столбцы: src_ip, dest_port"
    ) as error:
        Analyzer._validate_columns(empty, "src_ip", "timestamp", "dest_port")
    assert "timestamp" not in str(error.value)


@pytest.mark.parametrize(
    ("value", "minimum"), [(1, 1), (np.int64(2), 2), (0, 0), (3, 1)]
)
def test_validate_integer_accepts_values_at_or_above_minimum(value, minimum):
    Analyzer._validate_integer("size", value, minimum=minimum)


@pytest.mark.parametrize(
    "value", [True, np.bool_(False), 1.0, "1", None, np.nan, pd.NA]
)
def test_validate_integer_rejects_non_integer_values(value):
    with pytest.raises(TypeError, match="size должен быть целым числом"):
        Analyzer._validate_integer("size", value)


@pytest.mark.parametrize(("value", "minimum"), [(0, 1), (-1, 1), (1, 2)])
def test_validate_integer_reports_minimum(value, minimum):
    with pytest.raises(ValueError, match=f"Минимальное значение size равно {minimum}"):
        Analyzer._validate_integer("size", value, minimum=minimum)


@pytest.mark.parametrize("value", [0, -0.5, np.int64(2), np.float64(0.25), 3])
def test_validate_real_accepts_finite_number(value):
    Analyzer._validate_real("threshold", value)


@pytest.mark.parametrize("value", [True, np.bool_(False), "0.5", None, pd.NA, 1j])
def test_validate_real_rejects_non_numeric_values(value):
    with pytest.raises(TypeError, match="threshold должен быть числом"):
        Analyzer._validate_real("threshold", value)


@pytest.mark.parametrize("value", [np.nan, np.inf, -np.inf])
def test_validate_real_rejects_non_finite_values(value):
    with pytest.raises(ValueError, match="threshold должен быть конечным числом"):
        Analyzer._validate_real("threshold", value)


@pytest.mark.parametrize("value", [0.01, np.float64(0.5), 1])
def test_validate_ratio_accepts_positive_fraction_and_one(value):
    Analyzer._validate_ratio("ratio", value)


@pytest.mark.parametrize("value", [-0.1, 0, 1.0001])
def test_validate_ratio_rejects_values_outside_half_open_range(value):
    with pytest.raises(
        ValueError, match=re.escape("ratio должен быть в диапазоне (0, 1]")
    ):
        Analyzer._validate_ratio("ratio", value)


@pytest.mark.parametrize(
    ("window", "nanoseconds"), [(" 1min ", 60_000_000_000), ("1ns", 1)]
)
def test_parse_window_returns_positive_timedelta(window, nanoseconds):
    assert Analyzer._parse_window(window) == pd.Timedelta(nanoseconds, unit="ns")


@pytest.mark.parametrize(
    ("window", "exception", "message"),
    [
        (None, TypeError, "window должен быть строкой"),
        (30, TypeError, "window должен быть строкой"),
        (pd.Timedelta(seconds=30), TypeError, "window должен быть строкой"),
        ("", ValueError, "window не может быть пустой строкой"),
        ("   ", ValueError, "window не может быть пустой строкой"),
        ("bad interval", ValueError, "Некорректный window"),
        ("9999999D", ValueError, "Некорректный window"),
        ("0s", ValueError, "window должен быть больше нуля"),
        ("-1ns", ValueError, "window должен быть больше нуля"),
        ("NaT", ValueError, "window должен быть больше нуля"),
    ],
)
def test_parse_window_rejects_invalid_interval(window, exception, message):
    with pytest.raises(exception, match=message):
        Analyzer._parse_window(window)


@pytest.mark.parametrize(
    ("message_type", "expected_index"),
    [(DnsMessageType.REQUEST, [0]), (DnsMessageType.RESPONSE, [1])],
)
def test_select_dns_messages_ignores_legacy_dns_and_nested_non_dns(
    dns_frame, message_type, expected_index
):
    frame = dns_frame(
        {},
        {"dns.type": "response"},
        {"dns.version": 2},
        {"dns.version": pd.NA},
        {"dns.type": None},
        {"event_type": "alert"},
        {"dns.version": "3"},
    )
    pd.testing.assert_frame_equal(
        Analyzer._select_dns_messages(frame, message_type),
        frame.loc[expected_index],
    )


@pytest.mark.parametrize("column", ["dns.version", "dns.type"])
def test_select_dns_messages_returns_empty_when_dns_metadata_missing(dns_frame, column):
    frame = dns_frame({}).drop(columns=column)
    pd.testing.assert_frame_equal(
        Analyzer._select_dns_messages(frame, DnsMessageType.REQUEST),
        frame.iloc[:0],
    )


def test_select_dns_messages_accepts_preselected_dns_without_event_type(dns_frame):
    frame = dns_frame({}).drop(columns="event_type")
    pd.testing.assert_frame_equal(
        Analyzer._select_dns_messages(frame, DnsMessageType.REQUEST),
        frame,
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("WWW.Example.TEST.", "www.example.test"),
        ("ПРИМЕР.РФ.", "xn--e1afmkfd.xn--p1ai"),
        ("_SERVICE._TCP.EXAMPLE.", "_service._tcp.example"),
        ("-bad.test", None),
        ("bad-.test", None),
        ("bad..test", None),
        ("bad.test..", None),
        ("bad test", None),
        ("\u200d.test", None),
        (".", None),
        ("", None),
        (None, None),
        (pd.NA, None),
        (np.nan, None),
        (1, None),
        ("a" * 63, "a" * 63),
        ("a" * 64, None),
        (
            ".".join(["a" * 63] * 3 + ["b" * 61]) + ".",
            ".".join(["a" * 63] * 3 + ["b" * 61]),
        ),
        (".".join(["a" * 63] * 3 + ["b" * 62]), None),
    ],
)
def test_normalize_domain_name(value, expected):
    assert Analyzer._normalize_domain_name(value) == expected


def test_prepare_dns_questions_expands_valid_questions_and_preserves_event_context(
    dns_frame,
):
    frame = dns_frame(
        {
            "dns.queries": [
                {"rrname": "First.TEST.", "rrtype": "AAAA"},
                {"rrname": "second.test", "rrtype": 4},
                {"rrname": "third.test"},
                {"rrname": ""},
                {"rrtype": "A"},
                "malformed",
            ]
        },
        {"dns.queries": {"rrname": "not-a-list.test"}},
        {"dns.queries": []},
        {"dns.queries": pd.NA},
        {"dns.queries": None},
    ).rename(index={0: 10})
    result = Analyzer._prepare_dns_questions(frame)

    assert result.index.tolist() == [10, 10, 10]
    assert result["dns.rrname"].tolist() == ["first.test", "second.test", "third.test"]
    assert result["dns.rrtype"].iloc[0] == "AAAA"
    assert result["dns.rrtype"].iloc[1:].isna().all()
    assert isinstance(result["dns.rrname"].dtype, pd.StringDtype)
    assert isinstance(result["dns.rrtype"].dtype, pd.StringDtype)
    pd.testing.assert_frame_equal(result[frame.columns], frame.loc[[10, 10, 10]])
    assert "_dns_question" not in frame


@pytest.mark.parametrize("case", ["empty", "missing_queries", "missing_names"])
def test_prepare_dns_questions_returns_empty_question_schema(dns_frame, case):
    if case == "empty":
        frame = dns_frame()
    elif case == "missing_queries":
        frame = dns_frame({}).drop(columns="dns.queries")
    else:
        frame = dns_frame({"dns.queries": [{"rrtype": "A"}]})
    result = Analyzer._prepare_dns_questions(frame)
    assert result.empty
    assert list(result) == [*frame.columns, "dns.rrname", "dns.rrtype"]
    assert isinstance(result["dns.rrname"].dtype, pd.StringDtype)
    assert isinstance(result["dns.rrtype"].dtype, pd.StringDtype)


def test_timed_dns_rows_requires_nonblank_string_client_and_present_timestamp(
    dns_frame,
):
    frame = dns_frame(
        {},
        {"src_ip": " \t"},
        {"src_ip": ""},
        {"src_ip": None},
        {"src_ip": np.nan},
        {"src_ip": pd.NA},
        {"src_ip": 1},
        {"timestamp": None},
    )
    pd.testing.assert_frame_equal(
        Analyzer._timed_dns_rows(frame, "src_ip"), frame.iloc[:1]
    )


def test_timed_dns_rows_adds_missing_client_column_to_empty_result(dns_frame):
    frame = dns_frame({}).drop(columns="src_ip")
    actual = Analyzer._timed_dns_rows(frame, "src_ip")
    expected = frame.iloc[:0].assign(src_ip=pd.Series(dtype="string"))
    pd.testing.assert_frame_equal(actual, expected)


def test_timed_dns_rows_requires_timestamp_even_when_empty(dns_frame):
    with pytest.raises(KeyError, match="Отсутствуют столбцы: timestamp"):
        Analyzer._timed_dns_rows(dns_frame().drop(columns="timestamp"), "src_ip")

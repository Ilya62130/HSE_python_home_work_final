import math

import numpy as np
import pandas as pd
import pytest

from suricata import SuricataLogAnalyzer as Analyzer

TIMED_DETECTORS = (
    "_detect_dns_flood_fixed_window",
    "_detect_dns_flood_sliding_window",
    "_detect_dns_dga",
    "_detect_dns_nxdomain",
    "_detect_dns_beaconing",
)

DNS_DETECTORS = (
    "_detect_long_dns_names",
    "_detect_high_entropy_domains",
    *TIMED_DETECTORS,
)


@pytest.mark.parametrize("detector", DNS_DETECTORS)
@pytest.mark.parametrize("case", ["empty", "no_dns_messages"])
def test_dns_detectors_return_empty_results_without_applicable_events(
    dns_frame, detector, case
):
    frame = dns_frame() if case == "empty" else dns_frame({"event_type": "alert"})
    result = getattr(Analyzer, detector)(frame)
    assert isinstance(result, pd.DataFrame)
    assert result.empty


@pytest.mark.parametrize("detector", TIMED_DETECTORS)
def test_timed_detectors_require_timestamp_column(dns_frame, detector):
    with pytest.raises(KeyError, match="Отсутствуют столбцы: timestamp"):
        getattr(Analyzer, detector)(dns_frame({}).drop(columns="timestamp"))


@pytest.mark.parametrize("detector", TIMED_DETECTORS)
def test_timed_detectors_return_empty_when_client_column_absent(dns_frame, detector):
    frame = dns_frame({}, {"dns.type": "response", "dns.rcode": "NXDOMAIN"})
    result = getattr(Analyzer, detector)(frame.drop(columns=["src_ip", "dest_ip"]))
    assert result.empty
    expected_client = "dest_ip" if detector == "_detect_dns_nxdomain" else "src_ip"
    assert expected_client in result


@pytest.mark.parametrize(
    "detector",
    [
        "_detect_long_dns_names",
        "_detect_high_entropy_domains",
        "_detect_dns_dga",
        "_detect_dns_beaconing",
    ],
)
def test_question_detectors_return_empty_if_queries_field_is_absent(
    dns_frame, detector
):
    assert getattr(Analyzer, detector)(dns_frame({}).drop(columns="dns.queries")).empty


@pytest.mark.parametrize(
    ("detector", "param", "value", "exception"),
    [
        ("_detect_long_dns_names", "threshold", 0, ValueError),
        ("_detect_long_dns_names", "threshold", True, TypeError),
        ("_detect_high_entropy_domains", "threshold", 0, ValueError),
        ("_detect_high_entropy_domains", "threshold", -0.5, ValueError),
        ("_detect_high_entropy_domains", "threshold", np.nan, ValueError),
        ("_detect_high_entropy_domains", "threshold", "4", TypeError),
        ("_detect_dns_flood_fixed_window", "threshold", -1, ValueError),
        ("_detect_dns_flood_fixed_window", "threshold", 2.5, TypeError),
        ("_detect_dns_flood_fixed_window", "window", "0s", ValueError),
        ("_detect_dns_flood_sliding_window", "threshold", 0, ValueError),
        ("_detect_dns_flood_sliding_window", "threshold", None, TypeError),
        ("_detect_dns_flood_sliding_window", "window", "invalid", ValueError),
        ("_detect_dns_dga", "min_unique_domains", 0, ValueError),
        ("_detect_dns_dga", "unique_ratio_threshold", 1.01, ValueError),
        ("_detect_dns_dga", "window", 60, TypeError),
        ("_detect_dns_nxdomain", "min_nxdomain_count", -1, ValueError),
        ("_detect_dns_nxdomain", "nxdomain_ratio_threshold", 0, ValueError),
        ("_detect_dns_nxdomain", "window", "-2min", ValueError),
        ("_detect_dns_beaconing", "min_request_count", 2, ValueError),
        ("_detect_dns_beaconing", "min_mean_interval", 0.0, ValueError),
        ("_detect_dns_beaconing", "min_mean_interval", np.inf, ValueError),
        ("_detect_dns_beaconing", "max_coefficient_variation", -0.01, ValueError),
        ("_detect_dns_beaconing", "max_coefficient_variation", pd.NA, TypeError),
    ],
)
def test_detectors_reject_invalid_parameters(
    dns_frame, detector, param, value, exception
):
    with pytest.raises(exception, match=param):
        getattr(Analyzer, detector)(dns_frame(), **{param: value})


@pytest.mark.parametrize(
    ("threshold", "lengths"), [(1, [5, 6, 7]), (6, [6, 7]), (8, [])]
)
def test_detect_long_dns_names_counts_normalized_full_name(
    dns_frame, threshold, lengths
):
    frame = dns_frame(
        {
            "dns.queries": [
                {"rrname": name} for name in ["ABC.D.", "ABCD.E.", "ABCDE.F.", ""]
            ]
        },
        {"dns.type": "response", "dns.queries": [{"rrname": "a" * 50}]},
    )
    result = Analyzer._detect_long_dns_names(frame, threshold=threshold)

    assert result["domain_length"].tolist() == lengths
    assert pd.api.types.is_integer_dtype(result["domain_length"])
    assert result.index.tolist() == [0] * len(lengths)
    assert result["dns.rrname"].tolist() == [
        name for name in ["abc.d", "abcd.e", "abcde.f"] if len(name) >= threshold
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [("", 0.0), ("aaaa", 0.0), ("abcd", 2.0), ("aaab", 0.8112781244591328)],
)
def test_calculate_entropy_matches_shannon_formula(text, expected):
    result = Analyzer._calculate_entropy(text)
    assert isinstance(result, float)
    assert result == pytest.approx(expected)


@pytest.mark.parametrize("value", [b"abc", None, 123, pd.NA])
def test_calculate_entropy_requires_a_string(value):
    with pytest.raises(TypeError, match="ожидается строка"):
        Analyzer._calculate_entropy(value)


@pytest.mark.parametrize(
    ("threshold", "names"),
    [(2.0, ["abcd.test", "abcdefgh.test"]), (2.01, ["abcdefgh.test"]), (3.01, [])],
)
def test_detect_high_entropy_domains_uses_only_normalized_left_label(
    dns_frame, threshold, names
):
    frame = dns_frame(
        {
            "dns.queries": [
                {"rrname": "aaaa.ABCDEFGHIJKLMNO"},
                {"rrname": "ABCD.test."},
                {"rrname": "ABCDEFGH.test"},
                {"rrname": "AAAa.test"},
            ]
        },
        {"dns.type": "response", "dns.queries": [{"rrname": "abcdefghijklmnop.test"}]},
    )
    result = Analyzer._detect_high_entropy_domains(frame, threshold=threshold)

    assert result["dns.rrname"].tolist() == names
    assert result["dns_label"].tolist() == [name.split(".")[0] for name in names]
    assert result["domain_entropy"].tolist() == pytest.approx(
        [{"abcd.test": 2.0, "abcdefgh.test": 3.0}[name] for name in names],
    )
    assert pd.api.types.is_float_dtype(result["domain_entropy"])


@pytest.mark.parametrize(
    ("method", "expected"),
    [
        ("_detect_dns_flood_fixed_window", [(60, 3)]),
        ("_detect_dns_flood_sliding_window", [(61, 3), (62, 4), (120, 3)]),
    ],
)
def test_dns_flood_counts_messages_per_client_and_window(dns_frame, method, expected):
    frame = dns_frame(
        {"timestamp": 120},
        {"timestamp": 59, "dns.queries": [{"rrname": "a.test"}, {"rrname": "b.test"}]},
        {"timestamp": 62, "dns.queries": []},
        {"timestamp": 61},
        {"timestamp": 60},
        {"timestamp": 60, "dns.type": "response"},
        {"timestamp": 60, "src_ip": "192.0.2.20"},
        {"timestamp": 61, "src_ip": "192.0.2.20"},
        {"timestamp": 61, "src_ip": " "},
        {"timestamp": 61, "src_ip": pd.NA},
        {"timestamp": None},
    )
    result = getattr(Analyzer, method)(frame, threshold=3, window="1min")
    expected_rows = [
        ("192.0.2.10", pd.Timestamp(time, unit="s", tz="UTC"), count)
        for time, count in expected
    ]
    assert list(result) == ["src_ip", "timestamp", "request_count"]
    assert list(result.itertuples(index=False, name=None)) == expected_rows
    assert pd.api.types.is_integer_dtype(result["request_count"])
    assert str(result["timestamp"].dt.tz) == "UTC"
    assert getattr(Analyzer, method)(frame, threshold=5).empty


@pytest.mark.parametrize(
    "method", ["_detect_dns_flood_fixed_window", "_detect_dns_flood_sliding_window"]
)
def test_dns_flood_accepts_minimum_threshold_without_questions(dns_frame, method):
    result = getattr(Analyzer, method)(
        dns_frame({"dns.queries": None}),
        threshold=1,
        window="1s",
    )
    assert result["request_count"].tolist() == [1]


def test_sliding_flood_collapses_equal_client_timestamps_and_counts_all_messages(
    dns_frame,
):
    # README specifies one row per client and unique right endpoint t.
    frame = dns_frame({}, {}, {})
    result = Analyzer._detect_dns_flood_sliding_window(frame, threshold=2)
    assert list(result.itertuples(index=False, name=None)) == [
        ("192.0.2.10", pd.Timestamp(0, unit="s", tz="UTC"), 3)
    ]


def test_sliding_flood_handles_simultaneous_requests_at_window_boundaries(dns_frame):
    other_client = "192.0.2.20"
    frame = dns_frame(
        {"timestamp": 60},
        {"timestamp": 0},
        {"timestamp": 60, "src_ip": other_client},
        {"timestamp": 1},
        {"timestamp": 60},
        {"timestamp": 0},
        {"timestamp": 59, "src_ip": other_client},
        {"timestamp": 60, "src_ip": other_client},
        {"timestamp": 61},
    )
    result = Analyzer._detect_dns_flood_sliding_window(
        frame, threshold=3, window="1min"
    )
    assert list(result.itertuples(index=False, name=None)) == [
        ("192.0.2.10", pd.Timestamp(1, unit="s", tz="UTC"), 3),
        ("192.0.2.10", pd.Timestamp(60, unit="s", tz="UTC"), 3),
        ("192.0.2.10", pd.Timestamp(61, unit="s", tz="UTC"), 3),
        (other_client, pd.Timestamp(60, unit="s", tz="UTC"), 3),
    ]


@pytest.mark.parametrize(
    ("min_domains", "ratio", "expected_times"),
    [(2, 0.5, [0, 60]), (2, 0.51, [60]), (3, 0.5, [])],
)
def test_dga_counts_normalized_unique_names_per_client_and_window(
    dns_frame, min_domains, ratio, expected_times
):
    duplicate_questions = [
        {"rrname": name} for name in ["A.TEST.", "a.test", "b.test", "B.TEST.", ""]
    ]
    frame = dns_frame(
        {"dns.queries": duplicate_questions},
        {"dns.queries": [{"rrname": "x.test"}], "src_ip": "192.0.2.20"},
        {"dns.queries": [{"rrname": "ignored.test"}], "dns.type": "response"},
        {"dns.queries": [{"rrname": "a.test"}, {"rrname": "c.test"}], "timestamp": 60},
    )
    result = Analyzer._detect_dns_dga(
        frame,
        min_unique_domains=min_domains,
        unique_ratio_threshold=ratio,
        window="1min",
    )
    assert result["timestamp"].tolist() == [
        pd.Timestamp(time, unit="s", tz="UTC") for time in expected_times
    ]
    assert result["src_ip"].tolist() == ["192.0.2.10"] * len(expected_times)
    assert result["request_count"].tolist() == [1] * len(expected_times)
    assert result["question_count"].tolist() == [
        4 if time == 0 else 2 for time in expected_times
    ]
    assert result["unique_domain_count"].tolist() == [2] * len(expected_times)
    assert result["unique_domain_ratio"].tolist() == [
        0.5 if time == 0 else 1.0 for time in expected_times
    ]


def test_dga_reports_request_count_including_requests_without_questions(dns_frame):
    # README distinguishes requests in the window from questions with usable names.
    frame = dns_frame({}, {"dns.queries": []})
    result = Analyzer._detect_dns_dga(
        frame, min_unique_domains=1, unique_ratio_threshold=1.0
    )
    assert result[
        ["question_count", "unique_domain_count", "unique_domain_ratio"]
    ].iloc[0].to_dict() == {
        "question_count": 1,
        "unique_domain_count": 1,
        "unique_domain_ratio": 1.0,
    }
    assert "request_count" in result.columns
    assert result["request_count"].tolist() == [2]


def test_dga_joins_request_counts_by_client_and_window(dns_frame):
    other_client = "192.0.2.20"
    frame = dns_frame(
        {"timestamp": 60, "dns.queries": []},
        {},
        {"src_ip": other_client, "dns.queries": []},
        {"timestamp": 60},
        {"src_ip": other_client},
        {"src_ip": other_client, "dns.queries": [{"rrname": "-bad.test"}]},
        {"timestamp": 60, "src_ip": other_client, "dns.queries": []},
    )
    result = Analyzer._detect_dns_dga(frame, min_unique_domains=1)
    assert list(result.itertuples(index=False, name=None)) == [
        ("192.0.2.10", pd.Timestamp(0, unit="s", tz="UTC"), 1, 1, 1, 1.0),
        ("192.0.2.10", pd.Timestamp(60, unit="s", tz="UTC"), 2, 1, 1, 1.0),
        (other_client, pd.Timestamp(0, unit="s", tz="UTC"), 3, 1, 1, 1.0),
    ]


@pytest.mark.parametrize("queries", [[], [{"rrname": "-bad.test"}], None])
def test_dga_preserves_empty_result_schema_without_valid_questions(dns_frame, queries):
    frame = dns_frame({"dns.queries": queries})
    result = Analyzer._detect_dns_dga(frame, min_unique_domains=1)

    assert result.empty
    assert list(result) == [
        "src_ip",
        "timestamp",
        "request_count",
        "question_count",
        "unique_domain_count",
        "unique_domain_ratio",
    ]
    assert all(type(column) is str for column in result)
    assert str(result["timestamp"].dt.tz) == "UTC"
    assert all(
        pd.api.types.is_integer_dtype(result[column])
        for column in ("request_count", "question_count", "unique_domain_count")
    )
    assert pd.api.types.is_float_dtype(result["unique_domain_ratio"])


@pytest.mark.parametrize(
    ("count", "ratio", "expected_time"),
    [(2, 0.5, [0, 60]), (2, 0.51, [60]), (3, 0.5, [60]), (4, 0.5, [])],
)
def test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination(
    dns_frame,
    count,
    ratio,
    expected_time,
):
    responses = []
    for time, codes in [
        (
            0,
            [" NXDOMAIN ", "NXDOMAIN", "NOERROR", "SERVFAIL", "", "  ", None, pd.NA, 7],
        ),
        (60, ["NXDOMAIN", "NXDOMAIN", "NXDOMAIN", "NOERROR"]),
    ]:
        responses.extend(
            {
                "dns.type": "response",
                "timestamp": time,
                "dns.rcode": code,
                "src_ip": f"192.0.2.{50 + i}",
                "dest_ip": "192.0.2.1",
            }
            for i, code in enumerate(codes)
        )
    frame = dns_frame(
        *responses,
        {"dns.type": "request", "dns.rcode": "NXDOMAIN", "dest_ip": "192.0.2.1"},
        {"dns.type": "response", "dns.rcode": "NXDOMAIN", "dest_ip": "192.0.2.2"},
        {"dns.type": "response", "dns.rcode": "NXDOMAIN", "dest_ip": ""},
        {"dns.type": "response", "dns.rcode": "NXDOMAIN", "timestamp": None},
    )
    result = Analyzer._detect_dns_nxdomain(
        frame,
        min_nxdomain_count=count,
        nxdomain_ratio_threshold=ratio,
        window="1min",
    )
    assert list(result) == [
        "dest_ip",
        "timestamp",
        "response_count",
        "nxdomain_count",
        "nxdomain_ratio",
    ]
    expected_rows = [
        (
            "192.0.2.1",
            pd.Timestamp(time, unit="s", tz="UTC"),
            4,
            2 if time == 0 else 3,
            0.5 if time == 0 else 0.75,
        )
        for time in expected_time
    ]
    assert list(result.itertuples(index=False, name=None)) == expected_rows


def test_nxdomain_accepts_one_response_and_handles_missing_rcode(dns_frame):
    frame = dns_frame({"dns.type": "response", "dns.rcode": "NXDOMAIN"})
    params = {"min_nxdomain_count": 1, "nxdomain_ratio_threshold": 1.0}
    assert Analyzer._detect_dns_nxdomain(frame, **params)[
        "nxdomain_count"
    ].tolist() == [1]
    assert Analyzer._detect_dns_nxdomain(
        frame.drop(columns="dns.rcode"), **params
    ).empty


def test_beaconing_groups_by_client_and_domain_and_calculates_sample_variation(
    dns_frame,
):
    rows = []
    for domain, times in [
        ("regular.test", [10, 4, 0]),
        ("fast.test", [0, 4, 8]),
        ("irregular.test", [0, 1, 10]),
        ("few.test", [0, 5]),
        ("zero.test", [0, 0, 0]),
    ]:
        for time in times:
            rows.append(
                {
                    "timestamp": time,
                    "dns.queries": [
                        {"rrname": domain.upper() + "."},
                        {"rrname": domain},
                    ],
                },
            )
    frame = dns_frame(
        *rows,
        {
            "timestamp": 11,
            "dns.queries": [{"rrname": "regular.test"}],
            "src_ip": "192.0.2.2",
        },
        {
            "timestamp": 11,
            "dns.queries": [{"rrname": "regular.test"}],
            "dns.type": "response",
        },
    ).rename(index=lambda _: 7)
    variation = math.sqrt(2) / 5
    params = {"min_request_count": 3, "min_mean_interval": 5.0}
    result = Analyzer._detect_dns_beaconing(
        frame, **params, max_coefficient_variation=variation
    )

    assert list(result) == [
        "src_ip",
        "dns.rrname",
        "request_count",
        "interval_count",
        "mean_interval",
        "std_interval",
        "coefficient_variation",
    ]
    (row,) = result.to_dict(orient="records")
    assert row["src_ip"] == "192.0.2.10"
    assert row["dns.rrname"] == "regular.test"
    assert row["request_count"] == 3
    assert row["interval_count"] == 2
    assert row["mean_interval"] == pytest.approx(5.0)
    assert row["std_interval"] == pytest.approx(math.sqrt(2))
    assert row["coefficient_variation"] == pytest.approx(variation)
    assert Analyzer._detect_dns_beaconing(
        frame,
        **params,
        max_coefficient_variation=variation - 0.0001,
    ).empty


def test_beaconing_accepts_exact_period_with_zero_allowed_variation(dns_frame):
    result = Analyzer._detect_dns_beaconing(
        dns_frame({}, {"timestamp": 5}, {"timestamp": 10}),
        min_request_count=3,
        min_mean_interval=5,
        max_coefficient_variation=0,
    )
    assert result["coefficient_variation"].tolist() == [0.0]
    assert result["mean_interval"].tolist() == [5.0]


@pytest.mark.parametrize("with_dns", [False, True])
def test_detect_dns_anomalies_runs_all_detectors_on_dns_only(dns_frame, with_dns):
    long_label = "abcdefghijklmnopqrstuvwxyz012345"
    domain = f"{long_label}.{'a' * 25}.test"
    frame = dns_frame(
        {"event_type": "alert", "dns.queries": [{"rrname": "x" * 63}]},
        *([{"dns.queries": [{"rrname": domain}]}] if with_dns else []),
    )
    results = Analyzer(frame).detect_dns_anomalies()

    assert set(results) == {name.removeprefix("_detect_") for name in DNS_DETECTORS}
    expected = [domain] if with_dns else []
    assert results["long_dns_names"]["dns.rrname"].tolist() == expected
    assert results["high_entropy_domains"]["dns.rrname"].tolist() == expected
    assert all(results[name.removeprefix("_detect_")].empty for name in TIMED_DETECTORS)

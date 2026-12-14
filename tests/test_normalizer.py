import numpy as np
import pandas as pd
import pytest

from suricata import SuricataLogNormalizer as Normalizer


def test_normalize_combines_flattening_types_utc_and_dns_roles():
    raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-01-01T03:00:00.123456+0300",
                "event_type": "dns",
                "src_ip": "192.0.2.1",
                "dest_ip": "192.0.2.53",
                "src_port": 5300,
                "flow_id": 2**53 + 1,
                "dns": {
                    "version": 3,
                    "type": "request",
                    "queries": [{"rrname": "example.test", "rrtype": "A"}],
                },
                "unused": None,
            },
            {
                "timestamp": "2026-01-01T00:01:00Z",
                "event_type": "flow",
                "flow": {"bytes_toserver": 2**64 - 1},
            },
        ],
        index=[5, 9],
        dtype=object,
    )
    normalized = Normalizer().normalize(raw)

    assert normalized.index.tolist() == [5, 9]
    assert {"dns", "flow", "unused"}.isdisjoint(normalized.columns)
    assert normalized.at[5, "dns.queries"] == [
        {"rrname": "example.test", "rrtype": "A"}
    ]
    assert normalized.at[5, "dns_client_ip"] == "192.0.2.1"
    assert normalized.at[5, "dns_server_ip"] == "192.0.2.53"
    assert pd.isna(normalized.at[9, "dns_client_ip"])
    assert normalized.at[5, "timestamp"] == pd.Timestamp("2026-01-01T00:00:00.123456Z")
    assert str(normalized["timestamp"].dt.tz) == "UTC"
    assert isinstance(normalized["event_type"].dtype, pd.StringDtype)
    assert str(normalized["src_port"].dtype) == "UInt16"
    assert str(normalized["dns.version"].dtype) == "UInt8"
    assert str(normalized["flow_id"].dtype) == "UInt64"
    assert int(normalized.at[5, "flow_id"]) == 2**53 + 1
    assert int(normalized.at[9, "flow.bytes_toserver"]) == 2**64 - 1
    assert pd.isna(normalized.at[9, "src_port"])
    normalized.at[5, "dns.queries"][0]["rrname"] = "changed.test"
    assert raw.at[5, "dns"]["queries"][0]["rrname"] == "example.test"


@pytest.mark.parametrize("data", [None, [], {}, pd.Series(["dns"])])
def test_validate_dataframe_rejects_non_dataframe(data):
    with pytest.raises(TypeError, match="pandas DataFrame"):
        Normalizer._validate_dataframe(data)


def test_validate_dataframe_rejects_empty_index_but_accepts_empty_event():
    with pytest.raises(ValueError, match="DataFrame пуст"):
        Normalizer._validate_dataframe(pd.DataFrame(columns=["event_type"]))
    Normalizer._validate_dataframe(pd.DataFrame([{}]))


def test_normalize_supports_event_without_optional_fields():
    result = Normalizer().normalize(pd.DataFrame([{}]))
    assert list(result) == ["dns_client_ip", "dns_server_ip"]
    assert result.shape == (1, 2)
    assert result.isna().all().all()


def test_flatten_dict_expands_nested_keys_and_copies_lists():
    source = {
        "dns": {"queries": [{"rrname": "example.test"}]},
        "empty": {},
        "flag": None,
    }
    flattened = Normalizer._flatten_dict(source, parent_key="eve")
    assert flattened == {
        "eve.dns.queries": [{"rrname": "example.test"}],
        "eve.flag": None,
    }
    flattened["eve.dns.queries"][0]["rrname"] = "changed.test"
    assert source["dns"]["queries"][0]["rrname"] == "example.test"
    assert Normalizer._flatten_dict({}) == {}


def test_flatten_events_preserves_event_order_index_and_objects():
    raw = pd.DataFrame(
        [{"alert": {"severity": 1}}, {"alert": {"signature": "Synthetic"}}],
        index=pd.Index([8, 8], name="line"),
        dtype=object,
    )
    expected = pd.DataFrame(
        [{"alert.severity": 1}, {"alert.signature": "Synthetic"}],
        index=raw.index,
        dtype=object,
    )
    pd.testing.assert_frame_equal(Normalizer._flatten_events(raw), expected)


@pytest.mark.parametrize(
    ("column", "dtype", "top"),
    [
        ("flow_id", "UInt64", 2**64 - 1),
        ("tx_id", "UInt64", 2**64 - 1),
        ("src_port", "UInt16", 2**16 - 1),
        ("dest_port", "UInt16", 2**16 - 1),
        ("http.status", "UInt16", 2**16 - 1),
        ("alert.gid", "UInt32", 2**32 - 1),
        ("alert.signature_id", "UInt32", 2**32 - 1),
        ("alert.rev", "UInt32", 2**32 - 1),
        ("alert.severity", "UInt8", 2**8 - 1),
        ("dns.version", "UInt8", 2**8 - 1),
        ("dns.id", "UInt16", 2**16 - 1),
        ("dns.tx_id", "UInt64", 2**64 - 1),
        ("dns.opcode", "UInt8", 2**8 - 1),
        ("flow.pkts_toserver", "UInt64", 2**64 - 1),
        ("flow.pkts_toclient", "UInt64", 2**64 - 1),
        ("flow.bytes_toserver", "UInt64", 2**64 - 1),
        ("flow.bytes_toclient", "UInt64", 2**64 - 1),
    ],
)
def test_normalize_data_types_accepts_unsigned_bounds_and_missing_values(
    column, dtype, top
):
    frame = pd.DataFrame(
        {column: [0, np.int64(1), top, None, np.nan, pd.NA]}, dtype=object
    )
    Normalizer()._normalize_data_types(frame)
    expected = pd.Series([0, 1, top, pd.NA, pd.NA, pd.NA], name=column, dtype=dtype)
    pd.testing.assert_series_equal(frame[column], expected)


@pytest.mark.parametrize(
    "value", [True, np.bool_(False), 1.0, 1.5, "53", "", {}, np.inf]
)
def test_normalize_data_types_rejects_non_integer_values(value):
    frame = pd.DataFrame({"dest_port": [value]}, dtype=object)
    with pytest.raises(TypeError, match="'dest_port'.*целые числа.*UInt16"):
        Normalizer()._normalize_data_types(frame)


@pytest.mark.parametrize(
    ("column", "value", "dtype"),
    [
        ("dns.opcode", -1, "UInt8"),
        ("dns.opcode", 2**8, "UInt8"),
        ("dest_port", 2**16, "UInt16"),
        ("alert.signature_id", 2**32, "UInt32"),
        ("flow_id", 2**64, "UInt64"),
    ],
)
def test_normalize_data_types_rejects_out_of_range_values(column, value, dtype):
    frame = pd.DataFrame({column: [value]}, dtype=object)
    with pytest.raises(ValueError, match=f"выходят за диапазон {dtype}") as error:
        Normalizer()._normalize_data_types(frame)
    assert column in str(error.value)


def test_normalize_string_columns_converts_only_populated_string_only_columns():
    frame = pd.DataFrame(
        {
            "text": ["", "dns", pd.NA],
            "mixed": ["dns", 2, None],
            "null": [None, pd.NA, np.nan],
            "objects": [[], {}, None],
        },
        dtype=object,
    )
    original = frame.copy()

    Normalizer._normalize_string_columns(frame)

    expected = pd.Series(["", "dns", pd.NA], name="text", dtype="string")
    pd.testing.assert_series_equal(frame["text"], expected)
    pd.testing.assert_frame_equal(
        frame.drop(columns="text"), original.drop(columns="text")
    )


@pytest.mark.parametrize("column", ["timestamp", "flow.start", "flow.end"])
def test_normalize_timestamp_handles_offsets_fractional_seconds_and_missing_values(
    column,
):
    values = [
        "2026-01-02T03:00:00.123456+0300",
        "2026-01-01T19:00:00-05:00",
        "2026-01-02T00:00:00Z",
        None,
        np.nan,
        pd.NA,
    ]
    frame = pd.DataFrame({column: values, "other": values}, dtype=object)

    Normalizer._normalize_timestamp(frame)

    assert str(frame[column].dt.tz) == "UTC"
    assert frame[column].iloc[:3].tolist() == [
        pd.Timestamp("2026-01-02T00:00:00.123456Z"),
        pd.Timestamp("2026-01-02T00:00:00Z"),
        pd.Timestamp("2026-01-02T00:00:00Z"),
    ]
    assert frame[column].iloc[3:].isna().all()
    pd.testing.assert_series_equal(
        frame["other"], pd.Series(values, name="other", dtype=object)
    )


@pytest.mark.parametrize(
    ("column", "value", "exception", "message"),
    [
        ("timestamp", "2026-01-02T00:00:00", ValueError, "часовой пояс"),
        ("flow.start", "", ValueError, "часовой пояс"),
        ("flow.end", "2026-02-30T00:00:00Z", ValueError, "2026-02-30"),
        ("flow.start", "nonsenseZ", ValueError, "nonsenseZ"),
        ("flow.end", 37, TypeError, "должны быть строками"),
        (
            "timestamp",
            pd.Timestamp("2026-01-02", tz="UTC"),
            TypeError,
            "должны быть строками",
        ),
    ],
)
def test_normalize_timestamp_rejects_invalid_values(column, value, exception, message):
    frame = pd.DataFrame({column: [value]}, dtype=object)
    with pytest.raises(exception, match=message):
        Normalizer._normalize_timestamp(frame)


def test_normalize_dns_endpoints_assigns_roles_without_changing_original_addresses():
    frame = pd.DataFrame(
        [
            ("dns", 3, "request", "192.0.2.1", "192.0.2.53"),
            ("dns", 3, "response", "192.0.2.53", "192.0.2.1"),
            ("alert", 3, "request", "192.0.2.1", "192.0.2.53"),
            ("dns", pd.NA, "request", "192.0.2.1", "192.0.2.53"),
            ("dns", 3, "unknown", "192.0.2.1", "192.0.2.53"),
            ("dns", 3, "request", " \t", None),
            ("dns", 3, "response", 7, "192.0.2.1"),
            ("dns", 3, "request", np.nan, pd.NA),
            (pd.NA, 3, "request", "192.0.2.1", "192.0.2.53"),
        ],
        columns=["event_type", "dns.version", "dns.type", "src_ip", "dest_ip"],
        dtype=object,
    )
    originals = frame.copy()

    Normalizer._normalize_dns_endpoints(frame)

    client = "192.0.2.1"
    server = "192.0.2.53"
    missing = pd.NA
    expected = pd.DataFrame(
        {
            "dns_client_ip": [
                client,
                client,
                missing,
                missing,
                missing,
                missing,
                client,
                missing,
                missing,
            ],
            "dns_server_ip": [
                server,
                server,
                missing,
                missing,
                missing,
                missing,
                missing,
                missing,
                missing,
            ],
        },
        dtype="string",
    )
    pd.testing.assert_frame_equal(frame[expected.columns], expected)
    pd.testing.assert_frame_equal(frame[originals.columns], originals)


@pytest.mark.parametrize("version", [1, 2])
def test_normalize_reports_unsupported_legacy_dns_version(version):
    # README documents a compatibility error for EVE DNS v1 and v2.
    raw = pd.DataFrame(
        [
            {
                "event_type": "dns",
                "proto": "UDP",
                "src_ip": "192.0.2.1",
                "dest_ip": "192.0.2.53",
                "dns": {
                    "version": version,
                    "type": "query",
                    "rrname": "example.test",
                    "rrtype": "A",
                },
            }
        ]
    )
    with pytest.raises(
        ValueError, match=rf"Неподдерживаемый формат EVE DNS v{version}.*EVE DNS v3"
    ):
        Normalizer().normalize(raw)


@pytest.mark.parametrize("direction", ["query", "answer"])
def test_normalize_reports_legacy_dns_message_without_version(direction):
    raw = pd.DataFrame(
        [{"event_type": "dns", "dns": {"type": direction, "rrname": "example.test"}}]
    )
    with pytest.raises(ValueError, match=rf"EVE DNS v1/v2.*{direction}.*EVE DNS v3"):
        Normalizer().normalize(raw)


def test_normalize_limits_legacy_dns_validation_to_standalone_dns_events():
    raw = pd.DataFrame(
        [
            {"event_type": "alert", "dns": {"type": "answer", "version": 1}},
            {"event_type": "flow", "dns": {"type": "query", "version": 2}},
            {"event_type": "alert", "dns": {"type": "query"}},
            {"event_type": "dns", "dns": {"type": "request"}},
            {"event_type": "dns", "dns": {"type": "request", "version": 4}},
            {"event_type": "dns", "dns": {"type": "request", "version": 3}},
        ],
        dtype=object,
    ).assign(src_ip="192.0.2.1", dest_ip="192.0.2.53")

    result = Normalizer().normalize(raw)

    assert result["dns.version"].tolist() == [1, 2, pd.NA, pd.NA, 4, 3]
    assert result["dns_client_ip"].iloc[:-1].isna().all()
    assert result["dns_client_ip"].iloc[-1] == "192.0.2.1"
    assert result["dns_server_ip"].iloc[-1] == "192.0.2.53"

import json

import pandas as pd
import pytest

import suricata.reader
from suricata import SuricataLogReader


@pytest.mark.parametrize("relative", [False, True], ids=["absolute", "relative"])
def test_reader_loads_utf8_records_and_reports_metadata(
    tmp_path, monkeypatch, relative
):
    log_path = tmp_path / "eve.json"
    events = [
        {"event_type": "dns", "flow_id": 2**64 - 1, "dns": {"name": "пример"}},
        {"event_type": "alert", "flow_id": 2**53 + 1},
        {"event_type": "dns", "flow_id": 1},
        {"event_type": None},
    ]
    log_path.write_text(
        "\n\n".join(json.dumps(event, ensure_ascii=False) for event in events),
        encoding="utf-8",
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setattr(
        suricata.reader, "__file__", str(tmp_path / "suricata" / "reader.py")
    )

    reader = SuricataLogReader(log_path.name if relative else str(log_path))

    assert reader.path_suricata_log == log_path
    assert reader.event_count == 4
    assert reader.event_types == ["dns", "alert"]
    assert reader.columns == ["event_type", "flow_id", "dns"]
    assert not reader.is_empty
    frame = reader.dataframe_log_copy
    assert isinstance(frame, pd.DataFrame)
    assert frame.dtypes.eq(object).all()
    assert frame["flow_id"].iloc[:3].tolist() == [2**64 - 1, 2**53 + 1, 1]
    assert type(frame.at[0, "flow_id"]) is int
    assert pd.isna(frame.at[3, "flow_id"])
    assert frame.at[0, "dns"] == {"name": "пример"}


def test_reader_copies_nested_records_and_tabular_cells(tmp_path):
    log_path = tmp_path / "eve.json"
    log_path.write_text(
        '{"event_type":"dns","dns":{"queries":[{"rrname":"example.test"}]}}',
        encoding="utf-8",
    )
    reader = SuricataLogReader(str(log_path))
    copy = reader.dataframe_log_copy
    copy.at[0, "event_type"] = "alert"
    copy.at[0, "dns"]["queries"][0]["rrname"] = "changed.test"

    fresh = reader.dataframe_log_copy
    assert fresh.at[0, "event_type"] == "dns"
    assert fresh.at[0, "dns"]["queries"] == [{"rrname": "example.test"}]


@pytest.mark.parametrize("contents", ["", "  \n\t\n"])
def test_reader_reports_empty_log(tmp_path, contents):
    path = tmp_path / "empty.json"
    path.write_text(contents, encoding="utf-8")
    reader = SuricataLogReader(str(path))
    assert reader.is_empty
    assert reader.event_count == 0
    assert reader.event_types == []
    assert reader.columns == []
    pd.testing.assert_frame_equal(reader.dataframe_log_copy, pd.DataFrame())


def test_reader_requires_event_type_only_to_list_types(tmp_path):
    path = tmp_path / "eve.json"
    path.write_text('{"flow_id":1}', encoding="utf-8")
    reader = SuricataLogReader(str(path))
    assert reader.event_count == 1
    with pytest.raises(KeyError, match="event_type"):
        _ = reader.event_types


@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_reader_rejects_non_file_paths(tmp_path, kind):
    path = tmp_path / kind
    if kind == "directory":
        path.mkdir()
    with pytest.raises(FileNotFoundError, match="Не найден журнал Suricata") as error:
        SuricataLogReader(str(path))
    assert str(path) in str(error.value)


@pytest.mark.parametrize(
    ("bad_line", "exception", "message"),
    [
        (b'{"event_type":}', json.JSONDecodeError, "Expecting value"),
        (b"{} {}", json.JSONDecodeError, "Extra data"),
        (b"\xff", UnicodeDecodeError, "utf-8"),
        (b"[]", ValueError, "ожидается объект JSON"),
        (b"null", ValueError, "ожидается объект JSON"),
        (b"42", ValueError, "ожидается объект JSON"),
        (b'{"x": NaN}', ValueError, "Недопустимая константа JSON 'NaN'"),
        (b'{"x": Infinity}', ValueError, "Недопустимая константа JSON 'Infinity'"),
        (b'{"x": -Infinity}', ValueError, "Недопустимая константа JSON '-Infinity'"),
    ],
)
def test_read_events_reports_bad_record_location(
    tmp_path, bad_line, exception, message
):
    path = tmp_path / "broken.json"
    path.write_bytes(b'{"event_type":"dns"}\n\n' + bad_line + b"\n")

    with pytest.raises(exception, match=message) as error:
        SuricataLogReader(str(path))

    assert type(error.value) is exception
    assert str(path) in str(error.value)
    assert "строка 3" in str(error.value)


def test_reject_json_constant_names_the_rejected_token():
    with pytest.raises(ValueError, match="Недопустимая константа JSON 'NaN'"):
        SuricataLogReader._reject_json_constant("NaN")

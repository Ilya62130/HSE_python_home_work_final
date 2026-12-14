import hashlib
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import pytest

from enums import EventType
from suricata import SuricataLogAnalyzer, SuricataLogNormalizer, SuricataLogReader

DATA = Path(__file__).resolve().parents[1] / "data"
LOG = DATA / "eve_threat_intelligence_v3.json"
METADATA = json.loads(
    (DATA / "eve_threat_intelligence_metadata.json").read_text(encoding="utf-8")
)


def _reject_constant(value):
    raise ValueError(f"Недопустимая константа JSON {value}")


def _unique_keys(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Повторяющийся ключ JSON")
    return record


@pytest.fixture(scope="module")
def raw_records():
    with LOG.open(encoding="utf-8") as file:
        return [
            json.loads(
                line, parse_constant=_reject_constant, object_pairs_hook=_unique_keys
            )
            for line in file
        ]


@pytest.fixture(scope="module")
def ti_reader():
    return SuricataLogReader(str(LOG))


@pytest.fixture(scope="module")
def normalized(ti_reader):
    return SuricataLogNormalizer().normalize(ti_reader.dataframe_log_copy)


@pytest.fixture(scope="module")
def ti_analyzer(normalized):
    return SuricataLogAnalyzer(normalized)


@pytest.fixture(scope="module")
def detections(ti_analyzer):
    return ti_analyzer.detect_dns_anomalies() | ti_analyzer.detect_port_scanning()


def test_dataset_structure_and_digest(raw_records):
    payload = LOG.read_bytes().replace(b"\r\n", b"\n")
    assert METADATA["dataset_sha256_line_endings"] == "LF"
    assert b"\r" not in payload
    lines = payload.splitlines()
    assert len(lines) == len(set(lines)) == len(raw_records) == 50_000
    assert payload.endswith(b"\n")
    assert hashlib.sha256(payload).hexdigest().upper() == METADATA["dataset_sha256"]
    assert len(payload) == METADATA["dataset_info"]["size_bytes"]
    assert METADATA["suricata_version"] == "8.0.8"
    assert METADATA["dns_format_version"] == 3
    assert METADATA["dataset_info"]["capture"] is False
    counts = Counter(event["event_type"] for event in raw_records)
    assert counts == METADATA["event_type_statistics"]
    assert set(counts) == {event_type.value for event_type in EventType}
    for event in raw_records:
        assert isinstance(event[event["event_type"]], dict)
        assert type(event["flow_id"]) is int
        assert 0 < event["flow_id"] < 2**51
        for column in ("src_port", "dest_port"):
            assert type(event[column]) is int
            assert 0 < event[column] <= 65_535


def test_record_blocks_cover_every_event_and_match_distribution(raw_records):
    counts = Counter(event["flow_id"] for event in raw_records)
    category_counts = Counter()
    assigned = set()
    for block in METADATA["record_blocks"].values():
        first, last = block["flow_id_range_inclusive"]
        keys = set(range(first, last + 1))
        assert assigned.isdisjoint(keys)
        assert keys <= counts.keys()
        assigned.update(keys)
        size = sum(counts[flow_id] for flow_id in keys)
        assert size == block["event_count"]
        category_counts[block["category"]] += size
    assert assigned == counts.keys()
    assert category_counts == {
        "normal": 37_500,
        "suspicious": 10_000,
        "boundary": 2_500,
    }
    assert METADATA["traffic_distribution"] == {
        category: {"event_count": count, "percent": count * 100 // len(raw_records)}
        for category, count in category_counts.items()
    }


def _direction(event):
    return (
        event["src_ip"],
        event["src_port"],
        event["dest_ip"],
        event["dest_port"],
    )


def test_flow_consistency_and_dns_v3_transactions(raw_records):
    groups = defaultdict(list)
    timestamps = []
    for event in raw_records:
        timestamps.append(datetime.fromisoformat(event["timestamp"]))
        groups[event["flow_id"]].append(event)
    assert timestamps == sorted(timestamps)
    assert all(value.utcoffset() == UTC.utcoffset(None) for value in timestamps)
    assert timestamps[0] == datetime.fromisoformat(
        METADATA["dataset_info"]["timestamp_min"]
    )
    assert timestamps[-1] == datetime.fromisoformat(
        METADATA["dataset_info"]["timestamp_max"]
    )
    protocols = set()
    empty_queries = multi_queries = 0
    for events in groups.values():
        assert sum(event["event_type"] == "flow" for event in events) == 1
        flow_event = events[-1]
        assert flow_event["event_type"] == "flow"
        flow = flow_event["flow"]
        direction = _direction(flow_event)
        reverse = (*direction[2:], *direction[:2])
        assert all(
            event["proto"] == flow_event["proto"]
            and event.get("app_proto") == flow_event.get("app_proto")
            for event in events
        )
        begin = datetime.fromisoformat(flow["start"])
        end = datetime.fromisoformat(flow["end"])
        assert end == datetime.fromisoformat(flow_event["timestamp"])
        assert flow["age"] == int((end - begin).total_seconds())
        assert all(
            begin <= datetime.fromisoformat(e["timestamp"]) <= end for e in events
        )
        assert all(
            _direction(event)
            == (
                reverse
                if event["event_type"] == "fileinfo"
                or event.get("dns", {}).get("type") == "response"
                else direction
            )
            for event in events
        )
        for side in ("toserver", "toclient"):
            packets = flow[f"pkts_{side}"]
            bytes_count = flow[f"bytes_{side}"]
            assert type(packets) is type(bytes_count) is int
            assert 0 <= packets <= bytes_count <= 2**64 - 1
            assert (packets == 0) == (bytes_count == 0)
        alerts = [event["alert"] for event in events if event["event_type"] == "alert"]
        assert flow["alerted"] == bool(alerts)
        for alert in alerts:
            assert alert["signature"].startswith("[TRAINING SIMULATION]")
            assert "synthetic" in alert["metadata"]["tag"]
        if any(event["event_type"] == "fileinfo" for event in events):
            http = next(event for event in events if event["event_type"] == "http")
            for event in events:
                if event["event_type"] == "fileinfo":
                    assert event["fileinfo"]["tx_id"] == http["tx_id"]
                    assert event["fileinfo"]["stored"] is False
                    assert event["fileinfo"]["size"] == http["http"]["length"]
        if flow_event.get("app_proto") != "dns":
            continue
        request, response = [
            event["dns"] for event in events if event["event_type"] == "dns"
        ]
        protocols.add(flow_event["proto"])
        assert request["version"] == response["version"] == 3
        assert (request["type"], response["type"]) == ("request", "response")
        assert request["id"] == response["id"]
        assert request["tx_id"] != response["tx_id"]
        assert request.get("queries") == response.get("queries")
        assert not {"rrname", "rrtype", "query", "answer"}.intersection(
            request | response
        )
        questions = request.get("queries", [])
        assert all(q["rrname"] and q["rrtype"] in {"A", "AAAA"} for q in questions)
        empty_queries += not questions
        multi_queries += len(questions) > 1
        for answer in response.get("answers", []):
            assert answer["rrname"] in {q["rrname"] for q in questions}
            assert ipaddress.ip_address(answer["rdata"]).version == (
                6 if answer["rrtype"] == "AAAA" else 4
            )
    assert protocols == {"UDP", "TCP"}
    assert empty_queries >= 2
    assert multi_queries >= 2


def test_ioc_and_ordinary_inventories_are_distinct_and_present(raw_records):
    ips = {
        ipaddress.ip_address(event[key])
        for event in raw_records
        for key in ("src_ip", "dest_ip")
    }
    names = {
        question["rrname"]
        for event in raw_records
        for question in event.get("dns", {}).get("queries", [])
    }
    names.update(event["http"]["hostname"] for event in raw_records if "http" in event)
    names.update(
        event["tls"]["sni"] for event in raw_records if "sni" in event.get("tls", {})
    )
    inventories = METADATA["ioc_inventory"], METADATA["normal_traffic_sources"]
    expected = ({"ip": 50, "domain": 50}, {"ip": 30, "domain": 30})
    for objects, counts in zip(inventories, expected, strict=True):
        assert Counter(obj["type"] for obj in objects) == counts
        assert len({obj["value"] for obj in objects}) == len(objects)
    assert {obj["value"] for obj in inventories[0]}.isdisjoint(
        obj["value"] for obj in inventories[1]
    )
    for obj in (*inventories[0], *inventories[1]):
        if obj["type"] == "ip":
            address = ipaddress.ip_address(obj["value"])
            assert address.is_global
            assert address in ips
        else:
            assert obj["value"] in names
    for obj in inventories[0]:
        source = METADATA["ioc_sources"][obj["source"]]
        assert obj["source_license"] == source["license"]
        assert obj["source_record_url"].startswith(source["dataset_url"])
        assert "актуальный статус не проверялся" in obj["current_status"]
    assert sum(address.is_private for address in ips) == 200
    assert {address.version for address in ips} == {4, 6}
    assert len(ips) == METADATA["dataset_info"]["unique_flow_endpoint_ips"] == 280
    assert len(names) == METADATA["dataset_info"]["unique_network_names"]


def test_reader_normalizer_and_analyzer_preserve_full_log(
    raw_records, ti_reader, normalized, ti_analyzer
):
    assert ti_reader.event_count == METADATA["event_count"] == 50_000
    assert not ti_reader.is_empty
    assert ti_reader.path_suricata_log == LOG
    assert set(ti_reader.event_types) == set(METADATA["event_type_statistics"])
    assert ti_analyzer.get_event_statistics() == METADATA["event_type_statistics"]
    assert len(normalized) == 50_000
    assert normalized.dtypes.astype(str)[
        [
            "flow_id",
            "src_port",
            "dest_port",
            "dns.version",
            "dns.id",
            "dns.tx_id",
            "flow.bytes_toserver",
            "event_type",
            "src_ip",
        ]
    ].tolist() == [
        "UInt64",
        "UInt16",
        "UInt16",
        "UInt8",
        "UInt16",
        "UInt64",
        "UInt64",
        "string",
        "string",
    ]
    assert normalized["flow_id"].tolist() == [event["flow_id"] for event in raw_records]
    assert normalized["timestamp"].tolist() == [
        datetime.fromisoformat(event["timestamp"]) for event in raw_records
    ]
    for column in ("timestamp", "flow.start", "flow.end"):
        assert str(normalized[column].dt.tz) == "UTC"
    alerts = ti_analyzer.get_alerts()
    assert len(alerts) == METADATA["event_type_statistics"]["alert"]
    assert alerts["event_type"].eq(EventType.ALERT).all()
    assert (
        len(ti_analyzer.get_events_by_type(EventType.DNS))
        == METADATA["event_type_statistics"]["dns"]
    )
    assert ti_analyzer.get_events_by_type("other").empty
    for column, top in (
        ("src_ip", ti_analyzer.get_top_source_ips),
        ("dest_ip", ti_analyzer.get_top_destination_ips),
    ):
        independent = Counter(event[column] for event in raw_records)
        assert top(len(independent)) == independent
        assert len(top(5)) == 5
        assert list(top(5).values()) == sorted(independent.values(), reverse=True)[:5]


def test_scenario_inventory_covers_each_detector_and_references_inputs():
    cases_by_detector = defaultdict(set)
    positive = defaultdict(int)
    for case in METADATA["detection_scenarios"]:
        assert case["record_block"] in METADATA["record_blocks"]
        assert case["thresholds"] and case["input_metrics"]
        cases_by_detector[case["detector"]].add(case["case"])
        if case["case"] == "positive":
            assert case["expected_rows"]
            positive[case["detector"]] += 1
        elif case["case"] == "negative":
            assert not case["expected_rows"]
    assert len(cases_by_detector) == len(positive) == 9
    assert all(
        kinds == {"positive", "negative", "boundary"}
        for kinds in cases_by_detector.values()
    )
    assert METADATA["expected_detections"]["scenario_count"] == len(
        METADATA["detection_scenarios"]
    )


def _result_scope(result, rules):
    mask = pd.Series(True, index=result.index)
    for label, value in rules["equals"].items():
        mask &= result[label].eq(value)
    if "time_window" in rules:
        window = rules["time_window"]
        times = result[window["column"]]
        mask &= times.ge(pd.Timestamp(window["start_inclusive"]))
        mask &= times.lt(pd.Timestamp(window["end_exclusive"]))
    return result.loc[mask]


@pytest.mark.parametrize("case", METADATA["detection_scenarios"], ids=lambda c: c["id"])
def test_detector_matches_independently_specified_scenario(case, detections):
    result = _result_scope(detections[case["detector"]], case["result_selector"])
    expected = case["expected_rows"]
    assert len(result) == len(expected)
    if not expected:
        return
    selected_columns = list(expected[0])
    for row, specification in zip(
        result[selected_columns].to_dict("records"), expected, strict=True
    ):
        for column, value in specification.items():
            if column in {"timestamp", "flow.start"}:
                assert row[column] == pd.Timestamp(value)
            elif isinstance(value, float):
                assert row[column] == pytest.approx(value, rel=1e-10, abs=1e-10)
            else:
                assert row[column] == value


def test_published_iocs_are_in_results_and_across_event_types(detections, raw_records):
    for reference in METADATA["expected_detections"]["positive_ioc_result_cases"]:
        assert any(
            item["value"] == reference["value"]
            and item["type"] == reference["ioc_type"]
            for item in METADATA["ioc_inventory"]
        )
        assert (
            detections[reference["detector"]][reference["column"]]
            .eq(reference["value"])
            .any()
        )
    repeated_ip = METADATA["correlation_cases"]["repeated_ip"]
    repeated_domain = METADATA["correlation_cases"]["repeated_domain"]
    assert {
        event["event_type"]
        for event in raw_records
        if repeated_ip in {event["src_ip"], event["dest_ip"]}
    } >= {"alert", "flow"}
    assert {
        event["event_type"]
        for event in raw_records
        if event.get("tls", {}).get("sni") == repeated_domain
        or any(
            q["rrname"] == repeated_domain
            for q in event.get("dns", {}).get("queries", [])
        )
    } >= {"dns", "tls"}

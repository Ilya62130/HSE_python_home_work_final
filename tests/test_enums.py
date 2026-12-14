import json
from enum import StrEnum

import pandas as pd
import pytest

import suricata
from enums import (
    DnsMessageType,
    DnsResponseCode,
    EventType,
    LogColumnName,
    TransportProtocol,
)
from suricata.analyzer import SuricataLogAnalyzer
from suricata.normalizer import SuricataLogNormalizer
from suricata.reader import SuricataLogReader


@pytest.mark.parametrize(
    ("enum", "members"),
    [
        (
            EventType,
            {
                "ALERT": "alert",
                "DNS": "dns",
                "HTTP": "http",
                "FLOW": "flow",
                "TLS": "tls",
                "ANOMALY": "anomaly",
                "FILEINFO": "fileinfo",
            },
        ),
        (TransportProtocol, {"TCP": "TCP", "UDP": "UDP"}),
        (DnsMessageType, {"REQUEST": "request", "RESPONSE": "response"}),
        (
            DnsResponseCode,
            {
                "NOERROR": "NOERROR",
                "NXDOMAIN": "NXDOMAIN",
                "SERVFAIL": "SERVFAIL",
                "REFUSED": "REFUSED",
                "FORMERR": "FORMERR",
                "NOTIMP": "NOTIMP",
            },
        ),
        (
            LogColumnName,
            {
                "TIMESTAMP": "timestamp",
                "FLOW_ID": "flow_id",
                "TX_ID": "tx_id",
                "EVENT_TYPE": "event_type",
                "SOURCE_IP": "src_ip",
                "SOURCE_PORT": "src_port",
                "DESTINATION_IP": "dest_ip",
                "DESTINATION_PORT": "dest_port",
                "PROTOCOL": "proto",
                "HTTP": "http",
                "ALERT": "alert",
                "DNS": "dns",
                "FLOW": "flow",
                "APP_PROTO": "app_proto",
                "INTERFACE_ID": "in_iface",
                "VLAN_ID": "vlan",
                "HTTP_STATUS": "http.status",
                "ALERT_GID": "alert.gid",
                "ALERT_SIGNATURE_ID": "alert.signature_id",
                "ALERT_REVISION": "alert.rev",
                "ALERT_SEVERITY": "alert.severity",
                "FLOW_PKTS_TOSERVER": "flow.pkts_toserver",
                "FLOW_PKTS_TOCLIENT": "flow.pkts_toclient",
                "FLOW_BYTES_TOSERVER": "flow.bytes_toserver",
                "FLOW_BYTES_TOCLIENT": "flow.bytes_toclient",
                "DNS_VERSION": "dns.version",
                "DNS_TYPE": "dns.type",
                "DNS_ID": "dns.id",
                "DNS_TX_ID": "dns.tx_id",
                "DNS_OPCODE": "dns.opcode",
                "DNS_RCODE": "dns.rcode",
                "DNS_QUERIES": "dns.queries",
                "DNS_ANSWERS": "dns.answers",
                "DNS_CLIENT_IP": "dns_client_ip",
                "DNS_SERVER_IP": "dns_server_ip",
                "FLOW_START": "flow.start",
                "FLOW_END": "flow.end",
                "DNS_RRNAME": "dns.rrname",
                "DNS_RRTYPE": "dns.rrtype",
            },
        ),
    ],
)
def test_eve_enum_members_are_string_values(enum, members):
    assert issubclass(enum, StrEnum)
    assert {name: member.value for name, member in enum.__members__.items()} == members
    for name, value in members.items():
        member = enum[name]
        assert isinstance(member, str)
        assert member == value
        assert str(member) == f"{member}" == value
        assert type(member.value) is str
        assert {member: name}[value] == name
        assert enum(value) is member
        assert json.loads(json.dumps(member)) == value
        assert json.loads(json.dumps({member: member})) == {value: value}


@pytest.mark.parametrize("dtype", ["object", "string", "str", "category"])
def test_pandas_looks_up_existing_columns_and_compares_enum_values(dtype):
    column = LogColumnName.EVENT_TYPE
    member = EventType.DNS
    raw = pd.Series(["dns", "alert", None], dtype=dtype)
    frame = pd.DataFrame({column.value: raw})

    pd.testing.assert_series_equal(frame[column], frame.loc[:, column.value])
    mask = frame[column].eq(member)
    pd.testing.assert_series_equal(mask, frame[column.value].eq(member.value))
    assert frame.loc[mask, column].tolist() == ["dns"]
    assert frame[column].value_counts().get(member) == 1


def test_suricata_package_exports_public_classes():
    public = {
        "SuricataLogAnalyzer": SuricataLogAnalyzer,
        "SuricataLogNormalizer": SuricataLogNormalizer,
        "SuricataLogReader": SuricataLogReader,
    }
    assert set(suricata.__all__) == set(public)
    for name, cls in public.items():
        assert getattr(suricata, name) is cls

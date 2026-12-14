"""Имена столбцов, типы событий, протоколы и коды DNS в журнале EVE."""

from enum import StrEnum


class LogColumnName(StrEnum):
    """Перечисляет имена используемых столбцов журнала Suricata."""

    TIMESTAMP = "timestamp"
    FLOW_ID = "flow_id"
    TX_ID = "tx_id"
    EVENT_TYPE = "event_type"
    SOURCE_IP = "src_ip"
    SOURCE_PORT = "src_port"
    DESTINATION_IP = "dest_ip"
    DESTINATION_PORT = "dest_port"
    PROTOCOL = "proto"
    HTTP = "http"
    ALERT = "alert"
    DNS = "dns"
    FLOW = "flow"
    APP_PROTO = "app_proto"
    INTERFACE_ID = "in_iface"
    VLAN_ID = "vlan"
    HTTP_STATUS = "http.status"
    ALERT_GID = "alert.gid"
    ALERT_SIGNATURE_ID = "alert.signature_id"
    ALERT_REVISION = "alert.rev"
    ALERT_SEVERITY = "alert.severity"
    FLOW_PKTS_TOSERVER = "flow.pkts_toserver"
    FLOW_PKTS_TOCLIENT = "flow.pkts_toclient"
    FLOW_BYTES_TOSERVER = "flow.bytes_toserver"
    FLOW_BYTES_TOCLIENT = "flow.bytes_toclient"
    DNS_VERSION = "dns.version"
    DNS_TYPE = "dns.type"
    DNS_ID = "dns.id"
    DNS_TX_ID = "dns.tx_id"
    DNS_OPCODE = "dns.opcode"
    DNS_RCODE = "dns.rcode"
    DNS_QUERIES = "dns.queries"
    DNS_ANSWERS = "dns.answers"
    DNS_CLIENT_IP = "dns_client_ip"
    DNS_SERVER_IP = "dns_server_ip"
    FLOW_START = "flow.start"
    FLOW_END = "flow.end"

    # Производные столбцы представления DNS-вопросов.
    DNS_RRNAME = "dns.rrname"
    DNS_RRTYPE = "dns.rrtype"


class EventType(StrEnum):
    """Перечисляет типы событий журнала Suricata."""

    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    FLOW = "flow"
    TLS = "tls"
    ANOMALY = "anomaly"
    FILEINFO = "fileinfo"


class TransportProtocol(StrEnum):
    """Перечисляет транспортные протоколы, используемые при анализе EVE."""

    TCP = "TCP"
    UDP = "UDP"


class DnsMessageType(StrEnum):
    """Перечисляет типы DNS-сообщений в EVE DNS v3."""

    REQUEST = "request"
    RESPONSE = "response"


class DnsResponseCode(StrEnum):
    """Перечисляет основные коды ответов DNS."""

    NOERROR = "NOERROR"
    NXDOMAIN = "NXDOMAIN"
    SERVFAIL = "SERVFAIL"
    REFUSED = "REFUSED"
    FORMERR = "FORMERR"
    NOTIMP = "NOTIMP"

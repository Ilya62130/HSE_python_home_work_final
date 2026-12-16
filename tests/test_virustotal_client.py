import json
import logging
import socket
from dataclasses import FrozenInstanceError, replace
from unittest.mock import MagicMock, Mock
from urllib.parse import urlsplit

import idna
import pytest
import requests
from requests import exceptions as http_errors

import virustotal
from configuration import VirusTotalConfiguration
from virustotal.client import VirusTotalClient

API = "https://www.virustotal.com/api/v3"
REPORT_URL = f"{API}/domains/example.test"
NOT_FOUND = b'{"error":{"code":"NotFoundError"}}'
API_KEY = "fixture-only-vt-key-64d528"
PRIVATE_MARKER = "fixture-only-private-value-a67d5b"
LOGGER = "virustotal.client"
REPORT_METHODS = [
    ("get_ip_report", "_validate_ip", "url_ip", "ip_addresses", "192.0.2.1"),
    ("get_domain_report", "_validate_domain", "url_domain", "domains", "example.test"),
    ("get_file_report", "_validate_hash", "url_hash", "files", "ab" * 16),
]


@pytest.fixture
def vt_configuration():
    return VirusTotalConfiguration(
        api_key=f" {API_KEY} ",
        url_ip=f"{API}/ip_addresses/",
        url_domain=f"{API}/domains/",
        url_hash=f"{API}/files/",
        url_upload=f"{API}/files",
    )


@pytest.fixture
def session_factory(monkeypatch):
    session = MagicMock(spec=requests.Session)
    session.headers = requests.utils.default_headers()
    session.get.side_effect = AssertionError("configure a synthetic response")
    factory = Mock(return_value=session)
    monkeypatch.setattr(requests, "Session", factory)
    return factory


@pytest.fixture
def client(session_factory, vt_configuration):
    return VirusTotalClient(vt_configuration, timeout=1.25)


@pytest.fixture(autouse=True)
def check_log_redaction(caplog):
    caplog.set_level(logging.DEBUG, logger=LOGGER)
    yield
    log_data = [
        (record.getMessage(), record.args, record.exc_text)
        for phase in ("setup", "call", "teardown")
        for record in caplog.get_records(phase)
        if record.name == LOGGER
    ]
    for secret in (API_KEY, PRIVATE_MARKER, "x-apikey"):
        assert secret not in repr(log_data).lower()


@pytest.fixture
def report_payload():
    return {
        "data": {
            "id": "example.test",
            "type": "domain",
            "attributes": {"nested": ["synthetic", {"value": 1}]},
            "links": {"self": REPORT_URL},
        },
        "meta": {"fixture": True},
    }


def http_response(status=200, body=b"", *, url=REPORT_URL):
    response = requests.Response()
    response.status_code = status
    response.reason = "Synthetic response"
    response.url = url
    response.encoding = "utf-8"
    response._content = body
    response._content_consumed = True
    return response


def stub_get(session, response):
    session.get.side_effect = None
    session.get.return_value = response


def assert_client_log(caplog, level, fragment):
    records = [record for record in caplog.records if record.name == LOGGER]
    assert [record.levelno for record in records] == [level]
    assert fragment in records[0].getMessage().lower()


def test_network_guard_is_active(forbid_network):
    assert socket.getaddrinfo is socket.gethostbyname
    assert socket.getaddrinfo is socket.socket.connect
    assert socket.socket.connect is socket.socket.connect_ex


def test_package_exports_client():
    assert getattr(virustotal, "VirusTotalClient", None) is VirusTotalClient


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, 10.0),
        ({"timeout": 4}, 4.0),
        ({"timeout": 1.25}, 1.25),
        ({"timeout": 5e-324}, 5e-324),
    ],
)
def test_constructor_configures_one_session(
    vt_configuration, session_factory, kwargs, expected
):
    client = VirusTotalClient(vt_configuration, **kwargs)
    session_factory.assert_called_once_with()
    assert client._session is session_factory.return_value
    assert client._configuration is vt_configuration
    assert type(client._timeout) is float
    assert client._timeout == expected

    standard_headers = requests.utils.default_headers()
    standard_headers.update({"x-apikey": API_KEY, "Accept": "application/json"})
    assert client._session.headers == standard_headers
    assert vt_configuration.api_key == f" {API_KEY} "
    assert API_KEY not in repr(vt_configuration)
    with pytest.raises(FrozenInstanceError):
        vt_configuration.api_key = "different"
    assert not client._session.mock_calls


@pytest.mark.parametrize("value", [None, {}, "config", object()])
def test_constructor_rejects_non_configuration(value, session_factory):
    with pytest.raises(TypeError):
        VirusTotalClient(value)
    session_factory.assert_not_called()


def test_constructor_accepts_unpadded_api_key(vt_configuration, session_factory):
    config = replace(vt_configuration, api_key=API_KEY)
    client = VirusTotalClient(config)
    assert client._session.headers["x-apikey"] == config.api_key == API_KEY
    session_factory.assert_called_once_with()


@pytest.mark.parametrize(
    ("key", "error"),
    [
        ("", ValueError),
        (" \t ", ValueError),
        (None, TypeError),
        (17, TypeError),
        (True, TypeError),
        pytest.param("fake\nkey", ValueError, id="lf"),
        pytest.param("fake\rkey", ValueError, id="cr"),
        pytest.param("fake\x00key", ValueError, id="nul"),
        pytest.param("fake\x7fkey", ValueError, id="del"),
        pytest.param("fake\u2603key", ValueError, id="non-latin-1"),
        pytest.param("fake key", ValueError, id="interior-space"),
        pytest.param("\tfake-key", ValueError, id="leading-tab"),
        pytest.param("fake-key\n", ValueError, id="trailing-line-feed"),
        pytest.param("clé", ValueError, id="non-ascii-latin-1"),
    ],
)
def test_constructor_rejects_invalid_api_key(
    vt_configuration, session_factory, key, error
):
    config = replace(vt_configuration, api_key=key)
    with pytest.raises(error) as caught:
        VirusTotalClient(config)
    if key and isinstance(key, str):
        assert key not in str(caught.value)
    assert config.api_key == key
    session_factory.assert_not_called()


@pytest.mark.parametrize(
    ("timeout", "error"),
    [
        (0, ValueError),
        (-1, ValueError),
        (-0.25, ValueError),
        (True, TypeError),
        (False, TypeError),
        (None, TypeError),
        ("2.5", TypeError),
        (float("nan"), ValueError),
        (float("inf"), ValueError),
        (-float("inf"), ValueError),
        pytest.param(10**400, ValueError, id="out-of-float-range"),
    ],
)
def test_constructor_rejects_invalid_timeout(
    vt_configuration, session_factory, timeout, error
):
    with pytest.raises(error):
        VirusTotalClient(vt_configuration, timeout=timeout)
    session_factory.assert_not_called()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        (" \t192.0.2.1\n", "192.0.2.1"),
        ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("2001:DB8::A", "2001:db8::a"),
        ("10.0.0.1", "10.0.0.1"),
        ("240.0.0.1", "240.0.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("169.254.0.1", "169.254.0.1"),
        ("fd00::1", "fd00::1"),
        ("::1", "::1"),
        ("fe80::1", "fe80::1"),
    ],
)
def test_validate_ip_normalizes_without_filtering(value, expected):
    assert VirusTotalClient._validate_ip(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "  ",
        "192.0.2.256",
        "192.0.2",
        "2001:::1",
        "2001:db8::gg",
        "example.test",
        "https://192.0.2.1",
        "192.000.2.1",
        "192.0.2.0/24",
        "2001:db8::/32",
        "192.0.2.1:443",
        "[2001:db8::1]",
        "[2001:db8::1]:443",
        "fe80::1%",
    ],
)
def test_validate_ip_rejects_invalid_text(value):
    with pytest.raises(ValueError) as caught:
        VirusTotalClient._validate_ip(value)
    assert isinstance(caught.value.__cause__, ValueError)


def test_validate_ip_preserves_supported_ipaddress_zone_syntax():
    assert VirusTotalClient._validate_ip("FE80::1%eth0") == "fe80::1%eth0"


@pytest.mark.parametrize(
    "validator", ["_validate_ip", "_validate_domain", "_validate_hash"]
)
@pytest.mark.parametrize("value", [None, True, 123, b"example.test"])
def test_validators_reject_non_text(validator, value):
    with pytest.raises(TypeError):
        getattr(VirusTotalClient, validator)(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example.test", "example.test"),
        ("WWW.Sub.Example.TEST", "www.sub.example.test"),
        (" \tEXAMPLE.TEST. \n", "example.test"),
        ("bücher.test", "xn--bcher-kva.test"),
        ("XN--BCHER-KVA.TEST", "xn--bcher-kva.test"),
        ("bu\u0308cher.test", "xn--bcher-kva.test"),
        ("ＢÜＣＨＥＲ。test．sub｡", "xn--bcher-kva.test.sub"),
        ("faß.test", "xn--fa-hia.test"),
    ],
)
def test_validate_domain_normalizes_idna(value, expected):
    assert VirusTotalClient._validate_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "example..test",
        ".example.test",
        "example.test..",
        "bad name.test",
        "_srv.example.test",
        "-example.test",
        "example-.test",
        "example!.test",
        "2001:db8::1",
        "https://example.test",
        "example.test:443",
        "example.test/path",
        "example.test?x=1",
        "example.test#section",
        "xn--.test",
    ],
)
def test_validate_domain_chains_idna_error(value):
    with pytest.raises(ValueError) as caught:
        VirusTotalClient._validate_domain(value)
    assert isinstance(caught.value.__cause__, idna.IDNAError)


@pytest.mark.parametrize("value", ["", "  ", "localhost", "192.0.2.1", "192.0.2.1."])
def test_validate_domain_rejects_empty_single_label_and_ip(value):
    with pytest.raises(ValueError):
        VirusTotalClient._validate_domain(value)


def test_validate_domain_sets_explicit_idna_rules(monkeypatch):
    encode = Mock(wraps=idna.encode)
    monkeypatch.setattr(idna, "encode", encode)
    assert VirusTotalClient._validate_domain(" bücher.test ") == "xn--bcher-kva.test"
    encode.assert_called_once_with("bücher.test", uts46=True, std3_rules=True)


@pytest.mark.parametrize("trailing_dot", ["", "."])
def test_validate_domain_accepts_maximum_ascii_length(trailing_dot):
    domain = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    assert len(domain) == 253
    assert VirusTotalClient._validate_domain(domain + trailing_dot) == domain


@pytest.mark.parametrize("trailing_dot", ["", "."])
def test_validate_domain_rejects_oversize_ascii_name(trailing_dot):
    domain = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])
    assert len(domain) == 254
    with pytest.raises(ValueError) as caught:
        VirusTotalClient._validate_domain(domain + trailing_dot)
    assert isinstance(caught.value.__cause__, idna.IDNAError)


def test_validate_domain_rejects_oversize_ascii_label():
    with pytest.raises(ValueError) as caught:
        VirusTotalClient._validate_domain(f"{'a' * 64}.test")
    assert isinstance(caught.value.__cause__, idna.IDNAError)


def test_validate_domain_applies_length_limits_after_punycode():
    unicode_label = "é" * 57
    label = VirusTotalClient._validate_domain(f"{unicode_label}.test").split(".")[0]
    assert label.startswith("xn--")
    assert len(label) == 63
    base = ".".join([unicode_label] * 3)
    assert len(VirusTotalClient._validate_domain(f"{base}.{'a' * 61}")) == 253
    for value in (f"{unicode_label}é.test", f"{base}.{'a' * 62}"):
        with pytest.raises(ValueError) as caught:
            VirusTotalClient._validate_domain(value)
        assert isinstance(caught.value.__cause__, idna.IDNAError)


@pytest.mark.parametrize("length", [32, 40, 64], ids=["md5", "sha1", "sha256"])
@pytest.mark.parametrize("pair", ["a0", "AF", "Ab"])
def test_validate_hash_normalizes_supported_algorithms(length, pair):
    raw_hash = pair * (length // 2)
    assert VirusTotalClient._validate_hash(f" \t{raw_hash}\n") == raw_hash.lower()


@pytest.mark.parametrize("length", [1, 31, 33, 39, 41, 63, 65, 128])
def test_validate_hash_rejects_wrong_lengths(length):
    with pytest.raises(ValueError):
        VirusTotalClient._validate_hash("a" * length)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "  ",
        *(
            "a" * 15 + char + "a" * 16
            for char in (" ", "\t", "\n", "g", "а", "Ａ", "١")
        ),
    ],
)
def test_validate_hash_rejects_empty_or_non_ascii_hex(value):
    with pytest.raises(ValueError):
        VirusTotalClient._validate_hash(value)


@pytest.mark.parametrize(
    ("raw_url", "expected_url"),
    [
        (REPORT_URL, REPORT_URL),
        (REPORT_URL.replace("https://www", "HTTPS://WWW"), REPORT_URL),
        (
            "https://www.virustotal.com:443/api/v3/domains/example.test",
            "https://www.virustotal.com:443/api/v3/domains/example.test",
        ),
    ],
)
def test_request_returns_full_payload_and_passes_get_options(
    client, report_payload, raw_url, expected_url, caplog
):
    response = http_response(body=json.dumps(report_payload).encode("utf-8"))
    stub_get(client._session, response)
    assert client._request(raw_url) == report_payload
    client._session.get.assert_called_once_with(
        expected_url, timeout=1.25, allow_redirects=False
    )
    assert not [record for record in caplog.records if record.name == LOGGER]


@pytest.mark.parametrize(
    ("raw_url", "error"),
    [
        ("", ValueError),
        (" \t ", ValueError),
        (f" \t{REPORT_URL} \n", ValueError),
        (f"{REPORT_URL}?", ValueError),
        (f"{REPORT_URL}#", ValueError),
        (f"{API}/domains//example.test", ValueError),
        (f"{API}/domains/example.test/", ValueError),
        (f"{API}/domains/.", ValueError),
        (f"{API}/unknown/example.test", ValueError),
        (None, TypeError),
        (3, TypeError),
        (True, TypeError),
        (b"https://example.test", TypeError),
        (REPORT_URL.replace("https:", "http:"), ValueError),
        ("//www.virustotal.com/api/v3/domains/example.test", ValueError),
        ("https://example.test/api/v3/domains/example.test", ValueError),
        ("https://www.virustota1.com/api/v3/domains/example.test", ValueError),
        (
            "https://www.virustotal.com.example.test/api/v3/domains/example.test",
            ValueError,
        ),
        ("https://www.virustotal.com:8443/api/v3/domains/example.test", ValueError),
        ("https://www.virustotal.com:65536/api/v3/domains/example.test", ValueError),
        ("https://www.virustotal.com:port/api/v3/domains/example.test", ValueError),
        ("https://visitor@www.virustotal.com/api/v3/domains/example.test", ValueError),
        (
            "https://visitor:fake@www.virustotal.com/api/v3/domains/example.test",
            ValueError,
        ),
        ("https://@www.virustotal.com/api/v3/domains/example.test", ValueError),
        ("https://:@www.virustotal.com/api/v3/domains/example.test", ValueError),
        ("https://:fake@www.virustotal.com/api/v3/domains/example.test", ValueError),
        ("https://www.virustotal.com", ValueError),
        ("https://www.virustotal.com/api/v2/domains/example.test", ValueError),
        ("https://www.virustotal.com/api/v3", ValueError),
        ("https://www.virustotal.com/reports/example.test", ValueError),
    ],
)
def test_request_rejects_invalid_url_before_get(client, raw_url, error):
    with pytest.raises(error):
        client._request(raw_url)
    client._session.get.assert_not_called()


@pytest.mark.parametrize(
    ("url", "expected_path"),
    [
        (REPORT_URL, "/api/v3/domains/example.test"),
        (f"{API}/domains/./example.test", "/api/v3/domains/example.test"),
        (f"{API}/domains/ex%61mple.test", "/api/v3/domains/example.test"),
        (
            f"{API}/domains/example.test?view=brief#details",
            "/api/v3/domains/example.test?view=brief",
        ),
    ],
)
def test_requests_preparation_keeps_official_origin(client, url, expected_path):
    parsed = urlsplit(url)
    prepared = requests.Request("GET", url, headers=client._session.headers).prepare()
    destination = urlsplit(prepared.url)
    assert (
        (destination.scheme, destination.hostname, destination.port)
        == (parsed.scheme, parsed.hostname, parsed.port)
        == ("https", "www.virustotal.com", None)
    )
    assert prepared.path_url == expected_path
    assert prepared.headers["x-apikey"] == API_KEY
    if url != REPORT_URL:
        with pytest.raises(ValueError):
            client._request(url)
    client._session.get.assert_not_called()


def test_request_rejects_url_changed_by_requests_before_get(client, monkeypatch):
    prepared = requests.Request("GET", REPORT_URL).prepare()
    prepared.url = f"{API}/domains/another.test"
    monkeypatch.setattr(requests.Request, "prepare", Mock(return_value=prepared))

    with pytest.raises(ValueError, match="подготовке запроса"):
        client._request(REPORT_URL)

    client._session.get.assert_not_called()


@pytest.mark.parametrize(
    "url",
    [
        pytest.param(f"{API}/domains/ex\nample.test", id="line-feed"),
        pytest.param(f"{API}/domains/ex\tample.test", id="tab"),
        pytest.param(f"{API}/domains/ex\x01ample.test", id="c0"),
        pytest.param(f"{API}/domains\\example.test", id="backslash"),
    ],
)
def test_request_rejects_interior_controls_and_backslashes(client, url):
    stub_get(client._session, http_response(404))
    with pytest.raises(ValueError):
        client._request(url)
    client._session.get.assert_not_called()


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_real_requests_session_does_not_dispatch_redirect(
    monkeypatch, vt_configuration, status
):
    response = http_response(status)
    response.headers["Location"] = "https://redirect.example.test/report"

    def fake_send(prepared, **kwargs):
        returned = response if prepared.url == REPORT_URL else http_response(200)
        returned.request = prepared
        returned.url = prepared.url
        return returned

    adapter_send = Mock(side_effect=fake_send)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", adapter_send)
    with VirusTotalClient(vt_configuration, timeout=1.25) as client:
        client._session.trust_env = False
        assert client._session.get_adapter(REPORT_URL).max_retries.total == 0
        with pytest.raises(http_errors.HTTPError) as caught:
            client._request(REPORT_URL)

    assert caught.value.response is response
    adapter_send.assert_called_once()
    prepared = adapter_send.call_args.args[0]
    assert isinstance(prepared, requests.PreparedRequest)
    assert prepared.method == "GET"
    assert prepared.url == REPORT_URL
    assert prepared.headers["x-apikey"] == API_KEY
    assert prepared.headers["Accept"] == "application/json"
    assert adapter_send.call_args.kwargs["timeout"] == 1.25
    assert adapter_send.call_args.kwargs["verify"] is True
    assert response.history == []


def test_real_requests_preserves_environment_proxy_and_ca_configuration(
    monkeypatch, vt_configuration, tmp_path
):
    proxy = "http://proxy.example.test:8080"
    ca_bundle = tmp_path / "synthetic-ca.pem"
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(variable, raising=False)
        monkeypatch.delenv(variable.lower(), raising=False)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    monkeypatch.setenv("NO_PROXY", "unrelated.example.test")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(ca_bundle))
    monkeypatch.setattr(requests.sessions, "get_netrc_auth", Mock(return_value=None))
    send = Mock(return_value=http_response(404, NOT_FOUND))
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)

    with VirusTotalClient(vt_configuration) as client:
        assert client.get_domain_report("example.test") is None

    send.assert_called_once()
    prepared = send.call_args.args[0]
    assert prepared.url == REPORT_URL
    assert prepared.headers["x-apikey"] == API_KEY
    assert send.call_args.kwargs["proxies"]["https"] == proxy
    assert str(send.call_args.kwargs["verify"]) == str(ca_bundle)


@pytest.mark.parametrize(
    "status",
    [
        100,
        201,
        204,
        299,
        301,
        302,
        304,
        307,
        308,
        399,
        400,
        401,
        403,
        405,
        408,
        409,
        424,
        429,
        500,
        502,
        503,
        504,
        599,
        600,
    ],
)
def test_request_raises_http_error_without_decoding_or_retry(client, status, caplog):
    response = http_response(
        status, b"not JSON", url=f"{REPORT_URL}?fixture={PRIVATE_MARKER}"
    )
    response.reason = f"x-apikey={API_KEY}"
    response.json = Mock(wraps=response.json)
    stub_get(client._session, response)
    with pytest.raises(http_errors.HTTPError) as caught:
        client._request(REPORT_URL)
    assert caught.value.response is response
    assert caught.value.response.status_code == status
    for secret in (API_KEY, PRIVATE_MARKER, "x-apikey"):
        assert secret not in str(caught.value)
    response.json.assert_not_called()
    client._session.get.assert_called_once_with(
        REPORT_URL, timeout=1.25, allow_redirects=False
    )
    if status == 429:
        assert_client_log(caplog, logging.WARNING, "квот")
    elif 400 <= status < 600:
        assert_client_log(caplog, logging.ERROR, "http-ошиб")
    else:
        assert_client_log(caplog, logging.ERROR, "неожидан")
    if status != 429:
        assert str(status) in caplog.records[-1].getMessage()


def test_request_returns_none_for_documented_not_found(client, caplog):
    response = http_response(
        404, b'{"error":{"code":"NotFoundError","message":"Synthetic missing report"}}'
    )
    stub_get(client._session, response)
    assert client._request(REPORT_URL) is None
    assert_client_log(caplog, logging.WARNING, "не найден")
    client._session.get.assert_called_once()


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"", id="no-body"),
        pytest.param(b"<html>not an API response</html>", id="html"),
        pytest.param(b'{"error":{"code":"BadRequestError"}}', id="other-api-code"),
        pytest.param(b'{"error":', id="invalid-json"),
        pytest.param(b'["NotFoundError"]', id="non-object"),
        pytest.param(b'{"code":"NotFoundError"}', id="no-error-object"),
        pytest.param(b'{"error":"NotFoundError"}', id="non-object-error"),
        pytest.param(b'{"error":{"code":["NotFoundError"]}}', id="nonstring-code"),
    ],
)
def test_request_does_not_treat_unverified_404_as_missing_object(client, body, caplog):
    response = http_response(404, body)
    stub_get(client._session, response)
    with pytest.raises(http_errors.HTTPError) as caught:
        client._request(REPORT_URL)
    assert caught.value.response is response
    assert_client_log(caplog, logging.ERROR, "404")
    client._session.get.assert_called_once()


@pytest.mark.parametrize(
    ("error_type", "message_fragment"),
    [
        (http_errors.Timeout, "время ожидания"),
        (http_errors.ConnectTimeout, "время ожидания"),
        (http_errors.ReadTimeout, "время ожидания"),
        (http_errors.ConnectionError, "подключения"),
        (http_errors.SSLError, "подключения"),
        (http_errors.ProxyError, "подключения"),
        (http_errors.RequestException, "http-запроса"),
    ],
)
def test_request_reraises_original_network_error(
    client, error_type, message_fragment, caplog
):
    error = error_type(f"Synthetic error: x-apikey={API_KEY}; value={PRIVATE_MARKER}")
    client._session.get.side_effect = error
    with pytest.raises(error_type) as caught:
        client._request(REPORT_URL)
    assert caught.value is error
    for secret in (API_KEY, PRIVATE_MARKER, "x-apikey"):
        assert secret not in str(caught.value)
    client._session.get.assert_called_once_with(
        REPORT_URL, timeout=1.25, allow_redirects=False
    )
    assert_client_log(caplog, logging.ERROR, message_fragment)


def test_request_preserves_network_error_message_without_api_key(client):
    error = http_errors.ReadTimeout("Synthetic timeout")
    client._session.get.side_effect = error

    with pytest.raises(http_errors.ReadTimeout, match="Synthetic timeout") as caught:
        client._request(REPORT_URL)

    assert caught.value is error
    client._session.get.assert_called_once()


@pytest.mark.parametrize(
    "body",
    [b"", b'{"data":', b"<html>fake gateway</html>"],
    ids=["empty", "broken", "html"],
)
def test_request_reraises_requests_json_decode_error(client, caplog, body):
    response = http_response(body=body)
    stub_get(client._session, response)
    with pytest.raises(http_errors.JSONDecodeError):
        client._request(REPORT_URL)
    client._session.get.assert_called_once()
    assert_client_log(caplog, logging.ERROR, "json")


@pytest.mark.parametrize(
    ("payload", "message_fragment"),
    [
        ([], "структур"),
        ("text", "структур"),
        (1, "структур"),
        (None, "структур"),
        (True, "структур"),
        ({}, "data"),
        ({"data": None}, "data"),
        ({"data": []}, "data"),
        ({"data": "text"}, "data"),
        ({"data": {}}, "attributes"),
        ({"data": {"attributes": None}}, "attributes"),
        ({"data": {"attributes": []}}, "attributes"),
        ({"data": {"attributes": "text"}}, "attributes"),
    ],
)
def test_request_rejects_wrong_json_shape(client, caplog, payload, message_fragment):
    response = http_response(body=json.dumps(payload).encode("utf-8"))
    stub_get(client._session, response)
    with pytest.raises(ValueError) as caught:
        client._request(REPORT_URL)
    assert not isinstance(caught.value, http_errors.JSONDecodeError)
    assert_client_log(caplog, logging.ERROR, message_fragment)
    client._session.get.assert_called_once()


def test_request_returns_original_dictionary_with_empty_attributes(
    client, report_payload
):
    report_payload["data"]["attributes"] = {}
    response = http_response()
    response.json = Mock(return_value=report_payload)
    stub_get(client._session, response)
    assert client._request(REPORT_URL) is report_payload
    response.json.assert_called_once_with()


@pytest.mark.parametrize(
    "descriptor",
    [
        pytest.param({"type": "domain"}, id="missing-id"),
        pytest.param({"id": "example.test"}, id="missing-type"),
        pytest.param({"id": [], "type": "domain"}, id="nonstring-id"),
        pytest.param({"id": "example.test", "type": None}, id="nonstring-type"),
        pytest.param({"id": "", "type": "domain"}, id="empty-id"),
        pytest.param({"id": " \t ", "type": "domain"}, id="blank-id"),
        pytest.param({"id": "example.test", "type": ""}, id="empty-type"),
        pytest.param({"id": "example.test", "type": "file"}, id="wrong-type"),
    ],
)
def test_request_rejects_invalid_report_descriptor(client, descriptor):
    body = json.dumps({"data": {**descriptor, "attributes": {}}}).encode("utf-8")
    stub_get(client._session, http_response(body=body))
    with pytest.raises(ValueError):
        client._request(REPORT_URL)


@pytest.mark.parametrize(
    ("method", "indicator", "object_id", "object_type"),
    [
        ("get_ip_report", "2001:db8::1", "2001:db8::1", "ip_address"),
        ("get_file_report", "ab" * 16, "cd" * 32, "file"),
        ("get_file_report", "ab" * 20, "cd" * 32, "file"),
    ],
    ids=["ipv6", "md5-to-sha256", "sha1-to-sha256"],
)
def test_public_methods_accept_report_descriptor(
    client, method, indicator, object_id, object_type
):
    payload = {"data": {"type": object_type, "id": object_id, "attributes": {}}}
    stub_get(client._session, http_response(body=json.dumps(payload).encode("utf-8")))
    assert getattr(client, method)(indicator) == payload


@pytest.mark.parametrize(
    ("method", "validator", "field", "collection", "indicator"),
    REPORT_METHODS,
    ids=["ip", "domain", "file"],
)
@pytest.mark.parametrize("outcome", ["found", "missing", "error"])
def test_public_methods_use_the_correct_validator_and_configured_endpoint(
    vt_configuration,
    session_factory,
    monkeypatch,
    method,
    validator,
    field,
    collection,
    indicator,
    outcome,
    report_payload,
):
    config = replace(vt_configuration, **{field: f"{API}/{collection}///"})
    client = VirusTotalClient(config)
    normalize = Mock(return_value=indicator)
    request = Mock(return_value=report_payload if outcome == "found" else None)
    monkeypatch.setattr(client, validator, normalize)
    monkeypatch.setattr(client, "_request", request)
    if outcome == "error":
        error = http_errors.ReadTimeout("synthetic")
        request.side_effect = error
        with pytest.raises(http_errors.ReadTimeout) as caught:
            getattr(client, method)("raw input")
        assert caught.value is error
    else:
        assert getattr(client, method)("raw input") is request.return_value
    normalize.assert_called_once_with("raw input")
    request.assert_called_once_with(f"{API}/{collection}/{indicator}")
    session_factory.return_value.get.assert_not_called()


@pytest.mark.parametrize(
    ("method", "raw_value", "collection", "normalized"),
    [
        ("get_ip_report", " 2001:0DB8:0::A ", "ip_addresses", "2001:db8::a"),
        ("get_domain_report", " BÜCHER.TEST. ", "domains", "xn--bcher-kva.test"),
        ("get_file_report", "Ab" * 16, "files", "ab" * 16),
        ("get_file_report", "Ab" * 20, "files", "ab" * 20),
        ("get_file_report", "Ab" * 32, "files", "ab" * 32),
    ],
)
def test_public_methods_use_normalized_values(
    client, method, raw_value, collection, normalized
):
    stub_get(client._session, http_response(404, NOT_FOUND))
    assert getattr(client, method)(raw_value) is None
    client._session.get.assert_called_once_with(
        f"{API}/{collection}/{normalized}", timeout=1.25, allow_redirects=False
    )


@pytest.mark.parametrize(
    ("method", "invalid"),
    [
        ("get_ip_report", "invalid"),
        ("get_domain_report", "single_label"),
        ("get_file_report", "not-a-hash"),
    ],
)
def test_public_methods_reject_invalid_indicators_without_get(client, method, invalid):
    with pytest.raises(ValueError):
        getattr(client, method)(invalid)
    client._session.get.assert_not_called()


def test_get_ip_report_rejects_interface_scope_before_get(client):
    stub_get(client._session, http_response(404))
    with pytest.raises(ValueError):
        client.get_ip_report("fe80::1%eth0")
    client._session.get.assert_not_called()


@pytest.mark.parametrize(
    "address", ["10.0.0.1", "127.0.0.1", "169.254.0.1", "240.0.0.1"]
)
def test_nonpublic_ip_filtering_is_not_applied_by_client(client, address):
    stub_get(client._session, http_response(404, NOT_FOUND))
    assert client.get_ip_report(address) is None
    client._session.get.assert_called_once_with(
        f"{API}/ip_addresses/{address}", timeout=1.25, allow_redirects=False
    )


@pytest.mark.parametrize(
    ("method", "field", "collection", "indicator"),
    [
        (method, field, collection, indicator)
        for method, _, field, collection, indicator in REPORT_METHODS
    ],
    ids=["ip", "domain", "file"],
)
@pytest.mark.parametrize(
    ("kind", "error"),
    [
        ("empty", ValueError),
        ("none", TypeError),
        ("integer", TypeError),
        ("bytes", TypeError),
        ("space-only", ValueError),
        ("trailing-space", ValueError),
        ("query", ValueError),
        ("fragment", ValueError),
        ("other-collection", ValueError),
        ("leading-space", ValueError),
        ("http", ValueError),
        ("other-host", ValueError),
        ("other-port", ValueError),
        ("user-info", ValueError),
        ("control", ValueError),
        ("backslash", ValueError),
        ("extra-segment", ValueError),
    ],
)
def test_public_methods_reject_bad_configured_endpoint_before_get(
    session_factory,
    vt_configuration,
    method,
    field,
    collection,
    indicator,
    kind,
    error,
):
    other_collection = "domains" if collection != "domains" else "files"
    endpoint = {
        "empty": "",
        "none": None,
        "integer": 3,
        "bytes": b"https://example.test",
        "space-only": " ",
        "trailing-space": f"{API}/{collection} ",
        "query": f"{API}/{collection}?view=brief",
        "fragment": f"{API}/{collection}#section",
        "other-collection": f"{API}/{other_collection}",
        "leading-space": f" {API}/{collection}",
        "http": f"http://www.virustotal.com/api/v3/{collection}",
        "other-host": f"https://example.test/api/v3/{collection}",
        "other-port": f"https://www.virustotal.com:8443/api/v3/{collection}",
        "user-info": f"https://visitor@www.virustotal.com/api/v3/{collection}",
        "control": f"{API}/{collection}\n/",
        "backslash": f"{API}/{collection}\\",
        "extra-segment": f"{API}/{collection}/example.test",
    }[kind]
    config = replace(vt_configuration, **{field: endpoint})
    client = VirusTotalClient(config)
    stub_get(client._session, http_response(404))
    with pytest.raises(error):
        getattr(client, method)(indicator)
    session_factory.return_value.get.assert_not_called()


def test_close_delegates_each_call_without_suppressing_errors(client, caplog):
    assert client.close() is None
    assert client.close() is None
    assert client._session.close.call_count == 2
    records = [record for record in caplog.records if record.name == LOGGER]
    assert [record.levelno for record in records] == [logging.DEBUG, logging.DEBUG]
    assert all("закрыт" in record.getMessage().lower() for record in records)


def test_close_propagates_session_close_error(client, caplog):
    error = OSError("synthetic close error")
    client._session.close.side_effect = error
    with pytest.raises(OSError) as caught:
        client.close()
    assert caught.value is error
    client._session.close.assert_called_once_with()
    client._session.get.assert_not_called()
    assert_client_log(caplog, logging.DEBUG, "закрыт")


def test_enter_returns_same_instance_without_allocating_or_touching_session(
    client, session_factory
):
    assert client.__enter__() is client
    session_factory.assert_called_once_with()
    assert not client._session.mock_calls


@pytest.mark.parametrize("body_raises", [False, True])
def test_context_manager_closes_once_without_suppressing_body_error(
    client, monkeypatch, body_raises, caplog
):
    close = Mock(wraps=client.close)
    monkeypatch.setattr(client, "close", close)
    error = RuntimeError("synthetic body error")
    if body_raises:
        with pytest.raises(RuntimeError) as caught, client as entered:
            assert entered is client
            raise error
        assert caught.value is error
    else:
        with client as entered:
            assert entered is client
            close.assert_not_called()

    close.assert_called_once_with()
    client._session.close.assert_called_once_with()
    client._session.get.assert_not_called()
    assert_client_log(caplog, logging.DEBUG, "закрыт")


def test_exit_returns_none_and_delegates_to_close(client, monkeypatch):
    close = Mock()
    monkeypatch.setattr(client, "close", close)
    assert client.__exit__(None, None, None) is None
    close.assert_called_once_with()


def test_close_error_propagates_with_body_error_as_context(client, caplog):
    body_error = RuntimeError("synthetic body error")
    close_error = OSError("synthetic close error")
    client._session.close.side_effect = close_error
    with pytest.raises(OSError) as caught, client:
        raise body_error
    assert caught.value is close_error
    assert caught.value.__context__ is body_error
    client._session.close.assert_called_once_with()
    assert_client_log(caplog, logging.DEBUG, "закрыт")

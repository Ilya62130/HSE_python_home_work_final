from configparser import MissingSectionHeaderError, NoOptionError, NoSectionError
from dataclasses import FrozenInstanceError, asdict

import pytest

import configuration
from configuration import (
    Configuration,
    SuricataConfiguration,
    VirusTotalConfiguration,
    VulnersConfiguration,
)


@pytest.fixture
def config_path(tmp_path, monkeypatch):
    monkeypatch.setattr(configuration, "__file__", str(tmp_path / "configuration.py"))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    return tmp_path / "config.ini"


@pytest.fixture
def ini_text():
    return """[virustotal]
API_KEY_VIRUS_TOTAL = fake-vt-secret
URL_IP_VIRUS_TOTAL = https://vt.example.test/ip/
URL_HASH_VIRUS_TOTAL = https://vt.example.test/hash/
URL_DOMAIN_VIRUS_TOTAL = https://vt.example.test/domain/
URL_UPLOAD_VIRUS_TOTAL = https://vt.example.test/upload/
[vulners]
API_KEY_VULNERS = fake-vulners-secret
URL_SEARCH_VULNERS = https://vn.example.test/search/
URL_CVE_AUDIT_VULNERS = https://vn.example.test/cve/
URL_CVES_AUDIT_VULNERS = https://vn.example.test/cves/
URL_SOFTWARE_AUDIT_VULNERS = https://vn.example.test/software/
URL_HOST_AUDIT_VULNERS = https://vn.example.test/host/
[suricata]
PATH_TO_EVE_LOG = журналы/eve.json
"""


@pytest.mark.parametrize(
    ("cls", "field"),
    [
        (VirusTotalConfiguration, "api_key"),
        (VulnersConfiguration, "api_key"),
        (SuricataConfiguration, "path_to_eve_log"),
    ],
)
def test_configuration_dataclass_defaults_and_immutability(cls, field):
    config = cls()
    assert set(asdict(config).values()) == {""}
    with pytest.raises(FrozenInstanceError, match=field):
        setattr(config, field, "new value")


def test_configuration_loads_each_option(config_path, ini_text):
    config_path.write_text(ini_text, encoding="utf-8")

    config = Configuration()

    assert config.virustotal == VirusTotalConfiguration(
        api_key="fake-vt-secret",
        url_ip="https://vt.example.test/ip/",
        url_hash="https://vt.example.test/hash/",
        url_domain="https://vt.example.test/domain/",
        url_upload="https://vt.example.test/upload/",
    )
    assert config.vulners == VulnersConfiguration(
        api_key="fake-vulners-secret",
        url_search="https://vn.example.test/search/",
        url_cve_audit="https://vn.example.test/cve/",
        url_cves_audit="https://vn.example.test/cves/",
        url_software_audit="https://vn.example.test/software/",
        url_host_audit="https://vn.example.test/host/",
    )
    assert config.suricata == SuricataConfiguration("журналы/eve.json")
    with pytest.raises(FrozenInstanceError, match="suricata"):
        config.suricata = SuricataConfiguration()


@pytest.mark.parametrize(("has_vt_key", "has_vn_key"), [(True, False), (False, True)])
def test_configuration_displays_key_presence_without_exposing_values(
    config_path,
    ini_text,
    has_vt_key,
    has_vn_key,
):
    for is_set, secret in [
        (has_vt_key, "fake-vt-secret"),
        (has_vn_key, "fake-vulners-secret"),
    ]:
        if not is_set:
            ini_text = ini_text.replace(secret, "")
    config_path.write_text(ini_text, encoding="utf-8")

    config = Configuration()
    display = str(config)

    markers = [
        "<set>" if is_set else "<not set>" for is_set in (has_vt_key, has_vn_key)
    ]
    assert [line.strip() for line in display.splitlines() if "API key:" in line] == [
        f"API key: {marker}" for marker in markers
    ]
    assert "EVE log: журналы/eve.json" in display
    assert "https://vt.example.test/ip/" in display
    assert "https://vn.example.test/host/" in display
    for text in (display, repr(config), repr(config.virustotal), repr(config.vulners)):
        assert "fake-vt-secret" not in text
        assert "fake-vulners-secret" not in text


def test_configuration_reports_missing_file(config_path):
    with pytest.raises(FileNotFoundError, match="config.ini") as error:
        Configuration()
    assert str(config_path) in str(error.value)


@pytest.mark.parametrize(
    ("replace", "replacement", "exception", "message"),
    [
        ("[suricata]", "[missing]", NoSectionError, "suricata"),
        ("PATH_TO_EVE_LOG", "unrelated", NoOptionError, "path_to_eve_log"),
        ("[virustotal]", "virustotal", MissingSectionHeaderError, "config.ini"),
    ],
)
def test_configuration_reports_invalid_ini(
    config_path,
    ini_text,
    replace,
    replacement,
    exception,
    message,
):
    config_path.write_text(ini_text.replace(replace, replacement), encoding="utf-8")
    with pytest.raises(exception, match=message):
        Configuration()

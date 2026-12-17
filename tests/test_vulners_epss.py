import pytest

from monitor.indicators import canonical
from monitor.vulners import VulnersNormalizer

CODE = "CVE-2021-44228"
OTHER = "CVE-2021-45046"


def normalize(**fields):
    item = canonical("software", "example:demo:1.0")
    payload = [
        {
            "input": {"vendor": "example", "product": "demo", "version": "1.0"},
            "matched_criteria": "demo",
            "vulnerabilities": [{"id": CODE, **fields}],
        }
    ]
    return VulnersNormalizer.normalize(item, payload).vulnerabilities


@pytest.mark.parametrize(
    "value,score",
    [
        (None, None),
        ([], None),
        ({}, None),
        (0, 0),
        ({"score": 0.4}, 0.4),
        ([{"score": 0.4}], 0.4),
        ([{"cve": OTHER, "epss": 0.8}], None),
        ([{"cve": CODE}], None),
        ([{"cve": CODE, "epss": 0.1}, {"cve": OTHER, "epss": 1}], 0.1),
    ],
)
def test_epss_formats(value, score):
    assert normalize(metrics={"epss": value})[0].epss == score


@pytest.mark.parametrize(
    "value",
    [
        True,
        1.1,
        -1,
        "0.1",
        [1],
        {"score": False},
        [{"cve": CODE, "epss": 0.1}, {"cve": CODE, "epss": 0.2}],
        [{"cve": CODE, "percentile": 1.1}],
    ],
)
def test_invalid_epss(value):
    with pytest.raises(ValueError):
        normalize(epss=value)


def test_multiple_cves_never_inherit_advisory_maximum():
    a, b = normalize(
        id="ADVISORY",
        metrics={"epss": [{"cve": OTHER, "epss": 0.9}], "cvss": {"score": 10}},
        cvelistMetrics=[
            {
                "cve": CODE,
                "cvss": {"score": 7},
                "epss": [
                    {"cve": OTHER, "epss": 0.9},
                    {"cve": CODE, "epss": 0.2, "percentile": 0.75},
                ],
                "exploitation": {"wildExploited": True},
            },
            {"cve": OTHER, "epss": []},
        ],
    )
    assert (a.cve, a.cvss, a.epss, a.details["percentile"], a.known) == (
        CODE,
        7,
        0.2,
        0.75,
        True,
    )
    assert b.cve == OTHER and b.cvss is b.epss is b.known is None
    assert normalize()[0].epss is None


def test_live_software_envelope_and_identity():
    item = canonical("software", "example:demo:1.0")
    payload = {
        "result": [
            {
                "input": {"vendor": "example", "product": "demo", "version": "1.0"},
                "matched_criteria": "demo",
                "vulnerabilities": [
                    {
                        "id": CODE,
                        "cvelistMetrics": [
                            {
                                "cve": CODE,
                                "cvss": {"score": 9.2},
                                "epss": [{"cve": CODE, "epss": 0.83}],
                                "exploitation": {"wildExploited": True},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    (row,) = VulnersNormalizer.normalize(item, payload).vulnerabilities
    assert (row.cvss, row.epss, row.known, row.applicable) == (9.2, 0.83, True, True)
    with pytest.raises(ValueError):
        VulnersNormalizer.normalize(canonical("software", "example:demo:2.0"), payload)


def test_direct_cve_precedes_related_advisories():
    item = canonical("software", "example:demo:1.0")
    payload = [
        {
            "input": {"vendor": "example", "product": "demo", "version": "1.0"},
            "matched_criteria": "demo",
            "vulnerabilities": [
                {"id": "ADVISORY", "cvelistMetrics": [{"cve": CODE, "epss": 0.8}]},
                {
                    "id": CODE,
                    "cvelistMetrics": [
                        {"cve": OTHER, "epss": 0.9},
                        {"cve": CODE, "epss": 0.2},
                    ],
                },
            ],
        }
    ]
    (row,) = VulnersNormalizer.normalize(item, payload).vulnerabilities
    assert row.cve == CODE and row.epss == 0.2

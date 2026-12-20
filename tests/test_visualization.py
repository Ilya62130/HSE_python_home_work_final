"""Проверка состава, содержимого и изоляции графиков."""

from copy import deepcopy

import pytest
from PIL import Image

from monitor.pipeline import ApplicationPipeline
from monitor.settings import Settings
from monitor.visualization import (
    METRICS,
    chart_label,
    charts,
    datasets,
    save_chart,
    severity,
)


def sample(tmp_path):
    c = Settings(
        **(
            {
                "log": "data/demo-extended.jsonl",
                "synthetic": True,
                "fixture": "data/mock-ti.json",
                "inventory": "data/assets.example.json",
            }
            | {"database": str(tmp_path / "db")}
        )
    )
    return ApplicationPipeline(c, {}).run()


def test_complete(tmp_path):
    r = sample(tmp_path)
    before = deepcopy(r)
    assert not charts(r, tmp_path)
    assert r == before
    for name in METRICS:
        with Image.open(tmp_path / "charts" / (name + ".png")) as im:
            assert im.info["dpi"][0] == pytest.approx(300, abs=0.1)
            assert im.getpixel((1, 1))[:3] == (16, 29, 48)
            assert im.width > 2000
            im.load()


def test_unique(tmp_path):
    r = sample(tmp_path)
    data = datasets(r)
    for i in r["incidents"]:
        i["vulnerabilities"] *= 2
        i["participants"] *= 2
    assert data == datasets(r)
    assert sum(data["vulners"].values()) == 1
    assert sum(data["risk"].values()) == 6
    assert sum(data["events"].values()) == r["count"]


def test_empty(tmp_path):
    r = {
        "events": {},
        "incidents": [],
        "observations": {},
        "indicators": {},
        "detectors": {"alert": 0},
    }
    assert charts(r, tmp_path).keys() == METRICS.keys()
    assert not list(tmp_path.iterdir())


def test_cvss():
    assert list(map(severity, [None, 0, 1, 4, 7, 9])) == [
        "UNKNOWN",
        "NONE",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]


def test_chart_labels_are_readable(tmp_path, monkeypatch):
    from matplotlib.figure import Figure

    labels = []

    def capture(figure, *args, **kwargs):
        labels.extend(
            label.get_text().replace("\n", " ")
            for label in figure.axes[0].get_yticklabels()
        )

    monkeypatch.setattr(Figure, "savefig", capture)
    save_chart(
        tmp_path / "detectors.png",
        "detectors",
        {"long_dns_names": 5, "dns_nxdomain": 2, "dns_beaconing": 1},
        {"timeline": {}, "incidents": []},
    )
    assert labels == [
        "Длинные DNS-имена",
        "Повышенная доля ответов NXDOMAIN",
        "Периодические DNS-запросы (Beaconing)",
    ]
    assert chart_label("risk", "CRITICAL", {}) == "Критический"
    assert (
        chart_label("response", "Рекомендация · NOTIFY", {})
        == "Рекомендация · Уведомить администратора"
    )
    assert chart_label("indicators", "ip:192.0.2.10", {}) == "IP-адрес · 192.0.2.10"
    assert chart_label("assets", "LAB-001", {"LAB-001": "Сервер"}) == "Сервер · LAB-001"


def test_cleanup_on_error(tmp_path, monkeypatch):
    from matplotlib.figure import Figure

    def fail(*a, **kw):
        raise OSError()

    monkeypatch.setattr(Figure, "savefig", fail)
    with pytest.raises(OSError):
        charts(sample(tmp_path), tmp_path)
    assert not list(tmp_path.rglob("*.png"))

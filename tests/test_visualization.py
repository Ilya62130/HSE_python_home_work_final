"""Проверки PNG и чисел, которые реально попадают на оси."""

import gc
import json
import weakref
from copy import deepcopy
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt
import pytest
from matplotlib.colors import to_hex
from matplotlib.figure import Figure
from PIL import Image, ImageColor
from pydantic import ValidationError

from monitor.pipeline import ApplicationPipeline
from monitor.profiles import load_profile
from monitor.reporting import datasets, export
from monitor.settings import Settings, Visualization
from monitor.visualization import METRICS, RISK, THEMES, render, save_chart


def test_defaults_and_templates():
    assert Settings().visualization.model_dump() == {
        "theme": "dark",
        "dpi": 300,
        "language": "ru",
    }
    for f in ("config.example.json", "demo.json", "demo-extended.json"):
        cfg = Settings(**load_profile(f))
        assert cfg.visualization == Visualization()


@pytest.mark.parametrize(
    "bad",
    [
        {"theme": "black"},
        {"dpi": 71},
        {"dpi": 601},
        {"dpi": "300"},
        {"language": "en"},
        {"typo": 1},
    ],
)
def test_bad_options(bad):
    with pytest.raises(ValidationError):
        Settings(visualization=bad)


def analyze(tmp_path, theme):
    c = Settings(**load_profile("demo-extended.json"))
    c.output = str(tmp_path / theme)
    c.database = str(tmp_path / (theme + ".sqlite"))
    c.extended = True
    c.visualization = Visualization(theme=theme, dpi=80)
    return c, ApplicationPipeline(c, {}).run()


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_export(tmp_path, theme):
    cfg, r = analyze(tmp_path, theme)
    original = deepcopy(r)
    numbers = datasets(r, True)
    assert len(numbers) == 14 and set(numbers) == set(METRICS)
    assert numbers["events"][1] == {"alert": 5, "dns": 10}
    assert numbers["risk"][1] == {"LOW": 1, "MEDIUM": 1, "HIGH": 3, "CRITICAL": 1}
    assert sum(numbers["timeline"][1].values()) == 15
    assert numbers["cvss"][1] == {"8.8": 1}
    assert numbers["availability"][1] == {}
    assert numbers["scores"][1] == {"60": 3, "10": 1, "20": 1, "70": 1}
    state = mpl.rcParams.copy()
    figures = plt.get_fignums()
    export(r, cfg)
    assert r == original
    assert plt.get_fignums() == figures
    assert mpl.rcParams.copy() == state
    out = Path(cfg.output)
    assert {f.stem for f in out.glob("*.png")} == set(numbers)
    for name in numbers:
        with Image.open(out / (name + ".png")) as im:
            assert im.info["dpi"][0] == pytest.approx(80, abs=0.1)
            assert im.getpixel((0, 0))[:3] == ImageColor.getrgb(THEMES[theme]["bg"])
            im.load()
    assert json.loads((out / "analysis.json").read_bytes())["events"] == r["events"]
    for f in (
        "analysis.html",
        "analysis.pdf",
        "analysis.xlsx",
        "incidents.csv",
        "SHA256SUMS",
    ):
        assert (out / f).stat().st_size > 0


def test_theme_independent(tmp_path, monkeypatch):
    # Сравниваем в один момент, включая метку calculated.
    monkeypatch.setattr("monitor.risk.utc", lambda: "2026-12-01T10:15:00+00:00")
    a, b = (analyze(tmp_path, t)[1] for t in ("light", "dark"))
    assert datasets(a, True) == datasets(b, True)
    for key in ("detectors", "events", "count", "indicators", "timeline"):
        assert a[key] == b[key]

    def results(r):
        return [(i["id"], i["risk"], i["response"]["decision"]) for i in r["incidents"]]

    assert results(a) == results(b)


def test_risk_colors_and_exact_values():
    counts = dict(zip(RISK, [0, 3, 11, 45, 1], strict=True))
    fig = render("risk", "", counts, {}, Visualization(dpi=80))
    ax = fig.axes[0]
    assert [t.get_text() for t in ax.get_yticklabels()] == list(counts)
    assert [p.get_width() for p in ax.patches] == list(counts.values())
    assert [to_hex(p.get_facecolor()).upper() for p in ax.patches] == list(
        RISK.values()
    )
    fig.clear()


def test_discrete_time_and_ioc():
    cfg = Visualization(dpi=80)
    times = {f"2026-01-01 10:{i:02}": i for i in range(14)}
    r = json.loads(Path("reports/analysis.json").read_bytes())
    r["timeline"] = times
    selected = datasets(r, True)["timeline"][1]
    fig = render("timeline", "", selected, r, cfg)
    assert [p.get_height() for p in fig.axes[0].patches] == list(range(2, 14))
    fig.clear()
    fig = render(
        "indicators", "", {"длинный.домен." * 5: 1200345678, "ip:8.8.8.8": 0}, r, cfg
    )
    ax = fig.axes[0]
    assert list(ax.collections[-1].get_offsets()[:, 0]) == [1200345678, 0]
    assert "\n" in ax.get_yticklabels()[0].get_text()
    assert ax.texts[0].get_text() == "1 200 345 678"
    fig.clear()


@pytest.mark.parametrize("counts", [{}, {"нет": None}])
def test_no_data(counts):
    fig = render("vt", "", counts, {}, Visualization(dpi=80))
    assert not fig.axes and fig.texts[-1].get_text() == "Нет данных"
    fig.clear()


def test_cleanup_on_error(monkeypatch, tmp_path):
    refs = []

    def fail(fig, *args, **kwargs):
        refs.append(weakref.ref(fig))
        raise OSError("test")

    monkeypatch.setattr(Figure, "savefig", fail)
    state = mpl.rcParams.copy()
    with pytest.raises(OSError):
        save_chart(
            tmp_path / "events.png",
            "events",
            "",
            {"dns": 1},
            {},
            Visualization(theme="dark", dpi=80),
        )
    # После финализации объектов холста собирается оставшийся цикл Figure.
    gc.collect()
    gc.collect()
    assert refs[0]() is None
    assert mpl.rcParams.copy() == state

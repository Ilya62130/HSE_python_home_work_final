"""Экспорт отчётов в отдельный каталог с манифестом SHA256."""

import csv
import json
import tempfile
from collections import Counter
from hashlib import sha256
from pathlib import Path

from .risk import LEVELS
from .settings import local


def safe_cell(v):
    if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + v
    return v


def table(r):
    yield [
        "id",
        "asset",
        "start",
        "end",
        "rules",
        "score",
        "level",
        "confidence",
        "completeness",
        "action",
        "status",
    ]
    for x in r["incidents"]:
        risk = x["risk"]
        yield [
            safe_cell(v)
            for v in (
                x["id"],
                x["asset"],
                x["start"],
                x["end"],
                ", ".join(x["correlations"]),
                risk["score"],
                risk["level"],
                risk["confidence"],
                risk["completeness"],
                x["response"]["decision"]["action"],
                x["status"],
            )
        ]


def datasets(r):
    levels = Counter(x["risk"]["level"] for x in r["incidents"])
    return {
        "events": ("События Suricata", r["events"]),
        "risk": (
            "Инциденты по уровню риска",
            {k: levels[k] for k in (*LEVELS, "UNKNOWN")},
        ),
    }


def charts(r, p):
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure

    for name, (title, counts) in datasets(r).items():
        fig = Figure(figsize=(9, 4.8), layout="constrained")
        FigureCanvasAgg(fig)
        ax = fig.subplots()
        ax.set_title(
            title + (" · учебные данные" if r["synthetic"] else ""), loc="left", pad=16
        )
        if counts and any(counts.values()):
            bars = ax.barh(
                list(counts),
                list(counts.values()),
                color=["#247969", "#bb8216", "#ce541c", "#a02d46", "#778191"]
                if name == "risk"
                else "#275977",
            )
            ax.bar_label(bars, padding=5)
            ax.margins(x=0.18)
            ax.invert_yaxis()
        else:
            ax.text(0.5, 0.5, "Нет данных", ha="center")
        ax.spines[["top", "right", "bottom"]].set_visible(False)
        fig.savefig(p / (name + ".png"), dpi=120)


def export(r, c):
    out = local(c.output)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        p = Path(temp)
        (p / "analysis.json").write_text(
            json.dumps(r, ensure_ascii=False, indent=2, allow_nan=False),
            encoding="utf8",
        )
        with (p / "incidents.csv").open("w", encoding="utf-8-sig", newline="") as f:
            csv.writer(f).writerows(table(r))
        if c.charts:
            charts(r, p)
        (p / "SHA256SUMS").write_text(
            "".join(
                sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
                for f in p.iterdir()
            ),
            encoding="ascii",
        )
        for f in sorted(p.iterdir(), key=lambda x: x.name == "SHA256SUMS"):
            f.replace(local(out / f.name))

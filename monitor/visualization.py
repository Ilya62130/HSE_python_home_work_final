"""Оформление готовых счётчиков. Визуализация не меняет анализ."""

from datetime import datetime
from textwrap import fill

import matplotlib as mpl
import seaborn as sns
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure
from matplotlib.ticker import FuncFormatter, MaxNLocator

from .settings import Visualization

RISK = {
    "LOW": "#22C55E",
    "MEDIUM": "#EAB308",
    "HIGH": "#F97316",
    "CRITICAL": "#EF4444",
    "UNKNOWN": "#94A3B8",
}
THEMES = {
    "light": {
        "bg": "#FFFFFF",
        "ink": "#102743",
        "muted": "#475E76",
        "grid": "#DCE5ED",
        "blue": "#2863B6",
        "teal": "#007D76",
    },
    "dark": {
        "bg": "#101D30",
        "ink": "#F1F6FF",
        "muted": "#B5C8DF",
        "grid": "#30445E",
        "blue": "#79ABFF",
        "teal": "#41D5C2",
    },
}
# Заголовок и единица количественной оси
METRICS = {
    "events": ("События Suricata по типам", "События"),
    "risk": ("Инциденты по уровню риска", "Инциденты"),
    "detectors": ("Срабатывания детекторов и сигнатур", "Срабатывания"),
    "timeline": ("События по минутам", "События"),
    "incident_time": ("Начало инцидентов по часам", "Инциденты"),
    "sources": ("Источники с наибольшим числом событий", "События"),
    "indicators": ("Наиболее частые индикаторы угроз", "Упоминания"),
    "scores": ("Распределение оценок риска", "Инциденты"),
    "vt": ("Результаты проверок VirusTotal", "Проверки"),
    "vulners": ("Результаты проверок Vulners", "Проверки"),
    "cvss": ("Уязвимости по оценкам CVSS", "Записи об уязвимостях"),
    "cache": ("Обращения к кешу", "Обращения"),
    "availability": ("Результаты запросов к API", "Результаты"),
    "actions": ("Решения по инцидентам", "Инциденты"),
}
LABELS = {
    "detectors": {
        "long_dns_names": "Длинные DNS-имена",
        "high_entropy_domains": "Высокая энтропия",
        "dns_flood_fixed_window": "DNS Flood · фикс. окно",
        "dns_flood_sliding_window": "DNS Flood · скольз. окно",
        "dns_dga": "DNS DGA",
        "dns_nxdomain": "DNS NXDOMAIN",
        "dns_beaconing": "DNS Beaconing",
        "vertical_port_scan": "Вертикальное сканирование",
        "horizontal_port_scan": "Горизонтальное сканирование",
        "alert": "Сигнатуры Suricata",
    },
    "actions": {
        "LOG": "Журналирование",
        "RECOMMEND": "Рекомендация",
        "NOTIFY": "Уведомление",
        "SIMULATE_BLOCK": "Имитация блокировки",
        "REVIEW": "Ручная проверка",
    },
    "cache": {"hit": "Попадание", "miss": "Промах"},
}
TIME = ("timeline", "incident_time")


def number(value):
    return f"{value:,}".replace(",", " ")


def period(times):
    if not times:
        return ""
    start, end = min(times), max(times)
    a, b = (datetime.fromisoformat(t) for t in (start, end))
    if a == b:
        return f"{a:%d.%m.%Y  %H:%M} UTC"
    if a.date() == b.date():
        return f"{a:%d.%m.%Y}   {a:%H:%M} – {b:%H:%M} UTC"
    return f"{a:%d.%m.%Y %H:%M} – {b:%d.%m.%Y %H:%M} UTC"


def label(name, key):
    if name in TIME:
        t = datetime.fromisoformat(key)
        return f"{t:%H:%M}\n{t:%d.%m}"
    if name == "scores":
        n = int(key)
        return f"{n} – <{n + 10}" if n < 100 else str(n)
    if name == "cvss":
        return key.replace(".", ",")
    return fill(LABELS.get(name, {}).get(key, key), width=30, break_on_hyphens=False)


def single(values):
    """Каждая координата уже агрегирована. Не усреднять повторные точки."""
    return values.item()


def draw(ax, name, items, colors, unit):
    keys, values = zip(*items, strict=True)
    labels = [label(name, k) for k in keys]
    positions = list(range(len(keys)))
    slots = list(map(str, positions))
    vertical = name in TIME
    measure = ax.yaxis if vertical else ax.xaxis
    measure.set_major_locator(MaxNLocator(integer=True, nbins=5, min_n_ticks=1))
    measure.set_major_formatter(FuncFormatter(lambda x, _: number(int(x))))
    measure.grid(True, linewidth=0.7)
    measure.set_label_text(unit)
    measure.labelpad = 10
    limit = max(1, max(values))
    ax.set_axisbelow(True)
    ax.tick_params(length=0, pad=8)
    ax.spines[:].set_visible(False)
    accent = (
        colors["teal"]
        if name in (*TIME, "cache", "vt", "vulners", "availability")
        else colors["blue"]
    )
    if vertical:
        ax.set_ylim(0, limit * 1.24)
        ax.set_xlabel(
            "Время UTC · последние 12 интервалов с данными"
            if len(keys) == 12
            else "Время UTC",
            labelpad=10,
        )
    else:
        ax.set_xlim(0, limit * (1.21 if len(number(limit)) <= 6 else 1.33))
        ax.set_ylim(len(keys) - 0.5, -0.5)
    if name in ("sources", "indicators", "cvss"):
        ax.hlines(positions, 0, values, color=accent, alpha=0.55, linewidth=2)
        sns.scatterplot(
            x=list(values),
            y=positions,
            ax=ax,
            color=accent,
            s=82,
            edgecolor=colors["bg"],
            linewidth=1,
            legend=False,
            clip_on=False,
        )
    else:
        sns.barplot(
            x=slots if vertical else list(values),
            y=list(values) if vertical else slots,
            order=slots,
            orient="v" if vertical else "h",
            ax=ax,
            color=accent,
            saturation=1,
            edgecolor="none",
            width=min(0.59, len(keys) * (0.15 if vertical else 0.235)),
            estimator=single,
            errorbar=None,
            legend=False,
        )
        if name == "risk":
            for bar, key in zip(ax.patches, keys, strict=True):
                bar.set_facecolor(RISK.get(key, RISK["UNKNOWN"]))
                bar.set_edgecolor(colors["ink"])
                bar.set_linewidth(0.45)
    if vertical:
        ax.set_xticks(positions, labels, fontsize=9)
    else:
        ax.set_yticks(
            positions,
            labels,
            fontsize=10 if name == "indicators" else 11,
            color=colors["ink"],
        )
    for i, value in enumerate(values):
        ax.annotate(
            number(value),
            (i, value) if vertical else (value, i),
            xytext=(0, 7) if vertical else (9, 0),
            textcoords="offset points",
            va="bottom" if vertical else "center",
            ha="center" if vertical else "left",
            fontsize=11,
            weight="bold",
            color=colors["ink"],
        )


def render(name, title, counts, report, style):
    colors = THEMES[style.theme]
    items = [(str(k), v) for k, v in counts.items() if v is not None]
    if name in ("scores", "cvss"):
        items.sort(key=lambda pair: float(pair[0]))
    if name == "events":
        items.sort(key=lambda pair: pair[1], reverse=True)
    if name in ("risk", "cache") and not any(v for _, v in items):
        items = []
    heading, unit = METRICS.get(name, (title, "Количество"))
    rows = len(items)
    lines = max((label(name, k).count("\n") + 1 for k, v in items), default=1)
    height = (
        4.35
        if name in TIME and rows
        else 2.15 + max(0.9, rows * (0.46 + 0.18 * (lines - 1)))
    )
    if not rows:
        height = 2.45
    width = 10.6
    if items:
        digits = len(number(max(v for _, v in items)))
        if digits > 6:
            width += (digits - 6) * (0.11 * rows if name in TIME else 0.6)
    fig = Figure(figsize=(width, height), dpi=style.dpi, facecolor=colors["bg"])
    FigureCanvasAgg(fig)
    left = 0.045
    fig.text(
        left,
        1 - 0.34 / height,
        "SURICATA   /   "
        + ("УЧЕБНЫЕ ДАННЫЕ" if report.get("synthetic") else "АНАЛИЗ СОБЫТИЙ"),
        color=colors["teal"],
        size=9,
        weight="bold",
    )
    fig.text(
        1 - left,
        1 - 0.34 / height,
        period(report.get("timeline")),
        ha="right",
        color=colors["muted"],
        size=10,
    )
    fig.text(
        left, 1 - 0.82 / height, heading, color=colors["ink"], size=19, weight="bold"
    )
    if not items:
        fig.text(0.5, 0.4, "Нет данных", ha="center", size=15, color=colors["muted"])
        return fig
    margin = 0.91 if name in TIME else 0.78
    ax = fig.add_axes(
        (left, margin / height, 1 - 2 * left, 1 - (margin + 1.12) / height)
    )
    draw(ax, name, items, colors, unit)
    renderer = fig.canvas.get_renderer()
    ticks = ax.yaxis.get_tightbbox(renderer)
    offset = max(0, (ax.bbox.x0 - ticks.x0) / fig.bbox.width)
    ax.set_position(
        (
            left + offset,
            margin / height,
            1 - 2 * left - offset,
            1 - (margin + 1.12) / height,
        )
    )
    return fig


def save_chart(path, name, title, counts, report, style=None):
    style = style or Visualization()
    colors = THEMES[style.theme]
    with mpl.rc_context(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.labelsize": 10,
            "axes.labelcolor": colors["muted"],
            "xtick.color": colors["muted"],
            "ytick.color": colors["muted"],
            "grid.color": colors["grid"],
            "axes.facecolor": colors["bg"],
            "text.parse_math": False,
            "text.usetex": False,
            "savefig.facecolor": colors["bg"],
            "savefig.transparent": False,
        }
    ):
        fig = render(name, title, counts, report, style)
        try:
            fig.savefig(path, dpi=style.dpi)
        finally:
            fig.clear()

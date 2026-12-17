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


def datasets(r, extended=False):
    levels = Counter(x["risk"]["level"] for x in r["incidents"])
    data = {
        "events": ("События Suricata", r["events"]),
        "risk": (
            "Инциденты по уровню риска",
            {k: levels[k] for k in dict.fromkeys((*LEVELS, *levels))},
        ),
    }

    if extended:
        obs = list(r["observations"].values())
        cases = r["incidents"]
        stats = r["statistics"]
        data.update(
            {
                "detectors": ("Срабатывания", r["detectors"]),
                "timeline": (
                    "События по минутам",
                    dict(sorted(r["timeline"].items())[-12:]),
                ),
                "incident_time": (
                    "Начало инцидентов по часам",
                    dict(sorted(Counter(i["start"][:13] for i in cases).items())[-12:]),
                ),
                "sources": ("Источники по числу событий", r["top"]),
                "indicators": (
                    "Частые IOC",
                    {
                        f"{index}. {k[:45]}": v
                        for index, (k, v) in enumerate(
                            Counter(
                                {k: v["count"] for k, v in r["indicators"].items()}
                            ).most_common(10),
                            1,
                        )
                    },
                ),
                "scores": (
                    "Оценки риска по десяткам",
                    Counter(
                        str(int(i["risk"]["score"] // 10) * 10)
                        for i in cases
                        if i["risk"]["score"] is not None
                    ),
                ),
                "vt": ("Статусы VirusTotal", r["sources"]["vt"]),
                "vulners": ("Статусы Vulners", r["sources"]["vulners"]),
                "cvss": (
                    "Баллы CVSS",
                    Counter(
                        str(v["cvss"])
                        for o in obs
                        for v in o["data"].get("vulnerabilities", [])
                        if v["cvss"] is not None
                    ),
                ),
                "cache": (
                    "Использование кеша",
                    {k: stats.get(k, 0) for k in ("hit", "miss")},
                ),
                "availability": (
                    "Результаты запросов к API",
                    Counter(
                        o["status"]
                        for o in obs
                        if o["origin"] == "api"
                        or o["status"]
                        in ("ERROR", "UNAVAILABLE", "RATE_LIMITED", "UNAUTHORIZED")
                    ),
                ),
                "actions": (
                    "Меры реагирования",
                    Counter(i["response"]["decision"]["action"] for i in cases),
                ),
            }
        )
    return data


def charts(r, p, extended=False):
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure

    for name, (title, counts) in datasets(r, extended).items():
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
            charts(r, p, c.extended)
        if c.extended:
            documents(r, p)
        (p / "SHA256SUMS").write_text(
            "".join(
                sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
                for f in p.iterdir()
            ),
            encoding="ascii",
        )
        for f in sorted(p.iterdir(), key=lambda x: x.name == "SHA256SUMS"):
            f.replace(local(out / f.name))


def documents(r, p):
    """Сводка и реестр. Подробные доказательства остаются в JSON."""
    from html import escape

    from matplotlib.backends.backend_pdf import PdfPages
    from matplotlib.figure import Figure
    from openpyxl import Workbook

    rows = list(table(r))
    title = "Синтетические события" if r["synthetic"] else "Анализ событий"
    meta = f"{r['time']} · {r['count']} событий · {len(rows) - 1} инцидентов"
    book = Workbook()
    sheet = book.active
    sheet.title = "Инциденты"
    for row in rows:
        sheet.append(row)
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions
    for col in sheet.columns:
        sheet.column_dimensions[col[0].column_letter].width = min(
            65, max(len(str(cell.value)) for cell in col) + 3
        )
    summary = book.create_sheet("Сводка")
    summary.append([title, meta])
    for heading, counts in datasets(r, True).values():
        for label, value in counts.items():
            summary.append([heading, safe_cell(label), value])
    book.save(p / "analysis.xlsx")
    book.close()
    with (p / "analysis.html").open("w", encoding="utf8") as f:
        f.write(
            '<!doctype html><html lang="ru"><meta charset="utf-8"><title>Suricata</title><style>body{font:15px system-ui;color:#16344a;margin:4%}table{border-collapse:collapse}th,td{text-align:left;padding:.6em;border-bottom:1px solid #ccc;max-width:18em;overflow-wrap:anywhere}th{background:#16344a;color:white}tr:nth-child(even){background:#eef6fa}</style><h1>'
            + title
            + "</h1><p>"
            + escape(meta)
            + "</p><table>"
        )
        for n, row in enumerate(rows):
            tag = "th" if not n else "td"
            f.write(
                "<tr>"
                + "".join(f"<{tag}>{escape(str(v))}</{tag}>" for v in row)
                + "</tr>"
            )
        f.write("</table></html>")
    with PdfPages(p / "analysis.pdf") as pdf:
        for offset in range(0, max(1, len(rows) - 1), 24):
            fig = Figure(figsize=(11.69, 8.27))
            fig.text(0.06, 0.91, title, fontsize=21, color="#173954")
            fig.text(0.06, 0.86, meta + "  /  " + str(offset // 24 + 1), fontsize=11)
            ax = fig.subplots()
            ax.axis("off")
            part = rows[offset + 1 : offset + 25]
            if part:
                data = [
                    [
                        row[0][:12],
                        row[1][:20],
                        row[6],
                        *(
                            str(round(x, 1)) if x is not None else "—"
                            for x in (row[5], row[7], row[8])
                        ),
                        row[9],
                    ]
                    for row in part
                ]
                chart = ax.table(
                    cellText=data,
                    colLabels=[
                        "ID",
                        "Актив",
                        "Риск",
                        "Балл",
                        "Уверенность",
                        "Полнота",
                        "Действие",
                    ],
                    loc="upper center",
                    colWidths=[0.16, 0.22, 0.13, 0.09, 0.16, 0.13, 0.2],
                    bbox=[
                        -0.05,
                        0.92 - len(part) * 0.034,
                        1.1,
                        len(part) * 0.034 + 0.035,
                    ],
                )
                for (i, _), cell in chart.get_celld().items():
                    cell.set_facecolor(
                        "#d8e9f1" if i == 0 else "#f2f7fa" if i % 2 else "white"
                    )
                    cell.set_edgecolor("white")
            else:
                fig.text(0.06, 0.7, "Инцидентов нет")
            pdf.savefig(fig)

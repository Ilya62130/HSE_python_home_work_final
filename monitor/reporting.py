"""Экспорт отчётов в отдельный каталог с манифестом SHA256."""

import csv
import json
import tempfile
from hashlib import sha256
from pathlib import Path

from .html_report import render
from .settings import local
from .visualization import charts


def safe_cell(v):
    """Защищает текст от интерпретации как табличной формулы.

    Args:
        v: Исходное значение.

    Returns:
        Значение для CSV или XLSX.
    """
    if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + v
    return v


def table(r):
    """Готовит строки реестра без повторного расчёта риска.

    Args:
        r: Снимок результата.

    Returns:
        Заголовок и строки инцидентов.
    """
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


def export(r, c):
    """Создаёт комплект во временном каталоге и публикует манифест последним.

    Args:
        r: Снимок результата.
        c: Проверенные настройки.
    """
    out = local(c.output)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as temp:
        p = Path(temp)
        r["skipped_charts"] = charts(r, p)
        (p / "analysis.html").write_text(render(r, p), encoding="utf8")
        (p / "analysis.json").write_text(
            json.dumps(r, ensure_ascii=False, indent=2, allow_nan=False),
            encoding="utf8",
        )
        with (p / "incidents.csv").open("w", encoding="utf-8-sig", newline="") as f:
            csv.writer(f).writerows(table(r))
        (p / "SHA256SUMS").write_text(
            "".join(
                sha256(f.read_bytes()).hexdigest()
                + "  "
                + f.relative_to(p).as_posix()
                + "\n"
                for f in sorted(p.rglob("*"))
                if f.is_file()
            ),
            encoding="ascii",
        )
        for f in sorted(p.iterdir(), key=lambda x: x.name == "SHA256SUMS"):
            f.replace(local(out / f.name))

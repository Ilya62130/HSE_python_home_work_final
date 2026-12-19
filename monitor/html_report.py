"""Переносимый отчёт. Разметку создают только фиксированные шаблоны."""

import base64
import json
from collections import Counter
from html import escape
from pathlib import Path

from .risk import breakdown, calculations
from .visualization import METRICS, RISK

STYLE = """
*{box-sizing:border-box}body{margin:auto;padding:3vw;max-width:1250px;background:#101D30;color:#eef6ff;font:16px/1.5 system-ui;overflow-wrap:anywhere}
h1,h2,summary,a{color:#75e4c9}h2{margin-top:2em;border-bottom:1px solid #436082;padding-bottom:.5em}
a{display:inline-block;padding:.3em .7em}details,nav{padding:1em;background:#172b44;margin:.6em 0;border-radius:.6em}summary{cursor:pointer}
img{width:100%}table{width:100%;border-collapse:collapse;font-size:.88rem;margin:1em 0}td,th{padding:.45em;text-align:left;border-bottom:1px solid #425974;vertical-align:top}th{background:#234260}
.tiles{display:flex;flex-wrap:wrap;gap:.7em}.tiles article{flex:1;padding:1em;background:#172b44;border-top:4px solid}.tiles b{display:block;font-size:1.9em}
@media print{*{background:white!important;color:black!important}body{padding:0;font-size:10pt}table{font-size:8pt}tr,img,h2{break-inside:avoid}nav{display:none}details::details-content{content-visibility:visible}summary{break-after:avoid}}
"""


def text(value):
    """Экранирует внешнее значение ровно при вставке в ячейку или заголовок."""
    if value is None:
        return "—"
    if isinstance(value, (list, dict, tuple)):
        value = json.dumps(value, ensure_ascii=False)
    return escape(str(value))


def grid(header, rows):
    """Сохраняет отсутствие данных отдельно от нулевых величин."""
    cells = "".join(
        "<tr>" + "".join(f"<td>{text(v)}</td>" for v in row) + "</tr>" for row in rows
    )
    if not cells:
        return "<p>Нет записей</p>"
    columns = "".join(f"<th>{text(k)}</th>" for k in header.split("|"))
    return f"<table><thead><tr>{columns}</tr></thead><tbody>{cells}</tbody></table>"


def card(x, evidence):
    """Связывает неизменные свидетельства с таблицей вкладов и решением."""
    content = grid("Фактор|Значение|Вес|Доля|Вклад|Источник", breakdown(x["risk"]))
    content += grid("Расчёт|Обоснование", calculations(x))
    content += grid(
        "Правило|Причина", list(x["correlations"].items()) + list(x["mitre"].items())
    )
    content += grid(
        "Детектор|Причина|Метрики|Порог",
        (
            (d["rule"], d["reason"], d["metrics"], d["thresholds"])
            for d in x["detections"]
        ),
    )
    content += grid(
        "Событие|Время|Источник|Цель|Тип|Сигнатура",
        (
            (k, e["time"], e["src"], e["dst"], e["event"], e["signature"])
            for k in x["evidence"]
            if (e := evidence[k])
        ),
    )
    return f'<details id="i{text(x["id"])}"><summary>{text(x["risk"]["level"])} · {text(x["asset"])} · {text(x["id"])}</summary>{content}</details>'


def render(r: dict, folder: Path) -> str:
    """Собирает автономную HTML-страницу.

    Args:
        r: Снимок запуска после формирования диаграмм.
        folder: Временный каталог с PNG текущего анализа.
    Returns:
        Страница UTF-8 со встроенными изображениями.
    Raises:
        OSError: Невозможно прочитать изображение.
    """
    cases = r["incidents"]
    obs = r["observations"]
    levels = Counter(x["risk"]["level"] for x in cases)
    sections = []

    def add(title, content, *charts):
        for name in charts:
            path = folder / "charts" / (name + ".png")
            if path.exists():
                png = base64.b64encode(path.read_bytes()).decode("ascii")
                content += (
                    f'<img alt="{METRICS[name][0]}" src="data:image/png;base64,{png}">'
                )
        sections.append((title, content))

    add(
        "Паспорт анализа",
        grid(
            "Параметр|Значение",
            [
                ("Дата", r["time"]),
                ("Режим", r["mode"]),
                ("Журнал", r["log_name"]),
                ("Анализ, с", r["elapsed"]),
                (
                    "Данные",
                    "Синтетические" if r["synthetic"] else "Журнал пользователя",
                ),
                ("SHA-256", r["input_sha256"]),
                ("Запуск", r["run"]),
            ],
        ),
    )
    members = [(x["id"], m) for x in cases for m in x["participants"]]
    add(
        "Сводка",
        grid(
            "События|Инциденты|Активы среди участников|Индикаторы",
            [
                (
                    r["count"],
                    len(cases),
                    len({m["asset_id"] for _, m in members}),
                    len(r["indicators"]),
                )
            ],
        ),
    )
    add(
        "Риск",
        '<div class="tiles">'
        + "".join(
            f'<article style="border-color:{color}">{level}<b>{levels[level]}</b></article>'
            for level, color in RISK.items()
        )
        + "</div>",
        "risk",
    )
    add(
        "Трафик",
        grid("Тип|События", r["events"].items()),
        "events",
        "sources",
        "indicators",
    )
    add(
        "Детекторы и Alert",
        grid("Правило|Срабатывания", r["detectors"].items()),
        "detectors",
    )
    add(
        "Инциденты",
        grid(
            "ID|Цель|Начало|Уровень|Балл|Решение|Статус",
            (
                (
                    x["id"],
                    x["asset"],
                    x["start"],
                    x["risk"]["level"],
                    x["risk"]["score"],
                    x["response"]["decision"]["action"],
                    x["status"],
                )
                for x in cases
            ),
        ),
    )
    add("Свидетельства и расчёт риска", "".join(card(x, r["evidence"]) for x in cases))
    add(
        "Участники и критичность",
        grid(
            "Инцидент|Актив|Адрес|Роли|Затронут|Критичность|Основание",
            (
                (
                    iid,
                    m["name"],
                    m["ip"],
                    m["roles"],
                    "Да" if m["affected"] else "Нет",
                    m["importance"],
                    [m["rating"], m["reasons"]],
                )
                for iid, m in members
            ),
        ),
        "assets",
    )
    add(
        "Применимые уязвимости",
        grid(
            "Актив|Продукт|CVE|CVSS|EPSS|Применима|Эксплойт",
            (
                (
                    v["asset_id"],
                    v["product"],
                    v["cve"],
                    v["cvss"],
                    v["epss"],
                    v["applicable"],
                    v.get("exploit"),
                )
                for x in cases
                for v in x["vulnerabilities"]
            ),
        ),
        "vulners",
        "exposure",
    )
    add(
        "VirusTotal и Vulners",
        grid(
            "Индикатор|Сервис|Источник|Время|Статус|Данные до отбора по применимости",
            (
                (k, o["provider"], o["origin"], o["fetched"], o["status"], o["data"])
                for k, o in obs.items()
            ),
        ),
        "vt",
    )
    add(
        "Реагирование",
        grid(
            "Инцидент|Рекомендация|Результат|Имитация|Доставка",
            (
                (
                    x["id"],
                    x["response"]["decision"]["recommendation"],
                    x["response"]["outcome"],
                    x["response"]["dry_run"],
                    x.get("delivery") or "Нет подтверждения",
                )
                for x in cases
            ),
        ),
        "response",
    )
    add(
        "Диагностика",
        grid(
            "Показатель|Значение",
            [
                ("Кеш и квоты", r["statistics"]),
                ("Состояние источников", r["sources"]),
                ("Ошибки", r["errors"]),
                ("Анализ, с", r["elapsed"]),
                *r["skipped_charts"].items(),
            ],
        ),
    )
    nav = "".join(
        f'<a href="#s{i}">{i}. {t}</a>' for i, (t, _) in enumerate(sections, 1)
    )
    body = "".join(
        f'<h2 id="s{i}">{i}. {t}</h2>{c}' for i, (t, c) in enumerate(sections, 1)
    )
    return f'<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Suricata · Анализ угроз</title><style>{STYLE}</style><body><h1>Suricata · Анализ угроз</h1><nav>{nav}</nav>{body}</body></html>'

"""Переносимый отчёт. Разметку создают только фиксированные шаблоны."""

import base64
from collections import Counter
from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .presentation import (
    ACTIONS,
    DELIVERY,
    ERRORS,
    ORIGINS,
    OUTCOMES,
    PROVIDERS,
    RULES,
    STATES,
)
from .risk import breakdown, calculations
from .visualization import METRICS, RISK

STYLE = """
*{box-sizing:border-box}body{margin:auto;padding:2rem clamp(1rem,3vw,2.5rem);max-width:1360px;background:#101D30;color:#eef6ff;font:15px/1.55 system-ui,'Segoe UI',sans-serif;overflow-wrap:anywhere}
h1{font-size:clamp(1.8rem,4vw,2.65rem);line-height:1.2;margin:.2rem 0 1rem}h2{font-size:1.5rem;margin:2.4rem 0 1rem;border-bottom:1px solid #314863;padding-bottom:.65rem}h3{font-size:1.05rem;margin:1.5rem 0 .4rem;color:#c6d9eb}h1,h2,summary,a{color:#75e4c9}
nav{display:flex;flex-wrap:wrap;gap:.35rem;padding:1rem;background:#172b44;border:1px solid #314863;border-radius:.8rem}a{color:#75e4c9}nav a{padding:.25rem .55rem;text-decoration:none;border-radius:.35rem}nav a:hover,nav a:focus-visible{background:#234260;text-decoration:underline}
.table-wrap{overflow:auto;margin:.75rem 0 1.15rem;border:1px solid #314863;border-radius:.6rem}.table-wrap.scroll{max-height:38rem}
table{width:100%;border-collapse:collapse;font-size:.91rem;text-align:left}td,th{padding:.65rem .8rem;border-bottom:1px solid #314863;vertical-align:top}th{background:#234260;color:#e3efff;font-weight:650;position:sticky;top:0;z-index:1}tbody tr:nth-child(even){background:#15263b}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#1b324b}
dl.facts{display:grid;grid-template-columns:minmax(7rem,auto) 1fr;gap:.15rem .65rem;margin:0}dl.facts dt{color:#a7bed3;font-size:.85em}dl.facts dd{margin:0;min-width:0}ul.values{margin:0;padding-left:1.15em}ul.values li+li{margin-top:.25em}
details{padding:.9rem 1rem;background:#15263b;border:1px solid #314863;border-radius:.6rem;margin:.75rem 0}summary{cursor:pointer;font-size:1.05rem;font-weight:650}summary:focus-visible{outline:2px solid #75e4c9;outline-offset:3px}details[open] summary{padding-bottom:.75rem;border-bottom:1px solid #314863}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.75rem;margin:.75rem 0 1.2rem}.tiles article{min-width:0;padding:1rem;background:#172b44;border:1px solid #314863;border-top:3px solid #75e4c9;border-radius:.6rem;color:#c6d9eb}.tiles b{display:block;margin-top:.25rem;font-size:1.85rem;line-height:1.2;color:#fff;font-variant-numeric:tabular-nums}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,480px),1fr));gap:1rem;margin:1rem 0}.charts figure{margin:0;min-width:0;border:1px solid #314863;border-radius:.6rem;overflow:hidden}.charts img{display:block;width:100%;height:auto}.charts figcaption{font-size:.83rem;color:#a7bed3;padding:.45rem .8rem;background:#172b44}
.muted{color:#a7bed3}.ref{font-family:ui-monospace,Consolas,monospace;font-size:.85em;white-space:nowrap}td:first-child{min-width:7rem}.empty{color:#a7bed3;padding:.7rem 0}.badge{display:inline-block;margin-right:.45rem;padding:.1rem .5rem;border:1px solid #56718c;border-radius:.35rem;color:#e3efff;font-size:.8em;font-weight:650}
@media(max-width:650px){body{padding:1rem}.table-wrap table{min-width:560px}.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}dl.facts{grid-template-columns:1fr}dl.facts dd{margin-bottom:.4rem}}
@media print{*{background:white!important;color:black!important}body{padding:0;font-size:10pt}table{font-size:8pt}tr,img,h2{break-inside:avoid}nav{display:none}.table-wrap{overflow:visible;max-height:none!important}th{position:static}details::details-content{content-visibility:visible}summary{break-after:avoid}}
"""

LEVELS = {
    "LOW": "Низкий",
    "MEDIUM": "Средний",
    "HIGH": "Высокий",
    "CRITICAL": "Критический",
    "UNKNOWN": "Неизвестный",
}
FACTORS = {
    "S": "S · Локальная серьёзность",
    "T": "T · Репутация индикаторов",
    "V": "V · Уязвимости",
    "A": "A · Критичность актива",
    "C": "C · Сочетание признаков",
    "H": "H · История",
}
REASONS = {
    "long_dns_names": "Длина доменного имени достигла порога",
    "high_entropy_domains": "Энтропия первой метки достигла порога",
    "dns_flood_fixed_window": "Число запросов в фиксированном окне достигло порога",
    "dns_flood_sliding_window": "Число запросов в скользящем окне достигло порога",
    "dns_dga": "В окне много уникальных доменных имён с небольшой долей повторов",
    "dns_nxdomain": "Количество и доля ответов NXDOMAIN достигли порогов",
    "dns_beaconing": "Запросы к домену повторяются с устойчивым интервалом",
    "vertical_port_scan": "Источник обращается к множеству портов одного узла",
    "horizontal_port_scan": "Источник обращается к одному порту множества узлов",
}
FIELDS = (
    {
        "dns.rrname": "Доменное имя",
        "domain_length": "Длина имени, символы",
        "domain_entropy": "Энтропия, бит/символ",
        "request_count": "Количество запросов",
        "response_count": "Количество ответов",
        "question_count": "Количество DNS-вопросов",
        "unique_domain_count": "Уникальные имена",
        "unique_domain_ratio": "Доля уникальных имён",
        "nxdomain_count": "Ответы NXDOMAIN",
        "nxdomain_ratio": "Доля NXDOMAIN",
        "mean_interval": "Средний интервал, с",
        "interval_count": "Количество интервалов",
        "coefficient_variation": "Коэффициент вариации",
        "flow_count": "Количество потоков",
        "unique_port_count": "Уникальные порты",
        "unique_host_count": "Уникальные узлы",
        "alert.signature_id": "ID сигнатуры",
        "alert.severity": "Тяжесть сигнатуры",
        "threshold": "Порог",
        "window": "Длительность окна",
        "min_unique_domains": "Минимум уникальных имён",
        "unique_ratio_threshold": "Минимальная доля уникальных имён",
        "min_nxdomain_count": "Минимум ответов NXDOMAIN",
        "nxdomain_ratio_threshold": "Минимальная доля NXDOMAIN",
        "min_request_count": "Минимум запросов",
        "min_mean_interval": "Минимальный средний интервал, с",
        "max_coefficient_variation": "Максимальный коэффициент вариации",
        "min_unique_ports": "Минимум портов",
        "min_unique_hosts": "Минимум узлов",
        "source": "Источник оценки",
        "cia": "Оценки CIA",
        "C": "Конфиденциальность",
        "I": "Целостность",
        "A": "Доступность",
        "partial": "Неполная оценка CIA",
        "computed": "Расчётная критичность",
        "reason": "Обоснование",
        "rating": "Оценка критичности",
        "reasons": "Роль в инциденте",
        "id": "Проверяемое значение",
        "stats": "Вердикты",
        "successful": "Успешные проверки",
        "total": "Всего проверок",
        "summary": "Сведения о проверке",
        "malicious": "Вредоносные",
        "suspicious": "Подозрительные",
        "harmless": "Безвредные",
        "undetected": "Без обнаружения",
        "timeout": "Тайм-аут",
        "confirmed-timeout": "Подтверждённый тайм-аут",
        "failure": "Ошибка",
        "type-unsupported": "Тип не поддерживается",
        "vulnerabilities": "Уязвимости",
        "cve": "CVE",
        "applicable": "Применима",
        "cvss": "CVSS",
        "epss": "EPSS",
        "exploit": "Эксплойт",
        "known": "Известная эксплуатация",
        "details": "Дополнительные сведения",
        "cpe": "CPE",
        "version": "Версия",
        "vector": "Вектор CVSS",
        "percentile": "Перцентиль",
        "last_analysis_date": "Последняя проверка",
        "reputation": "Репутация",
        "size": "Размер",
        "type_description": "Тип файла",
        "country": "Страна",
        "miss": "Промахи кеша",
        "hit": "Попадания в кеш",
        "skipped": "Пропущенные обращения",
        "local_quota": "Достигнут локальный лимит",
        "vt_requests": "Запросы VirusTotal",
        "vulners_requests": "Запросы Vulners",
    }
    | PROVIDERS
    | STATES
    | DELIVERY
    | ERRORS
)
PERCENT_FIELDS = {
    "unique_domain_ratio",
    "nxdomain_ratio",
    "unique_ratio_threshold",
    "nxdomain_ratio_threshold",
    "epss",
    "percentile",
}
VALUES = (
    LEVELS
    | STATES
    | ORIGINS
    | DELIVERY
    | {
        "SOURCE": "Источник",
        "TARGET": "Получатель",
        "RELATED": "Связанный узел",
        "OPEN": "Открыт",
        "IN_PROGRESS": "В работе",
        "RESOLVED": "Разрешён",
        "CLOSED": "Закрыт",
        "REOPENED": "Открыт повторно",
    }
)


def text(value):
    """Экранирует внешнее значение ровно при вставке в ячейку или заголовок."""
    if value is None:
        return "—"
    return escape(str(value))


def number(value, digits=2):
    return (
        f"{value:,.{digits}f}".rstrip("0")
        .rstrip(".")
        .replace(",", " ")
        .replace(".", ",")
    )


def timestamp(value):
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            return value
        stamp = stamp.astimezone(UTC)
        fraction = f".{stamp.microsecond:06d}".rstrip("0") if stamp.microsecond else ""
        return stamp.strftime("%d.%m.%Y %H:%M:%S") + fraction + " UTC"
    except TypeError, ValueError:
        return value


def cell(value, field=None):
    """Представляет структурированные данные как подписанные значения и списки."""
    if isinstance(value, dict):
        if not value:
            return "—"
        return (
            '<dl class="facts">'
            + "".join(
                f"<dt>{text(FIELDS.get(key, key))}</dt><dd>{cell(item, key)}</dd>"
                for key, item in value.items()
            )
            + "</dl>"
        )
    if isinstance(value, (list, tuple)):
        if not value:
            return "—"
        if all(not isinstance(item, (dict, list, tuple)) for item in value):
            return ", ".join(cell(item, field) for item in value)
        return (
            '<ul class="values">'
            + "".join(f"<li>{cell(item, field)}</li>" for item in value)
            + "</ul>"
        )
    if isinstance(value, bool):
        return "Да" if value else "Нет"
    if isinstance(value, (int, float)):
        if field == "last_analysis_date":
            try:
                return text(
                    datetime.fromtimestamp(value, UTC).strftime("%d.%m.%Y %H:%M:%S UTC")
                )
            except OSError, OverflowError, ValueError:
                pass
        if field in PERCENT_FIELDS:
            return f'<span title="{text(value)}">{number(value * 100, 4)} %</span>'
        digits = 3 if field == "coefficient_variation" else 2
        return f'<span title="{text(value)}">{number(value, digits)}</span>'
    if isinstance(value, str) and field in (
        "source",
        "computed",
        "roles",
        "status",
        "refresh_error",
        "telegram",
        "webhook",
        "cia",
        "C",
        "I",
        "A",
    ):
        value = VALUES.get(value, value)
    return text(value)


def reference(value):
    return f'<a class="ref" href="#i{text(value)}" title="{text(value)}">{text(value[:12])}</a>'


def grid(header, rows, *, refs=False, scroll=False):
    """Сохраняет отсутствие данных отдельно от нулевых величин."""
    cells = "".join(
        "<tr>"
        + "".join(
            f"<td>{reference(v) if refs and i == 0 else cell(v)}</td>"
            for i, v in enumerate(row)
        )
        + "</tr>"
        for row in rows
    )
    if not cells:
        return '<p class="empty">Нет записей</p>'
    columns = "".join(f'<th scope="col">{text(k)}</th>' for k in header.split("|"))
    return f'<div class="table-wrap{" scroll" if scroll else ""}"><table><thead><tr>{columns}</tr></thead><tbody>{cells}</tbody></table></div>'


def tiles(items):
    return (
        '<div class="tiles">'
        + "".join(
            f"<article>{text(label)}<b>{cell(value)}</b></article>"
            for label, value in items
        )
        + "</div>"
    )


def level_label(level):
    return f"{LEVELS.get(level, level)} ({level})"


def risk_rows(item):
    risk = item["risk"]
    for key, value, weight, share, contribution, source in breakdown(risk):
        if key == "S":
            source = (
                ", ".join(
                    dict.fromkeys(
                        RULES.get(d["rule"], d["rule"]) for d in item["detections"]
                    )
                )
                or source
            )
            if key in risk["estimated"]:
                source += " · оценка по медиане тяжести"
        yield (
            FACTORS[key],
            value,
            weight,
            f"{number(share * 100)} %" if isinstance(share, (int, float)) else share,
            contribution,
            source,
        )


def card(x, evidence):
    """Связывает неизменные свидетельства с таблицей вкладов и решением."""
    risk = x["risk"]
    content = tiles(
        (
            ("Риск", risk["score"]),
            ("Уверенность", f"{number(risk['confidence'])} %"),
            ("Полнота", f"{number(risk['completeness'])} %"),
            ("Свидетельства", len(x["evidence"])),
        )
    )
    content += grid(
        "Параметр|Значение",
        (
            ("Полный ID", x["id"]),
            ("Период (UTC)", f"{timestamp(x['start'])} — {timestamp(x['end'])}"),
            ("Рекомендация", x["response"]["decision"]["recommendation"]),
        ),
    )
    content += "<h3>Факторы риска</h3>" + grid(
        "Фактор|Значение|Вес|Доля|Вклад|Источник", risk_rows(x)
    )
    content += "<h3>Обоснование расчёта</h3>" + grid(
        "Расчёт|Обоснование", calculations(x)
    )
    content += "<h3>Связи и признаки угроз</h3>" + grid(
        "Правило|Причина", list(x["correlations"].items()) + list(x["mitre"].items())
    )
    content += "<h3>Срабатывания детекторов</h3>" + grid(
        "Детектор|Причина|Метрики|Порог",
        (
            (
                RULES.get(d["rule"], d["rule"]),
                REASONS.get(d["rule"], d["reason"]),
                d["metrics"],
                d["thresholds"],
            )
            for d in x["detections"]
        ),
        scroll=True,
    )
    content += "<h3>Исходные свидетельства</h3>" + grid(
        "Событие|Время|Источник|Цель|Тип|Сигнатура",
        (
            (k, timestamp(e["time"]), e["src"], e["dst"], e["event"], e["signature"])
            for k in x["evidence"]
            if (e := evidence[k])
        ),
        scroll=True,
    )
    return f'<details id="i{text(x["id"])}"><summary><span class="badge" style="border-color:{RISK.get(risk["level"], RISK["UNKNOWN"])}">{text(level_label(risk["level"]))}</span>{text(x["asset"])} · {cell(risk["score"])} балла · <span class="ref">{text(x["id"][:12])}</span></summary>{content}</details>'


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
        figures = []
        for name in charts:
            path = folder / "charts" / (name + ".png")
            if path.exists():
                png = base64.b64encode(path.read_bytes()).decode("ascii")
                figures.append(
                    f'<figure><img alt="{text(METRICS[name][0])}" src="data:image/png;base64,{png}"><figcaption>{text(METRICS[name][1])}</figcaption></figure>'
                )
        if figures:
            content += '<div class="charts">' + "".join(figures) + "</div>"
        sections.append((title, content))

    members = [(x["id"], m) for x in cases for m in x["participants"]]
    add(
        "Сводка",
        tiles(
            (
                ("Принято событий", r["count"]),
                ("Инциденты", len(cases)),
                ("Активы среди участников", len({m["asset_id"] for _, m in members})),
                ("Индикаторы", len(r["indicators"])),
            )
        ),
    )
    add(
        "Паспорт анализа",
        grid(
            "Параметр|Значение",
            [
                ("Дата", timestamp(r["time"])),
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
    add(
        "Риск",
        '<div class="tiles">'
        + "".join(
            f'<article style="border-top-color:{color}">{text(level_label(level))}<b>{cell(levels[level])}</b></article>'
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
        grid(
            "Правило|Срабатывания",
            ((RULES.get(rule, rule), count) for rule, count in r["detectors"].items()),
        ),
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
                    timestamp(x["start"]),
                    level_label(x["risk"]["level"]),
                    x["risk"]["score"],
                    ACTIONS.get(
                        x["response"]["decision"]["action"],
                        x["response"]["decision"]["action"],
                    ),
                    VALUES.get(x["status"], x["status"]),
                )
                for x in sorted(
                    cases,
                    key=lambda x: (
                        x["risk"]["score"] is None,
                        -(x["risk"]["score"] or 0),
                    ),
                )
            ),
            refs=True,
            scroll=True,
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
                    [VALUES.get(role, role) for role in m["roles"]],
                    "Да" if m["affected"] else "Нет",
                    level_label(m["importance"]),
                    m["rating"] | {"reasons": m["reasons"]},
                )
                for iid, m in members
            ),
            refs=True,
            scroll=True,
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
                    f"{number(v['epss'] * 100, 4)} %"
                    if v["epss"] is not None
                    else None,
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
            "Сервис|Статус|Индикаторы",
            (
                (PROVIDERS.get(provider, provider), STATES.get(status, status), count)
                for provider, statuses in r["sources"].items()
                for status, count in statuses.items()
            ),
        )
        + grid(
            "Индикатор|Сервис|Источник|Время|Статус|Данные до отбора по применимости",
            (
                (
                    k,
                    PROVIDERS.get(o["provider"], o["provider"]),
                    ORIGINS.get(o["origin"], o["origin"]),
                    timestamp(o["fetched"]),
                    STATES.get(o["status"], o["status"]),
                    o["data"]
                    | (
                        {"refresh_error": o["refresh_error"]}
                        if o.get("refresh_error")
                        else {}
                    ),
                )
                for k, o in sorted(
                    obs.items(), key=lambda item: (not bool(item[1]["data"]), item[0])
                )
            ),
            scroll=True,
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
                    OUTCOMES.get(x["response"]["outcome"], x["response"]["outcome"]),
                    x["response"]["dry_run"],
                    x.get("delivery") or "Нет подтверждения",
                )
                for x in cases
            ),
            refs=True,
        ),
        "response",
    )
    add(
        "Диагностика",
        grid(
            "Показатель|Значение",
            [
                ("Кеш и квоты", r["statistics"] or "Нет обращений"),
                ("Состояние источников", r["sources"]),
                ("Ошибки", r["errors"] or "Ошибок нет"),
                ("Анализ, с", r["elapsed"]),
                *(
                    (METRICS.get(name, (name, ""))[0], reason)
                    for name, reason in r["skipped_charts"].items()
                ),
            ],
        ),
    )
    nav = "".join(
        f'<a href="#s{i}">{i}. {t}</a>' for i, (t, _) in enumerate(sections, 1)
    )
    body = "".join(
        f'<h2 id="s{i}">{i}. {t}</h2>{c}' for i, (t, c) in enumerate(sections, 1)
    )
    subtitle = "Учебный анализ" if r["synthetic"] else "Анализ журнала пользователя"
    return f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Suricata · Анализ угроз</title><style>{STYLE}</style></head><body><header><p class="muted">{subtitle} · {text(r["log_name"])}</p><h1>Suricata · Анализ угроз</h1></header><nav aria-label="Разделы отчёта">{nav}</nav>{body}</body></html>'

"""Автоматические диаграммы по неизменяемому снимку анализа."""

from collections import Counter, defaultdict
from textwrap import fill

from .presentation import ACTIONS, DELIVERY, OUTCOMES, RULES

RISK = {
    "LOW": "#34D399",
    "MEDIUM": "#FACC15",
    "HIGH": "#FB923C",
    "CRITICAL": "#F87171",
    "UNKNOWN": "#94A3B8",
}
BG = "#101D30"
METRICS = {
    "events": ("События Suricata", "события"),
    "risk": ("Уровни риска", "инциденты"),
    "detectors": ("Детекторы и сигнатуры", "срабатывания"),
    "sources": ("Подозрительные источники", "срабатывания с известным источником"),
    "indicators": ("Частые индикаторы", "упоминания в событиях"),
    "response": ("Реагирование", "рекомендации, регистрации и результаты доставки"),
    "vt": ("VirusTotal", "проверенные индикаторы"),
    "vulners": ("Vulners · применимые уязвимости", "уникальные CVE"),
    "assets": ("Затронутые активы", "пары актив и инцидент"),
    "exposure": ("Критичность CVE на активах", "пары актив и применимая CVE"),
}
DETECTOR_LABELS = RULES | {
    "high_entropy_domains": "Высокая энтропия DNS-метки",
    "dns_dga": "Признаки алгоритмической генерации доменов (DGA)",
    "dns_nxdomain": "Повышенная доля ответов NXDOMAIN",
    "dns_beaconing": "Периодические DNS-запросы (Beaconing)",
}
EVENT_LABELS = {
    "alert": "Сигнатурные срабатывания",
    "dns": "DNS-сообщения",
    "http": "HTTP-события",
    "flow": "Сетевые потоки",
    "tls": "TLS-события",
    "anomaly": "Сетевые аномалии",
    "fileinfo": "Сведения о файлах",
}
LEVEL_LABELS = {
    "LOW": "Низкий",
    "MEDIUM": "Средний",
    "HIGH": "Высокий",
    "CRITICAL": "Критический",
    "UNKNOWN": "Неизвестный",
    "NONE": "Отсутствует",
}
ACTION_LABELS = ACTIONS | {
    "LOG": "Сохранить свидетельства",
    "RECOMMEND": "Проверить актив и журнал",
    "NOTIFY": "Уведомить администратора",
}
OUTCOME_LABELS = OUTCOMES | {"SIMULATED": "Имитация зарегистрирована"}
INDICATOR_LABELS = {"ip": "IP-адрес", "domain": "Домен", "hash": "Хеш"}
CHANNEL_LABELS = {"telegram": "Telegram", "webhook": "Webhook"}


def chart_label(name, key, asset_names):
    """Преобразует технический ключ в подпись для читателя диаграммы."""
    if name == "detectors":
        return DETECTOR_LABELS.get(key, key)
    if name == "events":
        return EVENT_LABELS.get(key, key)
    if name in ("risk", "vulners"):
        return LEVEL_LABELS.get(key, key)
    if name == "response":
        kind, separator, value = key.partition(" · ")
        if not separator:
            return key
        if kind == "Рекомендация":
            label = ACTION_LABELS.get(value, value)
        elif kind == "Результат":
            label = OUTCOME_LABELS.get(value, value)
        else:
            kind = CHANNEL_LABELS.get(kind, kind)
            label = DELIVERY.get(value, value)
        return f"{kind} · {label}"
    if name == "indicators":
        kind, separator, value = key.partition(":")
        if separator and kind in INDICATOR_LABELS:
            return f"{INDICATOR_LABELS[kind]} · {value}"
    if name in ("assets", "exposure") and key in asset_names:
        return f"{asset_names[key]} · {key}"
    return key


def severity(value):
    """Переводит числовой CVSS в диапазон, сохраняя неизвестные оценки."""
    if value is None:
        return "UNKNOWN"
    return (
        "CRITICAL"
        if value >= 9
        else "HIGH"
        if value >= 7
        else "MEDIUM"
        if value >= 4
        else "LOW"
        if value
        else "NONE"
    )


def datasets(r):
    """Считает связи по ID, даже если у одного узла несколько адресов и продуктов."""
    cases = r["incidents"]
    names = {m["ip"]: m["name"] for x in cases for m in x["participants"]}
    sources = Counter()
    actions = Counter()
    assets = defaultdict(Counter)
    pairs = {}
    for x in cases:
        for signal in x["detections"]:
            for ip in {r["evidence"][eid]["src"] for eid in signal["evidence"]}:
                if ip:
                    sources[(ip + " " + names.get(ip, "")).strip()] += 1
        a = x["response"]
        actions["Рекомендация · " + a["decision"]["action"]] += 1
        actions["Результат · " + a["outcome"]] += 1
        for channel, status in x.get("delivery", {}).items():
            actions[channel + " · " + status] += 1
        for aid in {m["asset_id"] for m in x["participants"] if m["affected"]}:
            assets[aid][x["risk"]["level"]] += 1
        for v in x["vulnerabilities"]:
            k = v["asset_id"], v["cve"]
            if k not in pairs or (v["cvss"] or 0) > (pairs[k] or 0):
                pairs[k] = v["cvss"]
    exposure = defaultdict(Counter)
    codes = {}
    for (aid, cve), score in pairs.items():
        exposure[aid][severity(score)] += 1
        if cve not in codes or (score or 0) > (codes[cve] or 0):
            codes[cve] = score
    vt = Counter()
    for o in r["observations"].values():
        if o["provider"] != "vt" or o["status"] not in (
            "SUCCESS",
            "NOT_FOUND",
            "INSUFFICIENT_DATA",
        ):
            continue
        stats = o["data"].get("stats", {})
        label = (
            "Вредоносные"
            if stats.get("malicious")
            else "Подозрительные"
            if stats.get("suspicious")
            else "Без срабатываний"
            if o["data"].get("successful")
            else "Нет вердикта"
        )
        vt[label] += 1
    ioc = {
        k: v["count"]
        for k, v in r["indicators"].items()
        if k.startswith(("ip:", "domain:", "hash:"))
    }
    return {
        "events": r["events"],
        "risk": Counter(x["risk"]["level"] for x in cases),
        "detectors": {k: v for k, v in r["detectors"].items() if v},
        "sources": sources,
        "indicators": ioc,
        "response": actions,
        "vt": vt,
        "vulners": Counter(map(severity, codes.values())),
        "assets": assets,
        "exposure": exposure,
    }


def save_chart(path, name, counts, r):
    """Строит горизонтальные полосы и указывает полный знаменатель для топов."""
    import matplotlib as mpl
    import seaborn as sns
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.figure import Figure
    from matplotlib.ticker import MaxNLocator

    stacked = name in ("assets", "exposure")
    totals = Counter({k: sum(v.values()) if stacked else v for k, v in counts.items()})
    rows = totals.most_common(12)
    if name == "indicators":
        rows = [
            pair
            for kind in ("ip:", "domain:", "hash:")
            for pair in [p for p in totals.most_common() if p[0].startswith(kind)][:4]
        ]
    title, unit = METRICS[name]
    times = r["timeline"]
    period = f"{min(times)} — {max(times)} UTC" if times else "Период неизвестен"
    palette = RISK | {"NONE": "#7DD3FC"}
    asset_names = {
        member["asset_id"]: member["name"]
        for incident in r["incidents"]
        for member in incident["participants"]
    }
    labels = [
        fill(" ".join(chart_label(name, k, asset_names).split())[:85], 32)
        for k, v in rows
    ]
    height = 2.3 + sum(0.45 + 0.19 * k.count("\n") for k in labels)
    with mpl.rc_context(
        {
            **sns.axes_style("darkgrid"),
            "axes.facecolor": BG,
            "grid.color": "#314863",
            "text.color": "white",
            "xtick.color": "white",
            "ytick.color": "white",
            "axes.labelcolor": "white",
            "text.parse_math": False,
            "text.usetex": False,
        }
    ):
        fig = Figure(figsize=(11, height), dpi=300, facecolor=BG, layout="constrained")
        FigureCanvasAgg(fig)
        try:
            ax = fig.subplots()
            ax.set_title(
                f"{title}   /   {sum(totals.values()):,}\n{period}",
                loc="left",
                pad=16,
                fontsize=14,
            )
            y = range(len(rows))
            if stacked:
                left = [0] * len(rows)
                for category, color in palette.items():
                    values = [counts[k][category] for k, v in rows]
                    if any(values):
                        ax.barh(
                            y,
                            values,
                            left=left,
                            color=color,
                            label=LEVEL_LABELS.get(category, category),
                            height=0.65,
                        )
                        left = [a + b for a, b in zip(left, values, strict=True)]
                ax.legend(
                    ncol=6,
                    loc="upper center",
                    bbox_to_anchor=(0.5, -0.35 / (height - 1.6)),
                    frameon=False,
                    fontsize=8,
                )
            else:
                ax.barh(
                    y,
                    [v for k, v in rows],
                    height=0.62,
                    color=[
                        palette.get(k, "#45D5BF" if k == "alert" else "#84B6FF")
                        for k, v in rows
                    ],
                )
            for i, (k, v) in enumerate(rows):
                suffix = (
                    f"   {100 * v / sum(totals.values()):.1f}%"
                    if name in ("risk", "events", "vt", "vulners")
                    else ""
                )
                ax.annotate(
                    f"{v}{suffix}",
                    (v, i),
                    xytext=(5, 0),
                    textcoords="offset points",
                    va="center",
                )
            ax.set_yticks(y, labels)
            ax.set_xlim(0, max(totals.values()) * 1.35)
            ax.invert_yaxis()
            ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=6))
            ax.grid(False, axis="y")
            ax.set_xlabel(
                unit + (" · показана часть" if len(rows) < len(counts) else "")
            )
            fig.savefig(path, dpi=300, bbox_inches="tight", pad_inches=0.23)
        finally:
            fig.clear()


def charts(r, p):
    """Пропускает пустые серии и возвращает объяснения для диагностики."""
    skipped = {}
    for name, counts in datasets(r).items():
        if not counts:
            skipped[name] = "Нет данных для подсчёта — " + METRICS[name][1]
            continue
        dest = p / "charts"
        dest.mkdir(exist_ok=True)
        save_chart(dest / (name + ".png"), name, counts, r)
    return skipped

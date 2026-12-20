"""Экспертная модель. Недоступные данные не превращаются в нулевой риск."""

from bisect import bisect_right
from math import sqrt
from statistics import median

from .models import RiskAssessment, utc

LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def weighted(parts, weights):
    """Перераспределяет веса по известным компонентам пропорционально их сумме.

    Args:
        parts: Оценки, включая неизвестные.
        weights: Веса компонентов.

    Returns:
        Вклады по формуле значение × вес / сумма доступных весов.
    """
    known = {k: v for k, v in parts.items() if v is not None}
    total = sum(weights[k] for k in known)
    return {k: v * weights[k] / total for k, v in known.items()}


class RiskScorer:
    """Вычисляет риск и качество исходных данных в диапазоне от 0 до 100."""

    def __init__(self, c):
        """Принимает зависимости RiskScorer для текущей операции.

        Args:
            c: Проверенные настройки.
        """
        self.c = c

    @staticmethod
    def vt(data):
        """Масштабирует корень доли вредоносных и половины подозрительных вердиктов.

        Args:
            data: Данные операции.

        Returns:
            Балл 0–100 или пропуск при отсутствии успешных проверок.
        """
        n = data.get("successful")
        if not n:
            return None
        s = data["stats"]
        return 100 * sqrt((s["malicious"] + 0.5 * s["suspicious"]) / n)

    @staticmethod
    def vulnerability(v, weights=None):
        """Объединяет CVSS, EPSS и признаки эксплуатации по известным весам.

        Args:
            v: Исходное значение.
            weights: Веса компонентов.

        Returns:
            Балл 0–100 или отсутствие данных.
        """
        parts = {
            "B": v.get("cvss"),
            "E": v.get("epss"),
            "X": v.get("exploit"),
            "K": v.get("known"),
        }
        values = {
            k: x * (10 if k == "B" else 100) for k, x in parts.items() if x is not None
        }
        return (
            sum(
                weighted(
                    values, weights or {"B": 50, "E": 25, "X": 15, "K": 10}
                ).values()
            )
            if values
            else None
        )

    def local(self, d, duration):
        """Учитывает тяжесть Alert или величину превышения порога детектора.

        Args:
            d: Решение или сигнал текущего этапа.
            duration: Продолжительность в секундах.

        Returns:
            Балл до 100 либо пропуск для неполного Alert.
        """
        if d.rule == "alert":
            n = d.metrics.get("alert.severity")
            if not isinstance(n, int) or n < 1:
                return None
            return self.c.scores["severity" + str(min(n, 4))]
        metric, threshold = {
            "long_dns_names": ("domain_length", "threshold"),
            "high_entropy_domains": ("domain_entropy", "threshold"),
            "dns_nxdomain": ("nxdomain_count", "min_nxdomain_count"),
            "dns_beaconing": ("request_count", "min_request_count"),
            "dns_dga": ("unique_domain_count", "min_unique_domains"),
            "horizontal_port_scan": ("unique_host_count", "min_unique_hosts"),
            "vertical_port_scan": ("unique_port_count", "min_unique_ports"),
        }.get(d.rule, ("request_count", "threshold"))
        ratio = d.metrics.get(metric, 0) / d.thresholds[threshold]
        return min(
            100,
            self.c.scores[d.rule]
            + min(5, max(0, ratio - 1) * 5)
            + min(3, duration / 300)
            + min(2, (len(set(d.evidence)) - 1) / 100),
        )

    def assess(self, factors, applicable, quality, *, estimate_alert=False):
        """Складывает вклады и применяет границы уровней до округления.

        Args:
            factors: Значения S, T, V, A, C, H.
            applicable: Применимые факторы.
            quality: Компоненты уверенности от 0 до 100.
            estimate_alert: Использовать медиану для отсутствующей тяжести.

        Returns:
            Риск, уверенность, полнота и основания расчёта.
        """
        w = self.c.weights
        parts = {k: factors.get(k) for k in w if k in applicable}
        estimated = {}
        if estimate_alert and "S" in parts and parts["S"] is None:
            estimated["S"] = median(self.c.scores[f"severity{i}"] for i in range(1, 5))
        contributions = weighted(parts | estimated, w)
        score = min(100.0, sum(contributions.values())) if contributions else None
        level = (
            LEVELS[bisect_right(self.c.levels, score)]
            if score is not None
            else "UNKNOWN"
        )
        completeness = (
            sum(w[k] for k in contributions if k not in estimated)
            / sum(w[k] for k in parts)
            * 100
            if parts
            else 0
        )
        cw = self.c.confidence_weights
        confidence = sum(q * x for q, x in zip(quality, cw, strict=True)) / sum(cw)
        return RiskAssessment(
            score,
            level,
            confidence,
            completeness,
            parts,
            w,
            contributions,
            [k for k in parts if parts[k] is None],
            sorted(w.keys() - parts.keys()),
            list(quality),
            utc(),
            estimated=estimated,
            levels=self.c.levels,
            confidence_weights=cw,
        )


def breakdown(risk: dict) -> list[tuple]:
    """Восстанавливает доли и вклады из сохранённого снимка без повторного анализа."""
    weights = risk["weights"]
    used = risk["contributions"]
    total = sum(weights[k] for k in used)
    rows = []
    for k in "STVACH":
        value = risk["factors"].get(k)
        label = "неприменимо" if k in risk["inapplicable"] else "неизвестно"
        if k in risk["estimated"]:
            label = f"оценка {risk['estimated'][k]}"
        rows.append(
            (
                k,
                value if value is not None else label,
                weights[k],
                weights[k] / total if k in used else "—",
                used.get(k, "—"),
                risk["sources"].get(k, "—"),
            )
        )
    return rows


def calculations(item: dict) -> list[tuple]:
    """Возвращает формулы оценки, полноты, уверенности и решения."""

    def display(value):
        return (
            "—"
            if value is None
            else f"{value:.2f}".rstrip("0").rstrip(".").replace(".", ",")
        )

    r = item["risk"]
    w = r["weights"]
    known = sum(w[k] for k, v in r["factors"].items() if v is not None)
    all_weights = sum(w[k] for k in r["factors"])
    parts = r["confidence_parts"]
    cw = r["confidence_weights"]
    expression = " + ".join(
        f"{display(p)} × {display(weight)}" for p, weight in zip(parts, cw, strict=True)
    )
    return [
        ("Итог", f"Сумма вкладов = {display(r['score'])} · {r['level']}"),
        (
            "Границы",
            "Границы уровней MEDIUM, HIGH, CRITICAL — "
            + " / ".join(display(level) for level in r["levels"])
            + " баллов. Уровень определяется до округления.",
        ),
        (
            "Полнота",
            f"{display(known)} / {display(all_weights)} × 100 = {display(r['completeness'])} %"
            if all_weights
            else "Нет применимых факторов",
        ),
        (
            "Уверенность",
            f"({expression}) / {display(sum(cw))} = {display(r['confidence'])} %",
        ),
        (
            "Качество",
            "Заполненность потока, разнообразие, свежесть, согласованность, источник",
        ),
        (
            "Действие",
            f"{r['level']} → {item['response']['decision']['action']}. {item['response']['decision']['recommendation']}",
        ),
    ]

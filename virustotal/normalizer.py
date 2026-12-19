"""Проверка соответствия и нормализация ответа VT без ввода-вывода."""

from copy import deepcopy
from dataclasses import dataclass

from monitor.indicators import canonical
from monitor.models import Indicator


@dataclass(frozen=True, slots=True)
class VirusTotalReport:
    """Сводка проверок движками и атрибутов индикатора."""

    id: str
    stats: dict
    successful: int | None
    total: int | None
    attributes: dict


class VirusTotalNormalizer:
    """Проверяет соответствие отчёта запрошенному индикатору."""

    @staticmethod
    def normalize(i: Indicator, payload: dict) -> VirusTotalReport:
        """Проверяет ответ поставщика и отделяет пропущенные оценки.

        Args:
            i: Канонический индикатор.
            payload: Ответ поставщика.

        Returns:
            Нормализованный отчёт.
        """
        d = payload["data"]
        a = d["attributes"]
        if (
            not isinstance(a, dict)
            or d["type"]
            != {"ip": "ip_address", "domain": "domain", "hash": "file"}[i.kind]
        ):
            raise ValueError("Тип объекта VT")
        key = canonical(i.kind, d["id"]).value
        if i.kind == "hash":
            alg = {32: "md5", 40: "sha1", 64: "sha256"}[len(i.value)]
            if (
                len(key) != 64
                or a.get("sha256", key).lower() != key
                or a.get(alg, key).lower() != i.value
            ):
                raise ValueError("Объект файла VT")
        elif key != i.value:
            raise ValueError("Идентичность VT")
        raw = a.get("last_analysis_stats", {})
        names = [
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
            "timeout",
            "confirmed-timeout",
            "failure",
            "type-unsupported",
        ]
        stats = {k: raw.get(k) for k in names}
        if any(type(x) is not int or x < 0 for x in raw.values()):
            raise ValueError("Статистика VT")
        ok = (
            sum(raw[k] for k in names[:4]) if all(k in raw for k in names[:4]) else None
        )
        fields = "reputation total_votes last_analysis_date tags last_analysis_results asn as_owner country network last_dns_records registrar creation_date md5 sha1 sha256 size type_description type_tag sandbox_verdicts crowdsourced_ids_results popular_threat_classification trusted_verdict threat_severity"
        return VirusTotalReport(
            key,
            stats,
            ok,
            sum(raw.values()) if raw else None,
            {k: deepcopy(a[k]) for k in fields.split() if k in a},
        )

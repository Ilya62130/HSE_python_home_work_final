"""Vulners Audit v4. Инвентарь остаётся локальным, запрос относится к одному IOC."""

import re
from dataclasses import dataclass

import requests

from .transport import bounded


def product(i):
    """Выделяет описание версии из индикатора.

    Args:
        i: Канонический индикатор.

    Returns:
        Поля для поиска продукта.
    """
    if i.kind == "cpe":
        return i.value
    vendor, name, version = i.value.split(":")
    return {"vendor": vendor, "product": name, "version": version}


class VulnersClient:
    """Клиент проверки общедоступных CVE и версий."""

    @staticmethod
    def lookup(i, c, key, end):
        """Запрашивает отчёт только по переданному индикатору.

        Args:
            i: Канонический индикатор.
            c: Проверенные настройки.
            key: Ключ операции.
            end: Предельное время операции.

        Returns:
            Ответ Vulners.
        """
        if i.kind == "cve":
            endpoint = "cve"
            body = {"cve": i.value}
        else:
            endpoint = "software"
            body = {
                "software": [product(i)],
                "fields": ["metrics", "exploitation", "cvelistMetrics"],
            }
        with requests.Session() as session:
            session.trust_env = False
            return bounded(
                session,
                "POST",
                c.vulners_url + "/v4/audit/" + endpoint,
                c,
                end,
                headers={"X-Api-Key": key},
                json=body,
            )


@dataclass(frozen=True, slots=True)
class Vulnerability:
    """Оценки одной CVE с отдельным признаком применимости."""

    cve: str
    applicable: bool
    cvss: float | None
    epss: float | None
    exploit: bool | None
    known: bool | None
    details: dict


@dataclass(frozen=True, slots=True)
class VulnersReport:
    """Нормализованный набор сведений о продукте."""

    vulnerabilities: tuple[Vulnerability, ...]


def number(x, limit):
    """Отбрасывает числа вне диапазона.

    Args:
        x: Проверяемое число.
        limit: Верхняя граница.

    Returns:
        Проверенное число или пропуск.
    """
    if x is None:
        return None
    if type(x) not in (int, float) or not 0 <= x <= limit:
        raise ValueError("Диапазон метрики")
    return x


def epss_for(code, raw):
    """Исключаем оценки чужой CVE и неоднозначные дубликаты."""
    if raw is None:
        return {}
    if type(raw) in (float, int):
        return {"score": raw}
    entries = raw if isinstance(raw, list) else [raw]
    if not all(isinstance(item, dict) for item in entries):
        raise ValueError("EPSS")
    matches = [item for item in entries if item.get("cve") == code]
    if not matches and len(entries) == 1 and "cve" not in entries[0]:
        return entries[0]
    if len(matches) > 1 and any(x != matches[0] for x in matches):
        raise ValueError("Противоречивые EPSS")
    return matches[0] if matches else {}


def per_cve(rows):
    # Прямой бюллетень CVE приоритетнее косвенного упоминания.
    """Объединяет повторные сведения об одной CVE.

    Args:
        rows: Последовательность записей.

    Returns:
        Сведения по идентификаторам.
    """
    seen = set()

    def direct(row):
        return str(row.get("cve", row.get("id", ""))).startswith("CVE-")

    for row in sorted(rows, key=direct, reverse=True):
        code = row.get("cve", row.get("id", ""))
        details = row.get("cvelistMetrics")
        if not details:
            if code not in seen:
                seen.add(code)
                yield row
            continue
        if not isinstance(details, list):
            raise TypeError("cvelistMetrics")
        for entry in details:
            if not isinstance(entry, dict) or not entry.get("cve"):
                raise ValueError("CVE")
            if (direct(row) and entry["cve"] != code) or entry["cve"] in seen:
                continue
            seen.add(entry["cve"])
            # Агрегаты бюллетеня могут относиться к другой CVE.
            yield {
                **{k: row[k] for k in ("references", "href", "reasons") if k in row},
                **entry,
            }


class VulnersNormalizer:
    """Согласует ответы проверки версии и отдельной CVE."""

    @staticmethod
    def normalize(i, payload):
        """Проверяет ответ поставщика и отделяет пропущенные оценки.

        Args:
            i: Канонический индикатор.
            payload: Ответ поставщика.

        Returns:
            Нормализованный отчёт.
        """
        if i.kind == "cve":
            row = payload["result"]
            if row["cve"] != i.value:
                raise ValueError("CVE")
            rows = [row]
            matched = None
        else:
            if isinstance(payload, dict):
                payload = payload["result"]
            if not isinstance(payload, list) or len(payload) != 1:
                raise ValueError("Ответ software")
            entry = payload[0]
            value = entry["input"]
            query = product(i)
            if isinstance(query, dict):
                if any(value.get(k) != v for k, v in query.items()):
                    raise ValueError("Продукт")
            elif query not in (value, entry.get("matched_criteria")):
                raise ValueError("CPE")
            rows = entry["vulnerabilities"]
            matched = entry.get("matched_criteria")
        out = []
        for row in rows if i.kind == "cve" else per_cve(rows):
            code = row.get("cve", row.get("id", ""))
            if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", code):
                continue
            metrics = row.get("metrics") or {}
            cv = (
                row.get("cvss4")
                or row.get("cvss3")
                or metrics.get("cvss")
                or row.get("cvss", {})
            )
            if isinstance(cv, (float, int)):
                cv = {"score": cv}
            if isinstance(cv, list):
                cv = cv[0] if cv else {}
            epss = epss_for(code, row.get("epss", metrics.get("epss")))
            exploits = row.get("exploits")
            x = (
                True
                if isinstance(exploits, list) and exploits
                else row.get("hasPublicExploit")
            )
            known = row.get("knownExploited")
            exploitation = row.get("exploitation")
            if known is None and isinstance(exploitation, dict):
                known = exploitation.get("wildExploited")
            details = {
                k: row[k]
                for k in (
                    "affectedPackages",
                    "affectedCpe",
                    "cwe",
                    "published",
                    "modified",
                    "fixed_version",
                    "references",
                    "href",
                    "exploitation",
                    "reasons",
                    "remediation",
                )
                if k in row
            }
            details.update(
                cpe=matched,
                version=cv.get("version"),
                vector=cv.get("vector", cv.get("vectorString")),
                percentile=number(epss.get("percentile"), 1),
            )
            out.append(
                Vulnerability(
                    code,
                    matched is not None,
                    number(cv.get("score", cv.get("baseScore")), 10),
                    number(epss.get("score", epss.get("epss")), 1),
                    x if type(x) is bool else None,
                    known if type(known) is bool else None,
                    details,
                )
            )
        return VulnersReport(tuple(out))

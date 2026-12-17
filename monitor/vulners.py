"""Vulners Audit v4. Инвентарь остаётся локальным, запрос относится к одному IOC."""

import re
from dataclasses import dataclass

import requests


def product(i):
    if i.kind == "cpe":
        return i.value
    vendor, name, version = i.value.split(":")
    return {"vendor": vendor, "product": name, "version": version}


class VulnersClient:
    @staticmethod
    def lookup(i, c, key, end):
        from .intelligence import bounded

        if i.kind == "cve":
            endpoint = "cve"
            body = {"cve": i.value}
        else:
            endpoint = "software"
            body = {
                "software": [product(i)],
                "fields": [
                    "metrics",
                    "exploitation",
                    "epss",
                    "cvelist",
                    "published",
                    "modified",
                    "references",
                    "cvss3",
                    "cvss4",
                    "exploits",
                ],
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
    cve: str
    applicable: bool
    cvss: float | None
    epss: float | None
    exploit: bool | None
    known: bool | None
    details: dict


@dataclass(frozen=True, slots=True)
class VulnersReport:
    vulnerabilities: tuple[Vulnerability, ...]


def number(x, limit):
    if x is None:
        return None
    if type(x) not in (int, float) or not 0 <= x <= limit:
        raise ValueError("Диапазон метрики")
    return x


class VulnersNormalizer:
    @staticmethod
    def normalize(i, payload):
        if i.kind == "cve":
            row = payload["result"]
            if row["cve"] != i.value:
                raise ValueError("CVE")
            rows = [row]
            matched = None
        else:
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
        for row in rows:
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
            epss = row.get("epss", metrics.get("epss", {}))
            if not isinstance(epss, dict):
                epss = {"score": epss}
            exploits = row.get("exploits")
            x = (
                True
                if isinstance(exploits, list) and exploits
                else row.get("hasPublicExploit")
            )
            known = row.get("knownExploited")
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

"""Группировка по общим свидетельствам и контексту потока."""

from bisect import bisect_right
from datetime import datetime

from .context import applicable as matching_vulnerabilities
from .models import Incident, digest
from .participants import select_assets
from .response import ResponseManager
from .risk import RiskScorer


class CorrelationEngine:
    """Формирует группы свидетельств и оценивает их без доставки уведомлений."""

    def __init__(self, c, assets, history=None):
        """Принимает зависимости CorrelationEngine для текущей операции.

        Args:
            c: Проверенные настройки.
            assets: Реестр по каноническому IP.
            history: Предыдущие связанные события.
        """
        self.c = c
        self.assets = assets
        self.history = history
        self.scorer = RiskScorer(c)

    def groups(self, signals, ev):
        """Соединяет сигналы общих потоков и близких событий транзитивно.

        Args:
            signals: Срабатывания правил.
            ev: Свидетельства по ID.

        Returns:
            Компоненты связности с детерминированным порядком.
        """
        parent = list(range(len(signals)))

        def root(x):
            while x != parent[x]:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        by_event = {}
        flows = {}
        for n, s in enumerate(signals):
            for eid in s.evidence:
                parent[root(n)] = root(by_event.setdefault(eid, n))
                e = ev[eid]
                if not (e.flow and e.src and e.dst):
                    continue
                key = (e.sensor or self.c.sensor, e.flow, *sorted((e.src, e.dst)))
                scope = (
                    "dns"
                    if e.event == "dns"
                    else "scan"
                    if s.rule.endswith("scan")
                    else "network"
                )
                t = datetime.fromisoformat(e.time).timestamp()
                flows.setdefault(key, []).append((t, self.c.windows[scope], n))
        # Равновременные события образуют один узел с максимальным окном.
        for points in flows.values():
            previous = None
            for t, window, n in sorted(points, key=lambda x: (x[0], -x[1])):
                if previous:
                    last, span, index = previous
                    if t - last <= max(span, window):
                        parent[root(n)] = root(index)
                if previous is None or t != previous[0]:
                    previous = (t, window, n)
        result = {}
        for n, s in enumerate(signals):
            result.setdefault(root(n), []).append(s)
        return result.values()

    def correlate(self, signals, ev, ti):
        """Формирует инциденты. Регистрация действий выполняется конвейером."""
        return [self._incident(group, ev, ti) for group in self.groups(signals, ev)]

    def _incident(self, group, ev, ti):
        """Собирает контекст и связывает итог с исходными свидетельствами."""
        ids = sorted({x for d in group for x in d.evidence})
        records = sorted(
            (ev[k] for k in ids),
            key=lambda e: (e.time, e.src, e.dst, e.event, e.flow, e.signature),
        )
        first = min(records, key=lambda e: e.time)
        start = first.time
        end = max(e.time for e in records)
        duration = (
            datetime.fromisoformat(end) - datetime.fromisoformat(start)
        ).total_seconds()
        asset, importance, participants, selection = select_assets(
            records, group, self.assets, self.c.asset_scores
        )
        a = self.assets.get(asset)
        keys = sorted({i.key for e in records for i in e.indicators})
        rules = {d.rule for d in group}
        iid = digest(self.c.sensor, asset, keys, sorted(rules), ids)
        hit = {
            k: ti[k]["data"] for k in keys if k in ti and ti[k]["status"] == "SUCCESS"
        }
        t, relevant, vulns, v = self._external(hit, records, participants)
        local = max(
            (x for d in group if (x := self.scorer.local(d, duration)) is not None),
            default=None,
        )
        families = {
            (
                "flood"
                if "flood" in r
                else "name"
                if r in ("high_entropy_domains", "long_dns_names")
                else r
            )
            for r in rules
        }
        n = len(families) + int(bool(t)) + int(v is not None)
        history, recent = (
            self.history(iid, asset, start, keys, rules) if self.history else (None, 0)
        )
        h = (
            self.c.history_scores[bisect_right(self.c.history_bounds, history)]
            if history is not None
            else None
        )
        reasons, mitre = self._reasons(
            group,
            rules,
            hit,
            duration,
            keys,
            a,
            vulns,
            first,
            asset,
            n,
            recent,
            records,
            ids,
        )
        applicable = set("SACH")
        if any(k.startswith(("domain:", "ip:", "hash:")) for k in keys):
            applicable.add("T")
        if relevant or "CR-08" in reasons:
            applicable.add("V")
        estimate_alert = local is None and "alert" in rules
        if estimate_alert:
            reasons["MISSING_SEVERITY"] = (
                "Нет severity. Оценка по медиане шкалы, требуется проверка."
            )
        factors = {
            "S": local,
            "T": t,
            "V": v,
            "A": importance,
            "C": self.c.group_scores[min(n, 5) - 1]
            if local is not None or estimate_alert
            else None,
            "H": h,
        }
        quality = self._quality(hit, ti, records, n, t, local, first, estimate_alert)
        risk = self.scorer.assess(
            factors, applicable, quality, estimate_alert=estimate_alert
        )
        sources_info = {
            "S": ", ".join(sorted(rules))
            + (" · нет severity, медиана шкалы" if estimate_alert else ""),
            "T": "VirusTotal · "
            + (
                ", ".join(
                    sorted(
                        {
                            ti[k]["origin"] + " " + ti[k]["status"]
                            for k in keys
                            if k in ti and ti[k]["provider"] == "vt"
                        }
                    )
                )
                or "нет IOC"
            ),
            "V": "Vulners · "
            + (
                ", ".join(sorted({vuln["cve"] for vuln in vulns}))
                or "нет подтверждения для связанного ПО"
            ),
            "A": selection
            + (" · критичность неизвестна" if importance is None else " · " + asset),
            "C": f"Групп признаков {n}",
            "H": f"Предыдущих совпадений {history}"
            if history is not None
            else "История недоступна",
        }
        from dataclasses import replace

        risk = replace(risk, sources=sources_info)
        action = ResponseManager.plan(risk)
        return Incident(
            iid,
            asset,
            start,
            end,
            ids,
            group,
            keys,
            reasons,
            mitre,
            risk,
            action,
            participants=participants,
            selection=selection,
            vulnerabilities=vulns,
        )

    def _external(self, hit, records, participants):
        """Учитывает только подтверждённую применимость ПО."""
        reports = [self.scorer.vt(v) for v in hit.values() if "stats" in v]
        t = max((v for v in reports if v is not None), default=None)
        relevant, vulns = matching_vulnerabilities(records, hit, participants)
        v = max(
            (
                x
                for item in vulns
                if (x := self.scorer.vulnerability(item, self.c.vuln_weights))
                is not None
            ),
            default=None,
        )
        return t, relevant, vulns, v

    def _reasons(
        self,
        group,
        rules,
        hit,
        duration,
        keys,
        a,
        vulns,
        first,
        asset,
        n,
        recent,
        records,
        ids,
    ):
        """Объясняет сочетания независимых признаков и соответствие MITRE."""
        sources = []
        if "alert" in rules:
            sources.append("Alert Suricata")
        if rules - {"alert"}:
            sources.append("Эвристика Python")
        reasons = {"LOCAL": " и ".join(sources)}
        mitre = {}
        for k, data in hit.items():
            if data.get("stats", {}).get("malicious"):
                code = {"ip": "CR-01", "domain": "CR-02", "hash": "CR-07"}[
                    k.split(":")[0]
                ]
                reasons[code] = "Совпадение IOC с вредоносным вердиктом"
        if (
            "dns_beaconing" in rules
            and "CR-02" in reasons
            and duration <= self.c.windows["c2"]
        ):
            reasons["CR-03"] = "Периодичность и репутация домена, возможное C2"
            mitre["T1071.004"] = reasons["CR-03"]

        def questions(rule, group=group):
            return {
                (eid, str(d.metrics["dns.rrname"]).casefold().rstrip("."))
                for d in group
                if d.rule == rule and d.metrics.get("dns.rrname")
                for eid in d.evidence
            }

        if questions("long_dns_names") & questions("high_entropy_domains"):
            reasons["CR-04"] = (
                "Длинное полное DNS-имя с высокой энтропией первой метки, проверить туннелирование"
            )
        if "dns_dga" in rules:
            reasons["CR-05"] = "Высокая доля уникальных имён, возможен DGA"
            if "CR-02" in reasons:
                mitre["T1568.002"] = "DGA и вредоносный домен"
        if any("scan" in r for r in rules):
            reasons["CR-06"] = "Разнообразие целей TCP"
            if "alert" in rules and any(
                "scan" in d.reason.lower() for d in group if d.rule == "alert"
            ):
                mitre["T1046"] = "Сигнатура и детектор сканирования"
        if any(k.startswith("cve:") for k in keys) and "alert" in rules:
            reasons["CR-08"] = "Сигнатура содержит CVE, требуется проверка эксплуатации"
        if "CR-08" in reasons and a:
            matched_cves = {v["cve"] for v in vulns} & {
                k[4:] for k in keys if k.startswith("cve:")
            }
            if matched_cves and a.exposure == "public" and first.dst == asset:
                mitre["T1190"] = (
                    "Публичный актив, сигнатура и совпадающая CVE инвентаря"
                )
            if (
                matched_cves
                and a.exposure == "internal"
                and first.src in self.assets
                and first.dst == asset
                and first.src != asset
            ):
                mitre["T1210"] = "Два инвентарных узла и сигнатура с применимой CVE"
        if vulns:
            reasons["CR-09"] = "Совпадение версии из инвентаря"
        if n >= 2 and duration <= self.c.windows["multi"]:
            reasons["CR-10"] = "Несколько групп признаков"
        if recent:
            reasons["CR-11"] = "Предыдущий связанный инцидент"
        if any(e.event == "dns" for e in records):
            reasons["CR-12"] = "Аномальная DNS-активность"
        if n >= 3 and len(ids) > 1 and duration <= self.c.windows["multi"]:
            reasons["CR-13"] = "Связанные события нескольких групп"
        return reasons, mitre

    @staticmethod
    def _quality(hit, ti, records, n, t, local, first, estimate_alert):
        """Пять оценок качества данных от нуля до ста."""
        ages = []
        for key, report in hit.items():
            reference = datetime.fromisoformat(ti[key]["fetched"]).timestamp()
            when = report.get("attributes", {}).get("last_analysis_date")
            if isinstance(when, int) and 0 < when <= reference:
                ages.append(100 * 2 ** (-(reference - when) / 2592000))
            elif "vulnerabilities" in report:
                ages.append(50.0)
        quality = [
            100 * sum(bool(e.src and e.dst and e.flow) for e in records) / len(records),
            min(100, 25 * n),
            min(ages, default=0),
            0 if t == 0 and (local or 0) >= 65 else 100 if hit else 50,
            100 if hit else 50 if first.flow else 0,
        ]
        if estimate_alert:
            quality[0] = 0
        return quality

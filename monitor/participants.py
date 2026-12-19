"""Сетевая роль узла и предположение о затронутости оцениваются отдельно."""

from collections import defaultdict
from ipaddress import ip_address

from .models import Detection, Evidence


def target(event: Evidence, rule: str) -> tuple[str, str]:
    """Определяет предполагаемую цель по типу сигнала и направлению."""
    if rule == "alert":
        if event.event != "alert":
            return "", "Контекст потока"
        if event.direction == "to_client" or any(
            mark in event.signature.casefold()
            for mark in (
                "compromised source",
                "infected client",
                "outbound c2",
                "c2 beacon",
            )
        ):
            return event.src, "Источник сигнатуры или обратное направление"
        return event.dst, "Назначение Alert"
    if rule.endswith("scan"):
        return event.dst, "Цель сканирования"
    client, server = (
        (event.dst, event.src)
        if event.direction == "response"
        else (event.src, event.dst)
    )
    if "flood" in rule:
        return server, "Сервер DNS Flood"
    return client, "Клиент DNS"


def select_assets(
    records: list[Evidence], group: list[Detection], assets: dict, scores: dict
) -> tuple:
    """Выбирает наиболее критичную цель, затем роль, время и адрес."""
    rules = defaultdict(set)
    for signal in group:
        for eid in signal.evidence:
            rules[eid].add(signal.rule)
    members: dict[str, dict] = {}
    candidates = []
    for e in records:
        for ip, role in ((e.src, "SOURCE"), (e.dst, "TARGET")):
            if ip not in assets:
                continue
            a = assets[ip]
            member = members.setdefault(
                ip,
                {
                    "ip": ip,
                    "asset_id": getattr(a, "asset_id", ip),
                    "name": getattr(a, "name", a.host),
                    "roles": [],
                    "affected": False,
                    "importance": a.importance,
                    "rating": a.rating,
                    "score": scores.get(a.importance),
                    "reasons": [],
                },
            )
            if role not in member["roles"]:
                member["roles"].append(role)
        for rule in sorted(rules[e.id]):
            address, reason = target(e, rule)
            if not address:
                continue
            score = None
            if address in members:
                item = members[address]
                item["affected"] = True
                if reason not in item["reasons"]:
                    item["reasons"].append(reason)
                score = item["score"]
            addr = ip_address(address)
            candidates.append(
                (
                    -(score or 0),
                    address not in assets,
                    address != e.dst,
                    e.time,
                    addr.version,
                    int(addr),
                    address,
                    reason,
                )
            )
    for member in members.values():
        if not member["affected"]:
            member["roles"].append("RELATED" if candidates else "UNKNOWN")
        member["roles"].sort()
        member["reasons"].sort()
    if not candidates:
        return (
            "",
            None,
            list(members.values()),
            "UNKNOWN — нет адреса предполагаемой цели",
        )
    *_, primary, why = min(candidates)
    value = members.get(primary, {}).get("score")
    return (
        primary,
        value,
        sorted(members.values(), key=lambda x: x["ip"]),
        why
        + " · максимум известной критичности среди предполагаемых целей, затем роль, время и IP",
    )

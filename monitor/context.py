"""Сопоставление версии продукта с контекстом EVE без передачи карточки актива."""

import re

from .models import Evidence, Indicator
from .participants import target


def related(event: Evidence, item: Indicator) -> bool:
    """Разрешает запрос версии лишь для продукта из сигнатуры или метаданных."""
    if not item.role.endswith(".inventory") or event.event != "alert":
        return False
    address = event.src if item.role.startswith("src") else event.dst
    if address != target(event, "alert")[0]:
        return False
    if item.kind == "cpe":
        return any(
            i.kind == "cpe"
            and i.value == item.value
            and not i.role.endswith(".inventory")
            for i in event.indicators
        )
    product = item.value.split(":")[1]
    return bool(
        re.search(
            r"(?<![\w])" + re.escape(product) + r"(?![\w])",
            (event.signature + " " + event.product).casefold(),
        )
    )


def enrich(manager, items, events: dict[str, Evidence]) -> dict:
    """Явные CVE и известные версии опережают косвенные признаки в очереди."""
    allowed = {i.key for e in events.values() for i in e.indicators if related(e, i)}
    result = {}
    for i in sorted(
        items, key=lambda i: 0 if i.kind == "cve" else 1 if i.key in allowed else 2
    ):
        passive = i.kind in ("software", "cpe") and i.key not in allowed
        result[i.key] = (
            manager.lookup(i, cache_only=True) if passive else manager.lookup(i)
        )
    return result


def applicable(records, hit, participants):
    """Связывает применимую CVE с конкретной затронутой установкой."""
    affected = {p["ip"]: p for p in participants if p["affected"]}
    relevant = set()
    found = {}
    for event in records:
        codes = {i.value for i in event.indicators if i.kind == "cve"}
        for item in event.indicators:
            if not item.role.endswith(".inventory"):
                continue
            ip = event.src if item.role.startswith("src") else event.dst
            if (
                ip not in affected
                or event.event != "alert"
                or ip != target(event, "alert")[0]
            ):
                continue
            linked = related(event, item)
            if not (codes or linked):
                continue
            relevant.add(item.key)
            for v in hit.get(item.key, {}).get("vulnerabilities", []):
                if not v["applicable"] or (codes and v["cve"] not in codes):
                    continue
                key = (affected[ip]["asset_id"], v["cve"])
                found[key] = v | {"asset_id": key[0], "ip": ip, "product": item.key}
    return relevant, list(found.values())

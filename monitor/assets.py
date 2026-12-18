"""Команды локального реестра. Доступ к сети возможен только для явного audit."""

import argparse
import json
from collections import Counter
from contextlib import closing
from pathlib import Path

from openpyxl import Workbook

from .indicators import canonical
from .intelligence import ThreatIntelligenceManager
from .pipeline import connect
from .reporting import safe_cell
from .settings import Asset, ConfigurationError, Settings, inventory, local

TEMPLATE = [
    {
        "asset_id": "AST-0001",
        "name": "Рабочая станция",
        "type": "WORKSTATION",
        "ip_addresses": ["192.168.10.100"],
        "cia": {"C": "HIGH", "I": "MEDIUM", "A": "LOW"},
        "software": [
            {
                "vendor": "apache",
                "product": "log4j",
                "version": "2.17.1",
                "category": "LIBRARY",
            }
        ],
    }
]


def arguments(parser: argparse.ArgumentParser) -> None:
    """Регистрирует действия и общие параметры профиля."""
    actions = parser.add_subparsers(
        dest="operation", required=True, title="Операции с реестром"
    )
    for action, help_text in {
        "list": "Список",
        "show": "Карточка и кеш",
        "validate": "Проверка",
        "statistics": "Статистика",
        "search": "Поиск по IP",
        "software": "ПО узла",
        "audit": "Проверка версий",
        "export": "Выгрузка XLSX",
        "template": "Новый шаблон JSON",
    }.items():
        sub = actions.add_parser(action, help=help_text, description=help_text)
        sub.add_argument("--config", help="Профиль JSON")
        sub.add_argument("--plain", action="store_true", help="Без цвета")
        if action in ("show", "software"):
            sub.add_argument("--id", required=True, help="ID актива")
        if action == "list":
            sub.add_argument(
                "--importance", choices=["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
            )
        if action == "search":
            sub.add_argument("--ip", required=True)
        if action == "audit":
            group = sub.add_mutually_exclusive_group(required=True)
            group.add_argument(
                "--id", action="append", help="Повторите для нескольких активов"
            )
            group.add_argument(
                "--all", action="store_true", help="Весь реестр в пределах бюджета"
            )
            sub.add_argument(
                "--mode", choices=["ONLINE", "OFFLINE", "CACHE_ONLY", "REFRESH"]
            )
        if action in ("template", "export"):
            fmt = "json" if action == "template" else "xlsx"
            sub.add_argument("--format", choices=[fmt], default=fmt)
            sub.add_argument("--file", default="assets." + fmt, help="Новый файл")


def export_assets(path: Path, items: list[Asset]) -> None:
    """Создаёт новую книгу, сохраняя текстовые значения как безопасные ячейки."""
    wb = Workbook()
    sheet = wb.active
    sheet.title = "Активы"
    sheet.append(
        [
            "ID",
            "Название",
            "Тип",
            "Адреса",
            "Критичность",
            "Источник",
            "ПО",
            "Владелец",
            "Подразделение",
            "Обоснование",
        ]
    )
    for a in items:
        sheet.append(
            [
                safe_cell(v)
                for v in (
                    a.asset_id,
                    a.name,
                    a.type,
                    ", ".join(a.ip_addresses),
                    a.importance,
                    a.rating["source"],
                    ", ".join(sw.key for sw in a.software),
                    a.owner,
                    a.department,
                    a.importance_reason,
                )
            ]
        )
    sheet.auto_filter.ref = sheet.dimensions
    sheet.freeze_panes = "B2"
    for column in sheet.columns:
        sheet.column_dimensions[column[0].column_letter].width = min(
            65, 5 + max(len(str(v.value)) for v in column)
        )
    with path.open("xb") as stream:
        wb.save(stream)


def inspect_products(items: list[Asset], c: Settings, keys: dict) -> dict:
    """Проверяет одну комбинацию версий один раз и распределяет ответы между узлами."""
    results = {}
    with closing(connect(c)) as db:
        manager = ThreatIntelligenceManager(c, db, keys)
        for a in items:
            for sw in a.software:
                if sw.key in results:
                    continue
                if not sw.version:
                    results[sw.key] = {"status": "Нет версии"}
                    continue
                try:
                    indicator = canonical("software", sw.key)
                except ValueError:
                    results[sw.key] = {"status": "Неизвестная применимость"}
                    continue
                results[sw.key] = manager.lookup(indicator)
    return results


def run_assets(args, c, view, keys) -> int:
    """Выполняет одно действие. Ошибки выбора не запускают массовую проверку."""
    op = args.operation
    if op == "template":
        with local(args.file).open("x", encoding="utf8") as f:
            json.dump(TEMPLATE, f, ensure_ascii=False, indent=2)
        view.section("Шаблон создан")
        return 0
    if not c.inventory:
        c = c.model_copy(update={"inventory": "assets.json"})
    addresses = inventory(c)
    by_id = {a.asset_id: a for a in addresses.values()}
    items = list(by_id.values())
    if op == "validate":
        view.section(
            f"Реестр корректен. Активов {len(items)}, адресов {len(addresses)}"
        )
    elif op == "statistics":
        view.fields(
            "Состав реестра",
            [
                ("Активов", len(items)),
                ("Адресов", len(addresses)),
                ("Установок", sum(len(a.software) for a in items)),
                *Counter(a.type for a in items).items(),
                *Counter(a.importance for a in items).items(),
            ],
        )
    elif op == "export":
        export_assets(local(args.file), items)
        view.section("Реестр сохранён")
    elif op == "list":
        view.fields(
            "Активы",
            [
                (a.asset_id, f"{a.name} · {a.importance} · {', '.join(a.ip_addresses)}")
                for a in items
                if not args.importance or a.importance == args.importance
            ],
        )
    else:
        try:
            if op == "search":
                items = [addresses[canonical("ip", args.ip).value]]
            elif op == "audit":
                if not args.all:
                    items = [by_id[k] for k in dict.fromkeys(args.id)]
            else:
                items = [by_id[args.id]]
        except KeyError:
            raise ConfigurationError("Актив не найден") from None
        mode = c if op == "audit" else c.model_copy(update={"mode": "CACHE_ONLY"})
        reports = inspect_products(items, mode, keys) if op != "software" else {}
        for a in items:
            view.fields(
                a.asset_id,
                [(k, v) for k, v in a.model_dump().items() if v and k != "software"]
                + [("Критичность", a.rating)],
            )
            if not a.software:
                view.section("ПО не указано")
            for sw in a.software:
                r = reports.get(sw.key, {})
                view.fields(
                    sw.key,
                    [
                        ("Категория", sw.category),
                        ("Статус", r.get("status", "Без проверки")),
                        (
                            "Актуальность",
                            "Устарело"
                            if r.get("status") == "STALE"
                            else "Действует"
                            if r.get("status") == "SUCCESS"
                            else "Нет подтверждения",
                        ),
                        ("Источник", r.get("origin", "—")),
                        ("Проверено", r.get("fetched", "—")),
                    ],
                )
                for v in r.get("data", {}).get("vulnerabilities", []):
                    view.fields(
                        v["cve"],
                        [
                            (k, v.get(k))
                            for k in ("cvss", "epss", "applicable", "exploit", "known")
                        ],
                    )
    return 0

"""Локальное администрирование."""

import json
from contextlib import closing

from .comparison import compare, export_comparison
from .firewall import manual
from .intelligence import ThreatIntelligenceCache
from .pipeline import connect
from .presentation import Presentation
from .retention import candidates, remove
from .runs import integrity, records, resolve, select_runs
from .store import IncidentRepository


def admin(args, c, view: Presentation) -> int:
    """Выбирает локальную операцию по истории, кешу или реагированию.

    Args:
        args: Проверенные параметры CLI.
        c: Проверенные настройки.
        view: Представление терминала.

    Returns:
        Код завершения команды.
    """
    with closing(connect(c)) as db:
        repo = IncidentRepository(db, c)
        match args.command:
            case "compare":
                catalog = records(db)
                data = compare(
                    db, resolve(catalog, args.ids[0]), resolve(catalog, args.ids[1])
                )
                view.comparison(data)
                if args.export:
                    view.fields(
                        "Экспорт", [("Каталог", str(export_comparison(c.output, data)))]
                    )
            case "runs" if args.cleanup:
                if args.confirm:
                    remove(db, c, args.confirm)
                    view.section("Комплект удалён")
                else:
                    view.fields(
                        "Кандидаты · удаление только с --confirm ID",
                        [
                            (
                                "ID",
                                m["run_id"]
                                + " · "
                                + f"{m['age']} дн. · {m['bytes']} байт · {m['status']} · {m['reason']}",
                            )
                            for m in candidates(db, c)
                        ],
                    )
            case "runs":
                selected = select_runs(records(db), args)
                if not selected:
                    view.section("Запусков нет")
                for m in selected:
                    view.record(m)
            case "run":
                m = resolve(records(db), args.ids[0])
                check = integrity(m)
                view.record(m, check)
                return int(args.verify and check != "Проверено")
            case "incidents":
                if args.limit < 1:
                    raise ValueError("Лимит должен быть положительным")
                view.listing(
                    db.execute(
                        "SELECT id,status,asset FROM incidents ORDER BY stamp DESC LIMIT ?",
                        (args.limit,),
                    )
                )
            case "incident":
                if args.set_status:
                    repo.change(args.id, args.set_status)
                row = db.execute(
                    "SELECT body FROM incidents WHERE id=?", (args.id,)
                ).fetchone()
                if not row:
                    raise ValueError()
                view.detail(
                    json.loads(row[0]),
                    db.execute(
                        "SELECT stamp,status FROM incident_history WHERE incident=? ORDER BY rowid",
                        (args.id,),
                    ),
                    db.execute(
                        "SELECT channel,status FROM notification_history WHERE incident=? ORDER BY stamp",
                        (args.id,),
                    ),
                )
            case "cache":
                cache = ThreatIntelligenceCache(db, c)
                rows = []
                if args.purge:
                    rows.append(("Удалено", cache.purge()))
                rows.append(
                    (
                        "Записей",
                        db.execute(
                            "SELECT count(*) FROM intelligence_cache"
                        ).fetchone()[0],
                    )
                )
                view.fields("Кеш Threat Intelligence", rows)
            case "response":
                if not args.target or not args.id or not args.port:
                    raise ValueError()
                result = manual(
                    db, c, args.id, args.action, args.target, args.port, args.execute
                )
                view.firewall(args.action, result)
            case "status":
                if args.backup:
                    repo.backup(args.backup)
                if args.purge:
                    repo.cleanup()
                view.fields(
                    "Состояние SQLite",
                    [
                        ("Целостность", db.execute("PRAGMA quick_check").fetchone()[0]),
                        (
                            "Запусков",
                            db.execute("SELECT count(*) FROM analysis_runs").fetchone()[
                                0
                            ],
                        ),
                    ],
                )
    return 0

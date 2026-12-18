"""Локальное администрирование."""

import json
from contextlib import closing

from .firewall import manual
from .intelligence import ThreatIntelligenceCache
from .pipeline import connect
from .presentation import Presentation
from .reporting import export
from .store import IncidentRepository


def admin(args, c, view: Presentation) -> int:
    with closing(connect(c)) as db:
        repo = IncidentRepository(db, c)
        match args.command:
            case "incidents":
                view.listing(
                    db.execute(
                        "SELECT id,status,asset FROM incidents ORDER BY stamp DESC LIMIT 100"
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
            case "report":
                with view.busy("Формирование отчётов"):
                    export(repo.latest(), c)
                view.reports(c.output)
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

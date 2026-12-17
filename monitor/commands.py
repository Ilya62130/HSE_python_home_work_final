"""Локальное администрирование."""

import json
from contextlib import closing

from .firewall import manual
from .intelligence import ThreatIntelligenceCache
from .pipeline import connect
from .reporting import export
from .store import IncidentRepository


def admin(args, c, console):
    with closing(connect(c)) as db:
        repo = IncidentRepository(db, c)
        match args.command:
            case "incidents":
                for row in db.execute(
                    "SELECT id,status,asset FROM incidents ORDER BY stamp DESC LIMIT 100"
                ):
                    console.print(row)
            case "incident":
                if args.set_status:
                    repo.change(args.id, args.set_status)
                row = db.execute(
                    "SELECT body FROM incidents WHERE id=?", (args.id,)
                ).fetchone()
                if not row:
                    raise ValueError()
                console.print(json.loads(row[0]), markup=False)
                console.print(
                    db.execute(
                        "SELECT stamp,status FROM incident_history WHERE incident=?",
                        (args.id,),
                    ).fetchall()
                )
            case "cache":
                cache = ThreatIntelligenceCache(db, c)
                if args.purge:
                    console.print("Удалено", cache.purge())
                console.print(
                    "Записей",
                    db.execute("SELECT count(*) FROM intelligence_cache").fetchone()[0],
                )
            case "report":
                export(repo.latest(), c)
            case "response":
                if not args.target or not args.id or not args.port:
                    raise ValueError()
                console.print(
                    manual(
                        db,
                        c,
                        args.id,
                        args.action,
                        args.target,
                        args.port,
                        args.execute,
                    )
                )
            case "status":
                if args.backup:
                    repo.backup(args.backup)
                if args.purge:
                    repo.cleanup()
                console.print(
                    "SQLite",
                    db.execute("PRAGMA quick_check").fetchone(),
                    "Запусков",
                    db.execute("SELECT count(*) FROM analysis_runs").fetchone()[0],
                )
    return 0

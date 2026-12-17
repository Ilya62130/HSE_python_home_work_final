"""Пакетный анализ с заменяемым транспортом."""

import logging
import sqlite3
import time
from collections import Counter
from contextlib import closing
from dataclasses import asdict
from uuid import uuid4

import pandas as pd

from . import VERSION
from .correlation import CorrelationEngine
from .events import analyze, candidates, normalize, read_batch
from .intelligence import ThreatIntelligenceManager, vt_lookup
from .models import utc
from .notify import Notifier
from .settings import inventory, local
from .store import IncidentRepository


def connect(c):
    p = local(c.database)
    p.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(p)
    db.execute("PRAGMA foreign_keys=ON")
    return db


class ApplicationPipeline:
    def __init__(self, c, keys, lookup=vt_lookup, env=None):
        self.env = env or {}
        self.c = c
        self.keys = keys
        self.lookup = lookup

    def run(self, batch=None):
        c = self.c
        start = time.perf_counter()
        run = uuid4().hex
        errors = Counter()
        assets = inventory(c)
        logging.getLogger("monitor").info("Начало %s", run)
        try:
            source, rows = batch if batch is not None else read_batch(c)
            df = normalize(c, source, rows, errors)
        except (OSError, ValueError) as exc:
            source = ""
            df = pd.DataFrame()
            errors[type(exc).__name__] += 1
        signals, ev, counts = analyze(df, c, assets)
        index, items = candidates(signals, ev, c)
        with closing(connect(c)) as db:
            ti = ThreatIntelligenceManager(c, db, self.keys, self.lookup)
            obs = {i.key: ti.lookup(i) for i in items}
            repo = IncidentRepository(db, c)
            cases = CorrelationEngine(c, assets, repo.previous).correlate(
                signals, ev, obs
            )
            for o in obs.values():
                if o["status"] in (
                    "ERROR",
                    "INVALID",
                    "UNAVAILABLE",
                    "RATE_LIMITED",
                    "UNAUTHORIZED",
                ):
                    errors[o["status"]] += 1
                if "attributes" in o["data"]:
                    o["data"].pop("attributes")
            result = {
                "schema": 1,
                "version": VERSION,
                "run": run,
                "time": utc(),
                "synthetic": c.synthetic
                or local(c.log).name
                in ("eve_training_v3.json", "eve_threat_intelligence_v3.json"),
                "sensor": c.sensor,
                "source": source,
                "mode": c.mode,
                "count": len(df),
                "timeline": dict(Counter(df.timestamp.dt.strftime("%Y-%m-%d %H:%M")))
                if not df.empty
                else {},
                "top": dict(Counter(df.src_ip.dropna()).most_common(10))
                if "src_ip" in df
                else {},
                "events": dict(Counter(df.event_type)) if not df.empty else {},
                "detectors": counts,
                "indicators": index,
                "observations": obs,
                "statistics": dict(ti.stats),
                "sources": {
                    n: dict(
                        Counter(o["status"] for o in obs.values() if o["provider"] == n)
                    )
                    for n in ti.limits
                },
                "evidence": {k: asdict(v) for k, v in ev.items()},
                "incidents": [asdict(x) for x in cases],
                "errors": dict(errors),
                "elapsed": time.perf_counter() - start,
            }
            repo.save(result)
            notifier = Notifier(db, c, self.env)
            if not result["synthetic"]:
                for item in result["incidents"]:
                    item["delivery"] = notifier.deliver(item)
            with db:
                import json

                db.execute(
                    "UPDATE analysis_runs SET result=? WHERE id=?",
                    (json.dumps(result), run),
                )
        if errors:
            logging.getLogger("monitor").warning("Неполный анализ %s", dict(errors))
        logging.getLogger("monitor").info(
            "Итог %s событий %d инцидентов %d", run, len(df), len(cases)
        )
        return result

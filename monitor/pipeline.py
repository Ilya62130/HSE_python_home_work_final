"""Пакетный анализ с заменяемым транспортом."""

import logging
import sqlite3
import time
from collections import Counter
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
from typing import cast
from uuid import uuid4

import pandas as pd

from . import VERSION
from .context import enrich
from .correlation import CorrelationEngine
from .events import analyze, candidates, normalize, read_batch
from .intelligence import ThreatIntelligenceManager, vt_lookup
from .models import AnalysisResult, ProcessingStatistics, run_id, utc
from .notify import Notifier
from .response import ResponseManager
from .settings import inventory, local
from .store import IncidentRepository


def connect(c):
    """Открывает локальное хранилище с проверкой внешних ключей.

    Args:
        c: Проверенные настройки.

    Returns:
        Соединение SQLite, закрываемое вызывающей стороной.
    """
    p = local(c.database)
    p.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(p)
    db.execute("PRAGMA foreign_keys=ON")
    return db


class ApplicationPipeline:
    """Организует анализ пакета до сохранения решений и статусов доставки."""

    def __init__(self, c, keys, lookup=vt_lookup, env=None, *, stage=None):
        """Принимает зависимости ApplicationPipeline для текущей операции.

        Args:
            c: Проверенные настройки.
            keys: Ключи по поставщикам.
            lookup: Функция запроса VirusTotal.
            env: Локальные параметры каналов без записи в журнал.
            stage: Обработчик смены этапа.
        """
        self.stage = stage or (lambda title: None)
        self.env = env or {}
        self.usage = {}
        self.disabled = {}
        self.breakers = {}
        self.c = c
        self.keys = keys
        self.lookup = lookup

    def run(
        self, batch=None, context=None, *, identifier: str | None = None
    ) -> AnalysisResult:
        """Анализирует новый пакет, исключая повторные сигналы из перекрытия.

        Args:
            batch: Источник и строки нового пакета.
            context: Строки перекрытия для оконных детекторов.
            identifier: Идентификатор запуска.

        Returns:
            Снимок анализа со статистикой и инцидентами.
        """
        c = self.c
        start = time.perf_counter()
        run = identifier or uuid4().hex
        run_id.set(run)
        errors: Counter[str] = Counter()
        assets = inventory(c)
        logging.getLogger("monitor").info("Начало %s", run)
        try:
            source, rows = batch if batch is not None else read_batch(c)
            self.stage("Нормализация EVE")
            df = normalize(c, source, rows, errors)
        except (OSError, ValueError) as exc:
            source = ""
            df = pd.DataFrame()
            errors[type(exc).__name__] += 1
        window = df
        if context:
            window = pd.concat(
                [normalize(c, source, context, Counter()), df], ignore_index=True
            )
        self.stage("Обнаружение угроз")
        signals, ev, counts = analyze(window, c, assets)
        if context:
            fresh = set(df["_id"]) if not df.empty else set()
            signals = [s for s in signals if fresh.intersection(s.evidence)]
            keep = fresh | {k for s in signals for k in s.evidence}
            ev = {k: v for k, v in ev.items() if k in keep}
            counts = dict.fromkeys(counts, 0) | dict(Counter(s.rule for s in signals))
        self.stage("Извлечение IOC")
        index, items = candidates(signals, ev, c)
        with closing(connect(c)) as db:
            self.stage("Threat Intelligence")
            ti = ThreatIntelligenceManager(c, db, self.keys, self.lookup)
            if batch is not None:
                for name, limit in ti.limits.items():
                    limit.used = self.usage.get(name, 0)
                ti.disabled = self.disabled
                if self.breakers:
                    ti.breakers = self.breakers
                self.breakers = ti.breakers
            obs = enrich(ti, items, ev)
            self.usage = {name: limit.used for name, limit in ti.limits.items()}
            repo = IncidentRepository(db, c)
            repo.source = source if batch is None else None
            self.stage("Корреляция, оценка риска и реагирование")
            cases = CorrelationEngine(c, assets, repo.previous).correlate(
                signals, ev, obs
            )
            for case in cases:
                case.response = ResponseManager.execute(case.id, case.response.decision)
            for o in obs.values():
                if o["status"] in (
                    "ERROR",
                    "INVALID",
                    "UNAVAILABLE",
                    "RATE_LIMITED",
                    "UNAUTHORIZED",
                    "STALE",
                ):
                    errors[o["status"]] += 1
                if "attributes" in o["data"]:
                    attrs = o["data"].pop("attributes")
                    o["data"]["summary"] = {
                        k: attrs[k]
                        for k in (
                            "last_analysis_date",
                            "reputation",
                            "size",
                            "asn",
                            "country",
                        )
                        if k in attrs and isinstance(attrs[k], (int, str))
                    }
            result: AnalysisResult = {
                "schema": 2,
                "log_name": local(c.log).name,
                "correlation_version": "1",
                "limitations": ["Эвристическая оценка", "Имитация действий"],
                "version": VERSION,
                "run": run,
                "time": utc(),
                "synthetic": c.synthetic
                or local(c.log).name
                in ("eve_training_v3.json", "eve_threat_intelligence_v3.json"),
                "sensor": c.sensor,
                "source": source,
                "mode": c.mode,
                "input_bytes": sum(len(line) for _, line in rows) if source else 0,
                "input_sha256": sha256(b"".join(line for _, line in rows)).hexdigest()
                if source and batch is not None
                else source,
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
                "statistics": cast(ProcessingStatistics, dict(ti.stats)),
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
            self.stage("Сохранение инцидентов и проверка каналов доставки")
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

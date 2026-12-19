"""SQLite. Сохранение свидетельств и переходов жизненного цикла."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime

from .models import digest, utc
from .settings import local

SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY);
INSERT OR IGNORE INTO schema_migrations VALUES(1);
CREATE TABLE IF NOT EXISTS analysis_runs(id TEXT PRIMARY KEY,stamp TEXT,source TEXT,result TEXT);
CREATE TABLE IF NOT EXISTS checkpoints(path TEXT PRIMARY KEY,identity TEXT,offset INTEGER,anchor TEXT,generation TEXT);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY,sensor TEXT,asset TEXT,stamp REAL,status TEXT,body TEXT);
CREATE INDEX IF NOT EXISTS prior ON incidents(sensor,asset,stamp);
CREATE TABLE IF NOT EXISTS incident_sources(id TEXT PRIMARY KEY,source TEXT);
CREATE TABLE IF NOT EXISTS incident_evidence(id TEXT,incident TEXT REFERENCES incidents(id),hash TEXT,PRIMARY KEY(id,incident));
CREATE TABLE IF NOT EXISTS incident_history(incident TEXT REFERENCES incidents(id),stamp TEXT,status TEXT);
CREATE TABLE IF NOT EXISTS incident_responses(id TEXT PRIMARY KEY,incident TEXT REFERENCES incidents(id),stamp TEXT,outcome TEXT);
CREATE TABLE IF NOT EXISTS notification_history(id TEXT PRIMARY KEY,incident TEXT REFERENCES incidents(id),stamp REAL,channel TEXT,status TEXT);
CREATE TABLE IF NOT EXISTS firewall(id TEXT PRIMARY KEY,target TEXT,stamp TEXT,active INTEGER);
PRAGMA user_version=1;
"""
TRANSITIONS = {
    "OPEN": {"IN_PROGRESS", "RESOLVED"},
    "IN_PROGRESS": {"RESOLVED"},
    "RESOLVED": {"CLOSED", "REOPENED"},
    "CLOSED": {"REOPENED"},
    "REOPENED": {"IN_PROGRESS", "RESOLVED"},
}


class IncidentRepository:
    """Транзакционное хранение инцидентов и истории оператора."""

    def __init__(self, db, c):
        """Принимает зависимости IncidentRepository для текущей операции.

        Args:
            db: Открытое соединение SQLite.
            c: Проверенные настройки.
        """
        self.db = db
        self.c = c
        self.source = None
        if db.execute("PRAGMA user_version").fetchone()[0] > 1:
            raise ValueError("Версия БД")
        db.executescript(SCHEMA)

    def previous(self, iid, asset, start, keys, rules):
        """Исключает тот же вход, совпадающие свидетельства и будущие события.

        Args:
            iid: ID инцидента.
            asset: Адрес цели.
            start: Начало инцидента.
            keys: Ключи по поставщикам.
            rules: Сработавшие правила.

        Returns:
            Число связанных и недавних инцидентов.
        """
        end = datetime.fromisoformat(start).timestamp()
        rows = self.db.execute(
            "SELECT id,body,stamp FROM incidents WHERE id NOT IN (SELECT id FROM incident_sources WHERE source=?) AND sensor=? AND asset=? AND stamp>=? AND stamp<?",
            (self.source, self.c.sensor, asset, end - self.c.windows["history"], end),
        )
        related = 0
        recent = 0
        for old, body, stamp in rows:
            x = json.loads(body)
            if (
                old != iid
                and self.db.execute(
                    "SELECT 1 FROM incident_evidence a JOIN incident_evidence b ON a.id=b.id WHERE a.incident=? AND b.incident=? LIMIT 1",
                    (old, iid),
                ).fetchone()
                is None
                and (set(keys) & set(x["indicators"])) - {"ip:" + asset}
                and rules.intersection(d["rule"] for d in x["detections"])
            ):
                related += 1
                recent += int(end - stamp <= self.c.windows["repeat"])
        return related, recent

    def save(self, r):
        """Сохраняет инциденты без сброса операторского статуса.

        Args:
            r: Снимок результата.
        """
        db = self.db
        with db:
            for item in r["incidents"]:
                iid = item["id"]
                prev = db.execute(
                    "SELECT status FROM incidents WHERE id=?", (iid,)
                ).fetchone()
                if prev:
                    item["status"] = prev[0]
                db.execute(
                    "INSERT INTO incidents VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
                    (
                        iid,
                        r["sensor"],
                        item["asset"],
                        datetime.fromisoformat(item["start"]).timestamp(),
                        item["status"],
                        json.dumps(item),
                    ),
                )
                db.execute(
                    "INSERT OR IGNORE INTO incident_sources VALUES(?,?)",
                    (iid, r["source"]),
                )
                if not prev:
                    db.execute(
                        "INSERT INTO incident_history VALUES(?,?,?)",
                        (iid, utc(), "OPEN"),
                    )
                for eid in item["evidence"]:
                    h = digest(r["evidence"][eid])
                    db.execute(
                        "INSERT OR IGNORE INTO incident_evidence VALUES(?,?,?)",
                        (eid, iid, h),
                    )
                    if (
                        db.execute(
                            "SELECT hash FROM incident_evidence WHERE id=? AND incident=?",
                            (eid, iid),
                        ).fetchone()[0]
                        != h
                    ):
                        raise ValueError("Целостность свидетельства")
                decision = item["response"]
                db.execute(
                    "INSERT OR IGNORE INTO incident_responses VALUES(?,?,?,?)",
                    (digest(iid, decision), iid, utc(), json.dumps(decision)),
                )
            db.execute(
                "INSERT INTO analysis_runs VALUES(?,?,?,?)",
                (r["run"], r["time"], r["source"], json.dumps(r, allow_nan=False)),
            )

    def latest(self):
        """Выбирает последний записанный результат.

        Returns:
            Сохранённый анализ при его наличии.
        """
        row = self.db.execute(
            "SELECT result FROM analysis_runs ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if not row:
            raise ValueError("Нет запусков")
        return json.loads(row[0])

    def change(self, iid, status):
        """Проверяет допустимость перехода состояния и пишет историю.

        Args:
            iid: ID инцидента.
            status: Код состояния.
        """
        with self.db:
            row = self.db.execute(
                "SELECT status FROM incidents WHERE id=?", (iid,)
            ).fetchone()
            if not row or status not in TRANSITIONS[row[0]]:
                raise ValueError("Переход статуса")
            self.db.execute(
                "UPDATE incidents SET status=?,body=json_set(body,'$.status',?) WHERE id=?",
                (status, status, iid),
            )
            self.db.execute(
                "INSERT INTO incident_history VALUES(?,?,?)", (iid, utc(), status)
            )

    def backup(self, path):
        """Копирует согласованное состояние SQLite в новый файл.

        Args:
            path: Локальный путь.
        """
        p = local(path)
        with p.open("xb"):
            pass
        with closing(sqlite3.connect(p)) as dest:
            self.db.backup(dest)

    def cleanup(self):
        """Очищает устаревшие данные в пределах политики хранения."""
        with self.db:
            self.db.execute(
                "DELETE FROM analysis_runs WHERE julianday(stamp)<julianday('now')-?",
                (self.c.retention_days,),
            )

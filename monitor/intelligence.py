"""Контроль передачи и бюджетов отдельно от обработки вердиктов."""

import json
import secrets
import sqlite3
import time
from collections import Counter
from contextlib import closing
from dataclasses import asdict
from email.utils import parsedate_to_datetime
from hashlib import sha256
from pathlib import Path

import requests

from configuration import VirusTotalConfiguration
from virustotal.client import VirusTotalClient
from virustotal.normalizer import VirusTotalNormalizer

from .indicators import IOCPolicy
from .models import SourceStatus as Status
from .models import ThreatIntelligence, utc
from .settings import local, read_json
from .transport import HTTPFailure, bounded
from .vulners import VulnersClient, VulnersNormalizer


class ReportClient(VirusTotalClient):
    """Клиент отчётов VirusTotal с общим предельным временем запроса."""

    def __init__(self, c, key, end):
        """Принимает зависимости ReportClient для текущей операции.

        Args:
            c: Проверенные настройки.
            key: Ключ операции.
            end: Предельное время операции.
        """
        base = c.vt_url
        super().__init__(
            VirusTotalConfiguration(
                key, base + "/ip_addresses", base + "/files", base + "/domains"
            )
        )
        self._session.trust_env = False
        self.c = c
        self.end = end

    def _request(self, url):
        """Выполняет ограниченный запрос к заданному ресурсу."""
        self._parse_api_url(url)
        return bounded(self._session, "GET", url, self.c, self.end)


def vt_lookup(i, c, key, end):
    """Выбирает публичный метод VirusTotal по виду индикатора.

    Args:
        i: Канонический индикатор.
        c: Проверенные настройки.
        key: Ключ операции.
        end: Предельное время операции.

    Returns:
        Ответ сервиса либо отсутствие отчёта.
    """
    with ReportClient(c, key, end) as client:
        return {
            "ip": client.get_ip_report,
            "domain": client.get_domain_report,
            "hash": client.get_file_report,
        }[i.kind](i.value)


def quota_path() -> Path:
    """Определяет общий для локальных профилей путь учёта.

    Returns:
        Путь к SQLite пользователя.
    """
    return Path.home() / ".suricataloganalyzer" / "quotas.sqlite"


class RateLimiter:
    """Лимиты запуска и скользящих окон учётной записи."""

    def __init__(self, db, name, budget, token=None):
        """Принимает зависимости RateLimiter для текущей операции.

        Args:
            db: Открытое соединение SQLite.
            name: Имя объекта.
            budget: Ограничения числа попыток.
            token: Секрет для привязки общего лимита.
        """
        self.account = (
            sha256((name + ":" + token).encode()).hexdigest() if token else None
        )
        self.db = db
        self.name = name
        self.b = budget
        self.used = 0
        self.db.execute("CREATE TABLE IF NOT EXISTS api_usage(provider TEXT,at REAL)")
        self.db.execute("CREATE INDEX IF NOT EXISTS quota ON api_usage(provider,at)")

    def shared(self) -> bool:
        """Минутное и суточное окно для одного ключа во всех локальных профилях."""
        if not self.account:
            return True
        path = local(quota_path())
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as db, db:
            # Смена профиля не должна повышать уже действующий предел окна.
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS account_windows(
                    account TEXT, at REAL, minute_limit INTEGER, day_limit INTEGER)""")
            db.execute(
                "CREATE INDEX IF NOT EXISTS window_key ON account_windows(account,at)"
            )
            now = time.time()
            db.execute("DELETE FROM account_windows WHERE at<=?", (now - 86400,))
            day, day_limit, minute, minute_limit = db.execute(
                """SELECT COUNT(*), MIN(day_limit), COUNT(*) FILTER(WHERE at>?),
                       MIN(minute_limit) FILTER(WHERE at>?) FROM account_windows WHERE account=?""",
                (now - 60, now - 60, self.account),
            ).fetchone()
            if day >= min(day_limit or self.b.day, self.b.day) or minute >= min(
                minute_limit or self.b.minute, self.b.minute
            ):
                return False
            db.execute(
                "INSERT INTO account_windows VALUES(?,?,?,?)",
                (self.account, now, self.b.minute, self.b.day),
            )
            return True

    def reserve(self):
        """Учитывает попытку до обращения к сети.

        Returns:
            Удалось ли зарезервировать запрос.
        """
        now = time.time()
        with self.db:
            self.db.execute("DELETE FROM api_usage WHERE at<?", (now - 86400,))
            day, minute = self.db.execute(
                "SELECT COUNT(*),sum(at>?) FROM api_usage WHERE provider=?",
                (now - 60, self.name),
            ).fetchone()
            if (
                day >= self.b.day
                or (minute or 0) >= self.b.minute
                or self.used >= self.b.run
                or not self.shared()
            ):
                return False
            self.db.execute("INSERT INTO api_usage VALUES (?,?)", (self.name, now))
        self.used += 1
        return True


class ThreatIntelligenceCache:
    """Ограниченный кеш с отдельным сроком отрицательных ответов."""

    def __init__(self, db, c):
        """Принимает зависимости ThreatIntelligenceCache для текущей операции.

        Args:
            db: Открытое соединение SQLite.
            c: Проверенные настройки.
        """
        self.db = db
        self.c = c
        db.execute(
            "CREATE TABLE IF NOT EXISTS intelligence_cache(key TEXT PRIMARY KEY, expires REAL, value TEXT, version INTEGER)"
        )

    def get(self, key):
        """Читает также устаревшие данные для обработки отказа.

        Args:
            key: Ключ операции.

        Returns:
            Признак свежести и сохранённый результат.
        """
        row = self.db.execute(
            "SELECT expires,value FROM intelligence_cache WHERE key=? AND version=1",
            (key,),
        ).fetchone()
        return (row[0] > time.time(), json.loads(row[1])) if row else (False, None)

    def put(self, key, value, kind):
        """Записывает нормализованный ответ с TTL по типу данных.

        Args:
            key: Ключ операции.
            value: Исходное значение.
            kind: Тип данных.
        """
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO intelligence_cache VALUES(?,?,?,1)",
                (
                    key,
                    time.time() + self.c.ttl[kind],
                    json.dumps(value, allow_nan=False),
                ),
            )
            self.db.execute(
                "DELETE FROM intelligence_cache WHERE key IN (SELECT key FROM intelligence_cache ORDER BY expires DESC LIMIT -1 OFFSET ?)",
                (self.c.cache_limit,),
            )

    def purge(self):
        """Убирает просроченные записи."""
        with self.db:
            return self.db.execute(
                "DELETE FROM intelligence_cache WHERE expires<=?", (time.time(),)
            ).rowcount


class CircuitBreaker:
    """Пауза при повторных ошибках источника."""

    def __init__(self, c):
        """Принимает зависимости CircuitBreaker для текущей операции.

        Args:
            c: Проверенные настройки.
        """
        self.c = c
        self.errors = 0
        self.until = 0.0

    def fail(self):
        """Регистрирует ошибку для временного отключения источника."""
        self.errors += 1
        if self.errors >= self.c.failures:
            self.until = time.monotonic() + self.c.recovery
            self.errors = 0


class RetryPolicy:
    """Ограничение повторов по времени и ответу сервиса."""

    @staticmethod
    def delay(c, k, after):
        """Вычисляет паузу с учётом номера попытки и Retry-After.

        Args:
            c: Проверенные настройки.
            k: Номер попытки.
            after: Значение Retry-After.

        Returns:
            Задержка в секундах.
        """
        if after:
            try:
                return max(0, int(after))
            except ValueError:
                try:
                    return max(
                        0, parsedate_to_datetime(after).timestamp() - time.time()
                    )
                except ValueError, TypeError, OverflowError:
                    return float("inf")
        return min(
            c.max_delay, c.delay * c.multiplier**k + secrets.randbelow(1000) / 1000
        )


class ThreatIntelligenceManager:
    """Согласует локальные ответы, кеш, разрешения, квоты и источники."""

    def __init__(self, c, db, keys, lookup=vt_lookup):
        """Принимает зависимости ThreatIntelligenceManager для текущей операции.

        Args:
            c: Проверенные настройки.
            db: Открытое соединение SQLite.
            keys: Ключи по поставщикам.
            lookup: Функция запроса VirusTotal.
        """
        self.c = c
        self.keys = keys
        self.policy = IOCPolicy(c)
        self.cache = ThreatIntelligenceCache(db, c)
        self.stats = Counter()
        self.demo = read_json(c.fixture) if c.fixture else {}
        self.providers = {
            "vt": (lookup, VirusTotalNormalizer.normalize),
            "vulners": (VulnersClient.lookup, VulnersNormalizer.normalize),
        }
        self.disabled = {}
        self.limits = {
            n: RateLimiter(db, n, getattr(c, n), keys.get(n)) for n in ("vt", "vulners")
        }
        self.breakers = {n: CircuitBreaker(c) for n in self.limits}

    def lookup(self, i, *, cache_only=False):
        """Применяет политику до запроса и помечает устаревшие ответы.

        Args:
            i: Канонический индикатор.
            cache_only: Разрешены только локальные данные.

        Returns:
            Состояние, данные, время получения и происхождение.
        """
        c = self.c
        name = "vt" if i.kind in ("ip", "hash", "domain") else "vulners"
        key = i.key

        def result(status, data=None, origin="local"):
            return asdict(
                ThreatIntelligence(name, key, status, data or {}, utc(), origin)
            )

        if name not in self.providers or not getattr(c, name).enabled:
            return result(Status.DISABLED)
        send, normalize = self.providers[name]

        def decode(payload, origin):
            if payload is None:
                return result(Status.NOT_FOUND, origin=origin)
            obj = asdict(normalize(i, payload))
            ok = obj.get("successful") if name == "vt" else obj.get("vulnerabilities")
            return result(
                Status.SUCCESS if ok else Status.INSUFFICIENT_DATA, obj, origin
            )

        if key in self.demo:
            try:
                return decode(self.demo[key], "synthetic")
            except ValueError, KeyError, AttributeError, TypeError:
                return result(Status.INVALID)
        fresh, old = self.cache.get(key)
        self.stats["hit" if fresh else "miss"] += 1
        if fresh and (cache_only or c.mode != "REFRESH"):
            return old | {"origin": "cache"}

        def fallback(status):
            if old:
                return old | {
                    "origin": "cache",
                    "status": Status.STALE if not fresh else old["status"],
                    "refresh_error": status,
                }
            return result(status)

        if (
            cache_only
            or c.mode in ("OFFLINE", "CACHE_ONLY")
            or not self.policy.allowed(i)
        ):
            self.stats["skipped"] += 1
            return fallback(Status.SKIPPED)
        token = self.keys.get(name)
        if not token:
            return fallback(Status.DISABLED)
        end = time.monotonic() + c.deadline
        breaker = self.breakers[name]
        for attempt in range(c.retries + 1):
            if name in self.disabled:
                return fallback(self.disabled[name])
            if time.monotonic() >= end or breaker.until > time.monotonic():
                return fallback(Status.UNAVAILABLE)
            if not self.policy.allowed(i):
                self.stats["skipped"] += 1
                return fallback(Status.SKIPPED)
            if not self.limits[name].reserve():
                self.stats["local_quota"] += 1
                return fallback(Status.RATE_LIMITED)
            self.stats[name + "_requests"] += 1
            status = Status.UNAVAILABLE
            after = None
            try:
                value = decode(send(i, c, token, end), "api")
                if token in json.dumps(value, ensure_ascii=False) and len(token) >= 12:
                    return fallback(Status.INVALID)
                self.cache.put(
                    key,
                    value,
                    "not_found" if value["status"] == Status.NOT_FOUND else i.kind,
                )
                breaker.errors = 0
                return value
            except HTTPFailure as exc:
                if exc.status in (401, 403):
                    self.disabled[name] = Status.UNAUTHORIZED
                    return fallback(Status.UNAUTHORIZED)
                if exc.status == 429:
                    status = Status.RATE_LIMITED
                    after = exc.after
                    if not after:
                        self.disabled[name] = status
                        return fallback(status)
                elif exc.status not in (500, 502, 503, 504):
                    return fallback(Status.ERROR)
            except requests.exceptions.SSLError:
                return fallback(Status.ERROR)
            except requests.Timeout, requests.ConnectionError:
                status = Status.UNAVAILABLE
            except (
                ValueError,
                KeyError,
                AttributeError,
                TypeError,
                OverflowError,
                RecursionError,
                requests.RequestException,
            ):
                return fallback(Status.INVALID)
            breaker.fail()
            delay = RetryPolicy.delay(c, attempt, after)
            if (
                attempt == c.retries
                or time.monotonic() + delay >= end
                or self.limits[name].used >= getattr(c, name).run
            ):
                if status == Status.RATE_LIMITED:
                    self.disabled[name] = status
                return fallback(status)
            time.sleep(delay)
        return fallback(Status.ERROR)

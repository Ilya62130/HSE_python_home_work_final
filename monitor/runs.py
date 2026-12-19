"""Каталог сессий и неизменяемые результаты в пределах профиля."""

import json
import re
import sqlite3
import sys
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import datetime
from hashlib import file_digest
from pathlib import Path
from typing import Any, BinaryIO
from uuid import uuid4

from . import VERSION
from .models import AnalysisResult, utc
from .pipeline import connect
from .reporting import export
from .settings import Settings, local
from .store import IncidentRepository

Metadata = dict[str, Any]
SAFE_FIELDS = {
    "overlap",
    "batch",
    "telegram",
    "webhook",
    "notify_min",
    "notify_limit",
    "notify_retries",
    "firewall_lab",
    "lab_networks",
    "min_confidence",
    "min_completeness",
    "file_logging",
    "log",
    "output",
    "database",
    "inventory",
    "fixture",
    "synthetic",
    "sensor",
    "mode",
    "extraction",
    "allowlist",
    "denylist",
    "excluded_indicators",
    "trusted_domains",
    "trusted_networks",
    "protected_assets",
    "internal_domain_suffixes",
    "detectors",
    "priorities",
    "vuln_weights",
    "scores",
    "weights",
    "confidence_weights",
    "asset_scores",
    "group_scores",
    "history_scores",
    "history_bounds",
    "levels",
    "windows",
    "max_bytes",
    "max_line",
    "max_events",
    "poll",
    "vt",
    "vulners",
    "ttl",
    "cache_limit",
    "retries",
    "delay",
    "multiplier",
    "max_delay",
    "connect",
    "read",
    "deadline",
    "response_bytes",
    "failures",
    "recovery",
    "log_level",
    "log_bytes",
    "backups",
    "retention_days",
    "console",
    "color",
    "runs",
}


class RunError(ValueError):
    """Диагностика без пользовательских значений."""


def lock(stream: BinaryIO) -> None:
    """ОС освобождает блокировку при выходе, в том числе аварийном."""
    if sys.platform == "win32":
        import msvcrt

        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)


@contextmanager
def lease(root: Path) -> Iterator[None]:
    """Удерживает блокировку на время публикации.

    Args:
        root: Корень каталога запуска.
    """
    path = local(root / ".active")
    stream = path.open("xb")
    try:
        with stream:
            lock(stream)
            yield
    finally:
        local(path).unlink()


def activity(root: Path) -> str:
    """Проверяет занятость каталога без удаления файлов.

    Args:
        root: Корень каталога запуска.

    Returns:
        Состояние владельца блокировки.
    """
    try:
        with local(root / ".active").open("r+b") as stream:
            lock(stream)
    except PermissionError:
        return "Незавершённый запуск · занят или нет доступа"
    except OSError, ValueError:
        return "Незавершённый запуск · активность не подтверждена"
    return "Незавершённый запуск · блокировка освобождена, вероятен аварийный выход"


def commit_id() -> str | None:
    """Читает локальную ревизию без запуска внешнего процесса.

    Returns:
        SHA при наличии доступной ссылки Git.
    """
    git = Path(__file__).resolve().parents[1] / ".git"
    try:
        ref = (git / "HEAD").read_text().strip()
        if ref.startswith("ref: refs/") and ".." not in ref:
            ref = (git / ref[5:]).read_text().strip()
        return ref if re.fullmatch("[a-f0-9]{40}", ref) else None
    except OSError:
        return None


def atomic(path: Path, data: str) -> None:
    """Заменяет файл только после успешной записи временной копии.

    Args:
        path: Локальный путь.
        data: Данные операции.
    """
    local(path)
    tmp = path.with_name("." + uuid4().hex + ".tmp")
    f = tmp.open("x", encoding="utf-8", newline="\n")
    try:
        with f:
            f.write(data)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def write_json(path: Path, data: object) -> None:
    """Атомарно сохраняет объект в UTF-8.

    Args:
        path: Локальный путь.
        data: Данные операции.
    """
    atomic(path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False))


def checksum(path: Path) -> str:
    """Вычисляет контрольную сумму файла.

    Args:
        path: Локальный путь.

    Returns:
        Шестнадцатеричный SHA-256.
    """
    with local(path).open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def files(root: Path) -> list[Path]:
    """Проверяет пути при рекурсивном обходе.

    Args:
        root: Корень каталога запуска.

    Returns:
        Отсортированные файлы комплекта.
    """
    result = []
    for p in local(root).iterdir():
        local(p)
        if p.is_dir():
            result.extend(files(p))
        elif p.is_file():
            result.append(p)
        else:
            raise RunError("Недопустимый артефакт")
    return sorted(result)


def manifest(root: Path) -> str:
    """Строит перечень сумм, исключая сам манифест.

    Args:
        root: Корень каталога запуска.

    Returns:
        Строки SHA-256 с относительными путями.
    """
    return "".join(
        f"{checksum(p)}  {p.relative_to(root).as_posix()}\n"
        for p in files(root)
        if p != root / "SHA256SUMS"
    )


def seal(root: Path) -> str:
    """Фиксирует состав завершённого запуска.

    Args:
        root: Корень каталога запуска.

    Returns:
        Отпечаток манифеста.
    """
    target = root / "SHA256SUMS"
    atomic(target, manifest(root))
    return checksum(target)


def verify(root: Path, expected: str) -> bool:
    """Сопоставляет фактические файлы и доверенную сумму из базы.

    Args:
        root: Корень каталога запуска.
        expected: Доверенная контрольная сумма.

    Returns:
        Совпадают ли оба представления.
    """
    path = root / "SHA256SUMS"
    try:
        return (
            bool(expected)
            and checksum(path) == expected
            and path.read_bytes() == manifest(root).encode()
        )
    except OSError, ValueError:
        return False


def snapshot(c: Settings, secrets: tuple[str, ...]) -> Metadata:
    """Сохраняем только разрешённые параметры без строк с учётными данными."""

    def clean(value: Any) -> Any:
        if isinstance(value, dict):
            return {clean(k): clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, str):
            if "://" in value or re.search(
                r"(?i)(authorization|password|token|api.key)\s*[:=]", value
            ):
                return "***"
            for token in secrets:
                if token:
                    value = value.replace(token, "***")
        return value

    return clean(c.model_dump(mode="json", include=SAFE_FIELDS))


def initialize(db: sqlite3.Connection) -> None:
    """Подготавливает таблицу каталога запусков.

    Args:
        db: Открытое соединение SQLite.
    """
    schema = """CREATE TABLE IF NOT EXISTS run_catalog(
        id TEXT PRIMARY KEY, started TEXT NOT NULL, directory TEXT UNIQUE NOT NULL,
        metadata TEXT NOT NULL, digest TEXT)"""
    db.execute(schema)


def save(db: sqlite3.Connection, meta: Metadata, digest: str | None = None) -> None:
    """Сохраняет метаданные и контрольный отпечаток в каталоге.

    Args:
        db: Открытое соединение SQLite.
        meta: Метаданные запуска.
        digest: Контрольный отпечаток.
    """
    with db:
        db.execute(
            """INSERT INTO run_catalog VALUES(?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET metadata=excluded.metadata,digest=excluded.digest
        WHERE run_catalog.digest IS NULL""",
            (
                meta["run_id"],
                meta["started_at"],
                meta["directory"],
                json.dumps(meta),
                digest,
            ),
        )


def metrics(r: AnalysisResult) -> Metadata:
    """Объединяет показатели инцидентов и доставки.

    Args:
        r: Снимок результата.

    Returns:
        Сводка запуска.
    """
    cases = r["incidents"]
    stats = r["statistics"]
    return {
        "event_count": r["count"],
        "detection_count": sum(r["detectors"].values()),
        "incident_count": len(cases),
        "ioc_count": len(r["indicators"]),
        "risk_distribution": dict(Counter(i["risk"]["level"] for i in cases)),
        "detector_statistics": r["detectors"],
        "source_statistics": r["sources"],
        "api_requests": {k: stats.get(k + "_requests", 0) for k in ("vt", "vulners")},
        "cache_statistics": {k: stats.get(k, 0) for k in ("hit", "miss")},
        "outcome_statistics": dict(Counter(i["response"]["outcome"] for i in cases)),
        "delivery_statistics": dict(
            Counter(
                f"{channel}.{status}"
                for i in cases
                for channel, status in i.get("delivery", {}).items()
            )
        ),
        "response_statistics": dict(
            Counter(i["response"]["decision"]["action"] for i in cases)
        ),
        "error_count": sum(r["errors"].values()),
        "analysis_duration_seconds": r["elapsed"],
    }


def render(result: AnalysisResult, c: Settings, path: Path) -> None:
    """Экспортёр получает только новый каталог. Его локальный манифест заменяет общий."""
    export(result, c.model_copy(update={"output": str(path)}))
    if path.parent.name != "snapshots":
        (path / "SHA256SUMS").unlink()


class RunManager:
    """Управляет уникальным каталогом и фиксацией статуса запуска."""

    def __init__(self, c: Settings, command: str, secrets: tuple[str, ...] = ()):
        """Принимает зависимости RunManager для текущей операции.

        Args:
            c: Проверенные настройки.
            command: Имя команды.
            secrets: Значения для маскирования.
        """
        self.config = c
        self.id = uuid4().hex
        started = utc()
        self.start = time.perf_counter()
        stamp = datetime.fromisoformat(started).strftime("%Y-%m-%d_%H-%M-%S")
        self.path = local(
            Path(c.output) / c.runs.directory / f"{stamp}_{c.mode}_{self.id[:12]}"
        ).absolute()
        self.options = snapshot(c, secrets)
        self.meta: Metadata = {
            "schema_version": 1,
            "run_id": self.id,
            "command": command,
            "status": "RUNNING",
            "started_at": started,
            "finished_at": None,
            "duration_seconds": None,
            "analysis_duration_seconds": None,
            "export_duration_seconds": None,
            "application_version": VERSION,
            "git_commit": commit_id(),
            "mode": c.mode,
            "sensor": self.options["sensor"],
            "input_file": self.options["log"],
            "directory": str(self.path),
            "input_size": None,
            "input_sha256": None,
            "synthetic": c.synthetic
            or Path(c.log).name
            in ("eve_training_v3.json", "eve_threat_intelligence_v3.json"),
            "artifacts": [],
            "snapshots": [],
        }
        self.active = False
        self.last = self.path

    def persist(self, db: sqlite3.Connection) -> None:
        """Синхронизирует сведения о запуске с каталогом.

        Args:
            db: Открытое соединение SQLite.
        """
        write_json(self.path / "run.json", self.meta)
        save(db, self.meta)

    def publish(self, r: AnalysisResult, c: Settings) -> None:
        """Сохраняет анализ или очередной снимок и обновляет показатели.

        Args:
            r: Снимок результата.
            c: Проверенные настройки.
        """
        start = time.perf_counter()
        m = self.meta
        values = metrics(r)
        if m["command"] == "analyze":
            m.update(values)
            m.update(
                input_size=r["input_bytes"] if r["source"] else None,
                input_sha256=r["input_sha256"] or None,
                synthetic=r["synthetic"],
            )
        else:
            entries = m["snapshots"]
            self.last = local(self.path / "snapshots" / f"{len(entries) + 1:06}")
            self.last.mkdir(parents=True)
            entries.append(
                dict(
                    run_id=r["run"],
                    directory=self.last.relative_to(self.path).as_posix(),
                    input_sha256=r["input_sha256"],
                    size=r["input_bytes"],
                    **self.batch,
                )
            )
            m["input_size"] = (m["input_size"] or 0) + r["input_bytes"]
            for key, v in values.items():
                if key == "source_statistics":
                    for provider, counts in v.items():
                        group = m.setdefault(key, {}).setdefault(provider, {})
                        group.update(Counter(group) + Counter(counts))
                elif isinstance(v, dict):
                    counter: Counter[str] = Counter(m.get(key, {}))
                    counter.update(v)
                    m[key] = dict(counter)
                else:
                    m[key] = (m.get(key) or 0) + v
        try:
            render(r, c, self.last)
        finally:
            m["export_duration_seconds"] = (
                (m["export_duration_seconds"] or 0) + time.perf_counter() - start
            )
        if self.last != self.path:
            seal(self.last)
            with closing(connect(c)) as db:
                self.persist(db)

    def interval(self, generation: str, begin: int, end: int) -> None:
        """Фиксирует границы пакета до начала обработки.

        Args:
            generation: Поколение журнала.
            begin: Начальное смещение.
            end: Предельное время операции.
        """
        self.active = True
        self.batch = {"generation": generation, "begin": begin, "end": end}

    @contextmanager
    def lifecycle(self) -> Iterator[RunManager]:
        """Завершает запуск с учётом исключения или прерывания пользователя."""
        c = self.config
        with closing(connect(c)) as db:
            IncidentRepository(db, c)
            initialize(db)
            m = self.meta
            m["history_count"] = db.execute(
                "SELECT COUNT(*) FROM incidents"
            ).fetchone()[0]
            m["cache_count"] = (
                db.execute("SELECT COUNT(*) FROM intelligence_cache").fetchone()[0]
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='intelligence_cache'"
                ).fetchone()
                else 0
            )
            with db:
                db.execute("BEGIN IMMEDIATE")
                previous = db.execute(
                    "SELECT json_extract(metadata,'$.synthetic') FROM run_catalog LIMIT 1"
                ).fetchone()
                if previous is None:
                    previous = db.execute(
                        "SELECT json_extract(result,'$.synthetic') FROM analysis_runs LIMIT 1"
                    ).fetchone()
                if previous and previous[0] != m["synthetic"]:
                    raise RunError(
                        "Для учебных и рабочих данных нужны разные базы SQLite."
                    )
                self.path.mkdir(parents=True)
                save(db, m)
            try:
                with lease(self.path):
                    self.persist(db)
                    write_json(self.path / "config.snapshot.json", self.options)
                    yield self
                if m.get("error_count"):
                    m["status"] = "FAILED"
                elif m["status"] == "RUNNING":
                    m["status"] = "COMPLETED"
            except BaseException as exc:
                m["status"] = (
                    "INTERRUPTED" if isinstance(exc, KeyboardInterrupt) else "FAILED"
                )
                m["diagnostic"] = type(exc).__name__
                raise
            finally:
                m.update(
                    finished_at=utc(), duration_seconds=time.perf_counter() - self.start
                )
                try:
                    m["artifacts"] = [
                        p.relative_to(self.path).as_posix()
                        for p in files(self.path)
                        if p != self.path / "SHA256SUMS"
                    ]
                    write_json(self.path / "run.json", m)
                    save(db, m, seal(self.path))
                except (OSError, ValueError, sqlite3.Error) as exc:
                    m.update(status="FAILED", diagnostic=type(exc).__name__)
                    save(db, m)
                    if not (self.path / "SHA256SUMS").exists():
                        write_json(self.path / "run.json", m)
                    raise


def records(db: sqlite3.Connection) -> list[Metadata]:
    """Ранее созданные снимки читаются без переноса файлов и выдуманных дат."""
    initialize(db)
    rows = []
    for raw, digest in db.execute("SELECT metadata,digest FROM run_catalog"):
        m = json.loads(raw)
        m["_digest"] = digest
        if m["status"] == "RUNNING":
            m["activity"] = activity(Path(m["directory"]))
        if m["status"] != "PURGED":
            rows.append(m)
    return sorted(rows, key=lambda x: x["started_at"], reverse=True)


def resolve(rows: list[Metadata], prefix: str) -> Metadata:
    """Исключает неоднозначность сокращённых идентификаторов.

    Args:
        rows: Последовательность записей.
        prefix: Префикс идентификатора.

    Returns:
        Выбранная запись.

    Raises:
        RunError: Запись отсутствует либо префикс неоднозначен.
    """
    if not prefix:
        raise RunError("Укажите ID запуска")
    matches = [m for m in rows if m["run_id"].startswith(prefix.lower())]
    if not matches:
        raise RunError("Запуск не найден")
    for match in matches:
        if match["run_id"] == prefix.lower():
            return match
    if len(matches) > 1:
        raise RunError("Неоднозначный ID. Уточните префикс запуска.")
    return matches[0]


def integrity(m: Metadata) -> str:
    """Проверяет сохранённый отпечаток завершённого запуска.

    Args:
        m: Запись каталога.

    Returns:
        Текстовое состояние проверки.
    """
    if m["status"] == "RUNNING":
        return activity(Path(m["directory"]))
    if not verify(Path(m["directory"]), m["_digest"]):
        return "Нарушена целостность"
    return "Проверено"


def load_results(db: sqlite3.Connection, m: Metadata) -> list[AnalysisResult]:
    """Загружает только полные наборы проверенных снимков.

    Args:
        db: Открытое соединение SQLite.
        m: Запись каталога.

    Returns:
        Снимки в порядке обработки.
    """
    if integrity(m) != "Проверено":
        raise RunError("Невозможно прочитать непроверенный запуск")
    root = Path(m["directory"])
    paths = (
        [root]
        if m["command"] == "analyze"
        else [root / "snapshots" / f"{n + 1:06}" for n in range(len(m["snapshots"]))]
    )
    if not paths or not all((p / "analysis.json").is_file() for p in paths):
        raise RunError("Нет полного набора снимков для операции")
    return [json.loads(local(p / "analysis.json").read_bytes()) for p in paths]


def select_runs(rows: list[Metadata], args: Any) -> list[Metadata]:
    """Применяет фильтры времени, состояния, режима и лимита.

    Args:
        rows: Последовательность записей.
        args: Проверенные параметры CLI.

    Returns:
        Отобранные метаданные.
    """

    def instant(text: str) -> float:
        from datetime import UTC

        dt = datetime.fromisoformat(text)
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()

    if args.limit < 1:
        raise RunError("Лимит должен быть положительным")
    start = instant(args.since) if args.since else float("-inf")
    end = instant(args.until) if args.until else float("inf")
    return [
        m
        for m in rows
        if (not args.mode or m["mode"] == args.mode)
        and (not args.status or m["status"] == args.status)
        and (args.synthetic is None or m["synthetic"] == args.synthetic)
        and start <= instant(m["started_at"]) <= end
    ][: 1 if args.latest else args.limit]

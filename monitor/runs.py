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
    "extended",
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
    "charts",
    "visualization",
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
    path = local(root / ".active")
    stream = path.open("xb")
    try:
        with stream:
            lock(stream)
            yield
    finally:
        local(path).unlink()


def activity(root: Path) -> str:
    try:
        with local(root / ".active").open("r+b") as stream:
            lock(stream)
    except PermissionError:
        return "Незавершённый запуск · занят или нет доступа"
    except OSError, ValueError:
        return "Незавершённый запуск · активность не подтверждена"
    return "Незавершённый запуск · блокировка освобождена, вероятен аварийный выход"


def commit_id() -> str | None:
    git = Path(__file__).resolve().parents[1] / ".git"
    try:
        ref = (git / "HEAD").read_text().strip()
        if ref.startswith("ref: refs/") and ".." not in ref:
            ref = (git / ref[5:]).read_text().strip()
        return ref if re.fullmatch("[a-f0-9]{40}", ref) else None
    except OSError:
        return None


def atomic(path: Path, data: str) -> None:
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
    atomic(path, json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False))


def checksum(path: Path) -> str:
    with local(path).open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def files(root: Path) -> list[Path]:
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
    return "".join(
        f"{checksum(p)}  {p.relative_to(root).as_posix()}\n"
        for p in files(root)
        if p != root / "SHA256SUMS"
    )


def seal(root: Path) -> str:
    target = root / "SHA256SUMS"
    atomic(target, manifest(root))
    return checksum(target)


def verify(root: Path, expected: str) -> bool:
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
    schema = """CREATE TABLE IF NOT EXISTS run_catalog(
        id TEXT PRIMARY KEY, started TEXT NOT NULL, directory TEXT UNIQUE NOT NULL,
        metadata TEXT NOT NULL, digest TEXT)"""
    db.execute(schema)


def save(db: sqlite3.Connection, meta: Metadata, digest: str | None = None) -> None:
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
    for png in path.glob("*.png"):
        target = local(path / "charts")
        target.mkdir(exist_ok=True)
        png.rename(target / png.name)
    (path / "SHA256SUMS").unlink()


class RunManager:
    def __init__(self, c: Settings, command: str, secrets: tuple[str, ...] = ()):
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
        write_json(self.path / "run.json", self.meta)
        save(db, self.meta)

    def publish(self, r: AnalysisResult, c: Settings) -> None:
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
        self.active = True
        self.batch = {"generation": generation, "begin": begin, "end": end}

    @contextmanager
    def lifecycle(self) -> Iterator[RunManager]:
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
    known = set()
    for raw, digest in db.execute("SELECT metadata,digest FROM run_catalog"):
        m = json.loads(raw)
        m["_digest"] = digest
        known.add(m["run_id"])
        known.update(x["run_id"] for x in m["snapshots"])
        if m["status"] == "RUNNING":
            m["activity"] = activity(Path(m["directory"]))
        if m["status"] != "PURGED":
            rows.append(m)
    for iid, stamp in db.execute("SELECT id, stamp FROM analysis_runs"):
        if iid in known:
            continue
        r = legacy(db, iid)
        rows.append(
            dict(
                run_id=iid,
                started_at=stamp,
                command="legacy",
                status="LEGACY",
                directory=None,
                mode=r.get("mode"),
                synthetic=r.get("synthetic"),
                duration_seconds=None,
                input_file=None,
                input_sha256=r.get("input_sha256"),
                application_version=r.get("version"),
                **metrics(r),
            )
        )
    return sorted(rows, key=lambda x: x["started_at"], reverse=True)


def legacy(db: sqlite3.Connection, iid: str) -> AnalysisResult:
    return json.loads(
        db.execute("SELECT result FROM analysis_runs WHERE id=?", (iid,)).fetchone()[0]
    )


def resolve(rows: list[Metadata], prefix: str) -> Metadata:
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
    if m["status"] == "LEGACY":
        return "Нет манифеста"
    if m["status"] == "RUNNING":
        return activity(Path(m["directory"]))
    if not verify(Path(m["directory"]), m["_digest"]):
        return "Нарушена целостность"
    return "Проверено"


def load_results(db: sqlite3.Connection, m: Metadata) -> list[AnalysisResult]:
    if m["status"] == "LEGACY":
        return [legacy(db, m["run_id"])]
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


def reexport(db: sqlite3.Connection, c: Settings, prefix: str | None) -> Path:
    rows = records(db)
    if not rows:
        raise RunError("Нет запусков")
    m = (
        resolve(rows, prefix)
        if prefix
        else next(
            (
                r
                for r in rows
                if r.get("event_count") is not None and r["status"] != "RUNNING"
            ),
            rows[0],
        )
    )
    results = load_results(db, m)
    out = local(Path(c.output) / "exports" / (m["run_id"] + "_" + uuid4().hex))
    if not re.fullmatch("[a-f0-9]{32}", m["run_id"]):
        raise RunError("Некорректный ID")
    out.mkdir(parents=True)
    write_json(
        out / "source.json",
        {
            "source_run_id": m["run_id"],
            "created_at": utc(),
            "visualization": c.visualization.model_dump(),
        },
    )
    for i, result in enumerate(results, 1):
        dest = out if len(results) == 1 else out / "snapshots" / f"{i:06}"
        render(result, c, dest)
    seal(out)
    return out


def select_runs(rows: list[Metadata], args: Any) -> list[Metadata]:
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

"""Предпросмотр и адресная очистка только подтверждённых комплектов."""

import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from .runs import Metadata, RunError, files, records, verify
from .settings import Settings, local


def candidates(db: sqlite3.Connection, c: Settings) -> list[Metadata]:
    """Проверяет возраст и лимит хранения в текущем каталоге.

    Args:
        db: Открытое соединение SQLite.
        c: Проверенные настройки.

    Returns:
        Кандидаты на удаление с объяснением.
    """
    selected = []
    root = local(Path(c.output) / c.runs.directory).absolute()
    saved = [
        m for m in records(db) if m["status"] in {"COMPLETED", "FAILED", "INTERRUPTED"}
    ]
    for index, m in enumerate(saved):
        age = (datetime.now(UTC) - datetime.fromisoformat(m["finished_at"])).days
        reason = (
            "Возраст"
            if age >= c.retention_days
            else "Количество"
            if index >= c.runs.max_saved_runs
            else None
        )
        if not reason:
            continue
        p = local(Path(m["directory"]))
        stamp = datetime.fromisoformat(m["started_at"]).strftime("%Y-%m-%d_%H-%M-%S")
        if (
            p.parent != root
            or p.name != f"{stamp}_{m['mode']}_{m['run_id'][:12]}"
            or not verify(p, m["_digest"])
        ):
            continue
        selected.append(
            {
                **m,
                "age": age,
                "reason": reason,
                "bytes": sum(f.stat().st_size for f in files(p)),
            }
        )
    return selected


def remove(db: sqlite3.Connection, c: Settings, identifier: str) -> None:
    """Перепроверяет принадлежность файлов и целостность перед удалением.

    Args:
        db: Открытое соединение SQLite.
        c: Проверенные настройки.
        identifier: Идентификатор запуска.
    """
    with db:
        db.execute("BEGIN IMMEDIATE")
        item = next((m for m in candidates(db, c) if m["run_id"] == identifier), None)
        if not item:
            raise RunError("Нужен полный ID доступного кандидата на очистку")
        root = local(Path(item["directory"]))
        if any(
            Path(p).resolve().is_relative_to(root.resolve())
            for p in (c.log, c.database, c.inventory, c.fixture)
            if p
        ):
            raise RunError("В каталоге находятся рабочие данные")
        pending = local(root.with_name(".purge-" + uuid4().hex))
        root.rename(pending)
        try:
            if not verify(pending, item["_digest"]):
                raise RunError("Состав каталога изменился")
            entries = files(pending)
            folders: set[Path] = set()
            for f in entries:
                rel = f.relative_to(pending)
                if not re.fullmatch(
                    r"(run\.json|config\.snapshot\.json|(?:snapshots/[0-9]{6,}/)?(?:SHA256SUMS|analysis\.(?:json|html)|incidents\.csv|charts/[\w-]+\.png))",
                    rel.as_posix(),
                ):
                    raise RunError("Обнаружены посторонние файлы")
                folders.update(f.parents[: len(rel.parts) - 1])
            if {p for p in pending.rglob("*") if p.is_dir()} != folders:
                raise RunError("Обнаружены посторонние каталоги")
            db.execute(
                "UPDATE run_catalog SET metadata=json_set(metadata,'$.status','PURGED') WHERE id=? AND digest=?",
                (identifier, item["_digest"]),
            )
        except BaseException:
            pending.rename(root)
            raise
    for entry in entries:
        local(entry).unlink()
    for folder in sorted(folders, key=lambda x: len(x.parts), reverse=True):
        local(folder).rmdir()
    local(pending).rmdir()

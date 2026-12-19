"""Сопоставление проверенных снимков без повторного анализа."""

import csv
import json
import sqlite3
from pathlib import Path
from statistics import mean, median
from uuid import uuid4

from .models import AnalysisResult
from .reporting import safe_cell
from .runs import Metadata, load_results, seal, write_json
from .settings import local


def flatten(prefix: str, value: Metadata) -> Metadata:
    """Разворачивает вложенные счётчики для сравнения.

    Args:
        prefix: Префикс идентификатора.
        value: Исходное значение.

    Returns:
        Пары составных имён и значений.
    """
    result: Metadata = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(item, dict):
            result.update(flatten(name, item))
        else:
            result[name] = item
    return result


def summarize(
    meta: Metadata, results: list[AnalysisResult]
) -> tuple[Metadata, Metadata, Metadata]:
    """Собирает статистику снимков одного запуска.

    Args:
        meta: Метаданные запуска.
        results: Снимки запуска.

    Returns:
        Метрики, инциденты и значимые параметры.
    """
    numbers = flatten(
        "",
        {
            k: v
            for k, v in meta.items()
            if k.endswith(("_count", "_statistics", "duration_seconds"))
            or k in ("risk_distribution", "api_requests")
        },
    )
    cases: Metadata = {}
    risks = []
    for result in results:
        for item in result["incidents"]:
            risk = item["risk"]
            risks.append(risk)
            evidence = {
                key: {
                    k: v
                    for k, v in result["observations"].get(key, {}).items()
                    if k != "fetched"
                }
                for key in item["indicators"]
            }
            cases.setdefault(item["id"], []).append(
                {
                    **{
                        k: risk[k]
                        for k in (
                            "score",
                            "level",
                            "confidence",
                            "completeness",
                            "factors",
                        )
                    },
                    "decision": item["response"]["decision"],
                    "evidence": evidence,
                }
            )
    for key in ("score", "confidence", "completeness"):
        values = [r[key] for r in risks if r[key] is not None]
        numbers[key + ".mean"] = mean(values) if values else None
        if key == "score":
            numbers["score.median"] = median(values) if values else None
            numbers["score.max"] = max(values, default=None)
    conditions = {
        k: meta.get(k)
        for k in (
            "mode",
            "sensor",
            "history_count",
            "cache_count",
            "application_version",
            "git_commit",
            "schema_version",
            "synthetic",
            "status",
        )
    }
    for key in ("schema", "correlation_version", "input_sha256"):
        conditions[key] = (
            [r.get(key) for r in results] if all(r.get(key) for r in results) else None
        )
    if meta["directory"]:
        config = json.loads(
            local(Path(meta["directory"]) / "config.snapshot.json").read_bytes()
        )
        for k, v in config.items():
            if k not in (
                "output",
                "log",
                "database",
                "runs",
                "console",
            ):
                conditions[k] = v
    return numbers, cases, conditions


def compare(db: sqlite3.Connection, left: Metadata, right: Metadata) -> Metadata:
    """Сопоставляет проверенные снимки, сохраняя различия параметров.

    Args:
        db: Открытое соединение SQLite.
        left: Первая запись каталога.
        right: Вторая запись каталога.

    Returns:
        Сводка и различия результатов.
    """
    a, x, c = summarize(left, load_results(db, left))
    b, y, d = summarize(right, load_results(db, right))
    warnings = [
        k
        for k in sorted(c.keys() | d.keys())
        if c.get(k) is None or c.get(k) != d.get(k)
    ]
    if c["status"] != "COMPLETED" or d["status"] != "COMPLETED":
        warnings.append("Сравнение включает неполные или старые данные")
    if c["history_count"] or d["history_count"]:
        warnings.append("История могла влиять на оценку")
    if c["cache_count"] or d["cache_count"]:
        warnings.append("Содержимое кеша могло отличаться")
    rows = {}
    for key in sorted(a.keys() | b.keys()):
        default = (
            0 if "_statistics." in key or key.startswith("risk_distribution.") else None
        )
        old, new = a.get(key, default), b.get(key, default)
        rows[key] = [
            old,
            new,
            new - old if new is not None and old is not None else None,
        ]
    changes = []
    for iid in sorted(x.keys() | y.keys()):
        before, after = x.get(iid, []), y.get(iid, [])
        fields = [
            k
            for k in (before or after)[0]
            if [v[k] for v in before] != [v[k] for v in after]
        ]
        state = (
            "Новый"
            if not before
            else "Отсутствует"
            if not after
            else "Изменён"
            if fields
            else "Без изменений"
        )
        changes.append(
            {
                "id": iid,
                "status": state,
                "fields": fields,
                "before": before,
                "after": after,
            }
        )
    return {
        "runs": [left["run_id"], right["run_id"]],
        "warnings": warnings,
        "metrics": rows,
        "incidents": changes,
    }


def export_comparison(output: str, data: Metadata) -> Path:
    """Сохраняет сравнение отдельно от исходных запусков.

    Args:
        output: Каталог вывода.
        data: Данные операции.
    """
    target = local(Path(output) / "comparisons" / uuid4().hex)
    target.mkdir(parents=True)
    write_json(target / "comparison.json", data)
    with (target / "incidents.csv").open(
        "x", encoding="utf-8-sig", newline=""
    ) as stream:
        writer = csv.writer(stream)
        writer.writerow(["id", "status", "fields", "before", "after"])
        for row in data["incidents"]:
            writer.writerow(
                [
                    safe_cell(
                        v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
                    )
                    for v in row.values()
                ]
            )
    seal(target)
    return target

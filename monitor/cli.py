"""Командный интерфейс без вывода секретов и тел исключений."""

import argparse
import logging
import os
import sqlite3
from logging.handlers import RotatingFileHandler

from dotenv import dotenv_values
from rich.console import Console
from rich.table import Table

from .pipeline import ApplicationPipeline
from .reporting import export
from .settings import Settings, local, read_json


def configure(c):
    out = local(c.output)
    out.mkdir(parents=True, exist_ok=True)
    log = logging.getLogger("monitor")
    for h in list(log.handlers):
        log.removeHandler(h)
        h.close()
    log.setLevel(c.log_level)
    log.propagate = False
    handler = RotatingFileHandler(
        local(out / "monitor.log"),
        maxBytes=c.log_bytes,
        backupCount=c.backups,
        encoding="utf8",
    )
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(handler)
    if c.console:
        log.addHandler(logging.StreamHandler())


def display(r, console):
    console.print("СИНТЕТИЧЕСКИЕ ДАННЫЕ" if r["synthetic"] else "Анализ EVE")
    console.print(
        "Событий",
        r["count"],
        "IOC",
        len(r["indicators"]),
        "инцидентов",
        len(r["incidents"]),
    )
    console.print(r["detectors"], r["sources"], r["statistics"])
    if r["errors"]:
        console.print("Ошибки обработки", r["errors"])
    table = Table("Инцидент", "Риск", "Балл", "Уверенность", "Полнота", "Действие")
    for i in sorted(
        r["incidents"], key=lambda x: x["risk"]["score"] or 0, reverse=True
    )[:20]:
        s = i["risk"]
        table.add_row(
            i["id"][:10],
            s["level"],
            str(round(s["score"], 2) if s["score"] is not None else "—"),
            f"{s['confidence']:.1f}",
            f"{s['completeness']:.1f}",
            i["response"]["decision"]["recommendation"],
            style={"HIGH": "yellow", "CRITICAL": "red"}.get(s["level"]),
        )
    console.print(table)


def cli(argv=None):
    parser = argparse.ArgumentParser(description="Анализ Suricata EVE")
    parser.add_argument("command", choices=["analyze", "config", "doctor"])
    parser.add_argument("--config")
    parser.add_argument("--log")
    parser.add_argument("--output")
    parser.add_argument(
        "--mode", choices=["OFFLINE", "CACHE_ONLY", "ONLINE", "REFRESH"]
    )
    parser.add_argument("--threshold", type=int, help="Минимальная длина имени")
    parser.add_argument("--plain", action="store_true")
    args = parser.parse_args(argv)
    try:
        path = args.config or (
            "config.json" if local("config.json").exists() else "config.example.json"
        )
        raw = read_json(path)
        for k in ("log", "output", "mode"):
            if getattr(args, k):
                raw[k] = getattr(args, k)
        if args.threshold is not None:
            if args.threshold <= 0:
                raise ValueError()
            raw.setdefault("detectors", {}).setdefault("long_dns_names", {})[
                "threshold"
            ] = args.threshold
        c = Settings.model_validate(raw)
        if args.command == "config":
            print("Конфигурация корректна")
            return 0
        if args.command == "doctor":
            print("Журнал доступен" if local(c.log).is_file() else "Журнал отсутствует")
            return int(not local(c.log).is_file())
        env = dict(dotenv_values(local(".env"), interpolate=False)) | dict(os.environ)
        keys = {"vt": env.get("VT_API_KEY"), "vulners": env.get("VULNERS_API_KEY")}
        configure(c)
        console = Console(
            no_color=args.plain or not c.color,
            force_terminal=False if args.plain else None,
        )
        with (
            console.status("Обработка EVE")
            if not args.plain and console.is_terminal
            else __import__("contextlib").nullcontext()
        ):
            result = ApplicationPipeline(c, keys).run()
            export(result, c)
        if c.console:
            display(result, console)
        return int(bool(result["errors"]))
    except (
        ValueError,
        TypeError,
        OverflowError,
        OSError,
        sqlite3.Error,
        KeyError,
        RecursionError,
    ) as exc:
        print(
            "Не удалось выполнить операцию. Проверьте конфигурацию, данные и права.",
            type(exc).__name__,
        )
        return 2

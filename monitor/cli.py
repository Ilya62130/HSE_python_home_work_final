"""Командный интерфейс без вывода секретов и тел исключений."""

import argparse
import json
import logging
import os
import sqlite3
from contextlib import nullcontext
from logging.handlers import RotatingFileHandler

from dotenv import dotenv_values
from rich.console import Console
from rich.table import Table

from .commands import admin
from .models import run_id, utc
from .pipeline import ApplicationPipeline
from .reporting import export
from .settings import Settings, local, read_json
from .watch import monitor


class SafeFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps(
            {
                "time": utc(),
                "run_id": run_id.get(),
                "incident_id": getattr(record, "incident_id", None),
                "level": record.levelname,
                "message": record.getMessage(),
            },
            ensure_ascii=False,
        )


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
        delay=True,
        encoding="utf8",
    )
    handler.setFormatter(SafeFormatter())
    if c.file_logging:
        log.addHandler(handler)
    else:
        handler.close()
    if c.console:
        stream = logging.StreamHandler()
        stream.setLevel(logging.WARNING)
        log.addHandler(stream)
    if not log.handlers:
        log.addHandler(logging.NullHandler())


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


API_KEYS = {"vt": "VT_API_KEY", "vulners": "VULNERS_API_KEY"}


def load_secrets() -> dict[str, str]:
    """Читаем только поддерживаемые переменные без интерполяции."""
    values = dotenv_values(local(".env"), interpolate=False, encoding="utf-8-sig")
    result = {}
    for name in (*API_KEYS.values(), "TELEGRAM_TOKEN", "TELEGRAM_CHAT", "WEBHOOK_URL"):
        value = os.environ.get(name, values.get(name) or "").strip()
        if name in API_KEYS.values() and (
            not value.isascii() or not value.isprintable() or " " in value
        ):
            value = ""
        if value:
            result[name] = value
    return result


def cli(argv=None):
    parser = argparse.ArgumentParser(description="Анализ Suricata EVE")
    parser.add_argument(
        "command",
        choices=[
            "analyze",
            "config",
            "doctor",
            "incidents",
            "incident",
            "monitor",
            "cache",
            "report",
            "response",
            "status",
        ],
    )
    parser.add_argument("--config")
    parser.add_argument("--log")
    parser.add_argument("--output")
    parser.add_argument(
        "--mode", choices=["OFFLINE", "CACHE_ONLY", "ONLINE", "REFRESH"]
    )
    parser.add_argument("--threshold", type=int, help="Минимальная длина имени")
    parser.add_argument("--plain", action="store_true")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--extended", action="store_true")
    parser.add_argument("--id")
    parser.add_argument("--set-status")
    parser.add_argument("--backup")
    parser.add_argument("--purge", action="store_true")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--target")
    parser.add_argument("--action", choices=["block", "undo"], default="block")
    parser.add_argument("--port", type=int)
    args = parser.parse_args(argv)
    try:
        path = args.config or (
            "config.json" if local("config.json").exists() else "config.example.json"
        )
        raw = read_json(path)
        if not isinstance(raw, dict):
            raise TypeError("Ожидается объект JSON")
        for k in ("log", "output", "mode"):
            if getattr(args, k):
                raw[k] = getattr(args, k)
        if args.threshold is not None:
            if args.threshold <= 0:
                raise ValueError()
            detectors = raw.setdefault("detectors", {})
            if not isinstance(detectors, dict):
                raise TypeError("detectors")
            rule = detectors.setdefault("long_dns_names", {})
            if not isinstance(rule, dict):
                raise TypeError("long_dns_names")
            rule["threshold"] = args.threshold
        if args.extended:
            raw["extended"] = True
        c = Settings.model_validate(raw)
        if args.command == "config":
            print("Конфигурация корректна")
            return 0
        env = load_secrets()
        keys = {provider: env.get(name) for provider, name in API_KEYS.items()}
        if args.command == "doctor":
            for provider, name in API_KEYS.items():
                print(
                    name, "задан" if keys[provider] else "отсутствует или некорректен"
                )
            for name in ("TELEGRAM_TOKEN", "TELEGRAM_CHAT", "WEBHOOK_URL"):
                print(name, "задан" if name in env else "отсутствует")
            print("Журнал доступен" if local(c.log).is_file() else "Журнал отсутствует")
            return int(not local(c.log).is_file())
        configure(c)
        if args.command in ("analyze", "monitor") and c.mode in ("ONLINE", "REFRESH"):
            for provider, name in API_KEYS.items():
                if getattr(c, provider).enabled and not keys[provider]:
                    logging.getLogger("monitor").warning(
                        "%s отсутствует или некорректен. Запросы к %s отключены.",
                        name,
                        provider,
                    )
        console = Console(
            no_color=args.plain or not c.color,
            force_terminal=False if args.plain else None,
        )
        app = ApplicationPipeline(c, keys, env=env)
        if args.command == "monitor":
            result = monitor(app, args.once)
            if result:
                display(result, console)
            return int(bool(result and result["errors"]))
        if args.command != "analyze":
            return admin(args, c, console)
        with (
            console.status("Обработка EVE")
            if not args.plain and console.is_terminal
            else nullcontext()
        ):
            result = app.run()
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

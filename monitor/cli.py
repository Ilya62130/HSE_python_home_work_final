"""Командный интерфейс без вывода секретов и тел исключений."""

import argparse
import json
import logging
import os
import sqlite3
import sys
from contextlib import nullcontext
from logging.handlers import RotatingFileHandler

from dotenv import dotenv_values

from .commands import admin
from .demo import SCENARIOS, prepare
from .models import run_id, utc
from .pipeline import ApplicationPipeline
from .presentation import RISK, Diagnostics, Presentation, terminal
from .profiles import load_profile
from .runs import RunError, RunManager
from .settings import ConfigurationError, Settings, local
from .watch import monitor


class SafeFormatter(logging.Formatter):
    """Формат журнала с ID запуска для разбора отказов."""

    def format(self, record):
        """Кодирует запись журнала как JSON.

        Args:
            record: Запись журнала.

        Returns:
            Одна строка журнала.
        """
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


def configure(c, diagnostics=None):
    """Настраивает ротацию файлов и вывод безопасных диагностик.

    Args:
        c: Проверенные настройки.
        diagnostics: Обработчик диагностик.
    """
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
        log.addHandler(
            diagnostics
            or Diagnostics(Presentation(terminal(not c.color, stderr=True)), False)
        )
    if not log.handlers:
        log.addHandler(logging.NullHandler())


class Parser(argparse.ArgumentParser):
    """Исключаем повторный вывод недоверенных значений аргументов."""

    def error(self, message):
        """Скрывает недоверенные значения аргументов при ошибке разбора.

        Args:
            message: Диагностика argparse.
        """
        self.print_usage(file=sys.stderr)
        self.exit(2, "Ошибка аргументов. Проверьте параметры через --help.\n")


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
    """Выполняет одну команду и преобразует ошибки в код завершения.

    Args:
        argv: Аргументы без имени программы.

    Returns:
        Код процесса, включая 130 при прерывании.
    """
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "assets":
        from .assets import arguments, run_assets

        sub = Parser(prog="main.py assets", color=False)
        arguments(sub)
        opts = sub.parse_args(argv[1:])
        display = Presentation(terminal(opts.plain))
        try:
            values = load_profile(
                opts.config
                or (
                    "config.json"
                    if local("config.json").exists()
                    else "config.example.json"
                )
            )
            if getattr(opts, "mode", None):
                values["mode"] = opts.mode
            settings = Settings(**values)
            secrets = (
                load_secrets()
                if opts.operation == "audit" and settings.mode in ("ONLINE", "REFRESH")
                else {}
            )
            return run_assets(
                opts,
                settings,
                display,
                {k: secrets.get(v) for k, v in API_KEYS.items()},
            )
        except ConfigurationError as exc:
            display.console.print(display.text(str(exc)))
        except (ValueError, TypeError, OSError, sqlite3.Error, RecursionError) as exc:
            display.section("Проверьте реестр и путь файла. " + type(exc).__name__)
        return 2
    parser = Parser(
        prog="main.py",
        color=False,
        description="Анализ Suricata EVE. Реестр: main.py assets --help",
    )
    parser.add_argument(
        "command",
        choices=[
            "demo",
            "risk",
            "compare",
            "runs",
            "run",
            "analyze",
            "config",
            "doctor",
            "incidents",
            "incident",
            "monitor",
            "cache",
            "response",
            "status",
        ],
        help="Команда анализа или управления",
    )
    parser.add_argument("--config", help="Путь к настройкам JSON")
    parser.add_argument("--log", help="Журнал Suricata EVE")
    parser.add_argument("--output", help="Каталог результатов")
    parser.add_argument(
        "--mode",
        help="Режим обогащения",
        choices=["OFFLINE", "CACHE_ONLY", "ONLINE", "REFRESH"],
    )
    parser.add_argument("--threshold", type=int, help="Минимальная длина имени")
    parser.add_argument(
        "--plain", help="Статический вывод без цвета и анимации", action="store_true"
    )
    parser.add_argument("--once", help="Один цикл мониторинга", action="store_true")
    parser.add_argument("--id", help="Полный идентификатор инцидента")
    parser.add_argument("--set-status", help="Новый статус инцидента")
    parser.add_argument("--backup", help="Новый путь для резервной копии SQLite")
    parser.add_argument(
        "--purge",
        help="Удалить истёкшие записи кеша или снимки запусков",
        action="store_true",
    )
    parser.add_argument(
        "--execute",
        help="Запросить выполнение вместо предварительного просмотра",
        action="store_true",
    )
    parser.add_argument("--target", help="Удалённый IP для правила")
    parser.add_argument(
        "--action",
        help="Добавить или отменить правило",
        choices=["block", "undo"],
        default="block",
    )
    parser.add_argument("--port", help="Локальный порт TCP", type=int)
    parser.add_argument("ids", nargs="*", help="ID запусков")

    parser.add_argument(
        "--export", action="store_true", help="Сохранить сравнение в JSON и CSV"
    )
    parser.add_argument(
        "--cleanup", action="store_true", help="Предпросмотр очистки runs"
    )
    parser.add_argument(
        "--confirm", help="Полный ID кандидата для удаления с runs --cleanup"
    )
    parser.add_argument("--latest", action="store_true")
    parser.add_argument(
        "--verify", action="store_true", help="Код 1 при неподтверждённой целостности"
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Число записей runs или incidents, по умолчанию 20",
    )
    parser.add_argument("--since", help="Начало периода ISO 8601, по умолчанию UTC")
    parser.add_argument("--until", help="Конец периода ISO 8601 включительно")
    parser.add_argument(
        "--status", choices=["RUNNING", "FAILED", "INTERRUPTED", "COMPLETED"]
    )
    parser.add_argument("--synthetic", action=argparse.BooleanOptionalAction)
    parser.add_argument(
        "--scenario", choices=SCENARIOS, help="Сценарий автономной демонстрации"
    )
    parser.add_argument(
        "--open", action="store_true", help="Открыть новый HTML демонстрации"
    )
    args = parser.parse_args(argv)
    if args.command not in ("runs", "incidents") and any(
        x == "--limit" or x.startswith("--limit=") for x in argv
    ):
        parser.error("Лимит списка")
    demo = args.command == "demo"
    if not demo and (args.scenario or args.open):
        parser.error("Только для demo")

    if args.command == "risk":
        if args.ids != ["explain"] or not args.id or args.set_status:
            parser.error("risk explain --id")
        args.command = "incident"
        args.ids = []
    if len(args.ids) != {"run": 1, "compare": 2}.get(args.command, 0):
        parser.error("ID")
    console = terminal(args.plain)
    view = Presentation(console)
    try:
        if demo:
            c = prepare(args.scenario or "full")
            args.command = "analyze"
            view.section("Демонстрация · синтетические данные и локальные ответы API")
        else:
            path = args.config or (
                "config.json"
                if local("config.json").exists()
                else "config.example.json"
            )
            with view.busy("Загрузка конфигурации"):
                raw = load_profile(path)
            if not isinstance(raw, dict):
                raise TypeError("Ожидается объект JSON")
            for k in ("log", "output", "mode"):
                if getattr(args, k) and not (k == "mode" and args.command == "runs"):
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
            c = Settings.model_validate(raw)
        plain = args.plain or not c.color
        console = terminal(plain)
        if args.command == "config":
            Presentation(console).section("Конфигурация корректна")
            return 0
        env = {} if demo else load_secrets()
        view = Presentation(console, env.values())
        keys = {provider: env.get(name) for provider, name in API_KEYS.items()}
        if args.command == "doctor":
            available = local(c.log).is_file()
            view.doctor(
                (*API_KEYS.values(), "TELEGRAM_TOKEN", "TELEGRAM_CHAT", "WEBHOOK_URL"),
                env,
                available,
            )
            return int(not available)
        watch = args.command == "monitor"
        diagnostics = Diagnostics(
            Presentation(terminal(plain, stderr=True), env.values()), watch
        )
        configure(c, diagnostics)
        if args.command in ("analyze", "monitor") and c.mode in ("ONLINE", "REFRESH"):
            for provider, name in API_KEYS.items():
                if getattr(c, provider).enabled and not keys[provider]:
                    logging.getLogger("monitor").warning(
                        "%s отсутствует или некорректен. Запросы к %s отключены.",
                        name,
                        provider,
                    )
        if args.command not in ("analyze", "monitor"):
            return admin(args, c, view)
        app = ApplicationPipeline(c, keys, env=env, stage=view.stage)
        session = RunManager(c, args.command, tuple(env.values()))
        with session.lifecycle():
            if c.console:
                view.header(c, watch)
                view.fields(
                    "Запуск", [("ID", session.id), ("Каталог", str(session.path))]
                )
            if watch:

                def completed(result):
                    if c.console:
                        view.summary(result)
                        view.reports(str(session.last))
                        if result.get("skipped_charts"):
                            view.fields(
                                "Пропущенные графики",
                                list(result["skipped_charts"].items()),
                            )

                result = monitor(app, args.once, on_result=completed, session=session)
                if args.once and result is None and c.console:
                    console.print("Новых завершённых записей нет.")
            else:
                with view.busy("Чтение журнала") if c.console else nullcontext():
                    result = app.run(identifier=session.id)
                if c.console:
                    view.summary(result)
                with view.busy("Формирование отчётов") if c.console else nullcontext():
                    session.publish(result, c)
        if c.console:
            if not watch:
                view.reports(str(session.path))
                if result and result.get("skipped_charts"):
                    view.fields(
                        "Пропущенные графики", list(result["skipped_charts"].items())
                    )
            view.finished(session.meta)
        if demo:
            if (
                not result
                or not result["count"]
                or session.meta["status"] != "COMPLETED"
            ):
                return 1
            if args.open:
                import webbrowser

                report = local(session.path / "analysis.html")
                if not report.is_file():
                    raise RunError("HTML текущего запуска отсутствует")
                if sys.platform == "win32":
                    os.startfile(str(report.resolve()))
                elif not webbrowser.open(report.resolve().as_uri()):
                    raise RunError("Не удалось открыть браузер")
        return int(session.meta["status"] == "FAILED")
    except (RunError, ConfigurationError) as exc:
        console.print(view.text(str(exc), RISK["HIGH"]))
        return 2
    except KeyboardInterrupt:
        console.print("Запуск прерван.")
        return 130
    except (
        ValueError,
        TypeError,
        OverflowError,
        OSError,
        sqlite3.Error,
        KeyError,
        RecursionError,
    ) as exc:
        console.print(
            view.text(
                "Не удалось выполнить операцию. Проверьте конфигурацию, данные и права. "
                + type(exc).__name__,
                RISK["CRITICAL"],
            )
        )
        return 2

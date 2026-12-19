"""Консольные представления результатов и локальных операций."""

import logging
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.status import Status
from rich.table import Table
from rich.text import Text

from . import VERSION
from .models import AnalysisResult
from .settings import Settings, local

INFO = "#38BDF8"
ACCENT = "#8B5CF6"
RISK = {
    "LOW": "#22C55E",
    "MEDIUM": "#EAB308",
    "HIGH": "#F97316",
    "CRITICAL": "#EF4444",
    "UNKNOWN": "#94A3B8",
}
RULES = {
    "long_dns_names": "Длинные DNS-имена",
    "high_entropy_domains": "Домены с высокой энтропией",
    "dns_flood_fixed_window": "DNS Flood — фиксированное окно",
    "dns_flood_sliding_window": "DNS Flood — скользящее окно",
    "dns_dga": "DGA",
    "dns_nxdomain": "NXDOMAIN",
    "dns_beaconing": "DNS Beaconing",
    "vertical_port_scan": "Вертикальное сканирование портов",
    "horizontal_port_scan": "Горизонтальное сканирование портов",
    "alert": "Сигнатурные срабатывания Suricata",
}
PROVIDERS = {"vt": "VirusTotal", "vulners": "Vulners"}
STATES = {
    "SUCCESS": "Успешно",
    "INSUFFICIENT_DATA": "Недостаточно данных",
    "NOT_FOUND": "Не найдено",
    "ERROR": "Ошибка",
    "RATE_LIMITED": "Лимит запросов",
    "UNAUTHORIZED": "Нет доступа",
    "SKIPPED": "Пропущено",
    "STALE": "Устаревшие данные",
    "INVALID": "Неверный ответ",
    "DISABLED": "Отключено",
    "UNAVAILABLE": "Недоступно",
}
ORIGINS = {
    "local": "Нет результата",
    "cache": "Кеш",
    "api": "API",
    "synthetic": "Демонстрационные данные",
}
ACTIONS = {
    "LOG": "Запись в журнал",
    "RECOMMEND": "Рекомендация",
    "NOTIFY": "Уведомление",
    "SIMULATE_BLOCK": "Имитация блокировки",
    "REVIEW": "Ручная проверка",
}
OUTCOMES = {
    "RECORDED": "Решение зарегистрировано",
    "SIMULATED": "Имитация выполнена, блокировки нет",
}
DELIVERY = {
    "SENT": "Отправлено",
    "FAILED": "Ошибка отправки",
    "TIMEOUT": "Тайм-аут",
    "LIMIT": "Лимит отправки",
    "DUPLICATE": "Повтор пропущен",
    "PENDING": "Ожидание",
}
ERRORS = {
    "invalid": "Некорректная запись",
    "schema": "Ошибка нормализации",
    "dns_version": "Версия DNS",
    "FileNotFoundError": "Журнал не найден",
    "PermissionError": "Недостаточно прав",
    "ValueError": "Ошибка чтения данных",
}
DictRow = Mapping[str, Any]


def terminal(plain: bool, *, stderr: bool = False) -> Console:
    """При перенаправлении никогда не отправляем управляющие коды."""
    import sys

    stream = sys.stderr if stderr else sys.stdout
    static = plain or not stream.isatty()
    return Console(
        file=stream,
        force_terminal=False if static else None,
        color_system=None if static else "auto",
        markup=False,
        highlight=False,
        emoji=False,
    )


def metric(value: float | None, digits: int = 2) -> str:
    """Форматирует число для терминала с заданной точностью.

    Args:
        value: Исходное значение.
        digits: Точность вывода.

    Returns:
        Строка для отображения.
    """
    return "—" if value is None else f"{value:.{digits}f}"


def grid(*names: str) -> Table:
    """Создаёт компактную таблицу для терминала.

    Args:
        names: Имена параметров.

    Returns:
        Таблица Rich.
    """
    t = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        pad_edge=False,
        header_style="bold",
        border_style="dim",
        padding=(0, 1),
    )
    for name in names:
        t.add_column(
            name,
            justify="right"
            if name in ("Число", "Балл", "Уверенность", "Полнота")
            else "left",
            overflow="fold",
        )
    return t


class Presentation:
    """Отображает только выбранные поля снимка. Не запускает анализ и доставку."""

    def __init__(self, console: Console, secrets: Iterable[str] = ()):
        """Принимает зависимости Presentation для текущей операции.

        Args:
            console: Терминал Rich.
            secrets: Значения для маскирования.
        """
        self.console = console
        self._hidden = tuple(sorted(filter(None, secrets), key=len, reverse=True))
        self._spinner: Status | None = None

    def clean(self, value: object, limit: int = 160) -> str:
        """Убирает секреты, управляющие символы и слишком длинные значения.

        Args:
            value: Исходное значение.
            limit: Верхняя граница.

        Returns:
            Безопасный текст.
        """
        if value is None:
            return "—"
        if not isinstance(value, (str, int, float)):
            return "—"
        s = str(value)
        s = s[: limit + 1 + max(map(len, self._hidden), default=0)]
        for token in self._hidden:
            s = s.replace(token, "***")
        s = "".join(ch if ch.isprintable() else " " for ch in s[: limit + 1])
        return s[:limit] + "…" if len(s) > limit else s

    def text(self, value: object, style: str = "") -> Text:
        """Создаёт текст без интерпретации внешних значений как разметки.

        Args:
            value: Исходное значение.
            style: Стиль Rich.

        Returns:
            Объект Rich.
        """
        return Text(self.clean(value), style=style, overflow="fold")

    def section(self, name: str) -> None:
        """Отделяет смысловой блок консольного вывода.

        Args:
            name: Имя объекта.
        """
        self.console.rule(Text(name, style="bold"), align="left", style=INFO)

    def fields(self, title: str, rows: Iterable[tuple[str, object]]) -> None:
        """Выводит поля с учётом ширины терминала.

        Args:
            title: Заголовок.
            rows: Последовательность записей.
        """
        self.section(title)
        table = Table.grid(padding=(0, 2), expand=False)
        table.add_column(style="bold", max_width=max(8, self.console.width // 3))
        table.add_column(overflow="fold")
        for key, value in rows:
            table.add_row(self.text(key), self.text(value))
        self.console.print(table)

    def stage(self, title: str) -> None:
        """Показывает текущую операцию анализа.

        Args:
            title: Заголовок.
        """
        if self._spinner:
            self._spinner.update(status=Text(title))

    @contextmanager
    def busy(self, title: str) -> Iterator[None]:
        """Отображает состояние работы на время длительной операции.

        Args:
            title: Заголовок.
        """
        if (
            not self.console.is_terminal
            or self.console.no_color
            or not self.console.color_system
        ):
            yield
            return
        with self.console.status(Text(title), spinner_style=INFO) as spinner:
            self._spinner = spinner
            try:
                yield
            finally:
                self._spinner = None

    def header(self, c: Settings, watch: bool) -> None:
        """Объясняет режим и ограничения текущего запуска.

        Args:
            c: Проверенные настройки.
            watch: Признак мониторинга.
        """
        body = Text("Мониторинг угроз" if watch else "Анализ угроз", style="bold")
        body.append("  ·  Suricata EVE  ·  ")
        body.append(c.mode, style="bold " + INFO)
        body.append("\n" + self.clean(c.log))
        if c.mode in ("OFFLINE", "CACHE_ONLY"):
            body.append("\nВнешние действия не выполняются.", style="dim")
        self.console.print(
            Panel(
                body,
                title=Text(f"SuricataLogAnalyzer  {VERSION}", style="bold"),
                title_align="left",
                border_style=ACCENT,
                padding=(0, 1),
            )
        )

    def summary(self, r: AnalysisResult) -> None:
        """Показывает счётчики и приоритетные инциденты.

        Args:
            r: Снимок результата.
        """
        cases = r["incidents"]
        counts = r["detectors"]
        errors = r["errors"]
        self.section("Сводка анализа")
        self.console.print(
            Text(
                "Запуск "
                + self.clean(r["run"])
                + "  ·  "
                + ("Синтетические данные" if r["synthetic"] else "Данные журнала")
            )
        )
        metrics = [
            ("Событий", r["count"]),
            (
                "Отклонено записей",
                sum(errors.get(k, 0) for k in ("invalid", "schema", "dns_version")),
            ),
            ("Срабатываний", sum(counts.values())),
            ("IOC", len(r["indicators"])),
            ("Инцидентов", len(cases)),
            ("Ошибок", sum(errors.values())),
        ]
        if r.get("elapsed") is not None:
            metrics.append(("Анализ", metric(r["elapsed"], 3) + " с"))
        line = Text()
        for key, value in metrics:
            if line:
                line.append("   ")
            line.append(key + " ")
            line.append(
                str(value),
                "bold " + (RISK["CRITICAL"] if key == "Ошибок" and value else INFO),
            )
        self.console.print(line)
        if errors:
            self.fields(
                "Неполный анализ",
                ((ERRORS.get(k, STATES.get(k, k)), v) for k, v in errors.items()),
            )
        detectors = grid("Детектор", "Число")
        for key in dict.fromkeys((*RULES, *counts)):
            if key in counts:
                n = counts[key]
                detectors.add_row(
                    self.text(RULES.get(key, key)),
                    self.text(n, "bold " + INFO if n else "dim"),
                )
        levels = Counter(i["risk"].get("level") or "UNKNOWN" for i in cases)
        risks = grid(
            "Риск", "Число", "Шкала" if self.console.width < 38 else "Распределение"
        )
        peak = max(levels.values(), default=0)
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            n = levels[level]
            bar = (
                "━" * max(1, round(n * min(14, max(1, self.console.width - 22)) / peak))
                if n
                else ""
            )
            risks.add_row(self.level(level), Text(str(n)), Text(bar, style=RISK[level]))
        if self.console.width >= 96:
            pair = Table.grid(expand=True, padding=(0, 4))
            pair.add_column(ratio=6)
            pair.add_column(ratio=4)
            pair.add_row(detectors, risks)
            self.console.print(pair)
        else:
            self.console.print(detectors, risks, sep="\n")
        self.intelligence(r)
        self.incidents(cases)

    def intelligence(self, r: AnalysisResult) -> None:
        """Разделяет происхождение ответов, ошибки и попытки запросов.

        Args:
            r: Снимок результата.
        """
        self.section("Threat Intelligence")
        grouped = Counter(
            (o["provider"], str(o["status"]), o.get("origin"), o.get("refresh_error"))
            for o in r["observations"].values()
        )
        narrow = self.console.width < 68
        table = grid("Источник", "Статус", "Число", "Происхождение")
        for code, provider in PROVIDERS.items():
            groups = [(key, n) for key, n in grouped.items() if key[0] == code]
            if not groups:
                if narrow:
                    self.console.print(Text(provider + " · Нет результатов"))
                else:
                    table.add_row(provider, "Нет результатов", "—", "—")
            for (_, state, origin, refresh), n in groups:
                detail = (
                    "Устаревший кеш"
                    if state == "STALE"
                    else ORIGINS.get(origin, "Не указано")
                )
                if state == "SKIPPED":
                    detail += " · " + (
                        r["mode"]
                        if r["mode"] in ("OFFLINE", "CACHE_ONLY")
                        else "политика IOC"
                    )
                if refresh:
                    detail += " · обновление: " + STATES.get(refresh, refresh)
                if narrow:
                    self.console.print(
                        Text.assemble(
                            (provider, "bold"),
                            "  ",
                            self.text(STATES.get(state, state)),
                            f" × {n}",
                        )
                    )
                    self.console.print(self.text(detail))
                    continue
                table.add_row(
                    provider,
                    self.text(STATES.get(state, state)),
                    str(n),
                    self.text(detail),
                )
        if not narrow:
            self.console.print(table)
        stats = r["statistics"]
        rows = [
            ("Попадания", stats.get("hit")),
            ("Промахи", stats.get("miss")),
            (
                "Устаревший кеш",
                sum(o["status"] == "STALE" for o in r["observations"].values()),
            ),
            ("Запросы VT", stats.get("vt_requests", 0)),
            ("Запросы Vulners", stats.get("vulners_requests", 0)),
        ]
        self.fields(
            "Политика передачи",
            [
                ("Пропуски", stats.get("skipped", 0)),
                ("Лимит локально", stats.get("local_quota", 0)),
            ],
        )
        if narrow:
            self.fields("Кеш и запросы", rows)
        else:
            cache = grid(*(key for key, _ in rows))
            cache.add_row(*(self.text(value) for _, value in rows))
            self.section("Кеш и запросы")
            self.console.print(cache)

    def level(self, level: str) -> Text:
        """Выделяет уровень цветом с сохранением текстовой метки.

        Args:
            level: Уровень риска.

        Returns:
            Метка риска.
        """
        return self.text(level or "UNKNOWN", "bold " + RISK.get(level, RISK["UNKNOWN"]))

    def action(self, item: DictRow) -> Text:
        """Различает рекомендацию и результат операции.

        Args:
            item: Карточка инцидента.
        """
        response = item["response"]
        decision = response["decision"]
        action = decision["action"]
        text = self.text(ACTIONS.get(action, action), "bold")
        text.append("\n" + self.clean(decision["recommendation"]))
        outcome = response.get("outcome")
        text.append("\n" + self.clean(OUTCOMES.get(outcome, outcome)), style="dim")
        for channel, state in item.get("delivery", {}).items():
            text.append(
                "\n"
                + self.clean(channel)
                + ": "
                + self.clean(DELIVERY.get(state, state)),
                style=RISK["LOW"] if state == "SENT" else RISK["MEDIUM"],
            )
        return text

    def incidents(self, cases: Sequence[dict]) -> None:
        """Выводит инциденты по убыванию риска.

        Args:
            cases: Инциденты запуска.
        """
        self.section(f"Инциденты · показано {min(len(cases), 20)} из {len(cases)}")
        if not cases:
            self.console.print("Инцидентов нет")
            return
        t = grid("ID", "Риск", "Балл", "Уверенность", "Полнота", "Решение и результат")
        t.columns[-1].ratio = 1
        t.leading = 1
        for item in sorted(
            cases,
            key=lambda i: i["risk"]["score"] if i["risk"]["score"] is not None else -1,
            reverse=True,
        )[:20]:
            risk = item["risk"]
            iid = self.clean(item["id"])[:10]
            level = self.level(risk["level"])
            score = metric(risk["score"])
            confidence = metric(risk["confidence"], 1)
            completeness = metric(risk["completeness"], 1)
            if self.console.width >= 86:
                t.add_row(
                    Text(iid), level, score, confidence, completeness, self.action(item)
                )
            else:
                self.console.print(Text.assemble(iid, "  ", level, "  Балл ", score))
                self.console.print(
                    Text(f"Уверенность {confidence}  ·  Полнота {completeness}")
                )
                self.console.print(self.action(item))
                self.console.print()
        if t.row_count:
            self.console.print(t)
        if len(cases) > 20:
            self.console.print(
                "Полный список доступен в SQLite и после экспорта в отчётах."
            )

    def comparison(self, data: DictRow) -> None:
        """Показывает различия условий и показателей.

        Args:
            data: Данные операции.
        """
        self.fields("Сравнение", list(zip(("A", "B"), data["runs"], strict=True)))
        if data["warnings"]:
            self.fields(
                "Различия и ограничения", [("Проверить", k) for k in data["warnings"]]
            )
        table = Table("Метрика", "A", "B", "B − A", expand=True)
        for key, row in data["metrics"].items():
            table.add_row(
                self.text(key),
                *(self.text(metric(v, 4) if isinstance(v, float) else v) for v in row),
            )
        self.console.print(table)

        def describe(items: list[DictRow], field: str) -> str:
            return ", ".join(
                self.clean(
                    v[field]["recommendation"] if field == "decision" else v[field]
                )
                for v in items
            )

        self.section("Инциденты · отсутствие не доказывает устранение угрозы")
        for item in data["incidents"]:
            self.console.print(self.text(item["id"]), self.text(item["status"]))
            if item["status"] != "Изменён":
                continue
            for key in item["fields"]:
                if key in ("evidence", "factors"):
                    self.console.print(
                        "  Изменены свидетельства"
                        if key == "evidence"
                        else "  Изменены факторы риска"
                    )
                    continue
                self.console.print(
                    self.text(key),
                    self.text(describe(item["before"], key)),
                    "→",
                    self.text(describe(item["after"], key)),
                )

    def record(self, m: DictRow, check: str | None = None) -> None:
        """Представляет запись истории вместе с итогом проверки.

        Args:
            m: Запись каталога.
            check: Состояние проверки.
        """
        risk = m.get("risk_distribution")
        self.fields(
            "Запуск " + m["run_id"],
            [
                ("Начало UTC", m["started_at"]),
                ("Режим", m["mode"]),
                ("Состояние", m.get("activity", m["status"])),
                ("Журнал", m["input_file"]),
                ("События", m.get("event_count")),
                ("Инциденты", m.get("incident_count")),
                (
                    "HIGH / CRITICAL",
                    f"{risk.get('HIGH', 0)} / {risk.get('CRITICAL', 0)}"
                    if risk is not None
                    else None,
                ),
                ("Всего, с", metric(m.get("duration_seconds"), 3)),
                ("Каталог", m["directory"]),
            ],
        )
        if check:
            self.fields(
                "Метаданные",
                [
                    ("Целостность", check),
                    *(
                        (key, value)
                        for key, value in m.items()
                        if not key.startswith("_")
                        and not isinstance(value, (list, dict))
                    ),
                ],
            )
            for key, group in m.items():
                if isinstance(group, dict):
                    self.fields(
                        key,
                        (
                            (f"{k} · {sub}", n)
                            for k, v in group.items()
                            for sub, n in (
                                v.items() if isinstance(v, dict) else [("число", v)]
                            )
                        ),
                    )
            self.section("Артефакты")
            for name in m.get("artifacts", []):
                self.console.print(self.text(name))
            for batch in m.get("snapshots", []):
                self.fields("Пакет", batch.items())

    def finished(self, m: DictRow) -> None:
        """Показывает итог жизненного цикла запуска.

        Args:
            m: Запись каталога.
        """
        self.fields(
            "Итог запуска",
            [
                ("Состояние", m["status"]),
                ("Анализ, с", metric(m["analysis_duration_seconds"], 3)),
                ("Экспорт, с", metric(m["export_duration_seconds"], 3)),
                ("Всего, с", metric(m["duration_seconds"], 3)),
                ("Файлов с манифестом", len(m["artifacts"]) + 1),
                ("Всего PNG", sum(f.endswith(".png") for f in m["artifacts"])),
                ("Каталог", m["directory"]),
                ("SHA256SUMS", "Создан"),
            ],
        )

    def reports(self, output: str) -> None:
        """Перечисляет созданные файлы по свежему манифесту.

        Args:
            output: Каталог вывода.
        """
        directory = local(output)
        manifest = directory / "SHA256SUMS"
        try:
            files = [
                name
                for line in manifest.read_text(encoding="ascii").splitlines()
                if (name := line.partition("  ")[2])
                and (not Path(name).is_absolute() and ".." not in Path(name).parts)
                and (directory / name).is_file()
            ]
        except OSError, UnicodeError:
            self.console.print(
                self.text("Не удалось прочитать манифест отчётов", RISK["HIGH"])
            )
            return
        png = [name for name in files if name.endswith(".png")]
        main = [
            name
            for name in files
            if name not in png or Path(name).name in ("events.png", "risk.png")
        ]
        self.fields(
            "Отчёты",
            [
                ("Каталог", output),
                ("Файлы", ", ".join(sorted(main))),
                ("Графики PNG", len(png)),
                ("Контрольные суммы", manifest.name),
            ],
        )

    def doctor(
        self, names: Iterable[str], env: Mapping[str, str], available: bool
    ) -> None:
        """Отображает наличие настроек без вывода секретов.

        Args:
            names: Имена параметров.
            env: Локальные параметры каналов без записи в журнал.
            available: Признак доступности журнала.
        """
        self.section("Диагностика · локальная проверка")
        for key in names:
            self.console.print(
                Text.assemble(
                    key + " ",
                    ("задан", RISK["LOW"])
                    if env.get(key)
                    else ("отсутствует или некорректен", RISK["MEDIUM"]),
                )
            )
        self.console.print("Журнал доступен" if available else "Журнал отсутствует")

    def listing(self, rows: Iterable[tuple[str, str, str]]) -> None:
        """Выводит список инцидентов оператора.

        Args:
            rows: Последовательность записей.
        """
        self.section("Реестр инцидентов · до 100 последних")
        if self.console.width < 86:
            found = False
            for iid, state, asset in rows:
                found = True
                self.console.print(
                    Text.assemble(self.text(state, "bold"), "  ", self.text(asset))
                )
                self.console.print(self.text(iid))
            if not found:
                self.console.print("Инцидентов нет")
            return
        t = grid("ID", "Статус", "Актив")
        t.columns[0].width = 64
        t.columns[2].ratio = 1
        for iid, state, asset in rows:
            t.add_row(self.text(iid), self.text(state), self.text(asset))
        self.console.print(t if t.row_count else "Инцидентов нет")

    def detail(
        self,
        item: DictRow,
        history: Iterable[tuple[str, str]],
        notifications: Iterable[tuple[str, str]],
    ) -> None:
        """Показывает факторы, историю состояния и результаты доставки.

        Args:
            item: Карточка инцидента.
            history: Предыдущие связанные события.
            notifications: История доставки.
        """
        risk = item["risk"]
        self.fields(
            "Карточка инцидента",
            [
                ("ID", item["id"]),
                ("Актив", item["asset"]),
                ("Статус", item["status"]),
                ("Начало", item["start"]),
                ("Конец", item["end"]),
                ("Риск", risk["level"]),
                ("Балл", metric(risk["score"])),
                ("Уверенность", metric(risk["confidence"], 1)),
                ("Полнота", metric(risk["completeness"], 1)),
                ("Свидетельства", len(item["evidence"])),
                (
                    "Детекторы",
                    ", ".join(
                        dict.fromkeys(
                            RULES.get(x["rule"], x["rule"]) for x in item["detections"]
                        )
                    ),
                ),
                ("Корреляции", ", ".join(item["correlations"]) or "—"),
            ],
        )
        from .risk import breakdown, calculations

        if risk.get("confidence_weights"):
            factors = grid("Фактор", "Значение", "Вес", "Доля", "Вклад", "Источник")
            for row in breakdown(risk):
                factors.add_row(*(self.text(v) for v in row))
            self.console.print(factors)
            self.fields("Расчёт риска", calculations(dict(item)))
            for member in item["participants"]:
                self.fields(member["asset_id"], list(member.items()))
        self.section("Индикаторы")
        for ioc in item["indicators"][:20]:
            self.console.print(self.text(ioc))
        if not item["indicators"]:
            self.console.print("Нет индикаторов")
        if len(item["indicators"]) > 20:
            self.console.print("Остальные индикаторы доступны в JSON.")
        self.section("Реагирование")
        self.console.print(self.action(item))
        for channel, state in notifications:
            self.console.print(self.text(f"{channel}: {DELIVERY.get(state, state)}"))
        self.fields("История статусов", history)

    def firewall(self, action: str, result: str) -> None:
        """Отображает исход ручной операции.

        Args:
            action: Запрошенное действие.
            result: Результат операции.
        """
        dry = result.startswith("DRY_RUN ")
        label = (
            "Проверка без изменений"
            if dry
            else ("Правило добавлено" if action == "block" else "Правило удалено")
        )
        self.fields(
            "Windows Firewall",
            [("Результат", label), ("Правило", result.removeprefix("DRY_RUN "))],
        )


class Diagnostics(logging.Handler):
    """Файловый обработчик получает исходную запись независимо от консоли."""

    def __init__(self, view: Presentation, watch: bool):
        """Принимает зависимости Diagnostics для текущей операции.

        Args:
            view: Представление терминала.
            watch: Признак мониторинга.
        """
        super().__init__(logging.WARNING)
        self.view = view
        self.watch = watch

    def emit(self, record: logging.LogRecord) -> None:
        """Исключает секреты из диагностик терминала.

        Args:
            record: Запись журнала.
        """
        iid = getattr(record, "incident_id", None)
        if iid and isinstance(record.args, tuple) and len(record.args) == 4:
            if self.watch:
                self.view.console.print(
                    Text.assemble(
                        "Внимание  ",
                        self.view.level(str(record.args[1])),
                        "  ",
                        self.view.clean(iid)[:10],
                        "  ",
                        self.view.text(record.args[3]),
                    )
                )
            return
        if record.msg == "Неполный анализ %s":
            self.view.console.print(
                self.view.text(
                    "Предупреждение · анализ выполнен с ошибками", RISK["HIGH"]
                )
            )
            return
        error = record.levelno >= logging.ERROR
        self.view.console.print(
            Text.assemble(
                (
                    "Ошибка  " if error else "Предупреждение  ",
                    RISK["CRITICAL" if error else "MEDIUM"],
                ),
                self.view.text(record.getMessage()),
            )
        )

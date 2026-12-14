"""Чтение журнала Suricata EVE JSON Lines."""

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pandas as pd

from enums import LogColumnName


class SuricataLogReader:
    """Читает журнал и предоставляет исходные события."""

    def __init__(self, path_suricata_log: str) -> None:
        """Формирует путь до журнала и загружает его при создании объекта."""
        log_path = Path(path_suricata_log)
        project_path = Path(__file__).resolve().parents[1]

        if not log_path.is_absolute():
            log_path = project_path / log_path

        if not log_path.is_file():
            raise FileNotFoundError(f"Не найден журнал Suricata: {log_path}")

        self._path_suricata_log = log_path
        self._dataframe_log = self._read_events()

    @property
    def event_types(self) -> list[str]:
        """Возвращает список уникальных типов событий в журнале Suricata."""
        if self.is_empty:
            return []

        column_name = LogColumnName.EVENT_TYPE

        if column_name not in self.columns:
            raise KeyError(f"Столбец '{column_name}' отсутствует в журнале Suricata")

        return self._dataframe_log[column_name].dropna().unique().tolist()

    @property
    def is_empty(self) -> bool:
        """Проверяет, является ли журнал Suricata пустым."""
        return self.event_count == 0

    @property
    def columns(self) -> list[str]:
        """Возвращает список имен столбцов журнала Suricata."""
        return self._dataframe_log.columns.tolist()

    @property
    def event_count(self) -> int:
        """Возвращает количество событий в журнале Suricata."""
        return len(self._dataframe_log)

    @property
    def path_suricata_log(self) -> Path:
        """Возвращает абсолютный путь до журнала Suricata."""
        return self._path_suricata_log

    @property
    def dataframe_log_copy(self) -> pd.DataFrame:
        """Возвращает копию журнала Suricata в виде таблицы pandas."""
        records = deepcopy(self._dataframe_log.to_dict(orient="records"))
        return pd.DataFrame(
            records,
            index=self._dataframe_log.index,
            dtype=object,
        )

    @staticmethod
    def _reject_json_constant(value: str) -> None:
        """Отклоняет не предусмотренные JSON числовые константы."""
        raise ValueError(f"Недопустимая константа JSON {value!r}")

    def _read_events(self) -> pd.DataFrame:
        """Читает журнал JSON Lines с указанием строки при ошибке."""
        events: list[dict[str, Any]] = []
        with self._path_suricata_log.open("rb") as file:
            for line_number, raw_line in enumerate(file, start=1):
                location = f"{self._path_suricata_log}, строка {line_number}"
                try:
                    line = raw_line.decode("utf-8")
                except UnicodeDecodeError as error:
                    raise UnicodeDecodeError(
                        error.encoding,
                        error.object,
                        error.start,
                        error.end,
                        f"{error.reason} ({location})",
                    ) from error

                if not line.strip():
                    continue

                try:
                    event = json.loads(
                        line,
                        parse_constant=self._reject_json_constant,
                    )
                except json.JSONDecodeError as error:
                    raise json.JSONDecodeError(
                        f"{location}: {error.msg}",
                        error.doc,
                        error.pos,
                    ) from error
                except ValueError as error:
                    raise ValueError(f"{location}: {error}") from error

                if not isinstance(event, dict):
                    # Некорректная запись журнала — ошибка входных данных.
                    raise ValueError(f"{location}: ожидается объект JSON")  # noqa: TRY004
                events.append(event)

        return pd.DataFrame(events, dtype=object)

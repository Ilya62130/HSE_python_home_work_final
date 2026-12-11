from configparser import ConfigParser
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import pandas as pd
import numpy as np
import json
from collections import Counter
import math


@dataclass(frozen=True)
class VirusTotalConfiguration:
    """Параметры доступа и эндпоинты VirusTotal."""

    api_key: str = field(default="", repr=False)
    url_ip: str = ""
    url_hash: str = ""
    url_domain: str = ""
    url_upload: str = ""


@dataclass(frozen=True)
class VulnersConfiguration:
    """Параметры доступа и эндпоинты Vulners."""

    api_key: str = field(default="", repr=False)
    url_search: str = ""
    url_cve_audit: str = ""
    url_cves_audit: str = ""
    url_software_audit: str = ""
    url_host_audit: str = ""


@dataclass(frozen=True)
class SuricataConfiguration:
    """Хранит путь до журнала Suricata."""

    path_to_eve_log: str = ""


class LogColumnName(str, Enum):
    """Перечисляет имена используемых столбцов журнала Suricata."""

    TIMESTAMP = "timestamp"
    FLOW_ID = "flow_id"
    EVENT_TYPE = "event_type"
    SOURCE_IP = "src_ip"
    SOURCE_PORT = "src_port"
    DESTINATION_IP = "dest_ip"
    DESTINATION_PORT = "dest_port"
    PROTOCOL = "proto"
    HTTP = "http"
    ALERT = "alert"
    DNS = "dns"
    FLOW = "flow"
    APP_PROTO = "app_proto"
    INTERFACE_ID = "in_iface"
    VLAN_ID = "vlan"
    HTTP_STATUS = "http.status"
    ALERT_GID = "alert.gid"
    ALERT_SIGNATURE_ID = "alert.signature_id"
    ALERT_REVISION = "alert.rev"
    ALERT_SEVERITY = "alert.severity"
    DNS_VERSION = "dns.version"
    FLOW_PKTS_TOSERVER = "flow.pkts_toserver"
    FLOW_PKTS_TOCLIENT = "flow.pkts_toclient"
    FLOW_BYTES_TOSERVER = "flow.bytes_toserver"
    FLOW_BYTES_TOCLIENT = "flow.bytes_toclient"
    DNS_TYPE = "dns.type"
    DNS_RRNAME = "dns.rrname"
    DNS_RRTYPE = "dns.rrtype"
    DNS_RCODE = "dns.rcode"


class EventType(str, Enum):
    """Перечисляет типы событий журнала Suricata."""

    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    FLOW = "flow"


class DnsMessageType(str, Enum):
    """Типы DNS-сообщений."""

    QUERY = "query"
    ANSWER = "answer"


class DnsResponseCode(str, Enum):
    """Коды ответов DNS."""

    NOERROR = "NOERROR"
    NXDOMAIN = "NXDOMAIN"
    SERVFAIL = "SERVFAIL"
    REFUSED = "REFUSED"
    FORMERR = "FORMERR"

@dataclass(frozen=True)
class Configuration:
    """Загружает и хранит неизменяемую конфигурацию приложения."""

    virustotal: VirusTotalConfiguration = field(default_factory=VirusTotalConfiguration)
    vulners: VulnersConfiguration = field(default_factory=VulnersConfiguration)
    suricata: SuricataConfiguration = field(default_factory=SuricataConfiguration)

    def __post_init__(self) -> None:
        """Загружает параметры из config.ini во время создания объекта."""
        config_path = Path(__file__).with_name("config.ini")
        config = ConfigParser()

        if not config.read(config_path, encoding="utf-8"):
            raise FileNotFoundError(f"Не найден файл конфигурации: {config_path}")

        virustotal = VirusTotalConfiguration(
            api_key=config.get("virustotal", "API_KEY_VIRUS_TOTAL"),
            url_ip=config.get("virustotal", "URL_IP_VIRUS_TOTAL"),
            url_hash=config.get("virustotal", "URL_HASH_VIRUS_TOTAL"),
            url_domain=config.get("virustotal", "URL_DOMAIN_VIRUS_TOTAL"),
            url_upload=config.get("virustotal", "URL_UPLOAD_VIRUS_TOTAL"),
        )

        vulners = VulnersConfiguration(
            api_key=config.get("vulners", "API_KEY_VULNERS"),
            url_search=config.get("vulners", "URL_SEARCH_VULNERS"),
            url_cve_audit=config.get("vulners", "URL_CVE_AUDIT_VULNERS"),
            url_cves_audit=config.get("vulners", "URL_CVES_AUDIT_VULNERS"),
            url_software_audit=config.get("vulners", "URL_SOFTWARE_AUDIT_VULNERS"),
            url_host_audit=config.get("vulners", "URL_HOST_AUDIT_VULNERS"),
        )

        suricata = SuricataConfiguration(
            path_to_eve_log=config.get("suricata", "PATH_TO_EVE_LOG")
        )

        object.__setattr__(self, "virustotal", virustotal)
        object.__setattr__(self, "vulners", vulners)
        object.__setattr__(self, "suricata", suricata)

    def __str__(self) -> str:
        """Возвращает параметры конфигурации в удобочитаемом виде."""
        vt = self.virustotal
        vulners = self.vulners
        vt_key = "<set>" if vt.api_key else "<not set>"
        vulners_key = "<set>" if vulners.api_key else "<not set>"

        return (
            "Configuration:\n"
            "  VirusTotal:\n"
            f"    API key: {vt_key}\n"
            f"    IP URL: {vt.url_ip}\n"
            f"    Hash URL: {vt.url_hash}\n"
            f"    Domain URL: {vt.url_domain}\n"
            f"    Upload URL: {vt.url_upload}\n"
            "  Vulners:\n"
            f"    API key: {vulners_key}\n"
            f"    Search URL: {vulners.url_search}\n"
            f"    CVE audit URL: {vulners.url_cve_audit}\n"
            f"    CVE list audit URL: {vulners.url_cves_audit}\n"
            f"    Software audit URL: {vulners.url_software_audit}\n"
            f"    Host audit URL: {vulners.url_host_audit}\n"
            "  Suricata:\n"
            f"    EVE log: {self.suricata.path_to_eve_log}"
        )


class SuricataLogReader:
    """Читает журнал и предоставляет исходные события."""

    def __init__(self, path_suricata_log: str) -> None:
        """Формирует путь до журнала и загружает его при создании объекта."""
        log_path = Path(path_suricata_log)
        project_path = Path(__file__).resolve().parent

        if not log_path.is_absolute():
            log_path = project_path / log_path

        if not log_path.is_file():
            raise FileNotFoundError(f"Не найден журнал Suricata: {log_path}")

        self._path_suricata_log = log_path
        self._dataframe_log = self._read_events()

    @property
    def event_types(self) -> list[str]:
        """Возвращает список уникальных типов событий в журнале Suricata."""
        column_name = LogColumnName.EVENT_TYPE.value

        if column_name not in self.columns:
            raise KeyError(f"Столбец '{column_name}' отсутствует в журнале Suricata")

        return self._dataframe_log[column_name].dropna().unique().tolist()

    @property
    def is_empty(self) -> bool:
        """Проверяет, является ли журнал Suricata пустым."""
        return self._dataframe_log.empty

    @property
    def columns(self) -> list[str]:
        """Возвращает список имен столбцов журнала Suricata."""
        return self._dataframe_log.columns.tolist()

    @property
    def event_count(self) -> int:
        """Возвращает количество событий в журнале Suricata."""
        return len(self._dataframe_log)

    def _read_events(self) -> pd.DataFrame:
        """Читает JSON Lines-журнал и возвращает таблицу pandas."""
        events: list[dict] = []
        with self._path_suricata_log.open(mode="r", encoding="utf-8") as file:
            for line in file:
                if not line.strip():
                    continue
                event = json.loads(line)
                events.append(event)
        return pd.DataFrame(events, dtype=object)

    @property
    def path_suricata_log(self) -> Path:
        """Возвращает абсолютный путь до журнала Suricata."""
        return self._path_suricata_log

    @property
    def dataframe_log_copy(self) -> pd.DataFrame:
        """Возвращает копию журнала Suricata в виде таблицы pandas."""
        return self._dataframe_log.copy()


class SuricataLogNormalizer:
    """Подготавливает события журнала Suricata к анализу."""

    COLUMN_DTYPES: dict[str, str] = {
        LogColumnName.FLOW_ID.value: "UInt64",
        LogColumnName.SOURCE_PORT.value: "UInt16",
        LogColumnName.DESTINATION_PORT.value: "UInt16",
        LogColumnName.HTTP_STATUS.value: "UInt16",
        LogColumnName.ALERT_GID.value: "UInt32",
        LogColumnName.ALERT_SIGNATURE_ID.value: "UInt32",
        LogColumnName.ALERT_REVISION.value: "UInt32",
        LogColumnName.ALERT_SEVERITY.value: "UInt8",
        LogColumnName.DNS_VERSION.value: "UInt8",
        LogColumnName.FLOW_PKTS_TOSERVER.value: "UInt64",
        LogColumnName.FLOW_PKTS_TOCLIENT.value: "UInt64",
        LogColumnName.FLOW_BYTES_TOSERVER.value: "UInt64",
        LogColumnName.FLOW_BYTES_TOCLIENT.value: "UInt64",
    }


    def normalize(self, dataframe: pd.DataFrame) -> pd.DataFrame:
        """Подготавливает данные из журнала Suricata к анализу."""
        self._validate_dataframe(dataframe)
        flat_df = self._flatten_events(dataframe)
        clean_df = self._remove_empty_columns(flat_df)
        normalized_df = self._normalize_data_types(clean_df)
        normalized_df = self._normalize_string_columns(normalized_df)
        normalized_df = self._normalize_timestamp(normalized_df)
        return normalized_df

    @staticmethod
    def _validate_dataframe(dataframe: pd.DataFrame) -> None:
        """Проверяет корректность DataFrame."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")

        if dataframe.empty:
            raise ValueError("Переданный DataFrame пуст")

    @staticmethod
    def _flatten_events(dataframe: pd.DataFrame) -> pd.DataFrame:
        """Раскрывает вложенные словари журнала Suricata."""
        records = dataframe.to_dict(orient="records")
        flattened_records = [
            SuricataLogNormalizer._flatten_dict(record) for record in records
        ]
        return pd.DataFrame(flattened_records, dtype=object)

    @staticmethod
    def _flatten_dict(data: dict, parent_key: str = "") -> dict:
        """Рекурсивно раскрывает вложенные словари."""
        result = {}
        for key, value in data.items():
            new_key = f"{parent_key}.{key}" if parent_key else key
            if isinstance(value, dict):
                result.update(SuricataLogNormalizer._flatten_dict(value, new_key))
            else:
                result[new_key] = value
        return result

    @staticmethod
    def _remove_empty_columns(dataframe: pd.DataFrame) -> pd.DataFrame:
        """Удаляет столбцы, полностью состоящие из пропущенных значений."""
        return dataframe.dropna(
            axis=1,
            how="all",
        )

    @staticmethod
    def _validate_numeric_ranges(
        dataframe: pd.DataFrame,
        available_dtypes: dict[str, str],
    ) -> None:
        """Проверяет допустимость преобразования числовых типов."""
        for col, dtype in available_dtypes.items():
            values = dataframe[col].dropna()
            if values.empty:
                continue

            is_valid = values.map(
                lambda value: (
                    isinstance(value, (int, np.integer))
                    and not isinstance(value, (bool, np.bool_))
                )
            ).all()

            if not is_valid:
                raise TypeError(
                    f"Столбец '{col}' содержит недопустимые значения для числового типа '{dtype}'"
                )

            pandas_dtype = pd.api.types.pandas_dtype(dtype)
            numpy_dtype = pandas_dtype.numpy_dtype
            limits = np.iinfo(numpy_dtype)
            actual_min = min(map(int, values))
            actual_max = max(map(int, values))
            if actual_min < limits.min or actual_max > limits.max:
                raise ValueError(
                    f"Столбец '{col}' содержит значения вне диапазона для типа '{dtype}'"
                )

    def _normalize_data_types(self, dataframe: pd.DataFrame) -> pd.DataFrame:
        """Приводит столбцы журнала к подходящим типам данных."""
        convert_df = dataframe.copy()
        available_dtypes = {
            col: dtype
            for col, dtype in self.COLUMN_DTYPES.items()
            if col in convert_df.columns
        }
        self._validate_numeric_ranges(convert_df, available_dtypes)
        for col, dtype in available_dtypes.items():
            values = convert_df[col].to_numpy(dtype=object)
            convert_df[col] = pd.array(
                values,
                dtype=dtype,
            )
        return convert_df

    @staticmethod
    def _normalize_string_columns(
        dataframe: pd.DataFrame,
    ) -> pd.DataFrame:
        """Преобразует строковые столбцы в тип string."""
        convert_df = dataframe.copy()
        for col in convert_df.select_dtypes(include=["object"]).columns:
            values = convert_df[col].dropna()
            if values.empty:
                continue
            is_valid = values.map(lambda value: isinstance(value, str)).all()
            if is_valid:
                convert_df[col] = convert_df[col].astype("string")

        return convert_df

    @staticmethod
    def _normalize_timestamp(
        dataframe: pd.DataFrame,
    ) -> pd.DataFrame:
        """Нормализует временные метки событий в UTC."""
        convert_df = dataframe.copy()
        col = LogColumnName.TIMESTAMP.value
        if col not in convert_df.columns:
            raise KeyError(f"Столбец '{col}' отсутствует в DataFrame")
        has_missing_timestamps = convert_df[col].isna().any()
        if has_missing_timestamps:
            raise ValueError(
                f"Столбец '{col}' содержит пропущенные значения временных меток"
            )
        all_timestamps_are_strings = (
            convert_df[col].map(lambda value: isinstance(value, str)).all()
        )
        if not all_timestamps_are_strings:
            raise TypeError(
                f"Столбец '{col}' содержит недопустимый тип временной метки"
            )
        timestamp_column_has_timezone = (
            convert_df[col]
            .str.contains(
                r"(?:Z|[+-]\d{2}:?\d{2})$",
                regex=True,
            )
            .all()
        )
        if not timestamp_column_has_timezone:
            raise ValueError(
                f"Столбец '{col}' содержит временные метки без указания часового пояса"
            )

        convert_df[col] = pd.to_datetime(
            convert_df[col],
            utc=True,
            errors="raise",
            format="ISO8601",
        )
        return convert_df


class SuricataLogAnalyzer:
    """Анализирует журнал Suricata и предоставляет методы для получения
    статистики и событий.
    """

    def __init__(self, dataframe: pd.DataFrame) -> None:
        """Инициализирует анализатор с данными журнала."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")

        if dataframe.empty:
            raise ValueError("Переданный DataFrame пуст")

        self._dataframe = dataframe.copy()

        self._validate_columns(
            LogColumnName.EVENT_TYPE.value,
            LogColumnName.TIMESTAMP.value,
        )

    def get_event_statistics(self) -> dict[str, int]:
        """Возвращает статистику по типам событий в журнале Suricata.
        Количество событий каждого типа.
        """
        return self._dataframe[LogColumnName.EVENT_TYPE.value].value_counts().to_dict()

    def get_events_by_type(self, event_type: str) -> pd.DataFrame:
        """Возвращает события указанного типа в виде таблицы pandas."""
        mask = self._dataframe[LogColumnName.EVENT_TYPE.value] == event_type

        filtered_df = self._dataframe.loc[mask].copy()
        return filtered_df

    def get_alerts(self) -> pd.DataFrame:
        """Возвращает предупреждения Suricata."""
        return self.get_events_by_type(EventType.ALERT.value)

    def get_top_source_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает топ IP-адресов источников по количеству событий."""
        return self._get_top_values(LogColumnName.SOURCE_IP.value, limit)

    def get_top_destination_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает топ IP-адресов назначения по количеству событий."""
        return self._get_top_values(LogColumnName.DESTINATION_IP.value, limit)

    def detect_dns_anomalies(self):
        pass

    def detect_port_scanning(self):
        pass

    def _validate_columns(self, *columns: str) -> None:
        """Проверяет наличие необходимых столбцов в DataFrame."""
        missing_columns = [col for col in columns if col not in self._dataframe.columns]

        if missing_columns:
            raise KeyError(
                f"Отсутствуют необходимые столбцы: {', '.join(missing_columns)}"
            )

    @staticmethod
    def _validate_limit(limit: int) -> None:
        """Проверяет корректность ограничения количества результатов."""
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise TypeError(
                f"Ожидается число целого типа, а получено {type(limit).__name__}"
            )
        if limit <= 0:
            raise ValueError("Параметр limit должен быть положительным целым числом.")

    def _get_top_values(
        self,
        column: str,
        limit: int,
    ) -> dict[str, int]:
        """Возвращает наиболее часто встречающиеся значения столбца."""
        self._validate_columns(column)
        self._validate_limit(limit)
        return self._dataframe[column].value_counts().head(limit).to_dict()

    @staticmethod
    def _detect_long_dns_names(
        dataframe: pd.DataFrame,
        threshold: int = 50,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с длинными доменными именами."""
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise TypeError("Параметр threshold должен быть целым числом.")
        if threshold <= 0:
            raise ValueError(
                "Параметр threshold должен быть положительным целым числом."
            )
        col = LogColumnName.DNS_RRNAME.value
        if col not in dataframe.columns:
            raise KeyError(f"Столбец '{col}' отсутствует в DataFrame")
        domain_lengths = dataframe[col].str.len()
        mask = (domain_lengths >= threshold).fillna(False)
        result_df = dataframe.loc[mask].copy()
        result_df["domain_length"] = domain_lengths.loc[mask]
        return result_df

    @staticmethod
    def _calculate_entropy(value: str) -> float:
        """Вычисляет энтропию Шеннона для строки."""
        entropy = 0.0
        if not isinstance(value, str):
            raise TypeError("Ожидается строка для вычисления энтропии.")
        if not value:
            return 0.0
        len_str = len(value)
        char_counts = Counter(value)
        for count in char_counts.values():
            prob = count / len_str
            entropy += prob * math.log2(prob)
        return -entropy

    @staticmethod
    def _detect_high_entropy_domains(
        dataframe: pd.DataFrame,
        threshold: float = 4.0,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с высокой энтропией доменных меток."""
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool):
            raise TypeError("Параметр threshold должен быть числом.")
        if threshold <= 0:
            raise ValueError("Параметр threshold должен быть положительным числом.")
        if not math.isfinite(threshold):
            raise ValueError("Параметр threshold должен быть конечным числом.")
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")
        col = LogColumnName.DNS_RRNAME.value
        if col not in dataframe.columns:
            raise KeyError(f"Столбец '{col}' отсутствует в DataFrame")

        labels = dataframe[col].str.lower().str.split(".", n=1).str[0]
        entropy_values = labels.map(
            SuricataLogAnalyzer._calculate_entropy,
            na_action="ignore",
        )
        mask = (entropy_values >= threshold).fillna(False)
        result_df = dataframe.loc[mask].copy()
        result_df["dns_label"] = labels.loc[mask]
        result_df["domain_entropy"] = entropy_values.loc[mask]
        return result_df

    @staticmethod
    def _detect_dns_flood_fixed_window(
        dataframe: pd.DataFrame,
        threshold: int = 100,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет аномальную интенсивность DNS-запросов."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise TypeError("Параметр threshold должен быть целым числом.")
        if not isinstance(window, str):
            raise TypeError("Параметр window должен быть строкой.")
        if threshold <= 0:
            raise ValueError(
                "Параметр threshold должен быть положительным целым числом."
            )
        required_columns = [
            LogColumnName.SOURCE_IP.value,
            LogColumnName.TIMESTAMP.value,
        ]
        missing_columns = [
            column for column in required_columns if column not in dataframe.columns
        ]
        if missing_columns:
            raise KeyError(
                f"Отсутствуют необходимые столбцы: {', '.join(missing_columns)}"
            )

        window = window.strip()
        if not window:
            raise ValueError("Параметр window не может быть пустой строкой.")
        time_delta_window = pd.Timedelta(window)
        if pd.isna(time_delta_window):
            raise ValueError(
                "Параметр window должен быть корректным временным интервалом."
            )
        if time_delta_window <= pd.Timedelta(0):
            raise ValueError(
                "Параметр window должен быть положительным временным интервалом."
            )
        grouped = (
            dataframe.groupby(
                [
                    LogColumnName.SOURCE_IP.value,
                    pd.Grouper(
                        key=LogColumnName.TIMESTAMP.value,
                        freq=time_delta_window,
                    ),
                ]
            )
            .size()
            .reset_index(name="request_count")
        )
        mask = grouped["request_count"] >= threshold
        requests_df = grouped.loc[mask].copy()
        return requests_df

    @staticmethod
    def _detect_dns_flood_sliding_window(
        dataframe: pd.DataFrame,
        threshold: int = 100,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет аномальную интенсивность DNS-запросов
        с использованием скользящего временного окна.
        """
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise TypeError("Параметр threshold должен быть целым числом.")
        if not isinstance(window, str):
            raise TypeError("Параметр window должен быть строкой.")
        if threshold <= 0:
            raise ValueError(
                "Параметр threshold должен быть положительным целым числом."
            )
        required_columns = [
            LogColumnName.SOURCE_IP.value,
            LogColumnName.TIMESTAMP.value,
        ]
        missing_columns = [
            column for column in required_columns if column not in dataframe.columns
        ]
        if missing_columns:
            raise KeyError(
                f"Отсутствуют необходимые столбцы: {', '.join(missing_columns)}"
            )

        window = window.strip()
        if not window:
            raise ValueError("Параметр window не может быть пустой строкой.")
        time_delta_window = pd.Timedelta(window)
        if pd.isna(time_delta_window):
            raise ValueError(
                "Параметр window должен быть корректным временным интервалом."
            )
        if time_delta_window <= pd.Timedelta(0):
            raise ValueError(
                "Параметр window должен быть положительным временным интервалом."
            )
        sorted_df = dataframe.sort_values(
            by=[
                LogColumnName.SOURCE_IP.value,
                LogColumnName.TIMESTAMP.value,
            ]
        ).copy()
        sorted_df["request"] = 1
        grouped = sorted_df.groupby(LogColumnName.SOURCE_IP.value)

        rolling_counts = grouped.rolling(
            window=time_delta_window,
            on=LogColumnName.TIMESTAMP.value,
            min_periods=1,
            closed="right",
        )["request"].sum()
        rolling_counts = rolling_counts.reset_index(name="request_count")
        rolling_counts["request_count"] = rolling_counts["request_count"].astype(
            "int64"
        )
        mask = rolling_counts["request_count"] >= threshold
        rolling_counts = rolling_counts.loc[mask].copy()
        return rolling_counts

    @staticmethod
    def _detect_dns_dga(
        dataframe: pd.DataFrame,
        min_unique_domains: int = 50,
        unique_ratio_threshold: float = 0.8,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет признаки алгоритмической генерации
        доменных имён в DNS-запросах.
        """
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")

        if not isinstance(min_unique_domains, int) or isinstance(
            min_unique_domains, bool
        ):
            raise TypeError("Параметр min_unique_domains должен быть целым числом.")

        if not isinstance(unique_ratio_threshold, (int, float)) or isinstance(
            unique_ratio_threshold, bool
        ):
            raise TypeError("Параметр unique_ratio_threshold должен быть числом.")

        if not isinstance(window, str):
            raise TypeError("Параметр window должен быть строкой.")

        if min_unique_domains <= 0:
            raise ValueError(
                "Параметр min_unique_domains должен быть положительным целым числом."
            )

        if not 0 < unique_ratio_threshold <= 1:
            raise ValueError(
                "Параметр unique_ratio_threshold должен быть в диапазоне (0, 1]."
            )

        window = window.strip()
        if not window:
            raise ValueError("Параметр window не может быть пустой строкой.")

        time_delta_window = pd.Timedelta(window)
        if pd.isna(time_delta_window):
            raise ValueError(
                "Параметр window должен быть корректным временным интервалом."
            )
        if time_delta_window <= pd.Timedelta(0):
            raise ValueError(
                "Параметр window должен быть положительным временным интервалом."
            )

        required_columns = [
            LogColumnName.SOURCE_IP.value,
            LogColumnName.TIMESTAMP.value,
            LogColumnName.DNS_RRNAME.value,
        ]
        missing_columns = [
            column for column in required_columns if column not in dataframe.columns
        ]
        if missing_columns:
            raise KeyError(
                f"Отсутствуют необходимые столбцы: {', '.join(missing_columns)}"
            )

        domains = dataframe[LogColumnName.DNS_RRNAME.value].str.lower().str.rstrip(".")
        valid_domains = domains.notna() & domains.ne("")
        valid_df = dataframe.loc[valid_domains].copy()
        valid_df[LogColumnName.DNS_RRNAME.value] = domains.loc[valid_domains]

        grouped_src_ip = (
            valid_df.groupby(
                [
                    LogColumnName.SOURCE_IP.value,
                    pd.Grouper(
                        key=LogColumnName.TIMESTAMP.value, freq=time_delta_window
                    ),
                ]
            )
            .agg(
                request_count=(LogColumnName.DNS_RRNAME.value, "size"),
                unique_domain_count=(LogColumnName.DNS_RRNAME.value, "nunique"),
            )
            .reset_index()
        )
        grouped_src_ip["unique_domain_ratio"] = (
            grouped_src_ip["unique_domain_count"] / grouped_src_ip["request_count"]
        )
        dga_mask = (
            (grouped_src_ip["unique_domain_count"] >= min_unique_domains)
            & (grouped_src_ip["unique_domain_ratio"] >= unique_ratio_threshold)
        )
        dga_df = grouped_src_ip.loc[dga_mask].copy()

        return dga_df

    @staticmethod
    def _detect_dns_nxdomain(
        dataframe: pd.DataFrame,
        min_nxdomain_count: int = 20,
        nxdomain_ratio_threshold: float = 0.5,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет аномально высокую долю ответов NXDOMAIN."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")
        if not isinstance(min_nxdomain_count, int) or isinstance(
            min_nxdomain_count, bool
        ):
            raise TypeError("Параметр min_nxdomain_count должен быть целым числом.")

        if not isinstance(nxdomain_ratio_threshold, (int, float)) or isinstance(
            nxdomain_ratio_threshold, bool
        ):
            raise TypeError("Параметр nxdomain_ratio_threshold должен быть числом.")

        if not isinstance(window, str):
            raise TypeError("Параметр window должен быть строкой.")

        if min_nxdomain_count <= 0:
            raise ValueError(
                "Параметр min_nxdomain_count должен быть положительным целым числом."
            )

        if not 0 < nxdomain_ratio_threshold <= 1:
            raise ValueError(
                "Параметр nxdomain_ratio_threshold должен быть в диапазоне (0, 1]."
            )

        window = window.strip()
        if not window:
            raise ValueError("Параметр window не может быть пустой строкой.")

        time_delta_window = pd.Timedelta(window)
        if pd.isna(time_delta_window):
            raise ValueError(
                "Параметр window должен быть корректным временным интервалом."
            )
        if time_delta_window <= pd.Timedelta(0):
            raise ValueError(
                "Параметр window должен быть положительным временным интервалом."
            )

        required_columns = [
            LogColumnName.DESTINATION_IP.value,
            LogColumnName.TIMESTAMP.value,
            LogColumnName.DNS_RCODE.value,
        ]
        missing_columns = [
            column for column in required_columns if column not in dataframe.columns
        ]
        if missing_columns:
            raise KeyError(
                f"Отсутствуют необходимые столбцы: {', '.join(missing_columns)}"
            )
        
        response_codes = dataframe[LogColumnName.DNS_RCODE.value]

        valid_mask = response_codes.notna() & response_codes.ne("")
        valid_df = dataframe.loc[valid_mask].copy()
        
        valid_df["is_nxdomain"] = (
            valid_df[LogColumnName.DNS_RCODE.value]
            == DnsResponseCode.NXDOMAIN.value
        )
        
        grouped_client_ip = (
            valid_df.groupby(
                [
                    LogColumnName.DESTINATION_IP.value,
                    pd.Grouper(
                        key=LogColumnName.TIMESTAMP.value, freq=time_delta_window
                    ),
                ]
            )
            .agg(
                response_count=(LogColumnName.DNS_RCODE.value, "size"),
                nxdomain_count=("is_nxdomain", "sum"),
            )
            .reset_index()
        )
        
        grouped_client_ip["nxdomain_ratio"] = (
            grouped_client_ip ["nxdomain_count"] 
            / grouped_client_ip["response_count"]
        )
        
        nxdomain_mask = (
                    (grouped_client_ip["nxdomain_count"] >= min_nxdomain_count)
                    & (grouped_client_ip["nxdomain_ratio"] >= nxdomain_ratio_threshold)
                )
        nxdomain_df = grouped_client_ip.loc[nxdomain_mask].copy()
        
        return nxdomain_df

if __name__ == "__main__":
    config = Configuration()

    reader = SuricataLogReader(config.suricata.path_to_eve_log)

    raw_df = reader.dataframe_log_copy
    normalizer = SuricataLogNormalizer()
    norm_df = normalizer.normalize(raw_df)
    analyzer = SuricataLogAnalyzer(norm_df)

    dns_df = analyzer.get_events_by_type(EventType.DNS.value)

    dns_answers = dns_df.loc[
        dns_df[LogColumnName.DNS_TYPE.value] == "response"
    ].copy()

    original_df = dns_answers.copy()

    result = analyzer._detect_dns_nxdomain(
        dns_answers,
        min_nxdomain_count=20,
        nxdomain_ratio_threshold=0.5,
        window="1min",
    )

    print("Всего DNS-ответов:")
    print(len(dns_answers))

    print("\nРаспределение кодов ответов:")
    print(
        dns_answers[LogColumnName.DNS_RCODE.value]
        .value_counts(dropna=False)
    )

    print("\nКоличество подозрительных интервалов:")
    print(len(result))

    print("\nКоличество подозрительных клиентов:")
    print(result["dest_ip"].nunique())

    print("\nРезультаты обнаружения:")
    print(result.to_string(index=False))

    print("\nТипы данных:")
    print(result.dtypes)

    print("\nИсходный DataFrame не изменён:")
    print(dns_answers.equals(original_df))
    
    for count in (5, 10, 20, 50, 100):
        for ratio in (0.25, 0.5, 0.75, 0.9):
            result = analyzer._detect_dns_nxdomain(
                dns_answers,
                min_nxdomain_count=count,
                nxdomain_ratio_threshold=ratio,
                window="1min",
            )

            print(
                f"Минимум NXDOMAIN: {count:3} | "
                f"Доля: {ratio:.2f} | "
                f"Интервалов: {len(result):3} | "
                f"Клиентов: {result['dest_ip'].nunique()}"
            )
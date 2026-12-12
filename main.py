"""Чтение и анализ журнала Suricata EVE JSON."""

import json
import math
import re
from collections import Counter
from configparser import ConfigParser
from copy import deepcopy
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd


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
    TX_ID = "tx_id"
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
    FLOW_PKTS_TOSERVER = "flow.pkts_toserver"
    FLOW_PKTS_TOCLIENT = "flow.pkts_toclient"
    FLOW_BYTES_TOSERVER = "flow.bytes_toserver"
    FLOW_BYTES_TOCLIENT = "flow.bytes_toclient"
    DNS_VERSION = "dns.version"
    DNS_TYPE = "dns.type"
    DNS_ID = "dns.id"
    DNS_TX_ID = "dns.tx_id"
    DNS_OPCODE = "dns.opcode"
    DNS_RCODE = "dns.rcode"
    DNS_QUERIES = "dns.queries"
    DNS_ANSWERS = "dns.answers"
    DNS_CLIENT_IP = "dns_client_ip"
    DNS_SERVER_IP = "dns_server_ip"

    # Производные столбцы представления DNS-вопросов.
    DNS_RRNAME = "dns.rrname"
    DNS_RRTYPE = "dns.rrtype"


class EventType(str, Enum):
    """Перечисляет типы событий журнала Suricata."""

    ALERT = "alert"
    DNS = "dns"
    HTTP = "http"
    FLOW = "flow"
    TLS = "tls"
    ANOMALY = "anomaly"
    FILEINFO = "fileinfo"


class DnsMessageType(str, Enum):
    """Перечисляет типы DNS-сообщений в EVE DNS v3."""

    REQUEST = "request"
    RESPONSE = "response"


class DnsResponseCode(str, Enum):
    """Перечисляет основные коды ответов DNS."""

    NOERROR = "NOERROR"
    NXDOMAIN = "NXDOMAIN"
    SERVFAIL = "SERVFAIL"
    REFUSED = "REFUSED"
    FORMERR = "FORMERR"
    NOTIMP = "NOTIMP"


@dataclass(frozen=True)
class Configuration:
    """Загружает и хранит неизменяемую конфигурацию приложения."""

    virustotal: VirusTotalConfiguration = field(
        default_factory=VirusTotalConfiguration,
    )
    vulners: VulnersConfiguration = field(default_factory=VulnersConfiguration)
    suricata: SuricataConfiguration = field(
        default_factory=SuricataConfiguration,
    )

    def __post_init__(self) -> None:
        """Загружает параметры из config.ini во время создания объекта."""
        config_path = Path(__file__).with_name("config.ini")
        config = ConfigParser()

        if not config.read(config_path, encoding="utf-8"):
            raise FileNotFoundError(
                f"Не найден файл конфигурации: {config_path}"
            )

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
            url_software_audit=config.get(
                "vulners", "URL_SOFTWARE_AUDIT_VULNERS",
            ),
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
        if self.is_empty:
            return []

        column_name = LogColumnName.EVENT_TYPE.value

        if column_name not in self.columns:
            raise KeyError(
                f"Столбец '{column_name}' отсутствует в журнале Suricata"
            )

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
            records, index=self._dataframe_log.index, dtype=object,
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
                        line, parse_constant=self._reject_json_constant,
                    )
                except json.JSONDecodeError as error:
                    raise json.JSONDecodeError(
                        f"{location}: {error.msg}", error.doc, error.pos,
                    ) from error
                except ValueError as error:
                    raise ValueError(f"{location}: {error}") from error

                if not isinstance(event, dict):
                    raise ValueError(f"{location}: ожидается объект JSON")
                events.append(event)

        return pd.DataFrame(events, dtype=object)


class SuricataLogNormalizer:
    """Подготавливает события журнала Suricata к анализу."""

    COLUMN_DTYPES: dict[str, str] = {
        LogColumnName.FLOW_ID.value: "UInt64",
        LogColumnName.TX_ID.value: "UInt64",
        LogColumnName.SOURCE_PORT.value: "UInt16",
        LogColumnName.DESTINATION_PORT.value: "UInt16",
        LogColumnName.HTTP_STATUS.value: "UInt16",
        LogColumnName.ALERT_GID.value: "UInt32",
        LogColumnName.ALERT_SIGNATURE_ID.value: "UInt32",
        LogColumnName.ALERT_REVISION.value: "UInt32",
        LogColumnName.ALERT_SEVERITY.value: "UInt8",
        LogColumnName.DNS_VERSION.value: "UInt8",
        LogColumnName.DNS_ID.value: "UInt16",
        LogColumnName.DNS_TX_ID.value: "UInt64",
        LogColumnName.DNS_OPCODE.value: "UInt8",
        LogColumnName.FLOW_PKTS_TOSERVER.value: "UInt64",
        LogColumnName.FLOW_PKTS_TOCLIENT.value: "UInt64",
        LogColumnName.FLOW_BYTES_TOSERVER.value: "UInt64",
        LogColumnName.FLOW_BYTES_TOCLIENT.value: "UInt64",
    }

    def normalize(self, dataframe: pd.DataFrame) -> pd.DataFrame:
        """Подготавливает данные из журнала Suricata к анализу."""
        self._validate_dataframe(dataframe)
        flattened = self._flatten_events(dataframe)
        normalized_df = flattened.dropna(axis=1, how="all").copy()
        self._normalize_data_types(normalized_df)
        self._normalize_string_columns(normalized_df)
        self._normalize_timestamp(normalized_df)
        self._normalize_dns_endpoints(normalized_df)
        return normalized_df

    @staticmethod
    def _validate_dataframe(dataframe: pd.DataFrame) -> None:
        """Проверяет корректность DataFrame."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")

        if len(dataframe.index) == 0:
            raise ValueError("Переданный DataFrame пуст")

    @staticmethod
    def _flatten_events(dataframe: pd.DataFrame) -> pd.DataFrame:
        """Раскрывает вложенные словари журнала Suricata."""
        records = dataframe.to_dict(orient="records")
        flattened_records = [
            SuricataLogNormalizer._flatten_dict(record) for record in records
        ]
        return pd.DataFrame(
            flattened_records, index=dataframe.index, dtype=object,
        )

    @staticmethod
    def _flatten_dict(
        data: dict[str, Any], parent_key: str = "",
    ) -> dict[str, Any]:
        """Рекурсивно раскрывает вложенные словари."""
        result = {}
        for key, value in data.items():
            new_key = f"{parent_key}.{key}" if parent_key else key
            if isinstance(value, dict):
                nested = SuricataLogNormalizer._flatten_dict(value, new_key)
                result.update(nested)
            else:
                result[new_key] = deepcopy(value)
        return result

    def _normalize_data_types(self, dataframe: pd.DataFrame) -> None:
        """Приводит целые числа EVE к типам pandas без округления."""
        for column, dtype in self.COLUMN_DTYPES.items():
            if column not in dataframe:
                continue

            values = dataframe[column].dropna()
            are_integers = values.map(
                lambda value: (
                    isinstance(value, (int, np.integer))
                    and not isinstance(value, (bool, np.bool_))
                )
            ).all()
            if not are_integers:
                raise TypeError(
                    f"Столбец '{column}' должен содержать целые числа "
                    f"или пропущенные значения для типа {dtype}"
                )

            limits = np.iinfo(dtype.lower())
            integers = map(int, values)
            in_range = all(
                limits.min <= number <= limits.max for number in integers
            )
            if not in_range:
                raise ValueError(
                    f"Числа в '{column}' выходят за диапазон {dtype}"
                )
            dataframe[column] = pd.array(
                dataframe[column].to_numpy(dtype=object),
                dtype=dtype,
            )

    @staticmethod
    def _normalize_string_columns(dataframe: pd.DataFrame) -> None:
        """Преобразует строковые столбцы в тип string."""
        for column in dataframe.select_dtypes(include=["object"]).columns:
            values = dataframe[column].dropna()
            if not values.empty and values.map(
                lambda value: isinstance(value, str),
            ).all():
                dataframe[column] = dataframe[column].astype("string")

    @staticmethod
    def _normalize_timestamp(dataframe: pd.DataFrame) -> None:
        """Нормализует указанные временные метки в UTC, сохраняя пропуски."""
        column = LogColumnName.TIMESTAMP.value
        timestamps = dataframe.get(
            column, pd.Series(pd.NA, index=dataframe.index, dtype="string"),
        )
        present = timestamps.dropna()
        if not all(isinstance(value, str) for value in present):
            raise TypeError(f"Временные метки '{column}' должны быть строками")
        timezone_suffix = r"(?:Z|[+-]\d{2}:?\d{2})$"
        if not present.astype("string").str.contains(timezone_suffix).all():
            raise ValueError(
                f"Временные метки '{column}' должны содержать часовой пояс"
            )

        dataframe[column] = pd.to_datetime(
            timestamps, utc=True, format="ISO8601",
        )

    @staticmethod
    def _normalize_dns_endpoints(dataframe: pd.DataFrame) -> None:
        """Определяет IP-адреса DNS-клиента и сервера по типу сообщения."""
        source_ip = LogColumnName.SOURCE_IP.value
        destination_ip = LogColumnName.DESTINATION_IP.value
        event_type = LogColumnName.EVENT_TYPE.value
        dns_version = LogColumnName.DNS_VERSION.value
        dns_type = LogColumnName.DNS_TYPE.value
        columns = [
            source_ip, destination_ip, event_type, dns_version, dns_type,
        ]
        fields = dataframe.reindex(columns=columns)
        is_dns_v3 = fields[event_type].eq(EventType.DNS.value)
        is_dns_v3 &= fields[dns_version].eq(3)
        message_type = fields[dns_type]
        is_request = is_dns_v3 & message_type.eq(DnsMessageType.REQUEST.value)
        response_type = DnsMessageType.RESPONSE.value
        is_response = is_dns_v3 & message_type.eq(response_type)
        source = fields[source_ip].map(
            lambda ip: ip if isinstance(ip, str) and ip.strip() else pd.NA,
        )
        destination = fields[destination_ip].map(
            lambda ip: ip if isinstance(ip, str) and ip.strip() else pd.NA,
        )
        dataframe[LogColumnName.DNS_CLIENT_IP.value] = source.where(
            is_request, destination.where(is_response),
        ).astype("string")
        dataframe[LogColumnName.DNS_SERVER_IP.value] = destination.where(
            is_request, source.where(is_response),
        ).astype("string")


class SuricataLogAnalyzer:
    """Предоставляет статистику и выявляет аномалии в журнале Suricata."""

    _DOMAIN_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")

    def __init__(self, dataframe: pd.DataFrame) -> None:
        """Сохраняет копию нормализованного журнала."""
        self._validate_dataframe(dataframe)
        if dataframe.empty:
            raise ValueError("Переданный DataFrame пуст")

        self._validate_columns(
            dataframe, LogColumnName.EVENT_TYPE.value,
            LogColumnName.TIMESTAMP.value,
        )
        self._dataframe = dataframe.copy()

    def get_event_statistics(self) -> dict[str, int]:
        """Возвращает количество событий каждого типа."""
        event_types = self._dataframe[LogColumnName.EVENT_TYPE.value]
        return event_types.value_counts().to_dict()

    def get_events_by_type(self, event_type: str) -> pd.DataFrame:
        """Возвращает события указанного типа."""
        if not isinstance(event_type, str):
            raise TypeError("Параметр event_type должен быть строкой")
        mask = self._dataframe[LogColumnName.EVENT_TYPE.value].eq(event_type)
        return self._dataframe.loc[mask].copy()

    def get_alerts(self) -> pd.DataFrame:
        """Возвращает предупреждения Suricata."""
        return self.get_events_by_type(EventType.ALERT.value)

    def get_top_source_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает наиболее частые IP-адреса источников."""
        return self._get_top_values(LogColumnName.SOURCE_IP.value, limit)

    def get_top_destination_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает наиболее частые IP-адреса назначения."""
        return self._get_top_values(LogColumnName.DESTINATION_IP.value, limit)

    def detect_dns_anomalies(self) -> None:
        """Зарезервировано для общего анализа аномалий DNS."""
        pass

    def detect_port_scanning(self) -> None:
        """Зарезервировано для анализа сканирования портов."""
        pass

    @staticmethod
    def _validate_dataframe(dataframe: pd.DataFrame) -> None:
        """Проверяет тип входной таблицы."""
        if not isinstance(dataframe, pd.DataFrame):
            raise TypeError("Ожидается объект pandas DataFrame")

    @staticmethod
    def _validate_columns(dataframe: pd.DataFrame, *columns: str) -> None:
        """Проверяет наличие обязательных столбцов."""
        missing = [column for column in columns if column not in dataframe]
        if missing:
            raise KeyError(f"Отсутствуют столбцы: {', '.join(missing)}")

    @staticmethod
    def _validate_integer(name: str, value: int, minimum: int = 1) -> None:
        """Проверяет тип и нижнюю границу целого параметра."""
        if isinstance(value, (bool, np.bool_)) or not isinstance(
            value, (int, np.integer),
        ):
            raise TypeError(f"Параметр {name} должен быть целым числом")
        if value < minimum:
            raise ValueError(f"Минимальное значение {name} равно {minimum}")

    @staticmethod
    def _validate_real(name: str, value: float) -> None:
        """Проверяет, что параметр является конечным числом."""
        if isinstance(value, (bool, np.bool_)) or not isinstance(
            value, (int, float, np.integer, np.floating),
        ):
            raise TypeError(f"Параметр {name} должен быть числом")
        if isinstance(value, (float, np.floating)) and not np.isfinite(value):
            raise ValueError(f"Параметр {name} должен быть конечным числом")

    @classmethod
    def _validate_ratio(cls, name: str, value: float) -> None:
        """Проверяет порог доли в диапазоне (0, 1]."""
        cls._validate_real(name, value)
        if not 0 < value <= 1:
            raise ValueError(f"Параметр {name} должен быть в диапазоне (0, 1]")

    @staticmethod
    def _parse_window(window: str) -> pd.Timedelta:
        """Преобразует строку в положительный временной интервал."""
        if not isinstance(window, str):
            raise TypeError("Параметр window должен быть строкой")
        window = window.strip()
        if not window:
            raise ValueError("Параметр window не может быть пустой строкой")
        try:
            interval = pd.Timedelta(window)
        except (OverflowError, ValueError) as error:
            raise ValueError(f"Некорректный window: {window!r}") from error
        if pd.isna(interval) or interval <= pd.Timedelta(0):
            raise ValueError("Параметр window должен быть больше нуля")
        return interval

    def _get_top_values(self, column: str, limit: int) -> dict[str, int]:
        """Возвращает наиболее частые значения столбца."""
        self._validate_columns(self._dataframe, column)
        self._validate_integer("limit", limit)
        return self._dataframe[column].value_counts().head(limit).to_dict()

    @classmethod
    def _select_dns_messages(
        cls, dataframe: pd.DataFrame, message_type: DnsMessageType,
    ) -> pd.DataFrame:
        """Отбирает самостоятельные DNS-сообщения v3 заданного направления."""
        cls._validate_dataframe(dataframe)
        version = LogColumnName.DNS_VERSION.value
        dns_type = LogColumnName.DNS_TYPE.value
        if version not in dataframe or dns_type not in dataframe:
            return dataframe.iloc[:0]

        mask = dataframe[version].eq(3)
        mask &= dataframe[dns_type].eq(message_type.value)
        event_type = LogColumnName.EVENT_TYPE.value
        if event_type in dataframe:
            mask &= dataframe[event_type].eq(EventType.DNS.value)
        return dataframe.loc[mask]

    @classmethod
    def _normalize_domain_name(cls, value: object) -> str | None:
        """Приводит DNS-имя к нижнему регистру и убирает конечную точку."""
        if not isinstance(value, str):
            return None

        domain = value.removesuffix(".").lower()
        if not domain.isascii():
            try:
                domain = domain.encode("idna").decode("ascii")
            except UnicodeError:
                return None

        if len(domain) > 253:
            return None
        labels = domain.split(".")
        if not all(cls._DOMAIN_LABEL.fullmatch(label) for label in labels):
            return None
        return domain

    @classmethod
    def _prepare_dns_questions(cls, dataframe: pd.DataFrame) -> pd.DataFrame:
        """Разворачивает вопросы, сохраняя индекс и поля исходного события."""
        cls._validate_dataframe(dataframe)
        queries_column = LogColumnName.DNS_QUERIES.value
        name_column = LogColumnName.DNS_RRNAME.value
        type_column = LogColumnName.DNS_RRTYPE.value

        if dataframe.empty or queries_column not in dataframe:
            empty_fields = {
                name_column: pd.Series(dtype="string"),
                type_column: pd.Series(dtype="string"),
            }
            return dataframe.iloc[:0].assign(**empty_fields)

        queries = dataframe[queries_column].map(
            lambda value: value if isinstance(value, list) else [],
        )
        question_column = "_dns_question"
        exploded = dataframe.assign(**{question_column: queries}).explode(
            question_column,
        )
        questions = exploded.pop(question_column)
        questions = questions.map(
            lambda question: question if isinstance(question, dict) else {},
        )
        names = questions.str.get("rrname").map(cls._normalize_domain_name)
        names = names.astype("string")
        types = questions.str.get("rrtype")
        types = types.where(types.map(lambda value: isinstance(value, str)))
        prepared = exploded.assign(
            **{name_column: names, type_column: types.astype("string")},
        )
        return prepared.loc[names.notna()]

    @classmethod
    def _timed_dns_rows(
        cls, messages: pd.DataFrame, client_column: str,
    ) -> pd.DataFrame:
        """Отбирает сообщения с указанными временем и адресом клиента."""
        timestamp = LogColumnName.TIMESTAMP.value
        cls._validate_columns(messages, timestamp)
        if client_column not in messages:
            empty = messages.iloc[:0].copy()
            empty[client_column] = pd.Series(dtype="string")
            return empty
        if messages.empty:
            return messages

        client_ips = messages[client_column]
        valid_client = client_ips.map(
            lambda ip: isinstance(ip, str) and bool(ip.strip()),
        )
        return messages.loc[valid_client & messages[timestamp].notna()]

    @classmethod
    def _detect_long_dns_names(
        cls, dataframe: pd.DataFrame, threshold: int = 50,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с длинными доменными именами."""
        cls._validate_integer("threshold", threshold)
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        questions = cls._prepare_dns_questions(requests)
        lengths = questions[LogColumnName.DNS_RRNAME.value].str.len()
        matches = lengths.ge(threshold)
        return questions.assign(domain_length=lengths).loc[matches]

    @staticmethod
    def _calculate_entropy(value: str) -> float:
        """Вычисляет энтропию Шеннона для строки."""
        if not isinstance(value, str):
            raise TypeError("Для вычисления энтропии ожидается строка")
        if not value:
            return 0.0

        entropy = 0.0
        for count in Counter(value).values():
            probability = count / len(value)
            entropy -= probability * math.log2(probability)
        return entropy

    @classmethod
    def _detect_high_entropy_domains(
        cls, dataframe: pd.DataFrame, threshold: float = 4.0,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с высокой энтропией первой метки имени."""
        cls._validate_real("threshold", threshold)
        if threshold <= 0:
            raise ValueError("Параметр threshold должен быть положительным")

        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        questions = cls._prepare_dns_questions(requests)
        domains = questions[LogColumnName.DNS_RRNAME.value]
        labels = domains.str.split(".", n=1).str[0]
        entropies = labels.map(cls._calculate_entropy).astype("float64")
        return questions.assign(
            dns_label=labels, domain_entropy=entropies,
        ).loc[entropies.ge(threshold)]

    @classmethod
    def _detect_dns_flood_fixed_window(
        cls,
        dataframe: pd.DataFrame,
        threshold: int = 100,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет всплески числа DNS-запросов в фиксированных окнах."""
        cls._validate_integer("threshold", threshold)
        interval = cls._parse_window(window)
        client = LogColumnName.SOURCE_IP.value
        timestamp = LogColumnName.TIMESTAMP.value
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        requests = cls._timed_dns_rows(requests, client)

        window_start = pd.Grouper(key=timestamp, freq=interval)
        counts = requests.groupby([client, window_start]).size()
        counts = counts.reset_index(name="request_count")
        return counts.loc[counts["request_count"].ge(threshold)].copy()

    @classmethod
    def _detect_dns_flood_sliding_window(
        cls,
        dataframe: pd.DataFrame,
        threshold: int = 100,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет всплески числа DNS-запросов в скользящем окне."""
        cls._validate_integer("threshold", threshold)
        interval = cls._parse_window(window)
        client = LogColumnName.SOURCE_IP.value
        timestamp = LogColumnName.TIMESTAMP.value
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        requests = cls._timed_dns_rows(requests, client)
        if requests.empty:
            return requests[[client, timestamp]].assign(
                request_count=pd.Series(dtype="int64"),
            )

        sorted_requests = requests[[client, timestamp]].sort_values(
            [client, timestamp],
        )
        sorted_requests["request"] = 1
        rolling = sorted_requests.groupby(client).rolling(
            window=interval, on=timestamp, min_periods=1, closed="right",
        )
        counts = rolling["request"].sum().reset_index(name="request_count")
        counts["request_count"] = counts["request_count"].astype("int64")
        return counts.loc[counts["request_count"].ge(threshold)].copy()

    @classmethod
    def _detect_dns_dga(
        cls,
        dataframe: pd.DataFrame,
        min_unique_domains: int = 50,
        unique_ratio_threshold: float = 0.8,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет окна с высокой долей уникальных доменных имён."""
        cls._validate_integer("min_unique_domains", min_unique_domains)
        cls._validate_ratio("unique_ratio_threshold", unique_ratio_threshold)
        interval = cls._parse_window(window)
        client = LogColumnName.SOURCE_IP.value
        timestamp = LogColumnName.TIMESTAMP.value
        domain = LogColumnName.DNS_RRNAME.value
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        requests = cls._timed_dns_rows(requests, client)
        questions = cls._prepare_dns_questions(requests)

        window_start = pd.Grouper(key=timestamp, freq=interval)
        counts = (
            questions.groupby([client, window_start])
            .agg(
                question_count=(domain, "size"),
                unique_domain_count=(domain, "nunique"),
            )
            .reset_index()
        )
        counts["unique_domain_ratio"] = (
            counts["unique_domain_count"] / counts["question_count"]
        )
        matches = counts["unique_domain_count"].ge(min_unique_domains)
        matches &= counts["unique_domain_ratio"].ge(unique_ratio_threshold)
        return counts.loc[matches].copy()

    @classmethod
    def _detect_dns_nxdomain(
        cls,
        dataframe: pd.DataFrame,
        min_nxdomain_count: int = 20,
        nxdomain_ratio_threshold: float = 0.5,
        window: str = "1min",
    ) -> pd.DataFrame:
        """Выявляет аномально высокую долю ответов NXDOMAIN."""
        cls._validate_integer("min_nxdomain_count", min_nxdomain_count)
        cls._validate_ratio(
            "nxdomain_ratio_threshold", nxdomain_ratio_threshold,
        )
        interval = cls._parse_window(window)
        client = LogColumnName.DESTINATION_IP.value
        timestamp = LogColumnName.TIMESTAMP.value
        rcode = LogColumnName.DNS_RCODE.value
        responses = cls._select_dns_messages(
            dataframe, DnsMessageType.RESPONSE,
        )
        responses = cls._timed_dns_rows(responses, client)

        response_codes = responses.get(
            rcode, pd.Series(pd.NA, index=responses.index, dtype="string"),
        ).map(lambda value: value.strip() if isinstance(value, str) else "")
        valid_responses = responses.assign(
            **{rcode: response_codes},
            is_nxdomain=response_codes.eq(DnsResponseCode.NXDOMAIN.value),
        ).loc[response_codes.ne("")]

        window_start = pd.Grouper(key=timestamp, freq=interval)
        counts = (
            valid_responses.groupby([client, window_start])
            .agg(
                response_count=(rcode, "size"),
                nxdomain_count=("is_nxdomain", "sum"),
            )
            .reset_index()
        )
        counts["nxdomain_ratio"] = (
            counts["nxdomain_count"] / counts["response_count"]
        )
        matches = counts["nxdomain_count"].ge(min_nxdomain_count)
        matches &= counts["nxdomain_ratio"].ge(nxdomain_ratio_threshold)
        return counts.loc[matches].copy()

    @classmethod
    def _detect_dns_beaconing(
        cls,
        dataframe: pd.DataFrame,
        min_request_count: int = 10,
        min_mean_interval: float = 5.0,
        max_coefficient_variation: float = 0.1,
    ) -> pd.DataFrame:
        """Подготавливает DNS-вопросы для анализа периодичности."""
        cls._validate_integer(
            "min_request_count", min_request_count, minimum=3,
        )
        cls._validate_real("min_mean_interval", min_mean_interval)
        cls._validate_real(
            "max_coefficient_variation", max_coefficient_variation,
        )
        if min_mean_interval <= 0:
            raise ValueError("Параметр min_mean_interval должен быть > 0")
        if max_coefficient_variation < 0:
            raise ValueError(
                "Параметр max_coefficient_variation не может быть меньше нуля"
            )

        timestamp = LogColumnName.TIMESTAMP.value
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        cls._validate_columns(requests, timestamp)
        questions = cls._prepare_dns_questions(requests)
        return questions.sort_values(timestamp, kind="stable")


def main() -> None:
    """Запускает завершённые детекторы на журнале из config.ini."""
    config = Configuration()
    reader = SuricataLogReader(config.suricata.path_to_eve_log)
    normalizer = SuricataLogNormalizer()
    dataframe = normalizer.normalize(reader.dataframe_log_copy)
    analyzer = SuricataLogAnalyzer(dataframe)
    dns_events = analyzer.get_events_by_type(EventType.DNS.value)
    dns_types = dns_events.get(
        LogColumnName.DNS_TYPE.value, pd.Series(dtype="string"),
    ).value_counts()

    print(f"Всего событий: {reader.event_count}")
    print(f"DNS-запросов: {dns_types.get(DnsMessageType.REQUEST.value, 0)}")
    print(f"DNS-ответов: {dns_types.get(DnsMessageType.RESPONSE.value, 0)}")

    domain_columns = [
        LogColumnName.TIMESTAMP.value,
        LogColumnName.SOURCE_IP.value,
        LogColumnName.DNS_RRNAME.value,
    ]
    detectors = (
        (
            "Длинные доменные имена",
            analyzer._detect_long_dns_names,
            [*domain_columns, "domain_length"],
        ),
        (
            "Высокая энтропия доменной метки",
            analyzer._detect_high_entropy_domains,
            [*domain_columns, "dns_label", "domain_entropy"],
        ),
        (
            "DNS Flood, фиксированное окно",
            analyzer._detect_dns_flood_fixed_window,
            None,
        ),
        (
            "DNS Flood, скользящее окно",
            analyzer._detect_dns_flood_sliding_window,
            None,
        ),
        ("DNS DGA", analyzer._detect_dns_dga, None),
        ("DNS NXDOMAIN", analyzer._detect_dns_nxdomain, None),
    )
    for name, detect, columns in detectors:
        result = detect(dns_events)
        print(f"{name}: {len(result)}")
        if not result.empty:
            if columns is not None:
                result = result.reindex(columns=columns)
            print(result.head().to_string(index=False))


if __name__ == "__main__":
    main()

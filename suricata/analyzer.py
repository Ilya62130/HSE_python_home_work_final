"""Статистика событий Suricata и детекторы аномалий DNS."""

import math
import re
from collections import Counter
from copy import deepcopy
from typing import cast

import idna
import numpy as np
import pandas as pd

from enums import (
    DnsMessageType,
    DnsResponseCode,
    EventType,
    LogColumnName,
    TransportProtocol,
)


class SuricataLogAnalyzer:
    """Предоставляет статистику и выявляет аномалии в журнале Suricata."""

    _DOMAIN_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")

    def __init__(self, dataframe: pd.DataFrame) -> None:
        """Сохраняет копию нормализованного журнала."""
        self._validate_dataframe(dataframe)
        if dataframe.empty:
            raise ValueError("Переданный DataFrame пуст")

        self._validate_columns(
            dataframe,
            LogColumnName.EVENT_TYPE,
            LogColumnName.TIMESTAMP,
        )
        self._dataframe = self._isolated(dataframe)

    @staticmethod
    def _isolated(frame: pd.DataFrame) -> pd.DataFrame:
        """Изолирует данные детектора от мутаций исходной таблицы."""
        result = frame.copy()
        col: str
        for col in result.select_dtypes(
            include="object", exclude="str"
        ).columns.tolist():
            result[col] = (
                result[col].map(deepcopy).astype(object)
                if result[col].map(lambda v: isinstance(v, (list, dict))).any()
                else result[col]
            )
        return result

    def get_event_statistics(self) -> dict[str, int]:
        """Возвращает количество событий каждого типа."""
        event_types = self._dataframe[LogColumnName.EVENT_TYPE]
        return cast(dict[str, int], event_types.value_counts().to_dict())

    def get_events_by_type(self, event_type: str) -> pd.DataFrame:
        """Возвращает копию событий по строке или элементу EventType."""
        if not isinstance(event_type, str):
            raise TypeError("Параметр event_type должен быть строкой")

        mask = self._dataframe[LogColumnName.EVENT_TYPE].eq(event_type)
        return self._isolated(self._dataframe.loc[mask])

    def get_alerts(self) -> pd.DataFrame:
        """Возвращает предупреждения Suricata."""
        return self.get_events_by_type(EventType.ALERT)

    def get_top_source_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает наиболее частые IP-адреса источников."""
        return self._get_top_values(LogColumnName.SOURCE_IP, limit)

    def get_top_destination_ips(self, limit: int = 5) -> dict[str, int]:
        """Возвращает наиболее частые IP-адреса назначения."""
        return self._get_top_values(LogColumnName.DESTINATION_IP, limit)

    def detect_dns_anomalies(self, settings=None) -> dict[str, pd.DataFrame]:
        """Выявляет аномалии DNS-трафика и возвращает результаты всех детекторов."""
        dns_df = self.get_events_by_type(EventType.DNS)
        prepared = self._prepare_dns_questions(
            self._select_dns_messages(dns_df, DnsMessageType.REQUEST)
        )
        settings = settings or {}
        return {
            "long_dns_names": self._detect_long_dns_names(
                dns_df, prepared=prepared, **settings.get("long_dns_names", {})
            ),
            "high_entropy_domains": self._detect_high_entropy_domains(
                dns_df, prepared=prepared, **settings.get("high_entropy_domains", {})
            ),
            "dns_flood_fixed_window": self._detect_dns_flood_fixed_window(
                dns_df, **settings.get("dns_flood_fixed_window", {})
            ),
            "dns_flood_sliding_window": self._detect_dns_flood_sliding_window(
                dns_df, **settings.get("dns_flood_sliding_window", {})
            ),
            "dns_dga": self._detect_dns_dga(dns_df, **settings.get("dns_dga", {})),
            "dns_nxdomain": self._detect_dns_nxdomain(
                dns_df, **settings.get("dns_nxdomain", {})
            ),
            "dns_beaconing": self._detect_dns_beaconing(
                dns_df, **settings.get("dns_beaconing", {})
            ),
        }

    def detect_port_scanning(self, settings=None) -> dict[str, pd.DataFrame]:
        """Выявляет признаки вертикального и горизонтального сканирования портов."""
        settings = settings or {}
        prepared = self._prepare_tcp_flows(self._dataframe)
        return {
            "vertical_port_scan": self._detect_vertical_port_scan(
                self._dataframe,
                prepared=prepared,
                **settings.get("vertical_port_scan", {}),
            ),
            "horizontal_port_scan": self._detect_horizontal_port_scan(
                self._dataframe,
                prepared=prepared,
                **settings.get("horizontal_port_scan", {}),
            ),
        }

    def analyze(self, settings=None):
        """Единый запуск правил и сигнатур."""
        return (
            self.detect_dns_anomalies(settings)
            | self.detect_port_scanning(settings)
            | {"alert": self.get_alerts()}
        )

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
            value,
            (int, np.integer),
        ):
            raise TypeError(f"Параметр {name} должен быть целым числом")
        if value < minimum:
            raise ValueError(f"Минимальное значение {name} равно {minimum}")

    @staticmethod
    def _validate_real(name: str, value: float) -> None:
        """Проверяет, что параметр является конечным числом."""
        if isinstance(value, (bool, np.bool_)) or not isinstance(
            value,
            (int, float, np.integer, np.floating),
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
        return cast(
            dict[str, int], self._dataframe[column].value_counts().head(limit).to_dict()
        )

    @classmethod
    def _select_dns_messages(
        cls,
        dataframe: pd.DataFrame,
        message_type: DnsMessageType,
    ) -> pd.DataFrame:
        """Отбирает самостоятельные DNS-сообщения v3 заданного направления."""
        cls._validate_dataframe(dataframe)
        version = LogColumnName.DNS_VERSION
        dns_type = LogColumnName.DNS_TYPE
        if version not in dataframe or dns_type not in dataframe:
            return dataframe.iloc[:0]

        mask = dataframe[version].eq(3)
        mask &= dataframe[dns_type].eq(message_type)
        event_type = LogColumnName.EVENT_TYPE
        if event_type in dataframe:
            mask &= dataframe[event_type].eq(EventType.DNS)
        return dataframe.loc[mask]

    @classmethod
    def _normalize_domain_name(cls, value: object) -> str | None:
        """Приводит DNS-имя к нижнему регистру и убирает конечную точку."""
        if not isinstance(value, str):
            return None

        domain = value.removesuffix(".").lower()
        if not domain.isascii():
            try:
                domain = idna.encode(domain, uts46=True, std3_rules=True).decode(
                    "ascii"
                )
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
        queries_column = LogColumnName.DNS_QUERIES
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
        cls,
        messages: pd.DataFrame,
        client_column: str,
    ) -> pd.DataFrame:
        """Отбирает сообщения с указанными временем и адресом клиента."""
        timestamp = LogColumnName.TIMESTAMP
        cls._validate_columns(messages, timestamp)
        if client_column not in messages:
            empty = messages.iloc[:0].copy()
            empty[client_column] = pd.Series(dtype="string")
            return empty
        if messages.empty:
            return messages

        valid_client = cls._nonblank_strings(messages[client_column])
        return messages.loc[valid_client & messages[timestamp].notna()]

    @staticmethod
    def _nonblank_strings(values: pd.Series) -> pd.Series:
        """Строит булеву маску непустых строк, включая категориальные столбцы."""
        return values.map(
            lambda value: isinstance(value, str) and bool(value.strip())
        ).eq(True)

    @classmethod
    def _detect_long_dns_names(
        cls,
        dataframe: pd.DataFrame,
        threshold: int = 50,
        *,
        prepared: pd.DataFrame | None = None,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с длинными доменными именами."""
        cls._validate_integer("threshold", threshold)
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        questions = (
            prepared if prepared is not None else cls._prepare_dns_questions(requests)
        )
        lengths = questions[LogColumnName.DNS_RRNAME].str.len()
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
        cls,
        dataframe: pd.DataFrame,
        threshold: float = 4.0,
        *,
        prepared: pd.DataFrame | None = None,
    ) -> pd.DataFrame:
        """Выявляет DNS-запросы с высокой энтропией первой метки имени."""
        cls._validate_real("threshold", threshold)
        if threshold <= 0:
            raise ValueError("Параметр threshold должен быть положительным")

        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        questions = (
            prepared if prepared is not None else cls._prepare_dns_questions(requests)
        )
        domains = questions[LogColumnName.DNS_RRNAME]
        labels = domains.str.split(".", n=1).str[0]
        entropies = labels.map(cls._calculate_entropy).astype("float64")
        return questions.assign(
            dns_label=labels,
            domain_entropy=entropies,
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

        window_start = pd.Grouper(
            key=timestamp, freq=pd.tseries.frequencies.to_offset(interval)
        )
        sizes = requests.groupby([client, window_start]).size()
        counts = sizes.reset_index(name="request_count")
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

        requests_at_timestamp = (
            requests.groupby([client, timestamp], sort=True)
            .size()
            .reset_index(name="request_count")
        )
        rolling = requests_at_timestamp.groupby(client).rolling(
            window=interval,
            on=timestamp,
            min_periods=1,
            closed="right",
        )
        counts = rolling["request_count"].sum().reset_index()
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
        request_counts = (
            requests.groupby(
                [
                    client,
                    pd.Grouper(
                        key=timestamp, freq=pd.tseries.frequencies.to_offset(interval)
                    ),
                ]
            )
            .size()
            .rename("request_count")
        )
        questions = cls._prepare_dns_questions(requests)

        window_start = pd.Grouper(
            key=timestamp, freq=pd.tseries.frequencies.to_offset(interval)
        )
        question_counts = questions.groupby([client, window_start]).agg(
            question_count=(domain, "size"),
            unique_domain_count=(domain, "nunique"),
        )
        counts = (
            request_counts.to_frame().join(question_counts, how="inner").reset_index()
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
            "nxdomain_ratio_threshold",
            nxdomain_ratio_threshold,
        )
        interval = cls._parse_window(window)
        client = LogColumnName.DESTINATION_IP.value
        timestamp = LogColumnName.TIMESTAMP.value
        rcode = LogColumnName.DNS_RCODE.value
        responses = cls._select_dns_messages(
            dataframe,
            DnsMessageType.RESPONSE,
        )
        responses = cls._timed_dns_rows(responses, client)

        response_codes = responses.get(
            rcode,
            pd.Series(pd.NA, index=responses.index, dtype="string"),
        ).map(lambda value: value.strip() if isinstance(value, str) else "")
        valid_responses = responses.assign(
            **{rcode: response_codes},
            is_nxdomain=response_codes.eq(DnsResponseCode.NXDOMAIN),
        ).loc[response_codes.ne("")]

        window_start = pd.Grouper(
            key=timestamp, freq=pd.tseries.frequencies.to_offset(interval)
        )
        counts = (
            valid_responses.groupby([client, window_start])
            .agg(
                response_count=(rcode, "size"),
                nxdomain_count=("is_nxdomain", "sum"),
            )
            .reset_index()
        )
        counts["nxdomain_ratio"] = counts["nxdomain_count"] / counts["response_count"]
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
        """Выявляет периодические DNS-запросы по коэффициенту вариации интервалов."""
        cls._validate_integer(
            "min_request_count",
            min_request_count,
            minimum=3,
        )
        cls._validate_real("min_mean_interval", min_mean_interval)
        cls._validate_real(
            "max_coefficient_variation",
            max_coefficient_variation,
        )
        if min_mean_interval <= 0:
            raise ValueError("Параметр min_mean_interval должен быть > 0")
        if max_coefficient_variation < 0:
            raise ValueError(
                "Параметр max_coefficient_variation не может быть меньше нуля"
            )

        timestamp = LogColumnName.TIMESTAMP.value
        src_ip = LogColumnName.SOURCE_IP.value
        dns_rrname = LogColumnName.DNS_RRNAME.value
        requests = cls._select_dns_messages(dataframe, DnsMessageType.REQUEST)
        filtered_df = (
            cls._timed_dns_rows(requests, src_ip)
            .reset_index(drop=True)
            .reset_index(names="message_id")
        )

        prepared_df = cls._prepare_dns_questions(filtered_df).drop_duplicates(
            subset=["message_id", dns_rrname]
        )

        sorted_df = prepared_df.sort_values(
            [src_ip, dns_rrname, timestamp],
            kind="stable",
        )

        grouped_df = sorted_df.groupby([src_ip, dns_rrname])
        intervals_total_seconds = grouped_df[timestamp].diff().dt.total_seconds()
        sorted_df = sorted_df.assign(interval_seconds=intervals_total_seconds)

        aggregated_df = (
            sorted_df.groupby([src_ip, dns_rrname])
            .agg(
                request_count=(timestamp, "size"),
                interval_count=("interval_seconds", "count"),
                mean_interval=("interval_seconds", "mean"),
                std_interval=("interval_seconds", "std"),
            )
            .reset_index()
        )

        aggregated_df = aggregated_df.assign(
            coefficient_variation=aggregated_df["std_interval"]
            / aggregated_df["mean_interval"].where(aggregated_df["mean_interval"] > 0)
        )

        matches = (
            aggregated_df["request_count"].ge(min_request_count)
            & aggregated_df["mean_interval"].ge(min_mean_interval)
            & aggregated_df["coefficient_variation"].le(max_coefficient_variation)
        )

        return aggregated_df.loc[matches].copy()

    @classmethod
    def _prepare_tcp_flows(
        cls,
        dataframe: pd.DataFrame,
    ) -> pd.DataFrame:
        """Отбирает и подготавливает TCP-потоки для анализа."""
        cls._validate_dataframe(dataframe)
        col_src_ip = LogColumnName.SOURCE_IP.value
        col_dest_ip = LogColumnName.DESTINATION_IP.value
        col_dest_port = LogColumnName.DESTINATION_PORT.value
        col_event_type = LogColumnName.EVENT_TYPE
        col_proto = LogColumnName.PROTOCOL
        col_flow_start = LogColumnName.FLOW_START.value

        cls._validate_columns(dataframe, col_event_type)
        mask = dataframe[col_event_type].eq(EventType.FLOW)
        flow_df = dataframe.loc[mask]
        if flow_df.empty:
            return flow_df.copy()

        cls._validate_columns(flow_df, col_proto)
        mask_tcp = flow_df[col_proto].eq(TransportProtocol.TCP)
        tcp_df = flow_df.loc[mask_tcp]
        if tcp_df.empty:
            return tcp_df.copy()

        cls._validate_columns(
            tcp_df, col_src_ip, col_dest_ip, col_dest_port, col_flow_start
        )
        tcp_df = tcp_df.dropna(
            subset=[col_src_ip, col_dest_ip, col_dest_port, col_flow_start]
        )
        valid_source = cls._nonblank_strings(tcp_df[col_src_ip])
        valid_destination = cls._nonblank_strings(tcp_df[col_dest_ip])
        return tcp_df.loc[valid_source & valid_destination].copy()

    @classmethod
    def _detect_vertical_port_scan(
        cls,
        dataframe: pd.DataFrame,
        min_unique_ports: int = 20,
        window: str = "1min",
        *,
        prepared: pd.DataFrame | None = None,
    ) -> pd.DataFrame:
        """Выявляет признаки вертикального сканирования портов."""

        cls._validate_integer(
            name="min_unique_ports", value=min_unique_ports, minimum=2
        )
        interval = cls._parse_window(window=window)
        col_src_ip = LogColumnName.SOURCE_IP.value
        col_dest_ip = LogColumnName.DESTINATION_IP.value
        col_dest_port = LogColumnName.DESTINATION_PORT.value
        col_flow_start = LogColumnName.FLOW_START.value

        tcp_df = prepared if prepared is not None else cls._prepare_tcp_flows(dataframe)
        if tcp_df.empty:
            return pd.DataFrame(
                columns=[
                    col_src_ip,
                    col_dest_ip,
                    col_flow_start,
                    "flow_count",
                    "unique_port_count",
                ]
            )

        window_start = pd.Grouper(
            key=col_flow_start, freq=pd.tseries.frequencies.to_offset(interval)
        )
        aggregated_df = (
            tcp_df.groupby([col_src_ip, col_dest_ip, window_start])
            .agg(
                flow_count=(col_dest_port, "size"),
                unique_port_count=(col_dest_port, "nunique"),
            )
            .reset_index()
        )

        matches = aggregated_df["unique_port_count"].ge(min_unique_ports)

        return aggregated_df.loc[matches].copy()

    @classmethod
    def _detect_horizontal_port_scan(
        cls,
        dataframe: pd.DataFrame,
        min_unique_hosts: int = 20,
        window: str = "1min",
        *,
        prepared: pd.DataFrame | None = None,
    ) -> pd.DataFrame:
        """Выявляет признаки горизонтального сканирования портов."""
        col_src_ip = LogColumnName.SOURCE_IP.value
        col_dest_ip = LogColumnName.DESTINATION_IP.value
        col_dest_port = LogColumnName.DESTINATION_PORT.value
        col_flow_start = LogColumnName.FLOW_START.value

        cls._validate_integer("min_unique_hosts", min_unique_hosts, minimum=2)
        interval = cls._parse_window(window)
        tcp_df = prepared if prepared is not None else cls._prepare_tcp_flows(dataframe)
        if tcp_df.empty:
            return pd.DataFrame(
                columns=[
                    col_src_ip,
                    col_dest_port,
                    col_flow_start,
                    "flow_count",
                    "unique_host_count",
                ]
            )
        window_start = pd.Grouper(
            key=col_flow_start, freq=pd.tseries.frequencies.to_offset(interval)
        )
        aggregated_df = (
            tcp_df.groupby([col_src_ip, col_dest_port, window_start])
            .agg(
                flow_count=(col_dest_port, "size"),
                unique_host_count=(col_dest_ip, "nunique"),
            )
            .reset_index()
        )

        matches = aggregated_df["unique_host_count"].ge(min_unique_hosts)

        return aggregated_df.loc[matches].copy()

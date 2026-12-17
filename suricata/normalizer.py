"""Нормализация событий журнала Suricata."""

from copy import deepcopy
from typing import Any, ClassVar, cast

import numpy as np
import pandas as pd

from enums import DnsMessageType, EventType, LogColumnName


class SuricataLogNormalizer:
    """Подготавливает события журнала Suricata к анализу."""

    COLUMN_DTYPES: ClassVar[dict[str, str]] = {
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
        self._validate_dns_version(normalized_df)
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
            SuricataLogNormalizer._flatten_dict(cast(dict[str, Any], record))
            for record in records
        ]
        return pd.DataFrame(
            flattened_records,
            index=dataframe.index,
            dtype=object,
        )

    @staticmethod
    def _flatten_dict(
        data: dict[str, Any],
        parent_key: str = "",
    ) -> dict[str, Any]:
        """Рекурсивно раскрывает вложенные словари."""
        result: dict[str, Any] = {}
        for key, value in data.items():
            new_key = f"{parent_key}.{key}" if parent_key else key
            if new_key in result:
                raise ValueError("Коллизия ключей EVE")
            if isinstance(value, dict):
                nested = SuricataLogNormalizer._flatten_dict(value, new_key)
                if result.keys() & nested.keys():
                    raise ValueError("Коллизия ключей EVE")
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
            in_range = all(limits.min <= number <= limits.max for number in integers)
            if not in_range:
                raise ValueError(f"Числа в '{column}' выходят за диапазон {dtype}")
            dataframe[column] = pd.array(
                dataframe[column].to_numpy(dtype=object),
                dtype=cast(Any, dtype),
            )

    @staticmethod
    def _validate_dns_version(dataframe: pd.DataFrame) -> None:
        """Отклоняет события DNS в устаревшем формате v1 или v2."""
        event_type = LogColumnName.EVENT_TYPE.value
        version = LogColumnName.DNS_VERSION.value
        message_type = LogColumnName.DNS_TYPE.value
        fields = dataframe.reindex(columns=[event_type, version, message_type])
        is_dns = fields[event_type].eq(EventType.DNS)
        versions = fields[version]
        legacy_versions = versions[is_dns & versions.isin((1, 2))]
        if not legacy_versions.empty:
            raise ValueError(
                f"Неподдерживаемый формат EVE DNS v{legacy_versions.iloc[0]}. "
                "Требуется EVE DNS v3."
            )

        # У старых DNS-сообщений поле version может отсутствовать.
        directions = fields[message_type]
        legacy_directions = directions[
            is_dns & versions.isna() & directions.isin(("query", "answer"))
        ]
        if not legacy_directions.empty:
            raise ValueError(
                "Неподдерживаемый формат EVE DNS v1/v2 "
                f"(dns.type={legacy_directions.iloc[0]!r}, без dns.version). "
                "Требуется EVE DNS v3."
            )

    @staticmethod
    def _normalize_string_columns(dataframe: pd.DataFrame) -> None:
        """Преобразует строковые столбцы в тип string."""
        for column in dataframe.select_dtypes(include=["object"]).columns:
            values = dataframe[column].dropna()
            if (
                not values.empty
                and values.map(
                    lambda value: isinstance(value, str),
                ).all()
            ):
                dataframe[column] = dataframe[column].astype("string")

    @staticmethod
    def _normalize_timestamp(dataframe: pd.DataFrame) -> None:
        """Нормализует указанные временные метки в UTC, сохраняя пропуски."""

        column_timestamp = LogColumnName.TIMESTAMP.value
        column_flow_start = LogColumnName.FLOW_START.value
        column_flow_end = LogColumnName.FLOW_END.value
        columns_to_check = [column_timestamp, column_flow_start, column_flow_end]
        timezone_suffix = r"(?:Z|[+-]\d{2}:?\d{2})$"

        for column in columns_to_check:
            if column not in dataframe.columns:
                continue
            timestamps = dataframe[column]
            present = timestamps.dropna()
            if not all(isinstance(value, str) for value in present):
                raise TypeError(f"Временные метки '{column}' должны быть строками")

            if not present.astype("string").str.contains(timezone_suffix).all():
                raise ValueError(
                    f"Временные метки '{column}' должны содержать часовой пояс"
                )

            dataframe[column] = pd.to_datetime(
                timestamps,
                utc=True,
                format="ISO8601",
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
            source_ip,
            destination_ip,
            event_type,
            dns_version,
            dns_type,
        ]
        fields = dataframe.reindex(columns=columns)
        is_dns_v3 = fields[event_type].eq(EventType.DNS)
        is_dns_v3 &= fields[dns_version].eq(3)
        message_type = fields[dns_type]
        is_request = is_dns_v3 & message_type.eq(DnsMessageType.REQUEST)
        is_response = is_dns_v3 & message_type.eq(DnsMessageType.RESPONSE)
        source = fields[source_ip].map(
            lambda ip: ip if isinstance(ip, str) and ip.strip() else pd.NA,
        )
        destination = fields[destination_ip].map(
            lambda ip: ip if isinstance(ip, str) and ip.strip() else pd.NA,
        )
        dataframe[LogColumnName.DNS_CLIENT_IP.value] = source.where(
            is_request,
            destination.where(is_response),
        ).astype("string")
        dataframe[LogColumnName.DNS_SERVER_IP.value] = destination.where(
            is_request,
            source.where(is_response),
        ).astype("string")

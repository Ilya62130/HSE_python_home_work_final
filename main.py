"""Запуск анализа журнала Suricata EVE JSON."""

import pandas as pd

from configuration import Configuration
from enums import DnsMessageType, EventType, LogColumnName
from suricata import (
    SuricataLogAnalyzer,
    SuricataLogNormalizer,
    SuricataLogReader,
)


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
        ("DNS Beaconing", analyzer._detect_dns_beaconing, None),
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

"""Параметры клиента отчётов VirusTotal."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VirusTotalConfiguration:
    """Параметры доступа и эндпоинты VirusTotal."""

    api_key: str = field(default="", repr=False)
    url_ip: str = ""
    url_hash: str = ""
    url_domain: str = ""

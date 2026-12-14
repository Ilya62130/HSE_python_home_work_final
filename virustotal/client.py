import requests

from configuration import VirusTotalConfiguration


class VirusTotalClient:
    """Клиент для взаимодействия с VirusTotal API v3."""

    def __init__(
        self,
        configuration: VirusTotalConfiguration,
        timeout: float = 10.0,
    ) -> None:
        pass
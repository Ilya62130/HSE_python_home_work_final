"""Клиент для взаимодействия с VirusTotal API v3."""

import math
import idna
import ipaddress
import requests

from configuration import VirusTotalConfiguration


class VirusTotalClient:
    """Клиент для взаимодействия с VirusTotal API v3."""

    def __init__(
        self,
        configuration: VirusTotalConfiguration,
        timeout: float = 10.0,
    ) -> None:
        """Инициализация клиента VirusTotal."""
        
        if not isinstance(configuration, VirusTotalConfiguration):
            raise TypeError("Конфигурация должна быть экземпляром класса VirusTotalConfiguration.")
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)):
            raise TypeError("Параметр timeout должен быть числом")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Параметр timeout должен быть конечным числом")
        if not isinstance(configuration.api_key, str):
            raise TypeError("API-ключ VirusTotal должен быть строкой.")
        api_key = configuration.api_key.strip()
        if not api_key:
            raise ValueError("API-ключ VirusTotal не может быть пустым.")
        
        self._configuration = configuration
        self._timeout = float(timeout)
        
        self._session = requests.Session()
        self._session.headers.update({
            "x-apikey": api_key,
            "Accept": "application/json",
        })
        
        
    @staticmethod
    def _validate_ip(ip: str) -> str:
        """Проверяет и нормализует IP-адрес."""
        if not isinstance(ip, str):
            raise TypeError("IP-адрес должен быть строкой.")
        ip = ip.strip()
        try:
            ip_obj = ipaddress.ip_address(ip)
            return str(ip_obj)
        except ValueError as exc:
            raise ValueError(f"Недопустимый IP-адрес: {ip}") from exc
    
    @staticmethod
    def _validate_domain(domain: str) -> str:
        """Проверяет и нормализует доменное имя."""
        if not isinstance(domain, str):
            raise TypeError("Доменное имя должно быть строкой.")
        domain = domain.strip()
        if not domain:
            raise ValueError("Доменное имя не может быть пустым.")
        try:
            domain_bytes = idna.encode(domain, uts46=True, std3_rules=True)
            normalized_domain = domain_bytes.decode("ascii")
        except idna.IDNAError as exc:
            raise ValueError(f"Недопустимое доменное имя: {domain}") from exc
        
        normalized_domain = normalized_domain.removesuffix(".")
        try:
            ipaddress.ip_address(normalized_domain)
        except ValueError:
            pass
        else:
            raise ValueError(
                f"Недопустимое доменное имя (это IP-адрес): {normalized_domain}"
            )
        
        labels = normalized_domain.split(".")
        if len(labels) < 2:
            raise ValueError(f"Недопустимое доменное имя: {domain}")
        
            
        return normalized_domain
        
        
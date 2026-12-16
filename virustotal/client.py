"""Клиент для взаимодействия с VirusTotal API v3."""

import math
import idna
import ipaddress
import logging
import requests

from configuration import VirusTotalConfiguration
from typing import Any
from urllib.parse import urlsplit
from typing import Self
from types import TracebackType

logger = logging.getLogger(__name__)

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
       
        
    @staticmethod
    def _validate_hash(file_hash: str) -> str:
        """Проверяет и нормализует хеш файла."""
        
        if not isinstance(file_hash, str):
            raise TypeError("Хеш файла должен быть строкой.")
        file_hash = file_hash.strip()
        if not file_hash:
            raise ValueError("В качестве хеша файла получена пустая строка.")
        file_hash = file_hash.lower()
        if len(file_hash) not in (32, 40, 64):
            raise ValueError(
                "Длина хеша должна составлять 32 (MD5), "
                "40 (SHA-1) или 64 (SHA-256) символа."
            )
        if not all(char in "0123456789abcdef" for char in file_hash):
            raise ValueError("Хеш должен содержать только шестнадцатеричные символы.")
        return file_hash
    
    def _request(self, url: str) -> dict[str, Any] | None:
        """Выполняет GET-запрос к VirusTotal API v3."""
        if not isinstance(url, str):
            raise TypeError("url должен быть строкой.")
        url = url.strip()
        if not url:
            raise ValueError("В качестве url передана пустая строка.")
        
        parsed_url = urlsplit(url)
        if parsed_url.scheme != "https":
            raise ValueError("URL должен использовать протокол HTTPS.")

        if parsed_url.hostname != "www.virustotal.com":
            raise ValueError("URL должен принадлежать www.virustotal.com.")
        if parsed_url.port not in (None, 443):
            raise ValueError("URL содержит недопустимый порт.")
        if parsed_url.username is not None:
            raise ValueError("URL содержит имя пользователя.")

        if parsed_url.password is not None:
            raise ValueError("URL содержит пароль пользователя.")
        if not parsed_url.path.startswith("/api/v3/"):
            raise ValueError("Путь URL должен начинаться с /api/v3/.")
        
        try:
            response = self._session.get(
                url,
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.exceptions.Timeout:
            logger.error("Превышено время ожидания ответа VirusTotal.")    
            raise
        except requests.exceptions.ConnectionError:
            logger.error("Ошибка подключения к VirusTotal.")
            raise
        except requests.exceptions.RequestException:
            logger.error("Ошибка при выполнении HTTP-запроса к VirusTotal.")
            raise
        if response.status_code == 404:
            logger.warning("Объект не найден в базе VirusTotal.")
            return None
        try:
            response.raise_for_status()
        except requests.exceptions.HTTPError:
            if response.status_code == 429:
                logger.warning("Превышена квота или частота запросов к VirusTotal.")
            else:
                logger.error(
                    "VirusTotal вернул HTTP-ошибку: %s.",
                    response.status_code,
                )
            raise
        if response.status_code != 200:
            logger.error("Неожиданный HTTP-код: %s.", response.status_code)
            raise requests.exceptions.HTTPError(
                f"Неожиданный HTTP-код: {response.status_code}",
                response=response,
            )
        try:
            payload = response.json()
        except requests.exceptions.JSONDecodeError:
            logger.error("Не удалось декодировать json полученный от VirusTotal.")
            raise
        if not isinstance(payload, dict):
            logger.error("VirusTotal вернул JSON неожиданной структуры.")
            raise ValueError("Ответ VirusTotal должен содержать JSON-объект.")

        if not isinstance(payload.get("data"), dict):
            logger.error("В ответе VirusTotal отсутствует корректный объект data.")
            raise ValueError("Поле data должно быть словарём.")

        if not isinstance(payload["data"].get("attributes"), dict):
            logger.error("В ответе VirusTotal отсутствует корректный объект attributes.")
            raise ValueError("Поле attributes должно быть словарём.")
        return payload
    
    def get_ip_report(self, ip: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal об IP-адресе."""
        normalized_ip = self._validate_ip(ip)
        url_ip = self._configuration.url_ip.rstrip("/")
        full_url = f"{url_ip}/{normalized_ip}"
        return self._request(full_url)
    
    def get_domain_report(self, domain: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal о доменном имени."""
        normalized_domain = self._validate_domain(domain)
        url_domain = self._configuration.url_domain.rstrip("/")
        full_url = f"{url_domain}/{normalized_domain}"
        return self._request(full_url)
    
    def get_file_report(self, file_hash: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal о файле по его хешу."""
        normalized_hash = self._validate_hash(file_hash)
        url_hash = self._configuration.url_hash.rstrip("/")
        full_url = f"{url_hash}/{normalized_hash}"
        return self._request(full_url)
    
    def close(self) -> None:
        """Закрывает HTTP-сессию клиента VirusTotal."""
        logger.debug("Закрытие сессии.")
        self._session.close()
    
    def __enter__(self) -> Self:
        """Возвращает экземпляр клиента для контекстного менеджера."""
        return self
    
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Закрывает HTTP-сессию при выходе из контекстного менеджера."""
        self.close()
        
        
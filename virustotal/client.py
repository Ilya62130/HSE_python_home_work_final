"""Клиент для взаимодействия с VirusTotal API v3."""

import ipaddress
import logging
import math
import re
from types import TracebackType
from typing import Any, Self
from urllib.parse import SplitResult, urlsplit

import idna
import requests

from configuration import VirusTotalConfiguration

logger = logging.getLogger(__name__)

_API_HOST = "www.virustotal.com"
_REPORT_PATH = re.compile(r"/api/v3/([a-z_]+)/([A-Za-z0-9.:-]+)")
_REPORT_TYPES = {"ip_addresses": "ip_address", "domains": "domain", "files": "file"}


class VirusTotalClient:
    """Клиент для взаимодействия с VirusTotal API v3."""

    def __init__(
        self,
        configuration: VirusTotalConfiguration,
        timeout: float = 10.0,
    ) -> None:
        """Инициализация клиента VirusTotal."""

        if not isinstance(configuration, VirusTotalConfiguration):
            raise TypeError(
                "Конфигурация должна быть экземпляром класса VirusTotalConfiguration."
            )
        if isinstance(timeout, bool) or not isinstance(timeout, (float, int)):
            raise TypeError("Параметр timeout должен быть числом.")
        try:
            timeout = float(timeout)
        except OverflowError as exc:
            raise ValueError("Параметр timeout выходит за диапазон float.") from exc
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Параметр timeout должен быть положительным и конечным.")
        if not isinstance(configuration.api_key, str):
            raise TypeError("API-ключ VirusTotal должен быть строкой.")
        api_key = configuration.api_key.strip(" ")
        if not api_key:
            raise ValueError("API-ключ VirusTotal не может быть пустым.")
        if any(not "!" <= char <= "~" for char in api_key):
            raise ValueError(
                "API-ключ VirusTotal должен состоять из видимых символов ASCII."
            )

        self._configuration = configuration
        self._timeout = timeout

        self._session = requests.Session()
        self._session.headers.update(
            {
                "x-apikey": api_key,
                "Accept": "application/json",
            }
        )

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

    @staticmethod
    def _parse_api_url(url: str) -> SplitResult:
        """Проверяет исходный URL и разбирает адрес VirusTotal."""
        if not isinstance(url, str):
            raise TypeError("URL должен быть строкой.")
        if not url:
            raise ValueError("URL не может быть пустым.")
        if any(not "!" <= char <= "~" or char in "\\?#" for char in url):
            raise ValueError("URL содержит недопустимые символы.")

        parsed_url = urlsplit(url)
        if parsed_url.scheme != "https":
            raise ValueError("URL должен использовать протокол HTTPS.")
        if parsed_url.netloc.lower() not in (_API_HOST, f"{_API_HOST}:443"):
            raise ValueError(
                "URL должен указывать на www.virustotal.com по порту 443 без авторизации."
            )
        return parsed_url

    def _report_url(self, base_url: str, collection: str, indicator: str) -> str:
        """Проверяет базовый эндпоинт и добавляет нормализованный индикатор."""
        parsed_url = self._parse_api_url(base_url)
        path = parsed_url.path.rstrip("/")
        if path != f"/api/v3/{collection}":
            raise ValueError(f"Базовый URL должен указывать на коллекцию {collection}.")
        return f"https://{parsed_url.netloc.lower()}{path}/{indicator}"

    def _request(self, url: str) -> dict[str, Any] | None:
        """Выполняет GET-запрос одиночного отчёта VirusTotal API v3."""
        parsed_url = self._parse_api_url(url)
        report_path = _REPORT_PATH.fullmatch(parsed_url.path)
        if (
            report_path is None
            or report_path[1] not in _REPORT_TYPES
            or report_path[2] in (".", "..")
        ):
            raise ValueError(
                "URL должен содержать путь к одному отчёту VirusTotal API v3."
            )
        expected_type = _REPORT_TYPES[report_path[1]]
        canonical_url = f"https://{parsed_url.netloc.lower()}{parsed_url.path}"
        if requests.Request("GET", canonical_url).prepare().url != canonical_url:
            raise ValueError("Requests изменил проверенный URL при подготовке запроса.")

        try:
            response = self._session.get(
                canonical_url,
                timeout=self._timeout,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as exc:
            if isinstance(exc, requests.exceptions.Timeout):
                message = "Превышено время ожидания ответа VirusTotal."
            elif isinstance(exc, requests.exceptions.ConnectionError):
                message = "Ошибка подключения к VirusTotal."
            else:
                message = "Ошибка при выполнении HTTP-запроса к VirusTotal."
            if str(self._session.headers["x-apikey"]) in str(exc):
                exc.args = (message,)
            logger.error("%s", message)
            raise
        status = response.status_code
        if status == 404:
            try:
                error_payload = response.json()
            except requests.exceptions.JSONDecodeError:
                error_payload = None
            match error_payload:
                case {"error": {"code": "NotFoundError"}}:
                    logger.warning("Объект не найден в базе VirusTotal.")
                    return None
        if status != 200:
            if 400 <= status < 600:
                message = f"VirusTotal вернул HTTP-ошибку: {status}."
            else:
                message = f"Неожиданный HTTP-код: {status}."
            if status == 429:
                logger.warning("Превышена квота или частота запросов к VirusTotal.")
            else:
                logger.error("%s", message)
            raise requests.exceptions.HTTPError(message, response=response)
        try:
            payload = response.json()
        except requests.exceptions.JSONDecodeError:
            logger.error("Не удалось декодировать JSON от VirusTotal.")
            raise
        # Ошибки структуры ответа относятся к данным внешнего API.
        if not isinstance(payload, dict):
            logger.error("VirusTotal вернул JSON неожиданной структуры.")
            raise ValueError("Ответ VirusTotal должен содержать JSON-объект.")  # noqa: TRY004

        data = payload.get("data")
        if not isinstance(data, dict):
            logger.error("В ответе VirusTotal отсутствует корректный объект data.")
            raise ValueError("Поле data должно быть словарём.")  # noqa: TRY004

        if not isinstance(data.get("attributes"), dict):
            logger.error(
                "В ответе VirusTotal отсутствует корректный объект attributes."
            )
            raise ValueError("Поле attributes должно быть словарём.")  # noqa: TRY004

        object_id = data.get("id")
        if not isinstance(object_id, str) or not object_id.strip():
            logger.error("В ответе VirusTotal отсутствует корректное поле data.id.")
            raise ValueError("Поле data.id должно быть непустой строкой.")

        object_type = data.get("type")
        if not isinstance(object_type, str) or object_type != expected_type:
            logger.error("Тип объекта в ответе VirusTotal не соответствует коллекции.")
            raise ValueError(f"Поле data.type должно иметь значение {expected_type}.")
        return payload

    def get_ip_report(self, ip: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal об IP-адресе."""
        normalized_ip = self._validate_ip(ip)
        if "%" in normalized_ip:
            raise ValueError(
                "IP-адрес для запроса VirusTotal не должен содержать зону."
            )
        full_url = self._report_url(
            self._configuration.url_ip, "ip_addresses", normalized_ip
        )
        return self._request(full_url)

    def get_domain_report(self, domain: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal о доменном имени."""
        normalized_domain = self._validate_domain(domain)
        full_url = self._report_url(
            self._configuration.url_domain, "domains", normalized_domain
        )
        return self._request(full_url)

    def get_file_report(self, file_hash: str) -> dict[str, Any] | None:
        """Получает отчёт VirusTotal о файле по его хешу."""
        normalized_hash = self._validate_hash(file_hash)
        full_url = self._report_url(
            self._configuration.url_hash, "files", normalized_hash
        )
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

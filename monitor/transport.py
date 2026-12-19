"""HTTP без перенаправлений, с ограничением времени и размера тела."""

import json
import time

import requests


class HTTPFailure(Exception):
    """Код сбоя HTTP и необязательная рекомендация о повторе."""

    def __init__(self, status, after=None):
        """Принимает зависимости HTTPFailure для текущей операции.

        Args:
            status: Код состояния.
            after: Значение Retry-After.
        """
        super().__init__(str(status))
        self.status = status
        self.after = after


def bounded(session, method, url, c, deadline, **kwargs):
    """Читает поток частями без редиректов и превышения срока.

    Args:
        session: Объект сеанса.
        method: Метод HTTP.
        url: Адрес сервиса.
        c: Проверенные настройки.
        deadline: Предельное время запроса.
        kwargs: Параметры запроса.

    Returns:
        Проверенный ответ.

    Raises:
        HTTPFailure: Неприемлемый статус сервиса.
    """
    left = deadline - time.monotonic()
    if left <= 0:
        raise requests.Timeout()
    with session.request(
        method,
        url,
        stream=True,
        allow_redirects=False,
        verify=True,
        timeout=(min(left, c.connect), min(left, c.read)),
        **kwargs,
    ) as r:
        if r.status_code != 200 and r.status_code != 404:
            raise HTTPFailure(r.status_code, r.headers.get("Retry-After"))
        body = bytearray()
        for part in r.iter_content(16384):
            if time.monotonic() > deadline:
                raise requests.Timeout()
            if len(body) + len(part) > c.response_bytes:
                raise ValueError("Размер ответа")
            body.extend(part)
        from .events import finite_float, unique_pairs

        data = json.loads(
            body,
            object_pairs_hook=unique_pairs,
            parse_constant=finite_float,
            parse_float=finite_float,
        )
        if r.status_code == 404:
            if data.get("error", {}).get("code") == "NotFoundError":
                return None
            raise HTTPFailure(404)
        return data

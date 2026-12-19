"""Внешним каналам доступны только краткий ID и уровень."""

import json
import re
import time
from urllib.parse import urlsplit

import requests

from .models import digest
from .risk import LEVELS


def post(channel, text, c, env):
    """Передаёт текст в разрешённый канал с ограничением размера ответа.

    Args:
        channel: Канал доставки.
        text: Текст сообщения.
        c: Проверенные настройки.
        env: Локальные параметры каналов без записи в журнал.
    """
    if channel == "telegram":
        token = env.get("TELEGRAM_TOKEN", "")
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Токен")
        url = "https://api.telegram.org/bot" + token + "/sendMessage"
        body = {"chat_id": env["TELEGRAM_CHAT"], "text": text}
    else:
        url = env["WEBHOOK_URL"]
        u = urlsplit(url)
        if (
            u.scheme != "https"
            or not c.webhook_host
            or u.netloc != c.webhook_host
            or u.username
            or u.password
            or u.port
            or u.fragment
            or not re.fullmatch(r"[a-z0-9.-]+", c.webhook_host)
        ):
            raise ValueError("Адрес")
        body = {"text": text}
    error: requests.RequestException
    try:
        return _send(channel, url, body, c)
    except requests.ConnectTimeout:
        error = requests.ConnectTimeout("Нет соединения с каналом")
    except requests.Timeout:
        error = requests.Timeout("Истекло время доставки")
    except requests.RequestException:
        error = requests.RequestException("Ошибка доставки")
    raise error


def _send(channel, url, body, c):
    """Читает ответ в пределах лимита, не передавая адрес в диагностику."""
    with requests.Session() as s:
        s.trust_env = False
        with s.post(
            url,
            json=body,
            allow_redirects=False,
            timeout=(c.connect, c.read),
            stream=True,
        ) as resp:
            if channel == "telegram" and 200 <= resp.status_code < 300:
                buf = bytearray()
                for part in resp.iter_content(min(c.response_bytes + 1, 16384)):
                    if len(buf) + len(part) > c.response_bytes:
                        return 400
                    buf.extend(part)
                payload = json.loads(buf)
                if not isinstance(payload, dict) or payload.get("ok") is not True:
                    return 400
            return resp.status_code


class Notifier:
    """Контролирует порог, лимиты и повторную доставку по каналам."""

    def __init__(self, db, c, env, send=post):
        """Принимает зависимости Notifier для текущей операции.

        Args:
            db: Открытое соединение SQLite.
            c: Проверенные настройки.
            env: Локальные параметры каналов без записи в журнал.
            send: Функция доставки.
        """
        self.db = db
        self.c = c
        self.env = env
        self.send = send

    def deliver(self, item):
        """Проверяет допустимость доставки и сохраняет исход каждой попытки.

        Args:
            item: Карточка инцидента.

        Returns:
            Состояния каналов.
        """
        c = self.c
        db = self.db
        results = {}
        level = item["risk"]["level"]
        if (
            c.mode not in ("ONLINE", "REFRESH")
            or c.synthetic
            or level not in LEVELS
            or LEVELS.index(level) < LEVELS.index(c.notify_min)
        ):
            return results
        for channel in ("telegram", "webhook"):
            if not getattr(c, channel):
                continue
            try:
                msg = c.template.format(id=item["id"][:12], level=level)
            except ValueError, KeyError, IndexError:
                results[channel] = "FAILED"
                continue
            key = digest(item["id"], level, channel)
            now = time.time()
            with db:
                if (
                    db.execute(
                        "SELECT count(*) FROM notification_history WHERE channel=? AND stamp>?",
                        (channel, now - 60),
                    ).fetchone()[0]
                    >= c.notify_limit
                ):
                    results[channel] = "LIMIT"
                    continue
                if not db.execute(
                    "INSERT OR IGNORE INTO notification_history VALUES(?,?,?,?,?)",
                    (key, item["id"], now, channel, "PENDING"),
                ).rowcount:
                    results[channel] = "DUPLICATE"
                    continue
            state = "FAILED"
            for attempt in range(c.notify_retries + 1):
                try:
                    code = self.send(channel, msg, c, self.env)
                    if 200 <= code < 300:
                        state = "SENT"
                        break
                    if code not in (502, 503, 504):
                        break
                except requests.ConnectTimeout:
                    state = "TIMEOUT"
                except requests.Timeout:
                    state = "TIMEOUT"
                    break
                except (
                    requests.RequestException,
                    ValueError,
                    TypeError,
                    KeyError,
                    AttributeError,
                ):
                    state = "FAILED"
                    break
                if attempt < c.notify_retries:
                    time.sleep(min(2**attempt, 4))
            with db:
                db.execute(
                    "UPDATE notification_history SET status=? WHERE id=?", (state, key)
                )
            results[channel] = state
        return results

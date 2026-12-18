"""Внешний профиль отделён от плоской модели параметров конвейера."""

import json

from .rules import DEFAULTS
from .settings import Settings, read_json

SECTIONS = {
    "analysis": "log mode sensor synthetic extraction priorities overlap batch max_bytes max_line max_events poll",
    "storage": "output database runs retention_days",
    "inventory": "inventory",
    "integrations": "fixture vt vulners vt_url vulners_url allowlist denylist excluded_indicators trusted_domains trusted_networks protected_assets internal_domain_suffixes ttl cache_limit retries delay multiplier max_delay connect read deadline response_bytes failures recovery",
    "correlation": "windows",
    "risk": "weights scores asset_scores group_scores history_scores history_bounds vuln_weights confidence_weights levels",
    "response": "telegram webhook webhook_host notify_min notify_limit notify_retries template firewall_lab lab_networks min_confidence min_completeness",
    "logging": "file_logging log_level log_bytes backups console color",
}


def profile(c: Settings) -> dict:
    """Сериализует все поддерживаемые параметры по разделам."""
    values = c.model_dump(mode="json")
    result = {
        name: {k: values[k] for k in keys.split()} for name, keys in SECTIONS.items()
    }
    result["inventory"] = {"path": c.inventory}
    result["detectors"] = {
        k: opts | c.detectors.get(k, {}) for k, opts in DEFAULTS.items()
    }
    return result


def profile_json(c: Settings) -> str:
    """Возвращает переносимый UTF-8 JSON без переменных окружения."""
    return json.dumps(profile(c), ensure_ascii=False, indent=2) + "\n"


def load_profile(path) -> dict:
    """Проверяет принадлежность ключей разделам до применения CLI-переопределений.

    Args:
        path: Путь к пользовательскому JSON.
    Returns:
        Параметры для валидации Settings.
    Raises:
        ValueError: Неизвестный раздел или неверная структура.
    """
    raw = read_json(path)
    if not isinstance(raw, dict):
        raise TypeError("Ожидается профиль")
    result = {}
    for section, fields in raw.items():
        if not isinstance(fields, dict):
            raise TypeError("Ожидается объект")
        if section == "detectors":
            result[section] = fields
        elif section == "inventory" and not fields.keys() - {"path"}:
            result["inventory"] = fields.get("path", "")
        elif (
            section not in SECTIONS
            or section == "inventory"
            or fields.keys() - set(SECTIONS[section].split())
        ):
            raise ValueError("Недопустимый параметр профиля")
        else:
            result.update(fields)
    return result

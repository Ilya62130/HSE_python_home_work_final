"""Проверка локальных параметров. Секреты не входят в модель."""

import json
from ipaddress import ip_network
from pathlib import Path
from string import Formatter
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    PositiveInt,
    model_validator,
)

from .indicators import canonical


class Strict(BaseModel):
    """Общие ограничения схемы без автоматического приведения типов."""

    model_config = ConfigDict(
        extra="forbid", allow_inf_nan=False, strict=True, hide_input_in_errors=True
    )


Importance = Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {"UNKNOWN": 0, "LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 100}


class SoftwareProduct(Strict):
    """Установка продукта. Только версия разрешает проверку применимости."""

    vendor: str
    product: str
    category: Literal[
        "OS",
        "APPLICATION",
        "SERVICE",
        "DATABASE",
        "LIBRARY",
        "FIRMWARE",
        "SECURITY",
        "OTHER",
    ]
    version: str = ""
    cpe: str = ""
    installed_at: str = ""
    description: str = ""

    @model_validator(mode="after")
    def normalize(self):
        """Приводит имена к единому ключу и проверяет CPE."""
        self.vendor = self.vendor.strip().casefold()
        self.product = self.product.strip().casefold()
        self.version = self.version.strip()
        if not self.vendor or not self.product:
            raise ValueError("Пустое название")
        if self.cpe:
            canonical("cpe", self.cpe)
            parts = self.cpe.split(":")
            if self.cpe.startswith("cpe:2.3:"):
                if len(parts) != 13 or not all(parts):
                    raise ValueError("CPE 2.3")
            elif len(parts) < 4:
                raise ValueError("CPE")
        return self

    @property
    def key(self) -> str:
        """Ключ программного продукта, общий для одинаковых установок."""
        return f"{self.vendor}:{self.product}:{self.version}"


class Asset(Strict):
    """Объект учёта. У старой схемы идентификатор зависит от канонического IP."""

    asset_id: str = ""
    name: str = ""
    type: str = ""
    ip_addresses: list[str] = []
    ip: str = ""
    host: str = ""
    category: str = ""
    mac_addresses: list[str] = []
    hostname: str = ""
    fqdn: str = ""
    description: str = ""
    purpose: str = ""
    department: str = ""
    owner: str = ""
    responsible: str = ""
    location: str = ""
    network_zone: str = ""
    cia: dict[Literal["C", "I", "A"], Importance] = {}
    exposure: Literal["public", "internal", "unknown"] = "unknown"
    importance: Importance = "UNKNOWN"
    importance_reason: str = ""
    software: list[SoftwareProduct] = []

    @model_validator(mode="before")
    @classmethod
    def legacy(cls, raw):
        """Совместимость ограничена старой записью с единственным ip."""
        if isinstance(raw, dict) and "ip" in raw:
            if "ip_addresses" in raw or "type" in raw:
                raise ValueError("Смешаны схемы актива")
            if isinstance(raw.get("software"), list):
                raw = raw | {
                    "software": [
                        {"category": "OTHER", **sw} if isinstance(sw, dict) else sw
                        for sw in raw["software"]
                    ]
                }
        return raw

    @property
    def computed(self) -> Importance:
        """Наибольшая из известных оценок CIA."""
        return max(self.cia.values(), key=lambda x: RANK[x], default="UNKNOWN")

    @property
    def rating(self) -> dict:
        """Сохраняет происхождение итоговой оценки для карточки инцидента."""
        source = (
            "Неизвестно"
            if self.importance == "UNKNOWN"
            else "Вручную"
            if self.computed == "UNKNOWN"
            else "CIA"
            if self.importance == self.computed
            else "Переопределение"
        )
        return {
            "source": source,
            "cia": self.cia,
            "partial": sum(x != "UNKNOWN" for x in self.cia.values()) < 3,
            "computed": self.computed,
            "reason": self.importance_reason,
        }

    @model_validator(mode="after")
    def validate_asset(self):
        """Проверяет обязательные поля, адреса и расхождение CIA с ручной оценкой."""
        old = "ip" in self.model_fields_set
        if old:
            self.ip = canonical("ip", self.ip).value
            self.ip_addresses = [self.ip]
            self.asset_id = self.asset_id.strip() or "IP-" + self.ip
            self.name = self.host or self.ip
            self.type = self.category or "OTHER"
        elif not (
            self.asset_id.strip()
            and self.name.strip()
            and self.type.strip()
            and self.ip_addresses
        ):
            raise ValueError("Требуются asset_id, name, type, ip_addresses")
        self.asset_id = self.asset_id.strip()
        self.ip_addresses = [canonical("ip", ip).value for ip in self.ip_addresses]
        if len(set(self.ip_addresses)) != len(self.ip_addresses):
            raise ValueError("Повтор адреса")
        keys = [sw.key for sw in self.software]
        if len(keys) != len(set(keys)):
            raise ValueError("Повтор ПО")
        if self.importance == "UNKNOWN":
            self.importance = self.computed
        elif (
            not old
            and self.computed not in ("UNKNOWN", self.importance)
            and not self.importance_reason.strip()
        ):
            raise ValueError("Укажите importance_reason")
        return self


class Budget(Strict):
    """Независимые лимиты запросов по времени и запуску."""

    minute: PositiveInt = 4
    day: PositiveInt = 500
    run: PositiveInt = 1
    enabled: bool = True


class RunOptions(Strict):
    """Имя каталога и предел хранения запусков."""

    directory: str = Field(default="runs", pattern=r"^[a-zA-Z0-9_-]{1,48}$")
    max_saved_runs: PositiveInt = 100


class Settings(Strict):
    """Проверенные параметры конвейера после разбора профиля."""

    runs: RunOptions = Field(default_factory=RunOptions)
    overlap: int = Field(default=2000, ge=0, le=50000)
    batch: PositiveInt = 5000
    telegram: bool = False
    webhook: bool = False
    webhook_host: str = ""
    notify_min: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    notify_limit: PositiveInt = 5
    notify_retries: int = Field(default=1, ge=0, le=3)
    template: str = "Suricata {id} {level}"
    firewall_lab: bool = False
    lab_networks: list[str] = []
    min_confidence: float = Field(default=80, ge=0, le=100)
    min_completeness: float = Field(default=75, ge=0, le=100)
    file_logging: bool = True

    log: str = "data/eve_training_v3.json"
    output: str = "output"
    database: str = "output/state.sqlite"
    inventory: str = ""
    fixture: str = ""
    synthetic: bool = False
    sensor: str = "local"
    mode: Literal["OFFLINE", "ONLINE", "CACHE_ONLY", "REFRESH"] = "OFFLINE"
    extraction: Literal["ALERTS", "ANOMALIES", "SUSPICIOUS", "ALL"] = "SUSPICIOUS"
    allowlist: list[str] = []
    denylist: list[str] = []
    excluded_indicators: list[str] = []
    trusted_domains: list[str] = []
    trusted_networks: list[str] = []
    protected_assets: list[str] = []
    internal_domain_suffixes: list[str] = [
        "internal",
        "local",
        "localhost",
        "home.arpa",
        "test",
        "example",
        "invalid",
        "arpa",
        "corp",
        "lan",
        "onion",
    ]
    detectors: dict[str, dict] = {}
    priorities: list[str] = [
        "severity1",
        "severity2",
        "multiple",
        "dns_beaconing",
        "dns_dga",
        "high_entropy_domains",
        "horizontal_port_scan",
        "vertical_port_scan",
        "dns_flood_fixed_window",
        "dns_flood_sliding_window",
        "dns_nxdomain",
        "long_dns_names",
    ]
    vuln_weights: dict[str, PositiveFloat] = {"B": 50, "E": 25, "X": 15, "K": 10}
    scores: dict[str, float] = {
        "long_dns_names": 25,
        "high_entropy_domains": 40,
        "dns_flood_fixed_window": 45,
        "dns_flood_sliding_window": 45,
        "dns_nxdomain": 45,
        "vertical_port_scan": 55,
        "horizontal_port_scan": 60,
        "dns_dga": 65,
        "dns_beaconing": 75,
        "severity1": 90,
        "severity2": 65,
        "severity3": 40,
        "severity4": 20,
    }
    weights: dict[str, PositiveFloat] = {
        "S": 30,
        "T": 25,
        "V": 20,
        "A": 10,
        "C": 10,
        "H": 5,
    }
    confidence_weights: list[PositiveFloat] = [30, 25, 20, 15, 10]
    asset_scores: dict[str, float] = {
        "LOW": 25,
        "MEDIUM": 50,
        "HIGH": 75,
        "CRITICAL": 100,
    }
    group_scores: list[float] = [0, 35, 60, 80, 100]
    history_scores: list[float] = [0, 25, 50, 75, 100]
    history_bounds: list[int] = [1, 2, 4, 10]
    levels: list[float] = [25, 50, 75]
    windows: dict[str, PositiveInt] = {
        "network": 300,
        "dns": 900,
        "scan": 300,
        "c2": 3600,
        "multi": 3600,
        "repeat": 86400,
        "history": 2592000,
    }
    max_bytes: PositiveInt = 67108864
    max_line: PositiveInt = 1048576
    max_events: PositiveInt = 120000
    poll: PositiveFloat = 5
    vt: Budget = Budget()
    vulners: Budget = Budget(minute=1, day=10)
    vt_url: Literal["https://www.virustotal.com/api/v3"] = (
        "https://www.virustotal.com/api/v3"
    )
    vulners_url: Literal["https://vulners.com/api"] = "https://vulners.com/api"
    ttl: dict[str, PositiveInt] = {
        "ip": 86400,
        "domain": 86400,
        "hash": 604800,
        "cve": 86400,
        "software": 86400,
        "cpe": 86400,
        "not_found": 21600,
    }
    cache_limit: PositiveInt = 10000
    retries: int = Field(default=3, ge=0, le=5)
    delay: PositiveFloat = 1
    multiplier: PositiveFloat = 2
    max_delay: PositiveFloat = 30
    connect: PositiveFloat = 5
    read: PositiveFloat = 15
    deadline: PositiveFloat = 60
    response_bytes: PositiveInt = 10485760
    failures: PositiveInt = 5
    recovery: PositiveInt = 60
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_bytes: PositiveInt = 5000000
    backups: PositiveInt = 5
    retention_days: PositiveInt = 30
    console: bool = True
    color: bool = True

    @model_validator(mode="after")
    def validate_options(self):
        """Проверяет согласованность порогов и политик."""
        if not all(path.strip() for path in (self.log, self.output, self.database)):
            raise ValueError("Пустой путь")
        if (
            len(self.levels) != 3
            or not 0 < self.levels[0] < self.levels[1] < self.levels[2] <= 100
        ):
            raise ValueError("Границы риска")
        for key in (
            "weights",
            "asset_scores",
            "vuln_weights",
            "scores",
            "ttl",
            "windows",
        ):
            if set(getattr(self, key)) != set(type(self).model_fields[key].default):
                raise ValueError(key)
        if len(self.confidence_weights) != 5 or any(
            not 0 <= v <= 100 for v in self.scores.values()
        ):
            raise ValueError("Веса")
        for seq in (self.group_scores, self.history_scores):
            if len(seq) != 5 or sorted(seq) != seq or not 0 <= seq[0] <= seq[-1] <= 100:
                raise ValueError("Шкала")
        if (
            len(set(self.history_bounds)) != 4
            or sorted(self.history_bounds) != self.history_bounds
            or self.history_bounds[0] < 1
        ):
            raise ValueError("История")
        if any(not 0 <= x <= 100 for x in self.asset_scores.values()):
            raise ValueError("Актив")
        if self.vt.minute > 4 or self.vt.day > 500:
            raise ValueError("Квота Public VT")
        if (
            self.max_line > 4194304
            or self.max_events > 500000
            or self.max_bytes > 268435456
        ):
            raise ValueError("Лимит ресурсов")
        if self.multiplier > 10 or self.delay > 60 or self.max_delay > 120:
            raise ValueError("Предел ожидания")
        if (
            not self.template.strip()
            or any(
                field is not None and (field not in {"id", "level"} or fmt or conv)
                for _, field, fmt, conv in Formatter().parse(self.template)
            )
            or len(self.template) > 512
        ):
            raise ValueError("Шаблон")
        for x in self.trusted_networks:
            ip_network(x, strict=False)
        if self.fixture and (not self.synthetic or self.mode != "OFFLINE"):
            raise ValueError("Фикстуры только для офлайн-демонстрации")
        import pandas as pd

        from .rules import DEFAULTS

        for rule, options in self.detectors.items():
            if rule not in DEFAULTS or options.keys() - DEFAULTS[rule].keys():
                raise ValueError("Параметр правила")
            for name, value in options.items():
                if name == "window":
                    if not isinstance(value, str) or not pd.Timedelta(0) < pd.Timedelta(
                        value
                    ) <= pd.Timedelta("30D"):
                        raise ValueError("Окно")
                elif (
                    type(value) not in (int, float)
                    or value < 0
                    or (not value and name != "max_coefficient_variation")
                    or (type(DEFAULTS[rule][name]) is int and type(value) is not int)
                    or ("ratio_threshold" in name and value > 1)
                ):
                    raise ValueError("Порог")
        for network in self.lab_networks:
            ip_network(network)

        for suffix in self.internal_domain_suffixes + self.trusted_domains:
            canonical("domain", suffix.lstrip("."))
        if self.detectors.keys() - self.scores.keys():
            raise ValueError("Неизвестный детектор")
        return self


def local(path: str | Path) -> Path:
    """Проверяет каждый компонент локального пути.

    Args:
        path: Локальный путь.

    Returns:
        Путь без сетевого префикса, ссылок и переходов к родителю.

    Raises:
        ValueError: Запрещённый путь.
    """
    p = Path(path)
    if (
        ".." in p.parts
        or str(p).startswith(("//", chr(92) * 2))
        or any(x.is_symlink() or x.is_junction() for x in (p, *p.parents))
    ):
        raise ValueError("Недопустимый путь")
    return p


def read_json(path):
    """Ограничивает размер входного JSON и проверяет ключи.

    Args:
        path: Локальный путь.

    Returns:
        Разобранный документ.
    """
    p = local(path)
    if p.stat().st_size > 4194304:
        raise ValueError("Размер JSON")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ConfigurationError(
                    f"Повтор ключа {key!r} в {p.name}, позиция {len(result) + 1} в объекте"
                )
            result[key] = value
        return result

    return json.loads(p.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


class ConfigurationError(ValueError):
    """Диагностика структуры без содержимого полей."""


def inventory(c) -> dict[str, Asset]:
    """Индексирует каждый адрес, не перезаписывая конфликтующие записи."""
    items = read_json(c.inventory) if c.inventory else []
    if not isinstance(items, list):
        raise ConfigurationError("Реестр должен быть массивом")
    ids: dict[str, int] = {}
    positions: dict[str, int] = {}
    result = {}
    for n, item in enumerate(items, 1):
        try:
            asset = Asset.model_validate(item)
        except ValueError as exc:
            raise ConfigurationError(f"Ошибка записи {n}: {exc}") from None
        if asset.asset_id in ids:
            raise ConfigurationError(
                f"Конфликт ID в записях {ids[asset.asset_id]} и {n}"
            )
        ids[asset.asset_id] = n
        for ip in asset.ip_addresses:
            if ip in positions:
                raise ConfigurationError(f"Конфликт IP в записях {positions[ip]} и {n}")
            positions[ip] = n
            result[ip] = asset
    return result

"""Проверка локальных параметров. Секреты не входят в модель."""

import json
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    PositiveInt,
    model_validator,
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False, strict=True)


class SoftwareProduct(Strict):
    vendor: str
    product: str
    version: str
    cpe: str = ""


class Asset(Strict):
    ip: str
    host: str = ""
    purpose: str = ""
    owner: str = ""
    category: str = ""
    cia: dict[str, str] = {}
    importance: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] = "UNKNOWN"
    software: list[SoftwareProduct] = []


class Budget(Strict):
    minute: PositiveInt = 4
    day: PositiveInt = 500
    run: PositiveInt = 1
    enabled: bool = True


class Settings(Strict):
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
    extended: bool = False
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
    charts: bool = True

    @model_validator(mode="after")
    def validate_options(self):
        if (
            len(self.levels) != 3
            or not 0 < self.levels[0] < self.levels[1] < self.levels[2] <= 100
        ):
            raise ValueError("Границы риска")
        for key in ("weights", "scores", "ttl", "windows"):
            if set(getattr(self, key)) != set(type(self).model_fields[key].default):
                raise ValueError(key)
        if len(self.confidence_weights) != 5 or any(
            not 0 <= v <= 100 for v in self.scores.values()
        ):
            raise ValueError("Веса")
        for x in self.trusted_networks:
            ip_network(x, strict=False)
        if self.fixture and (not self.synthetic or self.mode != "OFFLINE"):
            raise ValueError("Фикстуры только для офлайн-демонстрации")
        if self.detectors.keys() - self.scores.keys():
            raise ValueError("Неизвестный детектор")
        return self


def local(path: str | Path) -> Path:
    p = Path(path)
    if (
        ".." in p.parts
        or str(p).startswith(("//", chr(92) * 2))
        or any(x.is_symlink() or x.is_junction() for x in (p, *p.parents))
    ):
        raise ValueError("Недопустимый путь")
    return p


def read_json(path):
    p = local(path)
    if p.stat().st_size > 4194304:
        raise ValueError("Размер JSON")
    return json.loads(p.read_text(encoding="utf-8-sig"))


def inventory(c):
    return {
        str(ip_address(a.ip)): a
        for a in map(
            Asset.model_validate, read_json(c.inventory) if c.inventory else []
        )
    }

"""Стабильные идентификаторы и типизированные результаты."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256


def utc() -> str:
    return datetime.now(UTC).isoformat()


def digest(*values) -> str:
    return sha256(
        json.dumps(values, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
    ).hexdigest()


class SourceStatus(StrEnum):
    SUCCESS = "SUCCESS"
    NOT_FOUND = "NOT_FOUND"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
    ERROR = "ERROR"
    RATE_LIMITED = "RATE_LIMITED"
    UNAUTHORIZED = "UNAUTHORIZED"
    SKIPPED = "SKIPPED"
    STALE = "STALE"
    INVALID = "INVALID"
    DISABLED = "DISABLED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class Indicator:
    kind: str
    value: str
    role: str
    registered: str | None = None

    @property
    def key(self):
        return self.kind + ":" + self.value


@dataclass(frozen=True, slots=True)
class Evidence:
    id: str
    time: str
    flow: str
    src: str
    dst: str
    event: str
    indicators: tuple[Indicator, ...]


@dataclass(frozen=True, slots=True)
class Detection:
    rule: str
    evidence: tuple[str, ...]
    metrics: dict
    thresholds: dict
    reason: str
    version: str = "1"


@dataclass(frozen=True, slots=True)
class ThreatIntelligence:
    provider: str
    key: str
    status: str
    data: dict
    fetched: str
    origin: str


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    score: float | None
    level: str
    confidence: float
    completeness: float
    factors: dict
    weights: dict
    contributions: dict
    missing: list
    inapplicable: list
    confidence_parts: list
    calculated: str
    formula: str = "expert-1"


@dataclass(frozen=True, slots=True)
class ResponseDecision:
    level: str
    action: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class ResponseResult:
    decision: ResponseDecision
    outcome: str
    dry_run: bool = True


@dataclass(slots=True)
class Incident:
    id: str
    asset: str
    start: str
    end: str
    evidence: list[str]
    detections: list[Detection]
    indicators: list[str]
    correlations: dict
    mitre: dict
    risk: RiskAssessment
    response: ResponseResult
    status: str = "OPEN"

"""Стабильные идентификаторы и типизированные результаты."""

import json
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from typing import NotRequired, TypedDict

run_id: ContextVar[str] = ContextVar("run_id", default="")


def utc() -> str:
    """Фиксирует время операции.

    Returns:
        Момент UTC в ISO 8601.
    """
    return datetime.now(UTC).isoformat()


def digest(*values) -> str:
    """Строит устойчивый отпечаток сериализуемых значений.

    Args:
        values: Части идентификатора.

    Returns:
        SHA-256 в шестнадцатеричном виде.
    """
    return sha256(
        json.dumps(values, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
    ).hexdigest()


class SourceStatus(StrEnum):
    """Доступность источника отдельно от вердикта об угрозе."""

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
    """Каноническое значение и его роль в свидетельстве."""

    kind: str
    value: str
    role: str
    registered: str | None = None

    @property
    def key(self):
        """Строит ключ дедупликации без сетевой роли.

        Returns:
            Тип и значение индикатора.
        """
        return self.kind + ":" + self.value


@dataclass(frozen=True, slots=True)
class Evidence:
    """Свидетельство EVE с временем, направлением и привязкой к потоку."""

    id: str
    time: str
    flow: str
    src: str
    dst: str
    event: str
    indicators: tuple[Indicator, ...]
    sensor: str = ""
    direction: str = ""
    signature: str = ""
    product: str = ""


@dataclass(frozen=True, slots=True)
class Detection:
    """Срабатывание с порогами, измерениями и ссылками на события."""

    rule: str
    evidence: tuple[str, ...]
    metrics: dict
    thresholds: dict
    reason: str
    version: str = "1"


@dataclass(frozen=True, slots=True)
class ThreatIntelligence:
    """Ответ с источником, временем и статусом."""

    provider: str
    key: str
    status: str
    data: dict
    fetched: str
    origin: str


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    """Снимок факторов до округления, включая оценки вместо пропусков."""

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
    formula: str = "expert-1.1"
    levels: list[float] = field(default_factory=list)
    confidence_weights: list[float] = field(default_factory=list)
    sources: dict = field(default_factory=dict)
    estimated: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ResponseDecision:
    """Рекомендация, не подтверждающая исполнение."""

    level: str
    action: str
    recommendation: str


@dataclass(frozen=True, slots=True)
class ResponseResult:
    """Итог регистрации или имитации."""

    decision: ResponseDecision
    outcome: str
    dry_run: bool = True


@dataclass(slots=True)
class Incident:
    """Связанные свидетельства, участники и сохранённая оценка."""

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
    participants: list[dict] = field(default_factory=list)
    selection: str = ""
    vulnerabilities: list[dict] = field(default_factory=list)


class ProcessingStatistics(TypedDict, total=False):
    """Счётчики попыток, попаданий в кеш и отказов по квоте."""

    local_quota: int
    skipped: int
    hit: int
    miss: int
    vt_requests: int
    vulners_requests: int


class AnalysisResult(TypedDict):
    """Сериализуемый результат одного пакета с диагностикой."""

    skipped_charts: NotRequired[dict]
    log_name: NotRequired[str]
    schema: int
    correlation_version: str
    limitations: list[str]
    version: str
    run: str
    time: str
    synthetic: bool
    sensor: str
    source: str
    mode: str
    input_bytes: int
    input_sha256: str
    count: int
    timeline: dict
    top: dict
    events: dict
    detectors: dict
    indicators: dict
    observations: dict
    statistics: ProcessingStatistics
    sources: dict
    evidence: dict
    incidents: list[dict]
    errors: dict
    elapsed: float

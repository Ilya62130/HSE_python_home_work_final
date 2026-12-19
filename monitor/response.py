"""Решение и имитация разделены. Сеть не изменяется."""

import logging

from .models import ResponseDecision, ResponseResult


class ResponseManager:
    """Разделяет выбор решения и его регистрацию."""

    @staticmethod
    def decide(r):
        """Выбирает рекомендацию по уровню, включая неопределённый.

        Args:
            r: Снимок результата.

        Returns:
            План реагирования.
        """
        action, advice = {
            "LOW": ("LOG", "Сохранить свидетельства"),
            "MEDIUM": ("RECOMMEND", "Сверить актив и журнал"),
            "HIGH": ("NOTIFY", "Уведомить администратора и проверить поток"),
            "CRITICAL": (
                "SIMULATE_BLOCK",
                "Уведомить администратора. Имитация блокировки",
            ),
            "UNKNOWN": ("REVIEW", "Недостаточно данных. Проверить вручную"),
        }[r.level]
        return ResponseDecision(r.level, action, advice)

    @classmethod
    def plan(cls, risk):
        """Предлагает действие без регистрации или сетевых операций."""
        return ResponseResult(cls.decide(risk), "PLANNED")

    @staticmethod
    def execute(iid, d):
        """Записывает решение без управления сетевыми устройствами.

        Args:
            iid: ID инцидента.
            d: Решение или сигнал текущего этапа.

        Returns:
            Результат регистрации или имитации.
        """
        log = logging.getLogger("monitor")
        emit = log.warning if d.level in ("HIGH", "CRITICAL") else log.info
        emit(
            "%s %s %s %s",
            iid,
            d.level,
            d.action,
            d.recommendation,
            extra={"incident_id": iid},
        )
        return ResponseResult(
            d, "SIMULATED" if d.action == "SIMULATE_BLOCK" else "RECORDED"
        )

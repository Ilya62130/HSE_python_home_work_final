"""Решение и имитация разделены. Сеть не изменяется."""

import logging

from .models import ResponseDecision, ResponseResult


class ResponseManager:
    @staticmethod
    def decide(r):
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

    @staticmethod
    def execute(iid, d):
        logging.getLogger("monitor").info("%s %s %s", iid, d.level, d.action)
        return ResponseResult(
            d, "SIMULATED" if d.action == "SIMULATE_BLOCK" else "RECORDED"
        )

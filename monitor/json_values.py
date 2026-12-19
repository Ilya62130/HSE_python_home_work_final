"""Общие проверки чисел и структуры JSON без зависимостей конвейера."""


def unique_pairs(items):
    """Проверяет отсутствие повторяющихся имён в объекте JSON.

    Args:
        items: Входные элементы.

    Returns:
        Словарь уникальных полей.

    Raises:
        ValueError: Обнаружен повтор.
    """
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError("Повтор ключа")
        d[k] = v
    return d


def finite_float(s):
    """Ограничивает числа JSON конечными значениями.

    Args:
        s: Числовая строка.

    Returns:
        Конечное число.

    Raises:
        ValueError: Число выходит за диапазон.
    """
    import math

    n = float(s)
    if not math.isfinite(n):
        raise ValueError("Нечисловое значение")
    return n

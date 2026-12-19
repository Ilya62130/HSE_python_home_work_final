# Соответствие заданию ВШЭ

[Исходное задание](TASK.md) · [Запуск](README.md) · [Пример результата](reports/analysis.html)

Локальный прогон 19 декабря 2026 г., ревизия `fbd7c37`. Чистый клон на Windows, CPython 3.15.3. Все 982 теста пройдены, покрытие строк 95,90%, ветвей 89,87%. Это проверка реализации, окончательную оценку выставляет преподаватель.

| Критерий | Реализация и проверка |
|---|---|
| Источники, 1 | [EVE](monitor/events.py), [VirusTotal](monitor/intelligence.py), [Vulners](monitor/vulners.py). Для подтверждения реального источника нужны авторизованный запрос и origin=api. Демонстрация использует локальные ответы. |
| Анализ, 2 | [Детекторы](suricata/analyzer.py), [тесты журнала](tests/test_training_log.py), `python main.py demo`. Все девять правил и Alert срабатывают на 2 400 событиях. |
| Реагирование, 2 | [Решения](monitor/response.py) и [доставка](monitor/notify.py). Регистрация и имитация отделены от отправки. Проверка в [тестах каналов](tests/test_release_channels.py). |
| JSON или CSV, 1 | [Результат](reports/analysis.json), [реестр](reports/incidents.csv). 11 инцидентов с баллами, уровнями и решениями. |
| PNG, 1 | [Типы событий](reports/charts/events.png). |
| Описание, 1 | [Сценарии, скриншот и команды](README.md), [порядок работы](docs/USER_GUIDE.md). |
| А, 1 при выполненной базе | [Корреляция](monitor/correlation.py), [формула](docs/ALGORITHMS.md), [разные действия](monitor/response.py), [риск](reports/charts/risk.png). LOW 1, MEDIUM 4, HIGH 3, CRITICAL 3. |
| Б, 1 при выполненной базе | [JSON](config.full.example.json), [CLI и logging](monitor/cli.py), [интеграционные проверки](tests/test_integration.py), [контроль ошибок](tests/test_stability.py). |

Для повторения после установки зависимостей разработки выполните `python -m pytest -q`, `python main.py demo --plain` и `python main.py demo --scenario training`. Прогон с покрытием и проверка зависимостей описаны в [Windows CI](.github/workflows/windows.yml). Блоки А и Б засчитываются только целиком при 8/8 за базу. Доступ преподавателя, фактическое представление работы и сдача через LMS проверяются отдельно.

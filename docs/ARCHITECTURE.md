# Архитектура и хранение

[Вход CLI](../monitor/cli.py) проверяет профиль и отделяет служебные команды от анализа. [Демонстрация](../monitor/demo.py) подготавливает синтетические данные и передаёт их тому же [ApplicationPipeline](../monitor/pipeline.py). В потоковом режиме [watch](../monitor/watch.py) читает только полные строки. Смещение, поколение файла и отпечаток границы защищают от повторной обработки после перезапуска. Успешный экспорт предшествует сдвигу позиции. Контекст по умолчанию содержит до 2 000 строк, поэтому очень длинное окно на границе пакетов может быть неполным.

```mermaid
sequenceDiagram
 participant CLI
 participant P as ApplicationPipeline
 participant TI as ThreatIntelligenceManager
 participant C as CorrelationEngine
 participant DB as IncidentRepository
 CLI->>P: Профиль и пакет
 P->>P: Нормализация и детекторы
 P->>TI: Очередь уникальных индикаторов
 TI-->>P: Вердикты, время и происхождение
 P->>C: Сигналы и свидетельства
 C->>DB: История до начала инцидента
 DB-->>C: Число совпадений
 C-->>P: Инциденты и план
 P->>DB: Результаты и статусы
 P-->>CLI: Снимок для публикации
```

[events](../monitor/events.py) восстанавливает свидетельства агрегатов по исходным строкам таблицы pandas. [IOCExtractor](../monitor/indicators.py) разделяет значение и роль, IOCPolicy проверяет разрешения. [Менеджер TI](../monitor/intelligence.py) использует локальные ответы, кеш с TTL, бюджет и временное отключение источника. [HTTP-транспорт](../monitor/transport.py) ограничивает размер, время и перенаправления. Общая проверка JSON вынесена в [json_values](../monitor/json_values.py), пороги — в [rules](../monitor/rules.py).

[Корреляция](../monitor/correlation.py) использует [выбор участников](../monitor/participants.py), [контекст версий](../monitor/context.py), RiskScorer и план ResponseManager. Регистрация действий и вызов Notifier происходят в конвейере. Представление Rich, HTML и CSV читают сохранённое решение. Подробные формулы приведены в [алгоритмах](ALGORITHMS.md).

```mermaid
flowchart TD
 A[Снимок] --> B[analysis_runs]
 A --> I[incidents]
 I --> H[incident_history]
 I --> E[incident_evidence]
 I --> N[notification_history]
 A --> R[RunManager]
 R --> F[Файлы и SHA256SUMS]
 F --> K[run_catalog с отпечатком]
```

[SQLite](../monitor/store.py) хранит также источники инцидентов, кеш, позиции чтения и локальные попытки. Профили одного ключа разделяют окна в `.suricataloganalyzer/quotas.sqlite` домашнего каталога. Изменение операторского статуса не меняет готовый снимок. Кеш заменяем, история запусков проверяется по отпечатку. [RunManager](../monitor/runs.py) фиксирует RUNNING, COMPLETED, FAILED или INTERRUPTED. Мониторинг группирует снимки в `snapshots/000001` и далее. [Очистка](../monitor/retention.py) проверяет каталог, разрешённые пути и контрольные суммы. Новая версия не восстанавливает файлы из старых форматов истории.

## Сопровождение

В [Windows CI](../.github/workflows/windows.yml) выполняются Ruff, Mypy, Bandit, pip-audit, тесты с ветвями, сборка пакета, CycloneDX и демонстрация. Пороги строк и ветвей контролирует [coverage_gate](../scripts/coverage_gate.py). Для сравнения времени на машине Windows доступен `python -m scripts.benchmark --help`. Потребление памяти процесса включает импорт, данные, графики и кеш библиотек.

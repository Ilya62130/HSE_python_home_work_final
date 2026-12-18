# Аннотированное дерево репозитория

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

Пути указаны относительно корня репозитория. В составе проекта 56 файлов Python, включая 33 модуля приложения, 22 файла тестового набора и один сценарий измерения производительности. Локальные .env, config.json, .venv, .coverage, кеши, output, dist и рабочие БД создаются локально и не входят в поставку. Политика в [.gitignore](../../.gitignore). Пользовательские настройки .vscode исключены из Git.

## ./

| Путь | Группа | Назначение |
| --- | --- | --- |
| [.env.example](../../.env.example) | Служебный | Образец имён переменных |
| [.gitattributes](../../.gitattributes) | Служебный | Правила текстового преобразования Git |
| [.gitignore](../../.gitignore) | Служебный | Исключения локальных данных |
| [.pre-commit-config.yaml](../../.pre-commit-config.yaml) | Служебный | Хуки Ruff и pytest |
| [ASSIGNMENT_COMPLIANCE.md](../../ASSIGNMENT_COMPLIANCE.md) | Документация | Матрица соответствия требованиям |
| [README.md](../../README.md) | Документация | SuricataLogAnalyzer |
| [TASK.md](../../TASK.md) | Документация | Исходные требования к системе |
| [config.example.json](../../config.example.json) | Эксплуатация | Полная основа локального профиля |
| [config.vt.example.json](../../config.vt.example.json) | Демонстрация | Проверка интеграции VirusTotal |
| [config.vulners.example.json](../../config.vulners.example.json) | Демонстрация | Проверка интеграции Vulners |
| [configuration.py](../../configuration.py) | Эксплуатация | Параметры клиента отчётов VirusTotal. |
| [demo-extended.json](../../demo-extended.json) | Демонстрация | Расширенный демонстрационный сценарий |
| [demo.json](../../demo.json) | Демонстрация | Базовый демонстрационный сценарий |
| [enums.py](../../enums.py) | Эксплуатация | Имена столбцов, типы событий, протоколы и коды DNS в журнале EVE. |
| [main.py](../../main.py) | Эксплуатация | Запуск пакетного анализа или явно указанной команды. |
| [pyproject.toml](../../pyproject.toml) | Служебный | Упаковка и настройки инструментов |
| [requirements.txt](../../requirements.txt) | Служебный | Дополнительные средства разработки и editable-установка |


## .github/workflows/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [.github/workflows/windows.yml](../../.github/workflows/windows.yml) | Служебный | Проверки Windows на GitHub |


## data/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [data/api-check.jsonl](../../data/api-check.jsonl) | Демонстрация | Малый журнал проверки провайдеров |
| [data/assets.example.json](../../data/assets.example.json) | Демонстрация | Синтетический инвентарь активов |
| [data/demo-extended.jsonl](../../data/demo-extended.jsonl) | Демонстрация | Вход расширенного сценария |
| [data/demo.jsonl](../../data/demo.jsonl) | Демонстрация | Вход базового сценария |
| [data/eve_threat_intelligence_metadata.json](../../data/eve_threat_intelligence_metadata.json) | Демонстрация | Метаданные дополнительного набора |
| [data/eve_threat_intelligence_v3.json](../../data/eve_threat_intelligence_v3.json) | Демонстрация | Дополнительный набор EVE |
| [data/eve_training_v3.json](../../data/eve_training_v3.json) | Демонстрация | Основной синтетический журнал EVE |
| [data/eve_training_v3_readme.md](../../data/eve_training_v3_readme.md) | Демонстрация | Синтетический журнал Suricata 8.0.8 с EVE DNS v3 |
| [data/mock-ti.json](../../data/mock-ti.json) | Демонстрация | Ответы двух поставщиков |
| [data/mock-vt.json](../../data/mock-vt.json) | Демонстрация | Ответы VT |


## docs/technical-reference/

[Индекс](README.md) перечисляет все 18 документов. В [каталоге диаграмм](DIAGRAMS.md) есть запись на каждый исходник и доступные SVG/PNG.

## monitor/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [monitor/__init__.py](../../monitor/__init__.py) | Эксплуатация | Прикладной слой анализа EVE. |
| [monitor/cli.py](../../monitor/cli.py) | Эксплуатация | Командный интерфейс без вывода секретов и тел исключений. |
| [monitor/commands.py](../../monitor/commands.py) | Эксплуатация | Локальное администрирование. |
| [monitor/correlation.py](../../monitor/correlation.py) | Эксплуатация | Группировка по общим свидетельствам и контексту потока. |
| [monitor/events.py](../../monitor/events.py) | Эксплуатация | Ограниченный пакет EVE и восстановление свидетельств агрегатов. |
| [monitor/firewall.py](../../monitor/firewall.py) | Эксплуатация | Исполнитель только для ручного запуска в изолированной лаборатории. |
| [monitor/indicators.py](../../monitor/indicators.py) | Эксплуатация | Разбор наблюдаемых значений не требует сетевого разрешения. |
| [monitor/intelligence.py](../../monitor/intelligence.py) | Эксплуатация | Контроль передачи и бюджетов отдельно от обработки вердиктов. |
| [monitor/models.py](../../monitor/models.py) | Эксплуатация | Стабильные идентификаторы и типизированные результаты. |
| [monitor/notify.py](../../monitor/notify.py) | Эксплуатация | Внешним каналам доступны только краткий ID и уровень. |
| [monitor/pipeline.py](../../monitor/pipeline.py) | Эксплуатация | Пакетный анализ с заменяемым транспортом. |
| [monitor/reporting.py](../../monitor/reporting.py) | Эксплуатация | Экспорт отчётов в отдельный каталог с манифестом SHA256. |
| [monitor/response.py](../../monitor/response.py) | Эксплуатация | Решение и имитация разделены. Сеть не изменяется. |
| [monitor/risk.py](../../monitor/risk.py) | Эксплуатация | Экспертная модель. Недоступные данные не превращаются в нулевой риск. |
| [monitor/settings.py](../../monitor/settings.py) | Эксплуатация | Проверка локальных параметров. Секреты не входят в модель. |
| [monitor/store.py](../../monitor/store.py) | Эксплуатация | SQLite. Сохранение свидетельств и переходов жизненного цикла. |
| [monitor/visualization.py](../../monitor/visualization.py) | Эксплуатация | Оформление готовых счётчиков. Визуализация не меняет анализ. |
| [monitor/vulners.py](../../monitor/vulners.py) | Эксплуатация | Vulners Audit v4. Инвентарь остаётся локальным, запрос относится к одному IOC. |
| [monitor/watch.py](../../monitor/watch.py) | Эксплуатация | Чтение только завершённых строк с контрольной точкой после экспорта. |


## reports/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [reports/SHA256SUMS](../../reports/SHA256SUMS) | Демонстрация | Манифест образца |
| [reports/analysis.json](../../reports/analysis.json) | Демонстрация | Снимок образца |
| [reports/events.png](../../reports/events.png) | Демонстрация | Образец графика событий |
| [reports/incidents.csv](../../reports/incidents.csv) | Демонстрация | Реестр образца |
| [reports/risk.png](../../reports/risk.png) | Демонстрация | Образец графика риска |


## scripts/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [scripts/benchmark.py](../../scripts/benchmark.py) | Служебный | Автономный замер из корня проекта через python -m scripts.benchmark. |


## suricata/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [suricata/__init__.py](../../suricata/__init__.py) | Эксплуатация | Публичные классы для работы с журналом Suricata. |
| [suricata/analyzer.py](../../suricata/analyzer.py) | Эксплуатация | Статистика событий Suricata и детекторы аномалий DNS. |
| [suricata/normalizer.py](../../suricata/normalizer.py) | Эксплуатация | Нормализация событий журнала Suricata. |
| [suricata/reader.py](../../suricata/reader.py) | Эксплуатация | Чтение журнала Suricata EVE JSON Lines. |


## tests/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [tests/conftest.py](../../tests/conftest.py) | Тесты | Сетевой запрет и DNS-фикстура |
| [tests/test_analyzer.py](../../tests/test_analyzer.py) | Тесты | Копии и статистика |
| [tests/test_configuration.py](../../tests/test_configuration.py) | Тесты | Параметры VT |
| [tests/test_dns_detectors.py](../../tests/test_dns_detectors.py) | Тесты | Семь правил DNS |
| [tests/test_enums.py](../../tests/test_enums.py) | Тесты | Константы EVE |
| [tests/test_extended.py](../../tests/test_extended.py) | Тесты | Расширенная обработка |
| [tests/test_integration.py](../../tests/test_integration.py) | Тесты | Сквозной конвейер |
| [tests/test_json_environment.py](../../tests/test_json_environment.py) | Тесты | JSON и окружение |
| [tests/test_main.py](../../tests/test_main.py) | Тесты | Вход и CLI |
| [tests/test_normalizer.py](../../tests/test_normalizer.py) | Тесты | Схема, время и типы |
| [tests/test_port_scanning.py](../../tests/test_port_scanning.py) | Тесты | Сканирование TCP |
| [tests/test_reader.py](../../tests/test_reader.py) | Тесты | Чтение строк |
| [tests/test_release.py](../../tests/test_release.py) | Тесты | Регрессии поставки |
| [tests/test_release_channels.py](../../tests/test_release_channels.py) | Тесты | Каналы доставки |
| [tests/test_risk_release.py](../../tests/test_risk_release.py) | Тесты | Формула риска |
| [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py) | Тесты | Дополнительный журнал |
| [tests/test_training_log.py](../../tests/test_training_log.py) | Тесты | Синтетический журнал |
| [tests/test_virustotal_client.py](../../tests/test_virustotal_client.py) | Тесты | Транспорт VT |
| [tests/test_visualization.py](../../tests/test_visualization.py) | Тесты | Графики |
| [tests/test_vulners_epss.py](../../tests/test_vulners_epss.py) | Тесты | Привязка EPSS |


## virustotal/

| Путь | Группа | Назначение |
| --- | --- | --- |
| [virustotal/__init__.py](../../virustotal/__init__.py) | Эксплуатация | Публичный интерфейс клиента VirusTotal. |
| [virustotal/client.py](../../virustotal/client.py) | Эксплуатация | Клиент для взаимодействия с VirusTotal API v3. |
| [virustotal/normalizer.py](../../virustotal/normalizer.py) | Эксплуатация | Проверка соответствия и нормализация ответа VT без ввода-вывода. |

## Данные запусков

Модули [runs](../../monitor/runs.py), [comparison](../../monitor/comparison.py), [retention](../../monitor/retention.py) и [тесты](../../tests/test_runs.py) входят в репозиторий. Пример локального профиля с расширенным экспортом приведён ниже. База может находиться отдельно.

~~~text
output/
  state.sqlite
  monitor.log
  runs/
    2026-12-18_11-02-18_OFFLINE_d858fc4d293a/
      run.json
      config.snapshot.json
      analysis.json
      incidents.csv
      analysis.html
      analysis.pdf
      analysis.xlsx
      charts/
        events.png
        risk.png
      SHA256SUMS
    <сессия мониторинга>/
      run.json
      config.snapshot.json
      snapshots/000001/
      SHA256SUMS
  exports/<run_id>_<uuid>/
  comparisons/<uuid>/
~~~

Показаны два из четырнадцати графиков. Набор зависит от charts и extended. Временный .active существует во время работы. Содержимое output в Git не включают.

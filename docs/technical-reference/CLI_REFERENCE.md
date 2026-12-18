# Командная строка

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

Парсер `cli` в [monitor/cli.py](../../monitor/cli.py), маршрутизация `admin` в [monitor/commands.py](../../monitor/commands.py), обёртка [main.py](../../main.py), запись scripts в [pyproject](../../pyproject.toml). У всех десяти команд одна справка `python main.py --help`. Парсер argparse принимает позиционный аргумент command и общий набор опций. Вложенных парсеров нет. Лишняя **известная** опция часто принимается и игнорируется. Неизвестная вызывает ошибку. Без аргументов main.py подставляет analyze, консольная точка suricata-monitor вызывает cli напрямую и требует команду. Один --config без команды не активирует подстановку.

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py main.py --help
& $py main.py analyze --help
~~~

|Команда|Поведение и условия|Пример аргументов после main.py|
|---|---|---|
|config|Разбор JSON и Settings, без проверки существования журнала|config --config demo.json|
|doctor|Наличие ключей и журнала без проверки авторизации|doctor --config demo.json|
|analyze|Один пакет, SQLite, экспорт, до 20 инцидентов в сводке|analyze --config demo.json --plain|
|monitor|Цикл чтения либо один tick|monitor --config demo.json --once|
|incidents|До 100 карточек по убыванию stamp|incidents --config demo.json|
|incident|Полный ID, тело и история. При --set-status сначала изменение|incident --config demo.json --id $id|
|cache|Число записей, опционально удаление просроченных|cache --config demo.json|
|status|Опционально резервирование, затем очистка, quick_check и число запусков|status --config demo.json|
|report|Повторный экспорт последнего снимка по rowid|report --config demo.json --extended|
|response|Явная ручная команда, без --execute только расчёт ID|response --config demo.json --id $id --target 192.0.2.4 --port 443|

## Параметры

Все опции синтаксически необязательны. Требования обработчиков приведены в таблице. Флаги без значения по умолчанию ложны. Для -h/--help разбор заканчивается сразу.

|Опция и пример|Область действия, формат и ограничения|
|---|---|
|-h, --help|Общая справка, без открытия конфигурации|
|--config demo.json|Один локальный JSON для любой команды. Иначе config.json или config.example.json|
|--log data/demo.jsonl|Путь к журналу, влияет на doctor, analyze и monitor|
|--output output/check|Каталог экспорта и логов. Не меняет database|
|--mode OFFLINE|OFFLINE, CACHE_ONLY, ONLINE или REFRESH. Для fixture только OFFLINE|
|--threshold 60|Целое > 0, меняет только long_dns_names.threshold|
|--plain|Статический текст без ANSI и анимации для всех команд. Не отключает файловый журнал|
|--once|Одна итерация monitor, даже если получена не вся очередь|
|--extended|Включает расширенный экспорт, обратного флага нет|
|--id $id|Строка, полный ID для incident и response, не первые 10 символов сводки|
|--set-status IN_PROGRESS|Для incident. Значение проверяет [change](../../monitor/store.py) по текущему состоянию. Из OPEN допустимы IN_PROGRESS и RESOLVED. Из IN_PROGRESS только RESOLVED, далее CLOSED или REOPENED, из CLOSED только REOPENED, из REOPENED IN_PROGRESS или RESOLVED|
|--backup output/copy.sqlite|status, новый путь, родитель существует|
|--purge|У cache удаляет просроченный кеш, у status старые снимки. Изменяет БД|
|--action block|response, block по умолчанию либо undo|
|--target 192.0.2.4|response, обязательный IP с проверками [manual](../../monitor/firewall.py)|
|--port 443|response, обязательное целое 1–65535, локальный TCP-порт|
|--execute|response, передаёт управление реальному исполнителю после проверок. Для предварительной проверки флаг не указывают|

## Представление данных

[Presentation](../../monitor/presentation.py) адаптирует ширину таблиц к терминалу. При ширине менее 86 колонок инциденты отображаются карточками. В заголовке указан путь к журналу, а в сводке — признак синтетики и ID запуска. Индикатор описывает фактическую операцию без оценки процента выполнения. Флаги --plain, color=false и перенаправление потока отключают оформление цветом и анимацию.

Для VirusTotal и Vulners наблюдения группируются по провайдеру, статусу, источнику и причине неуспешного обновления. API, кеш, устаревшие и демонстрационные данные различаются явно. Прочерк в статистике означает отсутствие показателя. Количество устаревших результатов вычисляется по статусу STALE. Реестр incident показывает до 20 IOC и историю статусов. Завершившийся экспорт перечисляет файлы по SHA256SUMS, включая число PNG.

## Выход и диагностика

- **0** — нормальный возврат, включая --help, пустой tick, остановку цикла Ctrl+C и успешно проверенную схему. doctor возвращает 0 при наличии файла даже без ключей. status печатает quick_check, проверяйте сам текст результата.
- **1** — doctor не нашёл журнал либо analyze/monitor --once вернули непустой errors. Снимок и экспорт могут существовать. В [monitor/pipeline.py](../../monitor/pipeline.py) к ошибкам относятся ERROR, INVALID, UNAVAILABLE, RATE_LIMITED, UNAUTHORIZED, STALE и ошибки входа. SKIPPED, DISABLED, INSUFFICIENT_DATA не делают код ненулевым автоматически.
- **2** — argparse печатает usage и подсказку без повтора введённых аргументов либо cli печатает «Не удалось выполнить операцию. Проверьте конфигурацию, данные и права.» и тип пойманного исключения. Среди причин ValueError, TypeError, OverflowError, OSError, sqlite3.Error, KeyError, RecursionError. Это не универсальный перехват всех исключений. В непрерывном цикле результаты отдельных пакетов не переводятся в отдельные коды процесса.

Сразу после команды прочитайте `$LASTEXITCODE`. Разбор практических примеров — [руководство](USER_GUIDE.md).

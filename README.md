# SuricataLogAnalyzer

[![Windows CI](https://github.com/Ilya62130/HSE_python_home_work_final/actions/workflows/windows.yml/badge.svg)](https://github.com/Ilya62130/HSE_python_home_work_final/actions/workflows/windows.yml)
**Версия 2.0.0** · Python ≥ 3.15 · Windows · [Техническая документация](docs/technical-reference/README.md)

SuricataLogAnalyzer анализирует сетевые события Suricata EVE, объединяет связанные срабатывания в инциденты и назначает им приоритет. Система работает с готовым файлом или отслеживает его пополнение. Аналитик получает исходные свидетельства, объяснение оценки риска и рекомендацию по реагированию.

[Быстрый запуск](#быстрый-запуск) · [Свой журнал](#конфигурация) · [Интеграции](#virustotal-и-vulners) · [Отчёты](#отчёты-и-примеры-результатов) · [Команды](#интерфейс-командной-строки) · [Безопасность](#безопасность)

## Быстрый запуск

В Windows PowerShell нужны Git и Python 3.15 с `venv` и `pip`. Команды рассчитаны на новый каталог. Для клонирования и установки пакетов требуется сеть. **Сам анализ выполняется в OFFLINE**, без ключей, уведомлений и изменений сетевых правил.

```powershell
git clone https://github.com/Ilya62130/HSE_python_home_work_final.git SuricataLogAnalyzer
Set-Location SuricataLogAnalyzer
python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip check
python main.py config --config demo.json
python main.py analyze --config demo.json --mode OFFLINE --plain
$LASTEXITCODE
$dir = (Get-ChildItem output/demo/runs -Directory | Sort-Object CreationTimeUtc -Descending | Select-Object -First 1).FullName
Import-Csv "$dir/incidents.csv" | Format-Table level, score, action
Get-ChildItem $dir
```

Ожидаемый код завершения — `0`. В таблице будет четыре инцидента, по одному на каждый уровень риска. Чтобы получить также HTML, PDF, Excel и полный комплект графиков, выполните в том же окне:

```powershell
python main.py analyze --config demo-extended.json --mode OFFLINE --plain
$dir = (Get-ChildItem output/extended/runs -Directory | Sort-Object CreationTimeUtc -Descending | Select-Object -First 1).FullName
$r = Get-Content "$dir/analysis.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$r.count
$r.incidents.Count
(Get-ChildItem  "$dir/charts" -Filter *.png).Count
Invoke-Item "$dir/analysis.html"
```

Ожидаются **15 событий, 6 инцидентов и 14 PNG**. Последняя команда открывает отчёт в приложении по умолчанию. Оба профиля используют синтетические события и локальные ответы провайдеров. Отдельные `config.json` и `.env` для этих запусков не нужны.

## Системные требования и установка

- Проверьте `python --version` до создания окружения. Если выбрана более ранняя версия, укажите путь к `python.exe` версии 3.15 или выполните `py -3.15 -m venv .venv` при наличии этой версии в Python Launcher.
- Если PowerShell запрещает активацию, пропустите `Activate.ps1` и далее вместо `python` указывайте `.\.venv\Scripts\python.exe`. Менять политику выполнения не требуется.
- Выполняйте команды из корня проекта. Нужны права чтения входного журнала и записи выходного каталога и SQLite. Установка Suricata на этот компьютер не обязательна, если журнал уже получен.
- [requirements.txt](requirements.txt) устанавливает приложение и средства разработки. Для эксплуатации из исходников достаточно `python -m pip install .` в виртуальном окружении. При установке wheel конфигурацию и входные данные размещают отдельно. [ZIP, wheel, перенос и обновление](docs/technical-reference/INSTALLATION_GUIDE.md).

## Конфигурация

Создайте локальный профиль из [шаблона](config.example.json). Следующие команды не перезаписывают существующую конфигурацию.

```powershell
if (!(Test-Path .\config.json)) { Copy-Item .\config.example.json .\config.json }
python main.py config --config config.json
python main.py doctor --config config.json
```

`config` проверяет схему. `doctor` сообщает о наличии журнала и параметров доступа, не отправляя запросов. Отсутствие ключей допустимо для OFFLINE.

|Поле|Назначение|
|---|---|
|`log`|Локальный журнал EVE. В шаблоне выбран синтетический `data/eve_training_v3.json`.|
|`sensor`|Идентификатор сенсора для сопоставления событий и возобновления чтения.|
|`output`, `database`|Каталог экспорта и отдельный путь SQLite. Замена `--output` не меняет базу.|
|`detectors`, `levels`|Пороги детекторов и границы уровней риска.|
|`inventory`|Необязательный JSON с активами и версиями ПО. [Пример](data/assets.example.json).|
|`mode`, `allowlist`|Режим обогащения и явный список разрешённых к передаче значений.|
|`extended`, `charts`, `visualization`|Состав экспорта, создание PNG, тема `dark` или `light`. По умолчанию тёмная тема, 300 dpi и русский язык.|

Для собственного журнала укажите в `config.json` пути, идентификатор сенсора и политику обработки. Например, сохраните файл как `data/own.jsonl` и выполните:

```powershell
python main.py doctor --config config.json --log data/own.jsonl
python main.py analyze --config config.json --log data/own.jsonl --mode OFFLINE --output output/own --extended --plain
```

Для независимой истории задайте отдельный `database` до запуска. Пути разрешаются от рабочего каталога. Параметры CLI переопределяют выбранный JSON. Без `--config` используется `config.json`, при его отсутствии — `config.example.json`. [Все параметры и ограничения](docs/technical-reference/CONFIGURATION_REFERENCE.md).

## Источники данных

**Suricata EVE** — файл UTF-8 в формате JSON Lines, один объект на строку. Нужны `event_type` и `timestamp` в ISO 8601 с зоной времени. Для DNS поддерживается версия 3 с типами `request` и `response`. Для анализа сканирования используются записи `flow` с протоколом TCP и временем `flow.start`. Приложение не читает PCAP напрямую. [Формат и контрольный набор](data/eve_training_v3_readme.md).

**VirusTotal** предоставляет существующие отчёты по IP, домену или хешу. Файлы не загружаются. **Vulners** возвращает данные по CVE, продукту и CPE. Для учёта уязвимости в оценке актива необходимо подтверждённое соответствие записи инвентаря.

## Архитектура приложения

```mermaid
flowchart TD
    E["Suricata EVE"] --> N["Чтение и нормализация"]
    N --> D["Детекторы и сигнатуры"]
    D --> I["Извлечение IOC"]
    I --> TI["Политика передачи и обогащение"]
    TI -.->|IP, домен, хеш| VT["VirusTotal"]
    TI -.->|CVE, ПО, CPE| V["Vulners"]
    VT -.->|Вердикт| TI
    V -.->|Уязвимости| TI
    D -->|Свидетельства| C["Корреляция событий"]
    TI -->|Наблюдения| C
    C --> R["Оценка риска"]
    R --> A["Решение о реагировании"]
    A --> M["Управление инцидентами"]
    TI <-->|Кеш и квоты| DB[("SQLite")]
    DB -->|История| C
    M -->|Карточки и снимки| DB
    M -->|При разрешении| U["Telegram и Webhook"]
    M -->|Текущий результат| O["Отчёты и графики"]
    DB -->|Повторный экспорт| O
```

Пунктиром показаны необязательные запросы и ответы. В автономном режиме те же компоненты используют доступные локальные данные. [Архитектурный справочник](docs/technical-reference/ARCHITECTURE_REFERENCE.md) · [Диаграммы подсистем](docs/technical-reference/DIAGRAMS.md)

## Режимы работы

`analyze` обрабатывает один файл. `monitor` читает новые строки, завершённые переводом строки. Первый вызов ниже обрабатывает до одного пакета, второй продолжает чтение до **Ctrl+C**.

```powershell
python main.py monitor --config config.json --mode OFFLINE --once --plain
python main.py monitor --config config.json --mode OFFLINE --plain
```

Для продолжения используйте тот же `sensor`, абсолютный путь к журналу и базу. Позиция фиксируется после экспорта. Пакетный `analyze` эту позицию не устанавливает.

|Режим обогащения|Поведение|
|---|---|
|`OFFLINE`|Сеть отключена для обогащения и доставки. Доступны кеш и локальные ответы для синтетического профиля.|
|`CACHE_ONLY`|Только локальный кеш без демонстрационных ответов.|
|`ONLINE`|Сначала свежий кеш, затем разрешённый запрос при необходимости.|
|`REFRESH`|Попытка обновить даже свежий ответ в пределах политики и квот.|

### VirusTotal и Vulners

**Следующие операции могут расходовать квоты.** Для первого запуска используйте демонстрационные профили выше.

1. Если `.env` отсутствует, создайте его командой `Copy-Item .env.example .env`. В локальном редакторе задайте `VT_API_KEY` и `VULNERS_API_KEY`. Переменные процесса приоритетнее файла.
2. Проверьте передаваемые значения и право их передачи в [профиле VirusTotal](config.vt.example.json) и [профиле Vulners](config.vulners.example.json). Каждый профиль разрешает один индикатор, включает один источник и ограничивает число попыток за запуск одной. Уведомления отключены.
3. Проверьте параметры через `doctor`. При наличии разрешения выполните соответствующий анализ. Для проверки одного сервиса достаточно его ключа и одной пары команд.

```powershell
python main.py doctor --config config.vt.example.json
python main.py analyze --config config.vt.example.json --mode ONLINE --plain
python main.py doctor --config config.vulners.example.json
python main.py analyze --config config.vulners.example.json --mode ONLINE --plain
```

Проверьте `observations` в `output/check-vt/runs/<запуск>/analysis.json` и `output/check-vulners/runs/<запуск>/analysis.json`. Значения `origin=api` и `status=SUCCESS` подтверждают получение и обработку нового ответа. При повторном запуске возможен `origin=cache`.

Для совместной обработки своего журнала задайте в рабочем профиле `vt.enabled` и `vulners.enabled`, бюджеты обоих провайдеров и точные канонические значения `allowlist` без префикса типа. Оставьте `fixture` пустым, укажите `inventory` для проверки ПО. После проверки профиля используйте `python main.py analyze --config config.json --mode ONLINE --extended --plain`. Проверка политики может запретить передачу даже при наличии индикатора в списке. [Контракты API и обработка ошибок](docs/technical-reference/API_INTEGRATION_REFERENCE.md).

## Обнаружение угроз и корреляция событий

|Группа|Что выявляется при стандартных порогах|
|---|---|
|DNS-имена|Длина от 50 символов, энтропия первой метки от 4 бит на символ.|
|DNS Flood|От 100 запросов клиента за минуту. Два детектора используют фиксированное и скользящее окно.|
|DGA и NXDOMAIN|От 50 уникальных имён при доле от 80% вопросов либо от 20 ответов NXDOMAIN при доле от 50% ответов с кодом.|
|DNS Beaconing|От 10 запросов к одному имени, средний интервал от 5 секунд и коэффициент вариации до 0,1.|
|TCP-сканирование|От 20 портов на одном узле или от 20 узлов на одном порту за минуту.|

Помимо девяти детекторов приложение учитывает готовые сигнатурные срабатывания `alert`. Сигналы объединяются по общим событиям или по идентификатору потока и паре IP в заданном временном окне. Сопоставление индикаторов, версий ПО и предыдущих инцидентов уточняет приоритет. Причины доступны в `correlations`, возможные техники MITRE ATT&CK — в `mitre`. [Правила и ограничения](docs/technical-reference/ALGORITHMS_REFERENCE.md).

## Оценка рисков и реагирование

|Балл|Уровень|Автоматическая реакция|
|---|---|---|
|0 ≤ R < 25|LOW|Запись в журнал|
|25 ≤ R < 50|MEDIUM|Рекомендация проверить актив и журнал|
|50 ≤ R < 75|HIGH|Предупреждение и рекомендация уведомить администратора|
|75 ≤ R ≤ 100|CRITICAL|Предупреждение и имитация блокировки|

При отсутствии расчётных данных предусмотрены `UNKNOWN` и ручная проверка. Уверенность и полнота данных отображаются отдельно. Балл определяет приоритет анализа и не является вероятностью компрометации.

Решение `NOTIFY` не подтверждает доставку. Для Telegram задайте `TELEGRAM_TOKEN` и `TELEGRAM_CHAT` в `.env`, включите `telegram` в JSON. Для Webhook нужны `WEBHOOK_URL`, точный `webhook_host` и `webhook=true`. Доставка доступна только для несинтетических результатов в ONLINE и REFRESH с учётом `notify_min` и ограничений повторов. Проверяйте `delivery` и историю SQLite. [Условия отправки](docs/technical-reference/API_INTEGRATION_REFERENCE.md).

## Отчёты и примеры результатов

|Профиль|Каталог|Результаты при первом запуске|
|---|---|---|
|[Базовый демонстрационный сценарий](demo.json)|`output/demo/runs/<запуск>/`|`analysis.json`, `incidents.csv`, `events.png` и `risk.png`|
|[Расширенный демонстрационный сценарий](demo-extended.json)|`output/extended/runs/<запуск>/`|JSON, CSV, `analysis.html`, `analysis.pdf`, `analysis.xlsx` и 14 PNG|

Каждый запуск получает отдельный каталог. Графики находятся в `charts/`. Список файлов текущего запуска и их контрольные суммы содержатся в `SHA256SUMS`. JSON включает свидетельства и вклады факторов риска, CSV подходит для фильтрации инцидентов.

[Пример JSON](reports/analysis.json) · [Реестр CSV](reports/incidents.csv) · [Контрольные суммы](reports/SHA256SUMS)

|События по типам|Инциденты по уровню риска|
|---|---|
|![Типы событий в базовом профиле](reports/events.png)|![По одному инциденту каждого уровня](reports/risk.png)|

## Интерфейс командной строки

Фрагмент автономного запуска `python main.py analyze --config demo.json --plain` при ширине 112 колонок. Длительность зависит от машины.

```text
Событий 4   Срабатываний 4   IOC 5   Инцидентов 4   Ошибок 0   Анализ 0.115 с
 Источник              Статус                                Число   Происхождение
 VirusTotal            Пропущено                                 4   Нет результата · OFFLINE
 VirusTotal            Успешно                                   1   Демонстрационные данные
 Vulners               Нет результатов                           —   —
```

В строке VirusTotal видно происхождение успешного результата. Демонстрационные данные не подтверждают обращение к API. Пропуски OFFLINE и промахи кеша сами по себе не являются ошибками. Ниже сводки выводятся до 20 инцидентов в порядке убывания балла и список файлов текущего экспорта.


`python main.py --help` выводит общую справку. После базового запуска для просмотра карточки используйте полный идентификатор из JSON.

```powershell
python main.py incidents --config demo.json
$dir = (Get-ChildItem output/demo/runs -Directory | Sort-Object CreationTimeUtc -Descending | Select-Object -First 1).FullName
$demo = Get-Content "$dir/analysis.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$id = $demo.incidents[0].id
python main.py incident --config demo.json --id $id
python main.py cache --config demo.json
python main.py status --config demo.json
python main.py report --config demo.json --output output/reprint
```

`report` создаёт производный комплект последнего запуска с данными в `<output>/exports/`. Актуальный статус после ручного изменения смотрите через `incident`. Для пакетного анализа код `0` означает завершение без зарегистрированных ошибок, `1` — частичный результат, `2` — ошибку аргументов или операции. Проверьте разделы `errors` и `sources` и файл `monitor.log`. [Все команды и параметры](docs/technical-reference/CLI_REFERENCE.md).

## История и воспроизводимость

После двух запусков с одним профилем получите ID из истории. Замените $a и $b значениями из вывода. Допустим однозначный префикс.

~~~powershell
python main.py runs --config demo.json --limit 5
$a = Read-Host 'Первый ID'
$b = Read-Host 'Второй ID'
python main.py run $a --config demo.json --verify
python main.py compare $a $b --config demo.json --export
python main.py report --config demo.json --run-id $a --extended
~~~

Каталог `<output>/runs/ГГГГ-ММ-ДД_чч-мм-сс_РЕЖИМ_префикс/` использует UTC. Файлы `run.json` и `config.snapshot.json` описывают результат и применённые настройки. Пакеты мониторинга находятся в `snapshots/`. Для синтетических и рабочих журналов укажите разные `database`. Смена `output` сама по себе сохраняет общую историю. Операции просмотра, сравнения и повторного экспорта используют сохранённые данные.

[История, сравнение и хранение](docs/technical-reference/USER_GUIDE.md#история-запусков) · [Параметры CLI](docs/technical-reference/CLI_REFERENCE.md#управление-запусками)

## Безопасность

- Храните `.env`, локальную конфигурацию, базы и частные отчёты вне Git. Ограничьте доступ к каталогу средствами ОС.
- Разрешайте передачу только согласованных индикаторов. Флаг `synthetic` сам по себе не отключает обращения к провайдерам. Для автономной работы используйте OFFLINE.
- Автоматический анализ не меняет Windows Firewall. Команда `response` без `--execute` выполняет предварительный расчёт. Реальное действие требует отдельного лабораторного режима и подтверждения.
- Приложение рассчитано на локальную эксплуатацию одним оператором. Учитывайте ограничения размера пакета, глубины контекста и параллельной записи в SQLite. [Модель доверия](docs/technical-reference/SECURITY_REFERENCE.md).

## Тестирование и качество кода

Результаты контрольного прогона приведены в [справочнике тестирования](docs/technical-reference/TESTING_REFERENCE.md). Сетевой доступ тестов блокируется [общей фикстурой](tests/conftest.py).

```powershell
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
python -m mypy monitor virustotal suricata main.py configuration.py enums.py
python -m bandit -r monitor virustotal suricata main.py configuration.py -ll
```

[Методика и результаты](docs/technical-reference/TESTING_REFERENCE.md) · [GitHub Actions](.github/workflows/windows.yml)

## Техническая документация

[Единое оглавление](docs/technical-reference/README.md) · [Развёртывание](docs/technical-reference/INSTALLATION_GUIDE.md) · [Эксплуатация](docs/technical-reference/USER_GUIDE.md) · [Резервное копирование](docs/technical-reference/DATABASE_REFERENCE.md) · [Сопровождение](docs/technical-reference/DEVELOPER_GUIDE.md)

## Задание повышенной сложности

**Блок А. Корреляция и оценка риска.** Для множества `K` доступных применимых факторов используется нормированная взвешенная сумма:

$$
R=\min\left(100,\frac{\sum_{i\in K}w_i x_i}{\sum_{i\in K}w_i}\right).
$$

Веса по умолчанию — локальная тяжесть S (30), репутация VirusTotal T (25), применимые уязвимости V (20), значимость актива A (10), разнообразие признаков C (10), история H (5). Репутация вычисляется как `T = 100 × √((malicious + 0,5 × suspicious) / N)`, где N включает также harmless и undetected. Неизвестные значения исключаются из обеих сумм. Если у сигнатуры отсутствует severity и нет другой локальной оценки, для S применяется отмеченная в `estimated` медиана шкалы тяжести. При расчёте полноты эта оценка не засчитывается. [Пример расчёта](ASSIGNMENT_COMPLIANCE.md#risk).

**Блок Б. Надёжность и качество.** Конфигурация и секреты вынесены из кода. Интерфейс argparse, журналирование, обработка ошибок входа, тайм-аутов и HTTP 429 позволяют диагностировать частичный результат. Команды воспроизведения:

```powershell
python main.py analyze --config demo.json --mode OFFLINE --plain
python -m pytest -q
```

[Исходные требования](TASK.md) · [Матрица соответствия](ASSIGNMENT_COMPLIANCE.md)

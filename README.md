# SuricataLogAnalyzer

Учебный проект НИУ ВШЭ по автоматизированному мониторингу и реагированию на угрозы. Приложение читает Suricata EVE, находит аномалии DNS, сканирование и сигнатурные срабатывания. Для каждого инцидента можно увидеть исходные события, вклад каждого фактора риска и выбранную реакцию.

[Пример JSON](reports/analysis.json) · [Реестр CSV](reports/incidents.csv) · [Показ преподавателю](ASSIGNMENT_COMPLIANCE.md#run)

[Проверка соответствия заданию по критериям Smart LMS](ASSIGNMENT_COMPLIANCE.md) · [Технический справочник](docs/technical-reference/README.md)

## Быстрый запуск на Windows

Из корня клонированного репозитория в PowerShell. Нужен Python 3.15 или новее. Для автономного показа ключи не требуются.

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py analyze --config demo.json --plain
python main.py analyze --config demo-extended.json --plain
```

Первая команда анализа создаст в `output/demo` четыре инцидента с разными уровнями риска. Вторая обработает 15 событий и запишет шесть инцидентов в `output/extended`. Кроме JSON, CSV и PNG там появятся HTML, PDF и XLSX. Оба показа используют синтетические ответы. Сверяйте файлы с SHA256SUMS текущего запуска.

![Распределение четырёх учебных инцидентов по риску](reports/risk.png)

### Оформление графиков

По умолчанию все 14 графиков используют тёмную тему и разрешение 300 dpi. Для светлого фона задайте `"theme": "light"` в объекте `visualization` выбранного JSON. [Настройки графиков](docs/technical-reference/USER_GUIDE.md) действуют и при повторном экспорте сохранённого анализа.

## Настройка и режимы

```powershell
if (!(Test-Path config.json)) { Copy-Item config.example.json config.json }
if (!(Test-Path .env)) { Copy-Item .env.example .env }
python main.py config --config config.json
python main.py doctor --config config.json
python main.py analyze --config config.json --mode OFFLINE --plain
python main.py analyze --config config.json --mode OFFLINE --log data/eve_threat_intelligence_v3.json --output output/ti
```

В полном шаблоне выбран учебный журнал из 15 866 событий. На чистой базе ожидаются 804 срабатывания и 217 инцидентов. Без --config используется локальный config.json или config.example.json. Измените log, output, database и detectors в локальной копии. Аргументы CLI имеют приоритет. Экспорт заменяет одноимённые файлы. Указывайте разные каталоги и базы для независимых проверок.

В `.env` задаются VT_API_KEY, VULNERS_API_KEY, TELEGRAM_TOKEN, TELEGRAM_CHAT и WEBHOOK_URL. Переменные процесса приоритетнее файла. Команда doctor проверяет наличие параметров без вывода значений. Никогда не публикуйте файл, рабочие журналы или БД.

### Онлайн-режим

В OFFLINE доступны локальный кеш и фикстуры. ONLINE разрешает обращения по точному списку allowlist при наличии ключа, REFRESH запрашивает обновление в пределах политики и бюджета. Для проверки с разрешения владельца используйте отдельные профили. Каждый разрешает один публичный индикатор и одну попытку за запуск, каналы доставки выключены.

```powershell
python main.py analyze --config config.vt.example.json --mode ONLINE --plain
python main.py analyze --config config.vulners.example.json --mode ONLINE --plain
```

В observations ищите SUCCESS и origin=api. Событие в data/api-check.jsonl учебное. IP и CVE взяты для независимой проверки доступности сервисов. Никакой связи между ними не предполагается. Повторный запуск может использовать кеш. [Условия передачи и квоты](docs/technical-reference/CONFIGURATION_REFERENCE.md).

### Непрерывный мониторинг

```powershell
python main.py monitor --config config.json --mode OFFLINE --once --plain
python main.py monitor --config config.json --mode OFFLINE --plain
```

Первый вариант читает один пакет завершённых строк. Второй ожидает новые данные до Ctrl+C. Позиция чтения фиксируется в SQLite после экспорта. Для продолжения сохраните sensor, путь и БД. [Руководство оператора](docs/technical-reference/USER_GUIDE.md).

## Архитектура и источники

Пакет suricata нормализует события в pandas и выполняет девять детекторов. monitor извлекает IOC и связывает свидетельства по событию или потоку в заданном окне. Через requests клиент VirusTotal v3 запрашивает отчёты по IP, домену или хешу. Vulners Audit v4 проверяет CVE и версии ПО. Версия ПО влияет на риск при подтверждённом совпадении с инвентарём. SQLite хранит историю, состояния доставки, кеш и расход квот. Экспорт использует json, csv, Seaborn, Matplotlib и openpyxl.

## Задание повышенной сложности

**Блок А.** Для каждого инцидента Risk Score равен сумме произведений значений факторов на веса, делённой на сумму участвующих весов. Базовые веса дают формулу

```text
R = (30S + 25T + 20V + 10A + 10C + 5H) / сумму участвующих весов
T = 100 × √((malicious + 0,5 × suspicious) / N)
```

S — локальная тяжесть, T — репутация, V — применимая уязвимость, A — значимость актива, C — число групп признаков по шкале, H — история. N учитывает также harmless и undetected. Неизвестные факторы исключаются из обеих сумм. Если у alert нет severity и нет иной локальной оценки, для S применяется отмеченная в estimated медиана шкалы тяжести. Полнота её не учитывает. Уверенность и полнота показываются отдельно. [Формула и пример пересчёта](docs/technical-reference/ALGORITHMS_REFERENCE.md).

| Баллы | Уровень | Действие |
|---|---|---|
| от 0 до 25, не включая 25 | LOW | запись в журнал |
| от 25 до 50, не включая 50 | MEDIUM | рекомендация |
| от 50 до 75, не включая 75 | HIGH | консольное предупреждение |
| от 75 до 100 включительно | CRITICAL | предупреждение и имитация блокировки |

[События](reports/events.png) и [уровни риска](reports/risk.png) строятся из текущего анализа.

**Блок Б.** Внешние параметры и секреты, argparse, logging, обработка недоступных файлов, ошибочных строк, тайм-аутов и HTTP 429. Запуск показан выше. Тесты работают без внешних запросов.

```powershell
python -m pytest -q
ruff check .
ruff format --check .
```

Код 0 означает завершение, 1 — частичную обработку, 2 — ошибку запуска. Проверяйте также errors и sources. Даже при коде 0 источник может быть отключён.

## Безопасность и ограничения

По умолчанию задействованы OFFLINE и имитация действий. Уведомления Telegram и Webhook требуют отдельного включения. Автоматический анализ не меняет Windows Firewall. Файлы в VirusTotal не загружаются. Не разрешайте отправку внутренних индикаторов, версий ПО или хешей без соответствующих прав. Оценка эвристическая, требует проверки аналитиком. Пакетное окно и контекст monitor ограничены, система рассчитана на одного оператора.

## Поддерживаемый формат

Целевой релиз — **Suricata 8.0.8 Stable**. Входной журнал — UTF-8 EVE JSON
Lines, один объект на строку. Для событий обычного DNS по UDP и TCP
поддерживается **EVE DNS v3**. Нормализатор сообщает об ошибке совместимости
для самостоятельных событий DNS с версией 1 или 2 и для старых типов `query`
и `answer` без версии. Анализ DNS использует только сообщения v3.
Для DoH, DoT и DoQ отдельной поддержки нет.

## Документация

- [С чего начать изучение](docs/technical-reference/STUDY_PLAN.md) · [Установка и перенос](docs/technical-reference/INSTALLATION_GUIDE.md) · [CLI](docs/technical-reference/CLI_REFERENCE.md)
- [Этапы анализа, девять детекторов и пороги](docs/technical-reference/ALGORITHMS_REFERENCE.md) · [Архитектурные схемы](docs/technical-reference/DIAGRAMS.md)
- [Тестирование](docs/technical-reference/TESTING_REFERENCE.md) · [Безопасность](docs/technical-reference/SECURITY_REFERENCE.md) · [Все разделы](docs/technical-reference/README.md)

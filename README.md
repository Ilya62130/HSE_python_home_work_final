# Automated Threat Monitoring and Response

Учебный проект магистратуры НИУ ВШЭ по дисциплине «Программирование на Python».
Итоговая цель проекта — собирать данные об угрозах, выявлять подозрительную
активность и уязвимости, реагировать на них и сохранять результаты анализа.

Текущий этап охватывает один источник, журнал Suricata, эвристический анализ
обычного DNS-трафика и обнаружение признаков сканирования портов по TCP-потокам.
Интеграции VirusTotal и Vulners, корреляция, оценка риска,
реагирование, отчёт и графики относятся к следующим этапам. Базовое задание и
блоки А и Б пока в разработке. [Описание итогового задания](TASK.md).

## Поддерживаемый формат

Целевой релиз — **Suricata 8.0.8 Stable**. Входной журнал — UTF-8 EVE JSON
Lines, один объект на строку. Для событий обычного DNS по UDP и TCP
поддерживается **EVE DNS v3**. Нормализатор сообщает об ошибке совместимости
для самостоятельных событий DNS с версией 1 или 2 и для старых типов `query`
и `answer` без версии. Анализ DNS использует только сообщения v3.
Для DoH, DoT и DoQ отдельной поддержки нет.

### Записи, сообщения и вопросы

- Одна запись EVE занимает одну строку нормализованной таблицы. Запрос и ответ
  представляют собой отдельные DNS-сообщения с типами `request` и `response`.
- `dns.queries` — массив вопросов с полями `rrname` и `rrtype`. В одном сообщении
  может быть несколько вопросов, а одно имя может встречаться в нескольких
  вопросах. Счётчики записей, сообщений, вопросов и уникальных имён различаются.
- `dns.answers` остаётся массивом при наличии ответов. `dns.rcode` может
  присутствовать и у запроса. Для выбора ответов используется `dns.type`.
- Исходные `src_ip` и `dest_ip` сохраняются. В запросе источником является
  клиент, в ответе — сервер. В нормализованной таблице `dns_client_ip` и
  `dns_server_ip` содержат роли по направлению сообщения. Для остальных типов EVE
  эти производные столбцы пусты.
- Выборки по длине и энтропии могут возвращать несколько строк на сообщение.
  Их столбцы `dns.rrname` и `dns.rrtype` относятся к отдельному вопросу. Flood считает
  сообщения. DGA возвращает `request_count` для всех запросов окна,
  `question_count` для вопросов с корректными именами и `unique_domain_count`
  после нормализации имён. Окно без корректных вопросов пропускается.
  `unique_domain_ratio` равна отношению уникальных имён к `question_count`.

## Код и реализованные методы

| Компонент | Назначение |
|---|---|
| `Configuration`, `SuricataConfiguration`, `VirusTotalConfiguration`, `VulnersConfiguration` | Неизменяемые параметры из локального `config.ini`. Строковое представление показывает только наличие ключей API. |
| `SuricataLogReader` | Читает JSON Lines и предоставляет исходные события, типы, имена столбцов, путь и количество записей. |
| `SuricataLogNormalizer` | Раскрывает вложенные объекты, сохраняет массивы, назначает типы и переводит временные метки в UTC. Проверяет совместимость формата DNS. |
| `SuricataLogAnalyzer` | Возвращает статистику, выборки по типу, предупреждения и топ IP-адресов. `detect_dns_anomalies()` запускает семь проверок DNS, `detect_port_scanning()` запускает две проверки TCP-потоков. |

| Детектор | Настройки по умолчанию |
|---|---|
| Длина | Длина имени в вопросе ≥ 50 символов. |
| Энтропия | Энтропия Шеннона крайней левой метки в нижнем регистре ≥ 4 бит/символ. |
| Flood, фиксированные окна | От 100 запросов одного клиента за минуту, интервалы `[начало, конец)`. |
| Flood, скользящие окна | От 100 запросов одного клиента за предыдущую минуту, интервал `(t − окно, t]`. Одна строка на клиента и уникальную метку `t`. |
| DGA | За минуту от 50 уникальных имён и доля уникальных имён от 0,8. |
| NXDOMAIN | За минуту от 20 ответов NXDOMAIN, доля от 0,5 среди ответов клиента с указанным кодом. |
| Beaconing | Для клиента и имени от 10 запросов, средний интервал от 5 секунд и коэффициент вариации интервалов до 0,1. |
| Вертикальное сканирование портов | От 20 уникальных портов одного хоста назначения для одного источника за минуту. |
| Горизонтальное сканирование портов | От 20 уникальных хостов назначения на одном порту для одного источника за минуту. |

Срабатывания описывают признаки. Длинные легитимные имена и легитимные всплески
попадают под те же пороги. Разнесённый по границе фиксированных окон всплеск
может быть заметен только в скользящем окне. Энтропия оценивает одну метку.
Детекторы по клиентам пропускают записи без IP клиента, а детекторы имён
пропускают вопросы с некорректными именами. Детекторы сканирования используют
начало TCP-потока, порт назначения и непустые строковые адреса обоих узлов.

## Запуск в Windows

Минимальная версия проекта — **Python 3.15**. Анализатор использует pandas и
NumPy. `requests`, `matplotlib` и `seaborn` предусмотрены для следующих этапов.
Pytest, Ruff и `pandas-stubs` входят в `requirements.txt`.

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install -r requirements.txt
```

Если `py` не видит Python 3.15, укажите путь к его `python.exe` в первой
команде. Если в `.venv` уже есть окружение другой версии, создайте окружение
3.15 в `.venv/py315` и используйте его каталог `Scripts` в командах.
Без активации используйте `.\.venv\Scripts\python.exe` вместо `python`.

После настройки `config.ini` запустите `python main.py`. Программа показывает
статистику журнала, число срабатываний DNS-проверок и примеры результатов.

### Конфигурация

При первом запуске создайте файл `config.ini` рядом с `main.py` по образцу.
Для текущего анализа ключи можно оставить пустыми. Относительный путь отсчитывается
от каталога с `main.py`, также можно указать абсолютный путь к журналу.

```ini
[virustotal]
API_KEY_VIRUS_TOTAL =
URL_IP_VIRUS_TOTAL = https://www.virustotal.com/api/v3/ip_addresses/
URL_HASH_VIRUS_TOTAL = https://www.virustotal.com/api/v3/files/
URL_DOMAIN_VIRUS_TOTAL = https://www.virustotal.com/api/v3/domains/
URL_UPLOAD_VIRUS_TOTAL = https://www.virustotal.com/api/v3/files

[vulners]
API_KEY_VULNERS =
URL_SEARCH_VULNERS = https://vulners.com/api/v3/search/lucene
URL_CVE_AUDIT_VULNERS = https://vulners.com/api/v4/audit/cve
URL_CVES_AUDIT_VULNERS = https://vulners.com/api/v4/audit/cves
URL_SOFTWARE_AUDIT_VULNERS = https://vulners.com/api/v3/burp/softwareapi
URL_HOST_AUDIT_VULNERS = https://vulners.com/api/v3/audit/host

[suricata]
PATH_TO_EVE_LOG = data/eve_training_v3.json
```

Ключи вставляются без кавычек. Файлы `config.ini` и `.env` исключены из Git.

### Пример вызова из Python

```python
from enums import EventType, LogColumnName
from suricata import SuricataLogAnalyzer, SuricataLogNormalizer, SuricataLogReader

reader = SuricataLogReader("data/eve_training_v3.json")
data = SuricataLogNormalizer().normalize(reader.dataframe_log_copy)
analyzer = SuricataLogAnalyzer(data)
print(analyzer.get_event_statistics())
dns_events = analyzer.get_events_by_type(EventType.DNS)
print(dns_events[LogColumnName.TIMESTAMP].head())
print(dns_events.equals(analyzer.get_events_by_type(EventType.DNS.value)))
print(analyzer.detect_port_scanning().keys())
```

Перечисления EVE используют `StrEnum`. Например, `str(EventType.DNS)` и
`EventType.DNS.value` возвращают `"dns"`. При создании схемы DataFrame
используется `.value`, чтобы новые метки столбцов имели тип `str`.

### Проверка кода

```powershell
python -m pytest tests/ -v
python -m pytest tests/ -q
python -m pytest tests/test_training_log.py -q
python -m ruff check .
python -m ruff format --check .
```

Регрессионная проверка на Windows x64 с Python 3.15.3, pandas 3.1.1 и
NumPy 2.5.4 завершилась успешно. Прошли 346 тестов, включая 12 интеграционных
на учебном журнале, обе проверки Ruff и запуск `python main.py`. Тесты
проверяют, в частности, UTC, точность целых счётчиков и все девять детекторов.

## Учебные данные

[Учебный журнал](data/eve_training_v3.json) содержит 15 866 событий семи типов,
включая по 2 837 DNS-запросов и ответов. Синтетические сценарии включают TCP DNS,
многовопросные сообщения и всплеск на границе временных окон. Состав набора
описан в [паспорте журнала](data/eve_training_v3_readme.md). Предыдущий аудит
описан в [архивном отчёте о миграции](SURICATA_V3_MIGRATION_REPORT.md).

## Официальные источники

- [Suricata 8.0.8 User Guide](https://docs.suricata.io/en/suricata-8.0.8/).
- [DNS EVE Logging Changes for 8.0](https://docs.suricata.io/en/suricata-8.0.8/upgrade/8.0-dns-logging-changes.html).
- [Eve JSON Format](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html).
- [Eve JSON Output в исходниках руководства 8.0.8](https://github.com/OISF/suricata/blob/suricata-8.0.8/doc/userguide/output/eve/eve-json-output.rst).
- [Репозиторий OISF, тег suricata-8.0.8](https://github.com/OISF/suricata/tree/suricata-8.0.8).
- [Официальная JSON Schema](https://github.com/OISF/suricata/blob/suricata-8.0.8/etc/schema.json).
- [Rust-логгер DNS](https://github.com/OISF/suricata/blob/suricata-8.0.8/rust/src/dns/log.rs), [выбор направления EVE DNS](https://github.com/OISF/suricata/blob/suricata-8.0.8/src/output-json-dns.c).

## API-ресурсы для следующих этапов

### VirusTotal

- [Overview of VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [Get an IP address report](https://docs.virustotal.com/reference/ip-info)
- [Get a file report](https://docs.virustotal.com/reference/file-info)
- [Upload a file](https://docs.virustotal.com/reference/files-scan)
- [Get a domain report](https://docs.virustotal.com/reference/domain-info)

Основные эндпоинты:

```text
GET  https://www.virustotal.com/api/v3/ip_addresses/{IP_ADDRESS}
GET  https://www.virustotal.com/api/v3/files/{HASH}
POST https://www.virustotal.com/api/v3/files
GET  https://www.virustotal.com/api/v3/domains/{DOMAIN}
```

Для VirusTotal ключ передаётся в заголовке `x-apikey`.

### Vulners

- [Vulners API documentation](https://docs.vulners.com/docs/api/)
- [Vulners getting started](https://docs.vulners.com/docs/quickstart/)
- [Vulners search](https://docs.vulners.com/docs/guides/tutorials/vulners_search/)
- [Vulners audit API](https://docs.vulners.com/docs/api/audit/)

Основные эндпоинты:

```text
POST https://vulners.com/api/v3/search/lucene
POST https://vulners.com/api/v4/audit/cve
POST https://vulners.com/api/v4/audit/cves
POST https://vulners.com/api/v3/burp/softwareapi
POST https://vulners.com/api/v3/audit/host
```

Для Vulners ключ передаётся в заголовке `X-Api-Key`.

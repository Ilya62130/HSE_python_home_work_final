# Automated Threat Monitoring and Response

Учебный проект магистратуры НИУ ВШЭ по дисциплине «Программирование на Python».
Итоговая цель проекта — собирать данные об угрозах, выявлять подозрительную
активность и уязвимости, реагировать на них и сохранять результаты анализа.

Текущий этап охватывает один источник, журнал Suricata, и эвристический анализ
обычного DNS-трафика. Интеграции VirusTotal и Vulners, корреляция, оценка риска,
реагирование, отчёт и графики относятся к следующим этапам. Базовое задание и
блоки А и Б пока в разработке. [Описание итогового задания](TASK.md).

## Поддерживаемый формат

Целевой релиз — **Suricata 8.0.8 Stable**. Входной журнал — UTF-8 EVE JSON
Lines, один объект на строку. Для событий обычного DNS по UDP и TCP
поддерживается **EVE DNS v3**. DNS v1 и v2 дадут ошибку совместимости.
Поддержка прежних форматов рассматривается как возможное расширение. Для DoH,
DoT и DoQ отдельной поддержки нет.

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
  Их столбцы `rrname` и `rrtype` относятся к отдельному вопросу. Flood считает
  сообщения. DGA возвращает `request_count` для всех запросов окна,
  `question_count` для вопросов с непустыми именами и `unique_domain_count`
  после приведения имён к нижнему регистру и удаления конечной точки.
  `unique_domain_ratio` равна отношению уникальных имён к `question_count`.

## Код и реализованные методы

| Компонент | Назначение |
|---|---|
| `Configuration`, `SuricataConfiguration`, `VirusTotalConfiguration`, `VulnersConfiguration` | Неизменяемые параметры из локального `config.ini`. Строковое представление показывает только наличие ключей API. |
| `SuricataLogReader` | Читает JSON Lines и предоставляет исходные события, типы, имена столбцов, путь и количество записей. |
| `SuricataLogNormalizer` | Раскрывает вложенные объекты, сохраняет массивы, назначает типы и переводит временные метки в UTC. |
| `SuricataLogAnalyzer` | Возвращает статистику по типам, выборки по типу и предупреждения, топ исходных IP и IP назначения. Содержит вычисление энтропии Шеннона и пять DNS-детекторов. |

| Детектор | Настройки по умолчанию |
|---|---|
| Длина | Длина имени в вопросе ≥ 50 символов. |
| Энтропия | Энтропия Шеннона крайней левой метки в нижнем регистре ≥ 4 бит/символ. |
| Flood, фиксированные окна | От 100 запросов одного клиента за минуту, интервалы `[начало, конец)`. |
| Flood, скользящие окна | От 100 запросов одного клиента за предыдущую минуту, интервал `(t − окно, t]`. Одна строка на клиента и уникальную метку `t`. |
| DGA | За минуту от 50 уникальных имён и доля уникальных имён от 0,8. |

Срабатывания описывают признаки. Длинные легитимные имена и легитимные всплески
попадают под те же пороги. Разнесённый по границе фиксированных окон всплеск
может быть заметен только в скользящем окне. Энтропия оценивает одну метку.
Детекторы по клиентам пропускают записи без IP клиента, а детекторы имён
пропускают вопросы без имени. Для NXDOMAIN подготовлены роли и код ответа.
Методы общего обнаружения DNS-аномалий, NXDOMAIN и сканирования портов
остаются заготовками.

## Запуск в Windows

Поддерживаемый минимум проекта — Python 3.10. Миграция проверена на Python
3.10.22 с pandas 2.0.3 и numpy 1.26.4, а также на Python 3.15.2 с pandas
3.1.2 и numpy 2.5.5. Для текущего анализатора нужны `pandas>=2.0` и `numpy`.
`requests`, `matplotlib` и `seaborn` в зависимостях предусмотрены для
следующих этапов. `Ruff` и `pandas-stubs` устанавливаются из
`requirements-dev.txt`.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Без активации используйте `.\.venv\Scripts\python.exe` вместо `python`.
`main.py` читает локальный `config.ini` и показывает статистику журнала и
количество срабатываний. Импорт класса анализатора доступен отдельно.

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
from main import SuricataLogAnalyzer, SuricataLogNormalizer, SuricataLogReader

reader = SuricataLogReader("data/eve_training_v3.json")
data = SuricataLogNormalizer().normalize(reader.dataframe_log_copy)
analyzer = SuricataLogAnalyzer(data)
print(analyzer.get_event_statistics())
print(analyzer.get_top_source_ips())
```

### Проверка кода

```powershell
python -m pip install -r requirements-dev.txt
python -m py_compile main.py
ruff check .
ruff format --check .
```

## Учебные данные

[Новый журнал](data/eve_training_v3.json) содержит 15 866 событий семи типов,
включая по 2 837 DNS-запросов и ответов. В основе [исходный учебный
журнал](data/eve_training.json). Добавлены записи TCP DNS,
многовопросные сообщения и пограничный всплеск. Все сценарии синтетические.
Интервалы и ожидаемые признаки доступны в [ground
truth](data/eve_training_v3_ground_truth.json). Состав набора описан
в [паспорте журнала](data/eve_training_v3_readme.md). Результаты аудита
приведены в [отчёте о миграции](SURICATA_V3_MIGRATION_REPORT.md).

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

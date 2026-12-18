# SQLite и восстановление

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

## Инициализация и версия схемы

[connect](../../monitor/pipeline.py) создаёт родительский каталог, открывает sqlite3 и включает foreign_keys на этом соединении. [IncidentRepository](../../monitor/store.py) отвергает user_version > 1 и выполняет SCHEMA с IF NOT EXISTS, регистрацией версии 1 и PRAGMA user_version=1. Это начальная схема без преобразования старых колонок. [RateLimiter и ThreatIntelligenceCache](../../monitor/intelligence.py) добавляют ещё две таблицы самостоятельно. status на новой базе создаёт основную часть, cache создаёт также кеш, полный анализ инициализирует обе части. В run менеджер TI создаётся раньше репозитория, поэтому отказ по версии не гарантирует отсутствия ранних записей.

Полная схема состоит из 12 таблиц. Явно созданы индексы `prior` и `quota`. PK с номером задаёт порядок в составном ключе. Явных NOT NULL, CHECK, DEFAULT и каскадных действий ON DELETE нет. INTEGER PRIMARY KEY связан с rowid. Не рассчитывайте на проверку JSON или допустимого статуса самой СУБД. Неявные sqlite_autoindex перечислены вместе с пользовательскими индексами.

## schema_migrations

Версия схемы.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| version | INTEGER | 1 | — |

Индексы — нет отдельных.

## analysis_runs

UUID запуска, UTC, источник, снимок AnalysisResult.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| stamp | TEXT | — | — |
| source | TEXT | — | — |
| result | TEXT | — | — |

Индексы — sqlite_autoindex_analysis_runs_1 (id).

## checkpoints

Сенсор и путь, устройство и inode, позиция в байтах, хеш хвоста, UUID поколения.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| path | TEXT | 1 | — |
| identity | TEXT | — | — |
| offset | INTEGER | — | — |
| anchor | TEXT | — | — |
| generation | TEXT | — | — |

Индексы — sqlite_autoindex_checkpoints_1 (path).

## incidents

Отпечаток, сенсор, актив, начало Unix, состояние, JSON карточки.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| sensor | TEXT | — | — |
| asset | TEXT | — | — |
| stamp | REAL | — | — |
| status | TEXT | — | — |
| body | TEXT | — | — |

Индексы — prior (sensor, asset, stamp), sqlite_autoindex_incidents_1 (id).

## incident_sources

Первый источник инцидента для исключения повторной истории.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| source | TEXT | — | — |

Индексы — sqlite_autoindex_incident_sources_1 (id).

## incident_evidence

Событие, инцидент, хеш свидетельства.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| incident | TEXT | 2 | incidents.id |
| hash | TEXT | — | — |

Индексы — sqlite_autoindex_incident_evidence_1 (id, incident).

## incident_history

Инцидент, UTC перехода, новый статус.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| incident | TEXT | — | incidents.id |
| stamp | TEXT | — | — |
| status | TEXT | — | — |

Индексы — нет отдельных.

## incident_responses

Ключ операции, инцидент, UTC, JSON решения либо строка ручного действия.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| incident | TEXT | — | incidents.id |
| stamp | TEXT | — | — |
| outcome | TEXT | — | — |

Индексы — sqlite_autoindex_incident_responses_1 (id).

## notification_history

Ключ доставки, дело, Unix-время резерва, канал, исход.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| incident | TEXT | — | incidents.id |
| stamp | REAL | — | — |
| channel | TEXT | — | — |
| status | TEXT | — | — |

Индексы — sqlite_autoindex_notification_history_1 (id).

## firewall

ID правила, адрес, время UTC, признак активности.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| id | TEXT | 1 | — |
| target | TEXT | — | — |
| stamp | TEXT | — | — |
| active | INTEGER | — | — |

Индексы — sqlite_autoindex_firewall_1 (id).

## api_usage

Имя провайдера и Unix-время попытки.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| provider | TEXT | — | — |
| at | REAL | — | — |

Индексы — quota (provider, at).

## intelligence_cache

Ключ IOC, Unix-срок, JSON наблюдения, версия.

| Столбец | Тип | PK | FK |
| --- | --- | --- | --- |
| key | TEXT | 1 | — |
| expires | REAL | — | — |
| value | TEXT | — | — |
| version | INTEGER | — | — |

Индексы — sqlite_autoindex_intelligence_cache_1 (key).

## Что сохраняется на каждом шаге

1. [save](../../monitor/store.py) в одной транзакции сохраняет карточки и снимок. При конфликте ID обновляется только body с прежним статусом. Источник фиксируется при первой вставке, связь incident_sources логическая, без FK. Событие может относиться к нескольким делам. При несовпадении digest тела свидетельства с сохранённым хешем под тем же составным ключом возникает ValueError и откат. Полные доказательства ищите в analysis_runs.result. Удаление снимка лишает части подробностей.
2. Начальный OPEN и изменения пишутся в incident_history. change обновляет столбец и $.status в body через json_set. Переходы см. [диаграмму](DIAGRAMS.md). Предыдущие дела выбираются через prior по началу инцидента. [Pipeline](../../monitor/pipeline.py) после доставки отдельно обновляет result. В incidents.body поля delivery может не быть. Счётчики хранятся внутри $.statistics и $.sources, отдельной таблицы статистики нет.
3. [watch.tick](../../monitor/watch.py) сдвигает позицию после успешного экспорта. [Notifier](../../monitor/notify.py) фиксирует PENDING перед сетью. Правило firewall связывается через вычисляемый ID и текст операции [manual](../../monitor/firewall.py). Снимки и текущие карточки не связаны внешними ключами.

## Чтение без изменения

Откройте нужную базу в режиме read-only. Например, из корня проекта после расширенного демонстрационного сценария.
~~~powershell
.\.venv\Scripts\python.exe -c "import sqlite3 as s; c=s.connect('file:output/extended.sqlite?mode=ro',uri=True); print(c.execute('PRAGMA quick_check').fetchall()); c.close()"
~~~

~~~sql
PRAGMA user_version;
PRAGMA foreign_key_check;
SELECT status,count(*) FROM incidents GROUP BY status;
SELECT id,datetime(stamp,'unixepoch'),json_extract(body,'$.risk.level')
FROM incidents ORDER BY stamp DESC LIMIT 20;
SELECT stamp,json_extract(result,'$.count'),json_extract(result,'$.statistics')
FROM analysis_runs ORDER BY rowid DESC LIMIT 5;
SELECT incident,status,stamp FROM incident_history ORDER BY rowid DESC LIMIT 20;
SELECT provider,count(*) FROM api_usage WHERE at > unixepoch()-60 GROUP BY provider;
SELECT version,count(*) FROM intelligence_cache WHERE expires>unixepoch() GROUP BY version;
~~~

## Эксплуатация

[admin](../../monitor/commands.py) вызывает backup через SQLite backup API. Родительская папка нужна заранее, файл должен быть новым. При ошибке может остаться пустой файл. Остановите монитор и на время восстановления исключите другие записи. Сохраните текущую БД отдельно, проверьте копию через quick_check и foreign_key_check. Безопаснее восстановить под новым именем и указать его в отдельном профиле, сохранив sensor и log для продолжения. Встроенной команды restore нет.

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py main.py status --config demo-extended.json --backup output/backup-01.sqlite
if ($LASTEXITCODE -ne 0) { throw 'Ошибка копирования' }
& $py -c "import sqlite3; c=sqlite3.connect('file:output/backup-01.sqlite?mode=ro',uri=True); print(c.execute('pragma quick_check').fetchall(),c.execute('pragma foreign_key_check').fetchall()); c.close()"
~~~

Ожидаются ok и пустой список нарушений. Копия содержит чувствительные данные. [cleanup](../../monitor/store.py) через status --purge удаляет только analysis_runs старше retention_days по julianday. cache --purge удаляет только expires ≤ now. api_usage очищается при очередном резервировании. Нет CLI для удаления карточек или полного сброса. Для чистого эксперимента выберите новый путь database. Не переносите живую базу обычным копированием и не путайте резервную копию с JSON-отчётом.

## Каталог запусков

При первом обращении [runs.initialize](../../monitor/runs.py) добавляет run_catalog через CREATE TABLE IF NOT EXISTS. Первичный ключ id хранит UUID без дефисов. Поля started, directory (уникальный абсолютный путь), metadata (JSON) и digest (SHA-256 манифеста) связывают файлы с сессией. Для analyze id совпадает с analysis_runs.id. Для monitor массив snapshots связывает одну сессию с несколькими пакетами. Завершённый снимок читается из проверенных файлов независимо от изменений в incidents. Очистка оставляет служебную отметку PURGED, чтобы пакет повторно не появился как LEGACY. Команда status --purge отдельно управляет сроком хранения строк analysis_runs.

Общие лимиты профилей одного пользователя учитываются в `~/.suricataloganalyzer/quotas.sqlite`. Таблица account_windows содержит хеш провайдера и ключа, момент резервирования и ограничения минуты и суток. BEGIN IMMEDIATE сериализует проверку и резервирование. До выхода записи из окна действует также её более строгий предел. Локальная api_usage сохраняется. Общая база не содержит событий и создаётся только при резервировании запроса. Она не синхронизируется между компьютерами, пользователями ОС или разными ключами одного аккаунта. Ранее израсходованные квоты других баз автоматически не импортируются. Контролируйте общий остаток у провайдера.

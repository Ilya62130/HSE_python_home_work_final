# Миграция конфигурации · 17.12.2026

**Рабочая конфигурация готова для OFFLINE.** Исходная точка 59fb333. В переданном образце INI оба поля ключей пусты. Значения из частного файла не импортировались. Реальных запросов и отправок не было. Для подтверждения доступности нужны разрешение владельца и действующие ключи.

## Что изменено

| Файлы | Назначение |
|---|---|
|config.json, .env|Созданы только локально, в Git не входят. Полная копия config.example.json и пустые значения из .env.example соответственно. Существовавший config.ini сохранён|
|config.example.json, demo.json, demo-extended.json|Проверены и оставлены без изменений. Полная схема Settings с девятью наборами порогов и два автономных сценария с фикстурами|
|.env.example, .gitignore|Пять переменных с русскими пояснениями. Дополнительные исключения для секретов, локальных вариантов настроек, логов и отчётов|
|monitor/cli.py|load_secrets читает только пять переменных. doctor сообщает наличие ключей. ONLINE/REFRESH предупреждает об отсутствующем ключе. Неверный корень JSON и вложенные параметры --threshold корректно отклоняются|
|monitor/settings.py|Запрет пустых путей log, output, database. Убраны входные значения из текста ошибок Pydantic. Обозначение дня в валидации окна переведено на D для совместимости с pandas|
|config.vt.example.json, config.vulners.example.json, data/api-check.jsonl|Два ограниченных профиля и один искусственный alert. Разрешены по отдельности один глобальный IP и одна публичная CVE. Событие не утверждает, что адрес связан с уязвимостью|
|tests/test_json_environment.py|40 автономных проверок, включая подмену HTTP и проверку лимитов профилей|
|README.md, docs/CONFIGURATION.md, USER_GUIDE.md, DEMONSTRATION.md, SECURITY_AUDIT.md, LMS_COMPLIANCE.md в docs|Настройка, переход, показ и ограничения. Отдельно подготовлены три отчёта приёмки|

Подробный [справочник полей](../../docs/CONFIGURATION.md) соответствует monitor/settings.py и monitor/events.py::DEFAULTS. Проверено равенство набора ключей полного шаблона полям Settings и всех порогов DEFAULTS. Выбор источника, инвентарь, политика IOC, квоты, кеш, задержки и ограничения HTTP, Circuit Breaker, окна, веса, уверенность, SQLite, журналирование, экспорт, оповещения и параметры monitor используются штатными компонентами. Data Completeness вычисляется из применимых весов. min_confidence и min_completeness служат ограничителями ручного действия. Не вводились фиктивные поля dry_run, upload, verify_tls или WEBHOOK_SECRET.

По умолчанию log=data/eve_training_v3.json, output=output, database=output/state.sqlite, mode=OFFLINE, allowlist пуст, telegram/webhook/firewall_lab выключены. Dry Run реализован ResponseManager. HTTP-клиент требует проверку TLS и запрещает перенаправления, профили ограничены точными origin. IOCPolicy блокирует неглобальные адреса и внутренние имена. Не добавляйте внутренние сведения о ПО, хеши или служебные домены в разрешённый список. Работа с кешем возможна и без сетевого доступа. OFFLINE не очищает уже полученные данные.

## Соответствие исходному INI и актуальность маршрутов

Основания — [руководство VT API v3](https://docs.virustotal.com/reference/api-v2-v3-migration-guide), [загрузка файлов](https://docs.virustotal.com/reference/files-scan), [условия VT Public](https://docs.virustotal.com/reference/public-vs-premium-api), [Vulners Audit](https://docs.vulners.com/docs/api/audit/) и [OpenAPI Vulners](https://docs.vulners.com/docs/api/openapi/). Проверены публичные страницы документации, код monitor/intelligence.py:30–91 и monitor/vulners.py:18–51, вызовы с подменённым транспортом. Доступ конкретного тарифа не доказан.

База VT = https://www.virustotal.com/api/v3, база V = https://vulners.com/api. В таблице приведены пути относительно них. В JSON задаются только vt_url и vulners_url, пути добавляет клиент.

| Параметр config.ini | Новое расположение | Статус | Обоснование |
|---|---|---|---|
|PATH_TO_EVE_LOG|log|RENAMED|Сохранён data/eve_training_v3.json|
|API_KEY_VIRUS_TOTAL|.env → VT_API_KEY|SECRET MOVED TO ENV|Ключ для x-apikey, владелец вводит самостоятельно|
|URL_IP_VIRUS_TOTAL|vt_url + /ip_addresses/{ip}|MIGRATED|Действующий GET отчёта IP|
|URL_HASH_VIRUS_TOTAL|vt_url + /files/{hash}|MIGRATED|Действующий GET по хешу без отправки файла|
|URL_DOMAIN_VIRUS_TOTAL|vt_url + /domains/{domain}|MIGRATED|Действующий GET отчёта домена|
|URL_UPLOAD_VIRUS_TOTAL|Отсутствует|NOT USED|POST /files существует, загрузка запрещена проектом, доступ к ней не требуется|
|API_KEY_VULNERS|.env → VULNERS_API_KEY|SECRET MOVED TO ENV|X-Api-Key, заполняется локально|
|URL_SEARCH_VULNERS|Нет|NOT USED|POST /v3/search/lucene есть в OpenAPI, полнотекстовый поиск приложением не вызывается|
|URL_CVE_AUDIT_VULNERS|vulners_url + /v4/audit/cve|MIGRATED|Действующий POST одной CVE. Ожидается result.cve|
|URL_CVES_AUDIT_VULNERS|Нет|NOT USED|POST /v4/audit/cves документирован для пакета CVE, клиент работает по одному IOC|
|URL_SOFTWARE_AUDIT_VULNERS|vulners_url + /v4/audit/software|REPLACED|POST /v3/burp/softwareapi/ помечен deprecated. Применяется POST v4 с одной версией ПО или CPE|
|URL_HOST_AUDIT_VULNERS|Нет|NOT USED|Поддержка /v3/audit/host не подтверждена. Документирован POST /v4/audit/host с фильтрами, передача инвентаря узла не требуется|

Для базовых отчётов VT нужен ключ. В публичной документации пределы Public составляют 4 обращения в минуту и 500 в сутки, действуют ограничения назначения. Дополнительный тариф для этих GET не установлен как обязательный. Проверяйте права учётной записи. Для Vulners действуют условия ключа и лицензии. Не удалось подтвердить универсальные права на Lucene, CVE, batch, host или software и конкретные квоты. Локальные ограничения не означают разрешение провайдера.

**Ограничение Software Audit.** В [документации Vulners](https://docs.vulners.com/docs/api/audit/) встречается массив EPSS. Замена объекта epss в первой vulnerabilities у software:example:demo:1.0 в копии data/mock-ti.json на список с тем же объектом приводит к ValueError в monitor/vulners.py:154 и статусу INVALID через адаптер. Массив не поддержан. Это воспроизведение на искусственных данных, фактический ответ тарифа неизвестен. Обработка метрик выходит за рамки миграции и не менялась. Проверка одной CVE не проверяет software и не обязана повышать фактор V без подтверждения инвентаря.

## Совместимость и безопасность

Поиск git grep по config.ini охватил код, тесты, README, документацию, scripts и .github. Configuration.__post_init__ в configuration.py:62–96 по-прежнему читает INI для вызова main.main() → monitor/legacy.py. Контракт проверяют tests/test_configuration.py и tests/test_main.py. В скриптах и Actions зависимости от INI не найдено. Ранее описанная миграция была ручной. CLI analyze, config, doctor работают в распакованной копии без INI. После отказа от старых Python-вызовов и проверки сохранности нужных значений владелец может убрать локальный INI. Для прежних вызовов его удаление приведёт к FileNotFoundError.

Порядок обычных настроек — переданные CLI-параметры, выбранный JSON, значения Settings. Если --config опущен, выбирается config.json либо config.example.json. Для секретов отдельно — переменная процесса, .env в текущем рабочем каталоге, отсутствие ключа. Пустая переменная процесса тоже имеет приоритет. Приложение не принимает секреты в JSON и параметрах CLI. Сохранены имена TELEGRAM_TOKEN, TELEGRAM_CHAT и WEBHOOK_URL. Других имён и отдельной подписи Webhook текущий код не использует.

git ls-files не показал .env, config.ini или config.json. git check-ignore подтвердил исключения .env.local, .env-dev, *.env, локальных БД, журналов, output и частных файлов reports. Публичные шаблоны и пять уже версионируемых примеров reports остаются доступными. Не заменяйте их частными результатами. Сканирование доступной истории описано в [аудите](INDEPENDENT_LMS_COMPLIANCE_AUDIT.md). Совпадений с подтверждёнными секретами нет. При обнаружении опубликованного секрета отзовите и замените его. Публикация и переписывание истории не выполнялись.

## Инструкция владельца

1. Из корня проекта в активированном окружении Python 3.15 откройте локальный файл `C:\Projects\HSE_python_home_work_final\.env` в редакторе. После нового клонирования создайте недостающие файлы по README. Не показывайте экран с ключами.
2. Впишите каждое значение справа от знака равенства, без пробелов внутри. Для специальных символов используйте одинарные кавычки. Имена в файле

```dotenv
VT_API_KEY=
VULNERS_API_KEY=
```

3. Сохраните UTF-8. Остальные строки оставьте пустыми. Выполните локальные проверки

```powershell
python main.py config --config config.json
python main.py doctor --config config.json
python main.py analyze --config config.json --plain
```

Ожидаются два сообщения «задан» и доступный лог. doctor не проверяет подлинность. Пробелы по краям удаляются, внутренние пробелы, управляющие и не-ASCII символы отключают ключ. Если ключ не загружен, проверьте рабочую папку и переопределение переменными процесса. При недоступном ключе в ONLINE локальный анализ продолжается, попытки с ним не выполняются.

4. **Только после отдельного разрешения** на проверку указанных публичных IOC запустите по одному разу из корня. Каждый профиль выключает второй источник TI, включает единственное разрешение, retries=0, run=1, minute=1, day=10. Квоты учитываются в своей SQLite за скользящие 24 часа. Суммарный бюджет владельца — максимум 10 на провайдера за всю проверку. Не обнуляйте БД, не повторяйте автоматически. Рабочий config.json не меняется.

```powershell
python main.py analyze --config config.vt.example.json --mode ONLINE --plain
python main.py analyze --config config.vulners.example.json --mode ONLINE --plain
```

5. Смотрите соответственно output/check-vt/analysis.json → observations → ip:8.8.8.8 и output/check-vulners/analysis.json → observations → cve:CVE-2021-44228. Требуются origin=api, status=SUCCESS и единица в statistics.vt_requests или statistics.vulners_requests. Синтетическим остаётся только входной alert. Результат с origin=cache не является новым обращением. Для другого провайдера ожидается DISABLED. При UNAUTHORIZED проверьте права, при RATE_LIMITED остановитесь, при INVALID проверьте формат ответа, при UNAVAILABLE — доступность. Не публикуйте полный ответ без проверки. Не считайте один код возврата 0 доказательством обращения.

6. ONLINE задаётся только для текущего процесса. Для возврата выполните `python main.py analyze --config config.json --mode OFFLINE --plain`. Режимы demo с fixture всегда оставляйте OFFLINE.

## Проверки миграции

Файл tests/test_json_environment.py, команда `python -m pytest -q tests/test_json_environment.py`. Все 40 случаев PASS. Тесты работают во временной папке, транспорт внешних запросов заменён. В тестах используются только синтетические секреты.

| ID | Проверенное поведение |
|---|---|
|CFG-01|JSON принят, все поля и девять наборов порогов совпадают|
|CFG-02–05|BOM, специальные символы, отсутствие .env, пустые и неправильные ключи, приоритет процесса|
|CFG-06–08|Повреждённый JSON, списки вместо словарей, строгие типы, квоты, шкала, пустой путь, тайм-аут|
|CFG-09–10|Неполная карта weights отклоняется. Все корневые поля имеют значения по умолчанию|
|CFG-11|--log, --mode, --output меняют фактический результат|
|CFG-12–14|Два Timeout с маркером, локальный инцидент сохранён, маркера нет в консоли, журнале, JSON, CSV, SQLite и строке ошибки валидации|
|CFG-15|Ни одного, любой один и оба ключа. SUCCESS только у доступных провайдеров, предупреждения и DISABLED для пропущенных|
|CFG-16–17|Демо, исходный путь, второй набор, имена переменных и отсутствие upload. Автоматический импорт INI не предусмотрен|
|CFG-18|Пять HTTP-маршрутов, методы, TLS и запрет редиректов. Два профиля проверены с mock Timeout, ровно одна попытка у каждого|
|CFG-19–20|OFFLINE с ключами и allowlist, ноль вызовов, dry_run и отключённые каналы|

Полный прогон 837 PASS, совокупное покрытие 93,64%. Сборка, установка, проверки качества и сравнение запусков в [итоговой приёмке](FINAL_ACCEPTANCE_REPORT.md). Реальный бюджет израсходован на 0 запросов.

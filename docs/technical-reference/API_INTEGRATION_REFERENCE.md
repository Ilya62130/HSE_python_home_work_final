# Интеграции и границы передачи

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

## Путь одного запроса

Основные ветви — [monitor/intelligence.py](../../monitor/intelligence.py) (ThreatIntelligenceManager.lookup, bounded, RateLimiter, CircuitBreaker, RetryPolicy), [monitor/indicators.py](../../monitor/indicators.py) (IOCPolicy.allowed), [monitor/pipeline.py](../../monitor/pipeline.py). Здесь приведены контракты, которые ожидает клиент. Доступные операции зависят от прав учётной записи.

1. Для ip/domain/hash выбирается vt, для cve/software/cpe — vulners. Выключенный Budget.enabled возвращает DISABLED до чтения кеша. Синтетическая запись fixture по ключу обрабатывается первой, origin=synthetic, без записи в кеш. Ошибка декодирования может дать INVALID.
2. Ключ кеша — kind:value, версия 1. Свежесть означает expires > time.time(). В hit/miss учитывается и REFRESH. Свежая запись возвращается до проверки разрешения отправки, кроме REFRESH. OFFLINE и CACHE_ONLY после промаха не выходят в сеть. Отличие — fixture допускается только в OFFLINE при synthetic. В ONLINE допускается новый запрос при промахе, в REFRESH и при попадании.
3. Нужны разрешение политики, ключ, отсутствие запрета провайдера и свободный бюджет. Политика повторно проверяется перед резервированием. reserve удаляет записи старше суток, считает день и последние 60 секунд по provider, сверяет локальный used и вставляет строку до запроса. Для vt по умолчанию 4/500/1, для vulners 1/10/1 за минуту/сутки/запуск. Например, после одной неудачной попытки при run=1 повтор невозможен даже с retries=3. В мониторинге used, disabled и breakers переходят между пакетами одного объекта. Перезапуск сбрасывает память, не историю БД.
4. Ограниченный клиент запрещает перенаправления, trust_env=False, TLS verify=True, тайм-ауты connect/read ограничены остатком deadline. Читает по 16384 байта с проверкой срока и response_bytes, запрещает дубли ключей и неконечные числа. Это проверки между чтениями, не принудительное прерывание потока по таймеру. 404 с error.code=NotFoundError означает отсутствие объекта. Другой 404 не считается подтверждённым отсутствием.
5. Нормализация даёт SUCCESS, INSUFFICIENT_DATA или NOT_FOUND. Кешируются и неполные декодированные ответы. Отрицательный TTL not_found=21600 с, прочие по типу. При превышении cache_limit остаются записи с наиболее поздним expires, не самые недавно прочитанные. Например, IP через 86400 с уже просрочен. При невозможности обновить старую запись fallback добавляет refresh_error, возвращает STALE для просроченной или прежний статус для свежей. Без старой записи действует непосредственный исход. STALE не входит в SUCCESS при корреляции.
6. 401/403 отключают провайдера как UNAUTHORIZED. 429 без Retry-After отключает как RATE_LIMITED. С Retry-After учитываются целые секунды или HTTP-дата, некорректное значение даёт бесконечную задержку и отказ от повтора. 500/502/503/504, Timeout и ConnectionError допускают повтор, TLS-ошибка даёт ERROR, прочие непредусмотренные HTTP-коды — ERROR, ошибки формы данных — INVALID. После failures сбоев, дошедших до fail(), запрет до monotonic()+recovery, затем возможна новая попытка. Успешное сохранение сбрасывает ошибки. Без Retry-After пауза min(max_delay, delay·multiplier^k + U), U из 0,001-секундных шагов от 0 до 0,999. При k=1 по умолчанию 2–2,999 с. Повтор ограничен retries+1 попытками, бюджетом и общим сроком IOC. Превышение срока или открытая цепь дают UNAVAILABLE. Эти ограничения могут скрыть свежий вердикт.

### VirusTotal

[virustotal/client.py](../../virustotal/client.py), [configuration.py](../../configuration.py), [virustotal/normalizer.py](../../virustotal/normalizer.py), [monitor/intelligence.py](../../monitor/intelligence.py). ReportClient наследует get_ip_report, get_domain_report, get_file_report и контекстный менеджер VirusTotalClient, переопределяет _request. Базовый клиент имеет отдельный путь HTTP, поэтому вызов его напрямую не обеспечивает политику менеджера.

|Метод и маршрут от https://www.virustotal.com/api/v3|Объект data.type|
|---|---|
|GET /ip_addresses/{ip}|ip_address|
|GET /domains/{domain}|domain|
|GET /files/{hash}|file|

Заголовок x-apikey содержит ключ. Запрашивается существующий отчёт, файлы не загружаются. Ответ требует data.id, type, attributes. IP и домен должны совпасть после канонизации, у файла id — SHA-256 и сверяется соответствующий алгоритм входа. Пример фрагмента last_analysis_stats — `{"malicious":3,"suspicious":2,"harmless":85,"undetected":10}`. successful=100 только при наличии всех четырёх, total учитывает также остальные счётчики. Отрицательные и нецелые значения отвергаются. После корреляции pipeline заменяет attributes в наблюдениях на summary из доступных last_analysis_date, reputation, size, asn, country. В кеше до сокращения могут быть более подробные поля.

### Vulners

[monitor/vulners.py](../../monitor/vulners.py) (product, VulnersClient.lookup, per_cve, epss_for, VulnersNormalizer.normalize). POST с X-Api-Key и JSON к https://vulners.com/api/v4/audit/.

|Путь|Тело и ожидаемый ответ|
|---|---|
|cve|`{"cve":"CVE-2025-1234"}`. result.cve должен совпадать, прямой ответ не выставляет применимость к активу.|
|software|`{"software":[{"vendor":"demo","product":"app","version":"1"}],"fields":["metrics","exploitation","cvelistMetrics"]}`. Вместо объекта возможна строка CPE. Ожидается список из одного элемента, возможно внутри result, с input и vulnerabilities.|

Для продукта сверяются все три поля, для CPE — input или matched_criteria. applicable определяется наличием не-None matched_criteria. per_cve разворачивает cvelistMetrics, прямое упоминание приоритетнее косвенного, повторный код пропускается. CVSS выбирается по цепочке cvss4, cvss3, metrics.cvss, cvss, для списка берётся первый элемент. EPSS выбирается по CVE, противоречивые совпадения отвергаются. Диапазон CVSS 0–10, EPSS и percentile 0–1. exploits или hasPublicExploit дают X, knownExploited или exploitation.wildExploited дают K. В details остаются отобранные ссылки, версии и сведения об исправлении. Пустая выборка даёт INSUFFICIENT_DATA. Связь с активом проверяется повторно в [monitor/correlation.py](../../monitor/correlation.py).

## Каналы доставки

[monitor/notify.py](../../monitor/notify.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/store.py](../../monitor/store.py). Доставка идёт после repo.save для несинтетического результата, только ONLINE/REFRESH, известный уровень ≥ notify_min, флаг соответствующего канала включён. Подстановка в template — первые 12 символов ID и уровень. Это отдельный путь от выбора NOTIFY. Нет TI-кеша и общего с ним бюджета. Защита от повтора — digest(полный ID, уровень, канал) и счётчик записей за 60 с на канал. Сначала LIMIT, затем попытка вставить PENDING, конфликт даёт DUPLICATE. Записи FAILED и зависшие PENDING тоже препятствуют повтору. История не доказывает прочтение сообщения.

|Канал|Запрос|Критерий успеха|
|---|---|---|
|Telegram|POST https://api.telegram.org/bot{token}/sendMessage, JSON с chat_id и text. Токен в пути, цифры, двоеточие и допустимая строка.|HTTP 2xx и JSON с ok=true, иначе прикладная ошибка или исключение.|
|Webhook|POST по WEBHOOK_URL, `{"text":"Suricata 0123456789ab HIGH"}`. Отдельный заголовок авторизации не формируется. HTTPS, точное совпадение netloc с webhook_host, без credentials, порта и фрагмента.|Любой 2xx, тело не интерпретируется.|

Session с отключённым trust_env, обычной проверкой TLS и запретом редиректов. Тайм-ауты connect/read. Повтор при 502/503/504 либо ConnectTimeout, пауза min(2^k,4) с. Иной Timeout останавливает попытки. Итоги SENT, FAILED, TIMEOUT. Telegram разбирает JSON целиком без лимита bounded. Внешний POST и запись результата не образуют общей транзакции. См. [контроль рисков](SECURITY_REFERENCE.md).

<a id="evidence"></a>
## Обезличенный протокол предыдущих проверок

По материалам испытаний 17.12.2026 на Python 3.15.2, исходный код f4b9d46. Перенесены результаты из [зафиксированного протокола](https://github.com/Ilya62130/HSE_python_home_work_final/blob/5d6d03cf72730aceb2ec41cb0c14253f0bcd220e/docs/TEST_REPORT.md#L24-L34) и [отчёта о проверке](https://github.com/Ilya62130/HSE_python_home_work_final/blob/5d6d03cf72730aceb2ec41cb0c14253f0bcd220e/FINAL_RELEASE_READINESS_REPORT.md#L66-L79). Результаты относятся к указанной дате и не гарантируют доступность сервисов или разрешения текущей учётной записи.

|Направление|Объём|Подтверждённый результат прежнего запуска|
|---|---:|---|
|VirusTotal IP|1 GET|HTTP 200, совпадение проверяемого объекта, SUCCESS с origin=api, T=0. Повтор из кеша.|
|Vulners CVE|1 POST|HTTP 200, SUCCESS, 289 записей affectedPackages, 50 affectedCpe. Отсутствие оценок не означает безопасность или применимость.|
|Vulners Software|3 POST|Все HTTP 200, два ответа отклонены из-за оболочки result, после поддержки обеих форм получено 10 уникальных CVE. Дополнительная попытка остановлена до сети минутным лимитом.|
|Telegram|2 POST|Оба HTTP 200 и ok=true, две записи SENT, получение подтверждено владельцем. Повтор первой доставки получил DUPLICATE без отправки.|
|Webhook, Windows Firewall|0 реальных вызовов|Проверялись с подменами. Доказательств реального исполнения нет.|

Для контрольного примера с публичной версией Apache Log4j 2.14.1 сопоставлена CVE-2021-44228 с CVSS 10, EPSS 0,99999 и wildExploited=true. Отдельный признак публичного эксплойта неизвестен. В комбинированном сценарии использовались **искусственные** EVE и инвентарь с тремя свежими записями ранее полученного реального кеша. Факторы 65 / 0 / 99,9997 / 75 / 35 / 0 дали 50,49994, HIGH. Связи CR-08, CR-09, CR-10 и гипотеза T1190 не доказывают уязвимость какого-либо публичного узла. Данные оператора и секреты исключены.

Ограничения приложения не заменяют условия провайдера. Перед реальным запуском проверьте доступные операции своего тарифа — [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api), [Vulners Audit](https://docs.vulners.com/docs/api/audit/).

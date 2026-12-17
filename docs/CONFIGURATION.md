# Конфигурация

[Полный пример](../config.example.json) соответствует модели Settings в monitor/settings.py. Особая демонстрационная конфигурация задаёт только отличия. При замене словарей weights, scores, ttl, windows, asset_scores и vuln_weights сохраняйте все ключи. Для detectors допустимо передать только изменённые правила. Неизвестные опции запрещены. Проверка — `python main.py config --config config.json`. Команда doctor проверяет файл, не выполняет запрос и не проверяет права тарифа.

Параметры | Смысл
---|---
log, output, database, inventory | вход JSON Lines, результаты, локальная SQLite, необязательный JSON списка активов
sensor, synthetic, fixture | постоянный ID сенсора, признак синтетики, локальная карта ответов исключительно для синтетического OFFLINE
mode | OFFLINE допускает кеш и учебные данные, CACHE_ONLY читает кеш, ONLINE использует сначала свежие записи, REFRESH принудительно обновляет допустимые IOC
extraction | SUSPICIOUS по умолчанию, ALERTS, ANOMALIES или ALL. Последнее расширяет извлечение и само по себе не создаёт инцидент
allowlist | точные канонические значения без префикса типа, по умолчанию пусто. Для имени требуется явное разрешение всего FQDN
denylist, excluded_indicators, protected_assets | абсолютный приоритет запрета, защищённые адреса и домены
trusted_networks, trusted_domains, internal_domain_suffixes | CIDR, суффиксы доменных имён, дополнительные внутренние зоны. Локальный анализ сохраняется
vt, vulners | enabled и локальные пределы minute, day, run. Повторы расходуют бюджет. По умолчанию один запрос на провайдера за запуск. Адреса vt_url и vulners_url ограничены официальными origin
ttl, cache_limit | секунды жизни согласно типу и максимальное число записей. IP и домены сутки, хеш 7 суток, CVE/CPE/software сутки, not_found 6 часов
connect, read, deadline, response_bytes | 5 с, 15 с, бюджет 60 с и 10 МиБ после распаковки. Бюджет проверяется между чтениями и попытками
retries, delay, multiplier, max_delay, failures, recovery | 3 повтора, 1 с, 2, 30 с, 5 ошибок, пауза 60 с. 401/403 отключают провайдера. 429 учитывает Retry-After
max_line, max_bytes, max_events | 1 МиБ, 64 МиБ, 120 тысяч строк пакета. В monitor используются batch и ограничения байтов
poll, batch, overlap | 5 с, 5000 строк, до 2000 предыдущих строк в пределах 4 МиБ и четверти max_bytes
detectors, priorities, windows | параметры детекторов, порядок IOC, окна корреляции в секундах
scores, weights, vuln_weights, levels, history_bounds, history_scores, group_scores, confidence_weights, asset_scores | [параметры экспертной модели](RISK_MODEL.md)
console, color, file_logging, log_level, log_bytes, backups | консоль, цвет, JSON Lines журнала, уровень DEBUG–CRITICAL, 5 млн байтов, 5 архивов
retention_days | срок для ручной очистки снимков, по умолчанию 30 суток
charts, extended | два PNG либо полный набор визуализации и документов
telegram, webhook, webhook_host | каналы выключены. Для HTTPS Webhook требуется точный доверенный hostname. Никаких внешних отправок в OFFLINE, CACHE_ONLY и синтетическом запуске
notify_min, notify_limit, notify_retries, template | HIGH, 5 в минуту на канал, один повтор, доступны только {id} и {level}
firewall_lab, lab_networks, min_confidence, min_completeness | запрет реальных действий по умолчанию, ограничение целевых подсетей, минимумы 80 и 75

CLI имеет приоритет над JSON для --log, --threshold (длина), --mode, --output и --extended. --plain отключает оформление и индикатор. Переменные процесса приоритетнее файла .env. Образец [.env.example](../.env.example). Для миграции из config.ini вручную перенести путь, секреты API_KEY_VIRUS_TOTAL и API_KEY_VULNERS в VT_API_KEY и VULNERS_API_KEY без вывода на экран. Старые адреса не переносить. Не добавлять файлы конфигурации с секретами в Git.

Инвентарь [assets.example.json](../data/assets.example.json) содержит IP, host, purpose, owner, category, cia, importance, software. exposure принимает public, internal или unknown. Только один владелец записи на IP. Для ПО укажите точные vendor, product, version и при наличии cpe. Разрешение на передачу строки vendor:product:version или CPE задаётся отдельно. Значимость актива не является разрешением на его проверку.

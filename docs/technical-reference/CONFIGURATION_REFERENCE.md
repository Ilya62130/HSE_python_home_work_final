# Справочник конфигурации

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

## Загрузка и приоритет параметров

[cli](../../monitor/cli.py) выбирает явный --config либо config.json в текущем каталоге, иначе config.example.json. [read_json](../../monitor/settings.py) читает UTF-8 с возможным BOM до 4 МиБ. Нужен объект. Нет неявного объединения нескольких файлов. Поверх него применяются непустые --log, --output, --mode, далее --threshold меняет detectors.long_dns_names.threshold, --extended включает расширение. Затем Settings.model_validate проверяет результат. Пустой объект допустим, отсутствие самого файла нет.

Все 71 поле верхнего уровня необязательны. Вторая таблица охватывает 71 вложенный параметр, включая пороги правил. В колонке примера дано реальное значение по умолчанию в JSON. Positive означает строго больше нуля. Literal перечисляет допустимые варианты. Strict запрещает неизвестные поля, неконечные числа в типизированных полях и неявное преобразование строк в числа. Списки заменяются целиком. У weights, asset_scores, vuln_weights, scores, ttl и windows необходимо сохранить точное множество ключей. Вложенные Budget создаются самостоятельно. Если передать vulners только с enabled, остальные поля получает обычный Budget с 4/500/1, а не умолчание целого поля vulners 1/10/1. Указывайте лимиты явно.

[Проверки Settings.validate_options](../../monitor/settings.py) · [полный шаблон](../../config.example.json) · [примеры запуска](USER_GUIDE.md). Ссылки использования построены по обращениям к атрибуту и могут включать одноимённые операции. Секунды, размеры и бюджеты применяются независимо.

| Поле | Тип | Умолчание и пример | Назначение и ограничения | Упоминания |
| --- | --- | --- | --- | --- |
| overlap | int | `2000` | Предыдущие строки для границы пакетов, 0–50000 | [watch](../../monitor/watch.py) |
| batch | PositiveInt | `5000` | Максимум строк за tick, дополнительно max_bytes | [watch](../../monitor/watch.py) |
| telegram | bool | `false` | Канал Telegram, нужны токен и чат | [notify](../../monitor/notify.py) |
| webhook | bool | `false` | Канал HTTP, нужны URL и разрешённый хост | [notify](../../monitor/notify.py) |
| webhook_host | str | `""` | Точное имя HTTPS получателя | [notify](../../monitor/notify.py) |
| notify_min | Literal['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] | `"HIGH"` | Минимальный уровень доставки | [notify](../../monitor/notify.py) |
| notify_limit | PositiveInt | `5` | Записей канала за 60 с | [notify](../../monitor/notify.py) |
| notify_retries | int | `1` | Дополнительные попытки, 0–3 | [notify](../../monitor/notify.py) |
| template | str | `"Suricata {id} {level}"` | До 512 знаков, подстановки {id} и {level} | [notify](../../monitor/notify.py) |
| firewall_lab | bool | `false` | Допуск ручного исполнения с подтверждением | [firewall](../../monitor/firewall.py) |
| lab_networks | list[str] | `[]` | Строгие CIDR для лаборатории | [firewall](../../monitor/firewall.py) |
| min_confidence | float | `80` | Минимум уверенности при block, 0–100 | [firewall](../../monitor/firewall.py) |
| min_completeness | float | `75` | Минимум полноты при block, 0–100 | [firewall](../../monitor/firewall.py) |
| extended | bool | `false` | Дополнительные документы и 12 графиков | [cli](../../monitor/cli.py), [reporting](../../monitor/reporting.py) |
| file_logging | bool | `true` | Запись monitor.log | [cli](../../monitor/cli.py) |
| log | str | `"data/eve_training_v3.json"` | Непустой путь EVE | [cli](../../monitor/cli.py), [events](../../monitor/events.py), [pipeline](../../monitor/pipeline.py), [watch](../../monitor/watch.py) |
| output | str | `"output"` | Непустой каталог отчётов и логов | [cli](../../monitor/cli.py), [reporting](../../monitor/reporting.py) |
| database | str | `"output/state.sqlite"` | Непустой путь SQLite, задаёт общую историю | [pipeline](../../monitor/pipeline.py) |
| inventory | str | `""` | Файл массива Asset, пусто отключает | [settings](../../monitor/settings.py), [pipeline](../../monitor/pipeline.py), [firewall](../../monitor/firewall.py) |
| fixture | str | `""` | Словарь тестовых ответов, только synthetic и OFFLINE | [intelligence](../../monitor/intelligence.py) |
| synthetic | bool | `false` | Маркировка и запрет доставки, отдельно от режима TI | [notify](../../monitor/notify.py), [pipeline](../../monitor/pipeline.py) |
| sensor | str | `"local"` | Пространство идентификаторов и checkpoints | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [pipeline](../../monitor/pipeline.py), [store](../../monitor/store.py), [watch](../../monitor/watch.py) |
| mode | Literal['OFFLINE', 'ONLINE', 'CACHE_ONLY', 'REFRESH'] | `"OFFLINE"` | Доступ к сети и кешу | [cli](../../monitor/cli.py), [intelligence](../../monitor/intelligence.py), [notify](../../monitor/notify.py), [pipeline](../../monitor/pipeline.py) |
| extraction | Literal['ALERTS', 'ANOMALIES', 'SUSPICIOUS', 'ALL'] | `"SUSPICIOUS"` | Отбор IOC для обогащения | [events](../../monitor/events.py) |
| allowlist | list[str] | `[]` | Точные канонические значения разрешений без префикса типа | [indicators](../../monitor/indicators.py) |
| denylist | list[str] | `[]` | Запреты для IOC и лаборатории | [firewall](../../monitor/firewall.py), [indicators](../../monitor/indicators.py) |
| excluded_indicators | list[str] | `[]` | Исключения из передачи | [indicators](../../monitor/indicators.py) |
| trusted_domains | list[str] | `[]` | Запрет доменов и поддоменов | [indicators](../../monitor/indicators.py) |
| trusted_networks | list[str] | `[]` | Доверенные CIDR, запрет передачи и блока | [firewall](../../monitor/firewall.py), [indicators](../../monitor/indicators.py) |
| protected_assets | list[str] | `[]` | Защищённые значения и сети | [firewall](../../monitor/firewall.py), [indicators](../../monitor/indicators.py) |
| internal_domain_suffixes | list[str] | `["internal", "local", "localhost", "home.arpa", "test", "example", "invalid", "arpa", "corp", "lan", "onion"]` | Дополнительные внутренние суффиксы доменов | [indicators](../../monitor/indicators.py) |
| detectors | dict[str, dict] | `{}` | Частичные параметры девяти правил | [events](../../monitor/events.py) |
| priorities | list[str] | `["severity1", "severity2", "multiple", "dns_beaconing", "dns_dga", "high_entropy_domains", "horizontal_port_scan", "vertical_port_scan", "dns_flood_fixed_window", "dns_flood_sliding_window", "dns_nxdomain", "long_dns_names"]` | Порядок тегов при расходовании бюджета | [events](../../monitor/events.py) |
| vuln_weights | dict[str, PositiveFloat] | `{"B": 50, "E": 25, "X": 15, "K": 10}` | Веса CVSS, EPSS, эксплойта и эксплуатации | [correlation](../../monitor/correlation.py) |
| scores | dict[str, float] | `{"long_dns_names": 25, "high_entropy_domains": 40, "dns_flood_fixed_window": 45, "dns_flood_sliding_window": 45, "dns_nxdomain": 45, "vertical_port_scan": 55, "horizontal_port_scan": 60, "dns_dga": 65, "dns_beaconing": 75, "severity1": 90, "severity2": 65, "severity3": 40, "severity4": 20}` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| weights | dict[str, PositiveFloat] | `{"S": 30, "T": 25, "V": 20, "A": 10, "C": 10, "H": 5}` | Относительные веса факторов риска | [risk](../../monitor/risk.py) |
| confidence_weights | list[PositiveFloat] | `[30, 25, 20, 15, 10]` | Пять весов качества по порядку формулы | [risk](../../monitor/risk.py) |
| asset_scores | dict[str, float] | `{"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 100}` | Баллы важности, 0–100 | [correlation](../../monitor/correlation.py) |
| group_scores | list[float] | `[0, 35, 60, 80, 100]` | Пять неубывающих баллов числа групп 0–100 | [correlation](../../monitor/correlation.py) |
| history_scores | list[float] | `[0, 25, 50, 75, 100]` | Пять неубывающих баллов повторяемости 0–100 | [correlation](../../monitor/correlation.py) |
| history_bounds | list[int] | `[1, 2, 4, 10]` | Четыре строго возрастающих целых от 1 | [correlation](../../monitor/correlation.py) |
| levels | list[float] | `[25, 50, 75]` | Три возрастающие границы в (0,100] | [risk](../../monitor/risk.py) |
| windows | dict[str, PositiveInt] | `{"network": 300, "dns": 900, "scan": 300, "c2": 3600, "multi": 3600, "repeat": 86400, "history": 2592000}` | Временные связи в секундах | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| max_bytes | PositiveInt | `67108864` | Байты файла или пакета до 268435456 | [events](../../monitor/events.py), [watch](../../monitor/watch.py) |
| max_line | PositiveInt | `1048576` | Байты строки до 4194304 | [events](../../monitor/events.py), [watch](../../monitor/watch.py) |
| max_events | PositiveInt | `120000` | Строки read_batch до 500000 | [events](../../monitor/events.py) |
| poll | PositiveFloat | `5` | Секунды ожидания при простое | [watch](../../monitor/watch.py) |
| vt | Budget | `{"minute": 4, "day": 500, "run": 1, "enabled": true}` | Бюджет VT, минута ≤4 и сутки ≤500 | [intelligence](../../monitor/intelligence.py) |
| vulners | Budget | `{"minute": 1, "day": 10, "run": 1, "enabled": true}` | Бюджет Vulners | [intelligence](../../monitor/intelligence.py) |
| vt_url | Literal['https://www.virustotal.com/api/v3'] | `"https://www.virustotal.com/api/v3"` | Фиксированная база VT | [intelligence](../../monitor/intelligence.py) |
| vulners_url | Literal['https://vulners.com/api'] | `"https://vulners.com/api"` | Фиксированная база Vulners | [vulners](../../monitor/vulners.py) |
| ttl | dict[str, PositiveInt] | `{"ip": 86400, "domain": 86400, "hash": 604800, "cve": 86400, "software": 86400, "cpe": 86400, "not_found": 21600}` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| cache_limit | PositiveInt | `10000` | Максимум записей после вставки | [intelligence](../../monitor/intelligence.py) |
| retries | int | `3` | Дополнительные попытки TI, 0–5 | [intelligence](../../monitor/intelligence.py) |
| delay | PositiveFloat | `1` | Начальная задержка до 60 с | [intelligence](../../monitor/intelligence.py) |
| multiplier | PositiveFloat | `2` | Множитель задержки до 10 | [intelligence](../../monitor/intelligence.py) |
| max_delay | PositiveFloat | `30` | Потолок без Retry-After до 120 с | [intelligence](../../monitor/intelligence.py) |
| connect | PositiveFloat | `5` | Тайм-аут соединения в секундах | [intelligence](../../monitor/intelligence.py), [notify](../../monitor/notify.py) |
| read | PositiveFloat | `15` | Тайм-аут чтения в секундах | [intelligence](../../monitor/intelligence.py), [notify](../../monitor/notify.py) |
| deadline | PositiveFloat | `60` | Бюджет времени на IOC в секундах | [intelligence](../../monitor/intelligence.py) |
| response_bytes | PositiveInt | `10485760` | Байты ответа TI | [intelligence](../../monitor/intelligence.py) |
| failures | PositiveInt | `5` | Сбоев до открытия цепи | [intelligence](../../monitor/intelligence.py) |
| recovery | PositiveInt | `60` | Запрет запросов после порога в секундах | [intelligence](../../monitor/intelligence.py) |
| log_level | Literal['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'] | `"INFO"` | Порог логгера monitor | [cli](../../monitor/cli.py) |
| log_bytes | PositiveInt | `5000000` | Размер ротации monitor.log в байтах | [cli](../../monitor/cli.py) |
| backups | PositiveInt | `5` | Число архивов журнала | [cli](../../monitor/cli.py) |
| retention_days | PositiveInt | `30` | Возраст снимков для status --purge в днях | [store](../../monitor/store.py) |
| console | bool | `true` | Сводки analyze и monitor, консольные предупреждения | [cli](../../monitor/cli.py) |
| color | bool | `true` | Цвет Rich, не тема PNG | [cli](../../monitor/cli.py) |
| charts | bool | `true` | Писать отдельные PNG | [reporting](../../monitor/reporting.py) |
| visualization | Visualization | `{"theme": "dark", "dpi": 300, "language": "ru"}` | Настройки рендера | [reporting](../../monitor/reporting.py), [visualization](../../monitor/visualization.py) |

## Вложенные имена

У detectors исходный словарь пуст, эффективные пороги ниже соответствуют [DEFAULTS](../../monitor/events.py) и аргументам анализатора. Смысл числителей и знаменателей разобран в [алгоритмах](ALGORITHMS_REFERENCE.md).

| Полный путь | Тип | Пример по умолчанию | Смысл | Код |
| --- | --- | --- | --- | --- |
| vuln_weights.B | PositiveFloat | `50` | CVSS | [correlation](../../monitor/correlation.py) |
| vuln_weights.E | PositiveFloat | `25` | EPSS | [correlation](../../monitor/correlation.py) |
| vuln_weights.X | PositiveFloat | `15` | Публичный эксплойт | [correlation](../../monitor/correlation.py) |
| vuln_weights.K | PositiveFloat | `10` | Известная эксплуатация | [correlation](../../monitor/correlation.py) |
| scores.long_dns_names | float | `25` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.high_entropy_domains | float | `40` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.dns_flood_fixed_window | float | `45` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.dns_flood_sliding_window | float | `45` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.dns_nxdomain | float | `45` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.vertical_port_scan | float | `55` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.horizontal_port_scan | float | `60` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.dns_dga | float | `65` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.dns_beaconing | float | `75` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.severity1 | float | `90` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.severity2 | float | `65` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.severity3 | float | `40` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| scores.severity4 | float | `20` | Базы правил и уровней severity, 0–100 | [risk](../../monitor/risk.py) |
| weights.S | PositiveFloat | `30` | Сигнал | [risk](../../monitor/risk.py) |
| weights.T | PositiveFloat | `25` | Репутация | [risk](../../monitor/risk.py) |
| weights.V | PositiveFloat | `20` | Уязвимости | [risk](../../monitor/risk.py) |
| weights.A | PositiveFloat | `10` | Актив | [risk](../../monitor/risk.py) |
| weights.C | PositiveFloat | `10` | Семейства | [risk](../../monitor/risk.py) |
| weights.H | PositiveFloat | `5` | История | [risk](../../monitor/risk.py) |
| asset_scores.LOW | float | `25` | Баллы важности, 0–100 | [correlation](../../monitor/correlation.py) |
| asset_scores.MEDIUM | float | `50` | Баллы важности, 0–100 | [correlation](../../monitor/correlation.py) |
| asset_scores.HIGH | float | `75` | Баллы важности, 0–100 | [correlation](../../monitor/correlation.py) |
| asset_scores.CRITICAL | float | `100` | Баллы важности, 0–100 | [correlation](../../monitor/correlation.py) |
| windows.network | PositiveInt | `300` | Поток и контекст alert | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.dns | PositiveInt | `900` | Поток DNS | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.scan | PositiveInt | `300` | Поток сканирования | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.c2 | PositiveInt | `3600` | Связь с beaconing | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.multi | PositiveInt | `3600` | Несколько семейств | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.repeat | PositiveInt | `86400` | Недавняя связь | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| windows.history | PositiveInt | `2592000` | Глубина поиска | [correlation](../../monitor/correlation.py), [events](../../monitor/events.py), [store](../../monitor/store.py) |
| vt.minute | PositiveInt | `4` | Попытки за минуту | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vt.day | PositiveInt | `500` | Попытки за сутки | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vt.run | PositiveInt | `1` | Попытки за процесс анализа | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vt.enabled | bool | `true` | Участвует до чтения кеша | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vulners.minute | PositiveInt | `1` | Попытки за минуту | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vulners.day | PositiveInt | `10` | Попытки за сутки | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vulners.run | PositiveInt | `1` | Попытки за процесс анализа | [monitor/intelligence.py](../../monitor/intelligence.py) |
| vulners.enabled | bool | `true` | Участвует до чтения кеша | [monitor/intelligence.py](../../monitor/intelligence.py) |
| ttl.ip | PositiveInt | `86400` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.domain | PositiveInt | `86400` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.hash | PositiveInt | `604800` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.cve | PositiveInt | `86400` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.software | PositiveInt | `86400` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.cpe | PositiveInt | `86400` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| ttl.not_found | PositiveInt | `21600` | Срок хранения ответа по типу в секундах | [intelligence](../../monitor/intelligence.py) |
| visualization.theme | Literal['light', 'dark'] | `"dark"` | Палитра фона и осей | [reporting](../../monitor/reporting.py), [visualization](../../monitor/visualization.py) |
| visualization.dpi | int | `300` | Разрешение 72–600 | [reporting](../../monitor/reporting.py), [visualization](../../monitor/visualization.py) |
| visualization.language | Literal['ru'] | `"ru"` | Русские подписи | [reporting](../../monitor/reporting.py), [visualization](../../monitor/visualization.py) |
| detectors.long_dns_names.threshold | int | `50` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.high_entropy_domains.threshold | int или float | `4.0` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_flood_fixed_window.threshold | int | `100` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_flood_fixed_window.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_flood_sliding_window.threshold | int | `100` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_flood_sliding_window.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_dga.min_unique_domains | int | `50` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_dga.unique_ratio_threshold | int или float | `0.8` | Доля в (0,1] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_dga.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_nxdomain.min_nxdomain_count | int | `20` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_nxdomain.nxdomain_ratio_threshold | int или float | `0.5` | Доля в (0,1] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_nxdomain.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_beaconing.min_request_count | int | `10` | Для расчёта требуется ≥ 3. Валидатор конфигурации допускает также 1 и 2, при которых детектор завершится ошибкой | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_beaconing.min_mean_interval | int или float | `5.0` | Минимум среднего интервала в секундах > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.dns_beaconing.max_coefficient_variation | int или float | `0.1` | Максимум CV ≥ 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.vertical_port_scan.min_unique_ports | int | `20` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.vertical_port_scan.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.horizontal_port_scan.min_unique_hosts | int | `20` | Включительный минимум > 0 | [suricata/analyzer.py](../../suricata/analyzer.py) |
| detectors.horizontal_port_scan.window | str | `"1min"` | Длительность pandas Timedelta (0,30 дней] | [suricata/analyzer.py](../../suricata/analyzer.py) |


## Инвентарь и секреты

[Asset и SoftwareProduct](../../monitor/settings.py) читаются из отдельного массива, [пример](../../data/assets.example.json). Обязателен ip, в каждом элементе software обязательны vendor, product, version. Поля host, purpose, owner, category и cpe по умолчанию пусты, cia — пустой словарь строк, software — пустой список. exposure принимает public/internal/unknown, importance — LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN. Последняя запись для одного IP побеждает. Подробнее в [карточках](CLASS_REFERENCE.md).

[load_secrets](../../monitor/cli.py) читает [.env.example как образец имён](../../.env.example). Рабочий файл .env в текущем каталоге, без интерполяции. Переменная процесса приоритетнее файла, даже пустая. Внешние пробелы убираются. Все переменные — необязательные строки, по умолчанию отсутствуют. Ниже только фиктивные образцы. Значения не передаются как поля Settings.

|Имя|Образец|Требование|
|---|---|---|
|VT_API_KEY|DEMO_VT|Печатный ASCII без пробелов для VT. Без ключа новый запрос невозможен.|
|VULNERS_API_KEY|DEMO_VULNERS|Те же проверки для Vulners.|
|TELEGRAM_TOKEN|000:EXAMPLE|Цифры, двоеточие, буквы ASCII, цифры, дефис или подчёркивание.|
|TELEGRAM_CHAT|DEMO_CHAT|Идентификатор чата, нужен вместе с токеном.|
|WEBHOOK_URL|https://hooks.example.invalid/demo|Нужен при webhook, точный хост в webhook_host.|

Первые два использует [менеджер](../../monitor/intelligence.py), остальные [post](../../monitor/notify.py). SystemRoot, SLA_ID, SLA_IP и SLA_PORT в [исполнителе](../../monitor/firewall.py) относятся к окружению ОС и дочернего процесса, не являются настройками .env. Для оценки последствий изменения лимитов см. [сеть](API_INTEGRATION_REFERENCE.md) и [защиту](SECURITY_REFERENCE.md).

## Размещение результатов

~~~json
{"output":"output/study","database":"output/study/state.sqlite","runs":{"directory":"runs","max_saved_runs":100},"retention_days":30}
~~~

`runs.directory` — один сегмент из 1–48 латинских букв, цифр, дефисов и подчёркиваний. Значение по умолчанию — runs. Положительные max_saved_runs и retention_days задают лимит количества и возраста для предпросмотра. Достаточно превышения количества либо достижения возраста. Значения по умолчанию указаны выше. Снимок и вычисление доступного хеша обязательны. Опций отключения защиты или автоматического удаления нет.

Параметр database задаётся независимо от output. Разделяйте базы демонстрационных, проверочных и производственных профилей. Для собственных учебных журналов задавайте synthetic явно. В снимке сохраняются разрешённые поля Settings после применения значений по умолчанию и CLI. Секреты из окружения и .env, адрес Webhook и шаблон сообщения исключаются. Для повторения анализа нужны исходный файл, инвентарь, фикстуры и соответствующее состояние базы. Снимок может содержать локальные пути и сетевые адреса, поэтому не публикуйте его без проверки.

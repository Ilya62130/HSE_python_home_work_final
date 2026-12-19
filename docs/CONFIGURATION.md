# Настройки и реестр

Параметр `--config` выбирает профиль явно. Иначе используется `config.json`, при его отсутствии [минимальный пример](../config.example.json). [Полный пример](../config.full.example.json) показывает все значения по умолчанию. [Загрузчик](../monitor/profiles.py) отклоняет повторные ключи, лишние поля и неверные типы. Для перехода со старого плоского JSON переносите параметры в соответствующие разделы. Опции графиков, PDF, XLSX анализа и повторного экспорта удалены. Новую базу и каталог результатов создавайте отдельно.

| Раздел | Содержание |
|---|---|
| analysis | log, sensor, mode, synthetic, extraction, priorities, лимиты размеров и строк, batch, overlap и poll |
| storage | output, database, runs.directory, runs.max_saved_runs и retention_days |
| inventory | path к массиву JSON |
| integrations | fixture, vt, vulners, доверенные сети, запрещённые значения, allowlist, адреса API, ttl, cache_limit, retries, время, лимит ответа и восстановление после ошибок |
| detectors | Параметры каждого правила, окна pandas и доли |
| correlation | windows в секундах, включая history и repeat |
| risk | weights, scores, asset_scores, group_scores, history_bounds, history_scores, vuln_weights, confidence_weights, levels |
| response | Каналы, минимальный уровень и лимит, шаблон, лабораторная политика |
| logging | Консоль, цвет, уровень, запись файла, размер и число архивов |

Пути считаются от рабочего каталога. Не используйте переходы к родителю, сетевые пути и ссылки. Пример профиля для воспроизведения карточек без сети приведён ниже.

```json
{
  "analysis": {"mode": "OFFLINE", "synthetic": true, "log": "data/eve_demo_v3.jsonl"},
  "inventory": {"path": "data/assets.demo.json"},
  "integrations": {"fixture": "data/mock-demo.json"},
  "storage": {"database": "output/lab.sqlite", "output": "output/lab"}
}
```

## Активы

Команды `assets` при пустом пути читают локальный `assets.json`. Для включения в анализ задайте `inventory.path`. Образцы на [12](../data/assets.demo.json) и [100](../data/assets.organization.json) активов синтетические. Роли предложены для обучения по частым внутренним адресам и портам. Часть активов не участвует в журналах.

```json
[
  {
    "asset_id": "AST-0001", "name": "Заказы", "type": "Сервер",
    "ip_addresses": ["192.168.10.100", "2001:db8::100"],
    "cia": {"C": "MEDIUM", "I": "HIGH", "A": "HIGH"},
    "importance": "CRITICAL", "importance_reason": "Единственная точка приёма заказов",
    "exposure": "internal",
    "software": [
      {"vendor": "apache", "product": "log4j", "category": "LIBRARY", "version": "2.14.1",
       "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}
    ]
  }
]
```

Обязательны уникальный asset_id, name, type и непустой ip_addresses. Один адрес не может принадлежать двум записям. Допустимы mac_addresses, hostname, fqdn, description, purpose, department, owner, responsible, location, network_zone и exposure (public, internal, unknown). [Старая запись](../data/assets.example.json) с ip сохраняется с ID `IP-<канонический IP>`, host и category используются для имени и типа.

Критичность берётся из максимума известных оценок конфиденциальности C, целостности I и доступности A. LOW/MEDIUM/HIGH/CRITICAL соответствуют 25/50/75/100. Неполная CIA помечается, UNKNOWN означает отсутствие оценки. Ручная importance допустима отдельно. Если известный максимум отличается, укажите importance_reason.

Для установки нужны vendor, product, category. Категории OS, APPLICATION, SERVICE, DATABASE, LIBRARY, FIRMWARE, SECURITY, OTHER. Старым записям без категории назначается OTHER. Допустимы version, cpe, installed_at, description. Производитель и продукт нормализуются, разные версии допустимы. Без версии автоматическая проверка установки пропускается. Для явной CVE и версий используются отдельные результаты. Сигнатура или метаданные подтверждают связь с продуктом на стороне цели, порт сам по себе её не устанавливает. Только применимые совпадения участвуют в V. Устаревший кеш не изменяет ранее сохранённый отчёт.

## Внешние службы

В [шаблоне окружения](../.env.example) перечислены VT_API_KEY, VULNERS_API_KEY, TELEGRAM_TOKEN, TELEGRAM_CHAT и WEBHOOK_URL. Значения задаются через окружение либо в локальном `.env`. Не добавляйте их в профиль или Git. Сначала оставьте OFFLINE и отключённые каналы, выполните `doctor`. Для разрешённого запроса выберите только нужный сервис, ограничьте minute/day/run и retries, добавьте только согласованные канонические значения в allowlist. Публичный пример версии — `apache:log4j:2.14.1`. Не передавайте содержимое журналов, имена узлов и закрытые индикаторы. Ограничения сети и исключения имеют приоритет. `--all` не отменяет политику.

OFFLINE и CACHE_ONLY не обращаются к поставщикам. ONLINE сначала проверяет кеш, REFRESH пытается обновить его. Сбой обновления виден в refresh_error. Значение STALE требует проверки актуальности. При 401/403 проверьте полномочия, при RATE_LIMITED — локальный счётчик и окно сервиса. В шаблоне уведомления разрешены поля `{id}` и `{level}`. Webhook требует доверенного HTTPS-хоста. Автоматический анализ не меняет Firewall.

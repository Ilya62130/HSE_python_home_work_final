# Итоговая проверка безопасности и замечаний

17.12.2026 · см. [модель угроз](THREAT_MODEL.md). Исходное дерево 7562bba. Файлы ниже в monitor/ кроме явно названных путей. Обозначения R — tests/test_release.py, I — tests/test_integration.py, E — tests/test_extended.py, T — исходные тесты, D — проверка демонстрации или документа. Автоматические проверки из таблицы входят в зелёный прогон. Ограничения явно отмечены.

ID | Причина до доработки | Изменение и путь | Регрессия и результат
---|---|---|---
F01 | клиент проверял лишь синтаксис | indicators.IOCPolicy перед адаптером в intelligence.py | R private и I policy, отказ приватным и исключениям
F02 | два IDNA-кодека | suricata/analyzer.py и indicators.py применяют UTS46 | R idna_and_copy, ß согласовано
F03 | исключения requests могут содержать запрос, INI с интерполяцией | cli.py и intelligence.py не печатают исключения, configuration.py отключает интерполяцию и фильтрует URL с авторизацией | R errors и T configuration, безопасная штатная диагностика. Объекты старого клиента нельзя дампить
F04 | проверялся только непустой id | virustotal/normalizer.py сверяет объект и алиас | R hash, manager_cache_and_wrong_object, подмена отклонена
F05 | pandas.copy разделял списки | suricata/analyzer.py _isolated | R idna_and_copy, вход и выборка изолированы
G01 | не было интеграции | pipeline.py и intelligence.py | R и I http_transport, локальный двойник проходит. Живой доступ не проверен
G02 | общая печать вместо решения | response.py и cli.py | D четыре действия
G03 | отсутствовал файл | reporting.py экспортирует JSON и CSV | R cli_demo, JSON и 4 строки
G04 | нет картинки | reporting.charts | R cli_demo, events.png читается
G05 | не было join | correlation.py и events.py | I inventory_and_flow_join, общие свидетельства
G06 | не было модели | risk.py и response.py | R score, пороги и null
G07 | нет распределения | reporting.datasets | R cli_demo и D risk.png
G08 | только INI и встроенные пороги | settings.py, config.example.json, .env.example | E invalid_config_and_log, I cli_modes
G09 | нет аргументов | cli.py argparse | I cli_modes, D --help
G10 | исключение прерывало чтение | events.py отделяет битые строки | R partial, I invalid_records, соседние события сохранены
G11 | ошибка API была фатальной | intelligence.py, бюджеты и состояния | R errors, E retry_cache и breaker
G12 | только журнал клиента | cli.configure и pipeline.py | D локальный monitor.log с ID
G13 | README не содержал формулу и раздел | README.md, docs/DEMONSTRATION.md | D запуск в чистом окружении
L01 | строковое сравнение IP | indicators.canonical и events.normalize | R private, IPv4 mapped
L02 | коллизии ключей | suricata/normalizer.py и events.unique_pairs | R idna_and_copy и I invalid_records
L03 | один журнал удваивал состояние | store.py, watch.py, digest | E lifecycle_and_cli и watch_interrupted_export
L04 | полное чтение без границ | events.read_batch, ограничения Settings | E invalid_config_and_log, отклонение длинной строки
L05 | чтение HTTP целиком | intelligence.bounded, stream, deadline | E http_bounds, размер и просрочка. Бюджет не прерывает зависший DNS системного resolver
L06 | неизвестный DNS молча пропускался | events.normalize, dns_version | E invalid_config_and_log, v4 отражён
L07 | разные комплекты зависимостей | requirements.txt, pyproject.toml | D сборка wheel, clean venv и pip check. Полного lock нет
L08 | произвольные пути | settings.local проверяет traversal, UNC и ссылки, reporting.export заменяет файлы по одному | I invalid_records, переход к родителю отклонён. Абсолютные пути доверенного оператора допускаются, ACL не менялись
O01 | повтор подготовки | suricata/analyzer.py общие вопросы длины и энтропии, общий TCP-фильтр | T и I all_detectors_and_replay, равенство семантики. DGA и Beaconing имеют отдельные выборки
O02 | вызов приватных методов из main | публичный analyze, monitor/legacy.py | T test_main и D полноценный CLI

## Безопасность исполнения

- API-клиент приложения проверяет origin, отключает перенаправления и trust_env, требует TLS. Политика применяется в менеджере. Прямой вызов прежнего класса вне приложения не даёт этих гарантий. Эндпоинты ограничены официальными адресами. Никаких загрузок файлов или переходов по индикаторам.
- SQL параметризован. Попытка использовать текст вместо ID не меняет состояния. В HTML строки экранированы, значения CSV/XLSX с формульными префиксами предваряются апострофом. Манифест не подписан. Недоверенные файлы не должны попадать в каталог конфигурации.
- Для внешних уведомлений короткое сообщение без IOC. Доступ к secret-файлам вне роли анализатора запрещать NTFS ACL. При отдельном согласовании проверять Telegram и Webhook только на специально созданном стенде.
- [Windows NetSecurity](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule) изолирован в firewall.py. Параметры передаются через отдельные переменные окружения, фиксированный PowerShell, без shell=True. Ручная команда требует firewall_lab, адрес из lab_networks, --execute и точный ввод подтверждения. Проверяются связь IP с критическим делом, доверенные сети, инвентарь, полномочия, профиль Private и локальный порт TCP. Для undo сверяются собственный ID, группа, описание и адрес. Нет автономной блокировки. После ошибки между созданием и фиксацией необходима сверка. Реальный backend не запускался. Bandit B404 и B603 просмотрены и точечно помечены в единственном файле. Это не сертификат безопасности.
- Локальная сверка индекса Git с непустыми значениями ключей из config.ini достаточной длины — 0 совпадений. Проверка присваиваний имён ключей отмечает тестовый INI в tests/test_configuration.py с фиктивными значениями. Настоящие .env, config.ini, config.json, SQLite и выходные каталоги вне индекса. Проверка не гарантирует отсутствия любых секретов в старых ветках и не заменяет специализированный сканер истории.
- Ветки отказа покрыты без сети. pip-audit не сообщил известных уязвимостей на момент проверки. Список publicsuffix2 встроенный, устаревающий, автоматического обновления нет. Перед использованием в организации проверить лицензию, актуальность справочника и условия хранения TI.

## Документация провайдеров

[VT Public](https://docs.virustotal.com/reference/public-vs-premium-api) — 4 запроса в минуту, 500 в сутки, без коммерческого использования и без бизнес-процессов, не предоставляющих новые файлы. Подход для некоммерческого учебного примера требует соблюдения условий учётной записи. Для эксплуатации организации согласовать лицензию. [Коды ошибок](https://docs.virustotal.com/reference/errors), [статистика](https://docs.virustotal.com/reference/analyses-object). [Vulners Audit](https://docs.vulners.com/docs/api/audit/) — POST v4/audit/cve и v4/audit/software, поля могут зависеть от ответа и плана. Ответы с неизвестными метриками не трактуются как нулевой риск. 1/мин, 10/сут и 1/запуск для Vulners — локальный выбор, фактические лимиты ключа не подтверждены. API проверены по открытой документации, а не запросами с ключами.

## Повторная проверка конфигурации 17.12.2026

[Отчёт миграции](archive/CONFIGURATION_MIGRATION_REPORT.md) уточняет границы проверки. pip-audit повторён на локальном снимке. Сеть, права реальных ключей и отправка сообщений не проверялись. В tests/test_json_environment.py проверены приоритеты, отсутствие синтетического маркера в консоли, журнале, JSON, CSV и SQLite при двух тайм-аутах, отключение сети в OFFLINE и разрешённые HTTPS-маршруты. Не публикуйте произвольные отчёты и не пишите секреты в EVE, пути, подписи или шаблоны. Отдельный профиль ONLINE разрешает один публичный IOC, не посылает файл и не включает реакции. Лимиты привязаны к SQLite и не заменяют контроль общего бюджета учётной записи.

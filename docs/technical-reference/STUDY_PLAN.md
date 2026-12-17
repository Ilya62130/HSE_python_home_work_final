# План изучения для защиты

[Оглавление](README.md) · 5d6d03c

Пользуйтесь автономным профилем demo.json и одной карточкой [f60fb765c8cc](../../reports/analysis.json#L547). Окончание каждого этапа — устное объяснение результата без подсказки.

|Этап|Что проследить|Самопроверка|
|---|---|---|
|1. Вход|[main.py](../../main.py) → [monitor/cli.py](../../monitor/cli.py), [справка](CLI_REFERENCE.md)|Почему запуск без аргументов у двух точек входа отличается?|
|2. Настройки|[Конфигурация](CONFIGURATION_REFERENCE.md) и [monitor/settings.py](../../monitor/settings.py)|Как изменится порог при --threshold и почему нельзя использовать fixture в REFRESH?|
|3. Источник|[monitor/events.py](../../monitor/events.py) → [suricata/normalizer.py](../../suricata/normalizer.py)|Восстановите ID строки по датчику, хешу и смещению. Чем сигнал отличается от события?|
|4. Анализ|[Детекторы](ALGORITHMS_REFERENCE.md), [suricata/analyzer.py](../../suricata/analyzer.py)|Посчитайте долю DGA и CV. Объясните серию на границе минут.|
|5. Свидетельства|[monitor/indicators.py](../../monitor/indicators.py) и [monitor/correlation.py](../../monitor/correlation.py)|Разделите объединение по потоку и обогащение по IOC. Когда совпадение CVE даёт T1190?|
|6. Приоритет|[monitor/risk.py](../../monitor/risk.py) и [пример расчёта](../../ASSIGNMENT_COMPLIANCE.md#risk)|Получите 79,29 и объясните отличие отсутствующего A от нулевого H.|
|7. Реакция|[monitor/response.py](../../monitor/response.py), [monitor/notify.py](../../monitor/notify.py), [monitor/firewall.py](../../monitor/firewall.py)|Почему SIMULATE_BLOCK не меняет сеть? Что означает PENDING?|
|8. Состояние|[SQLite](DATABASE_REFERENCE.md) и [monitor/watch.py](../../monitor/watch.py)|Проследите неудачу экспорта и повторное чтение. Почему report не отражает поздний переход?|
|9. Представление|[monitor/reporting.py](../../monitor/reporting.py), [monitor/visualization.py](../../monitor/visualization.py)|Сверьте число инцидентов в CSV с risk.png. Почему у availability может не быть данных?|
|10. Внешние источники|[Интеграции](API_INTEGRATION_REFERENCE.md) и data/mock-ti.json|Проследите кеш, отказ по политике и HTTP 429 на бумаге, без запроса.|
|11. Доказательства|[Тесты](TESTING_REFERENCE.md), [карта расширений](DEVELOPER_GUIDE.md)|Выберите отрицательный тест и объясните, что он не доказывает.|
|12. Развёртывание|[Установка](INSTALLATION_GUIDE.md), [диаграммы](DIAGRAMS.md)|Перечислите ресурсы вне wheel и воспроизведите два демо по [инструкции](../../ASSIGNMENT_COMPLIANCE.md#run).|

Для итогового рассказа последовательно покажите входную строку, сигнал, наблюдение, вклад в балл, карточку и файл отчёта. Отдельно укажите, какие ответы имитированы.

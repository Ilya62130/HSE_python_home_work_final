# Путеводитель разработчика

[Оглавление](README.md) · 5d6d03c

## Первый проход

1. Начните с [main.py](../../main.py) и `cli` в [monitor/cli.py](../../monitor/cli.py). Разберите отличия argv=None у main и cli. Установите точки останова после Settings.model_validate и перед app.run. Не раскрывайте переменные env и keys в демонстрации отладчика.
2. В [monitor/pipeline.py](../../monitor/pipeline.py) проследите одну строку [demo.jsonl](../../data/demo.jsonl) от rows до df._id, затем до Detection.evidence и ключей candidates. В [monitor/intelligence.py](../../monitor/intelligence.py) найдите ранний возврат из demo. Для автономного разбора достаточно `python main.py analyze --config demo.json --plain` из venv.
3. В [monitor/correlation.py](../../monitor/correlation.py) остановитесь после groups и перед assess. Сопоставьте parts, contributions и estimated с [четвёртой карточкой](../../reports/analysis.json#L547). Округление выполняется в display. Затем проследите save и export. Следующий маршрут — [план изучения](STUDY_PLAN.md).

## Карта изменений для будущей работы

Примеры ниже описывают предполагаемые изменения и их проверки. Они не добавляют новых команд или уже действующих правил.

|Задача|Последовательность изменений|Что проверить|
|---|---|---|
|Новый детектор, например частоты ошибок DNS другого типа|Начать с формы результата _detect_dns_nxdomain в [suricata/analyzer.py](../../suricata/analyzer.py). Определить клиента, окно, единицу наблюдения и включительность порога. Зарегистрировать в detect_dns_anomalies и DEFAULTS, проверить match_group, метрики analyze и теги candidates в [monitor/events.py](../../monitor/events.py). Добавить базу scores и приоритет в [monitor/settings.py](../../monitor/settings.py), выбор отношения в [monitor/risk.py](../../monitor/risk.py), подпись в [monitor/visualization.py](../../monitor/visualization.py) и шаблон.|Пустой вход, порог−1, порог, две группы, граница окна и список исходных ID. Старые полные профили могут не пройти проверку множества scores.|
|Ещё один источник TI|Проследить путь Vulners от [monitor/vulners.py](../../monitor/vulners.py) до providers в [monitor/intelligence.py](../../monitor/intelligence.py). Спроектировать нормализованную модель, проверку соответствия, ограниченный транспорт и разрешение передачи. Обновить маршрутизацию kind, лимиты, ключ кеша с учётом поставщика, load_secrets, статистику и корреляцию.|Подменить транспорт, проверить отсутствие запроса без допуска, тайм-аут, ошибочный объект, старый кеш. Текущий ключ kind:value не различает два источника одного типа.|
|Правило корреляции|В [monitor/correlation.py](../../monitor/correlation.py) различать объединение событий в groups и объяснение уже готовой группы в correlate. Для дополнительного объяснения использовать существующие rules, keys, hit и duration, явно определить условия MITRE.|Два похожих события разных потоков, пограничное время, отсутствие TI. Проверить, должно ли меняться число семейств или только текст причины.|
|Новый формат отчёта|В [monitor/reporting.py](../../monitor/reporting.py) переиспользовать table либо AnalysisResult, писать во временную папку до расчёта SHA256SUMS, учесть extended. Пример направления — дополнительное табличное представление реестра.|Пустые данные, экранирование, совпадение ID и статусов, сбой записи, повторный report.|
|Новый график|Сначала добавить агрегат в datasets и проверить числа, затем запись METRICS и правила label/draw в [monitor/visualization.py](../../monitor/visualization.py). Согласовать сортировку, подписи и случай пустой серии.|Значения на осях, обе темы, отсутствие изменения исходного объекта, число файлов и манифест в [тестах](../../tests/test_visualization.py).|
|Новый параметр|Задать тип и умолчание в [monitor/settings.py](../../monitor/settings.py), парные ограничения в validate_options, потребителя и [шаблон](../../config.example.json). Опцию argparse добавлять только если требуются разовые переопределения.|Отсутствующее поле, границы, неизвестный ключ и приоритет CLI. Секреты оставлять вне Settings.|
|Изменение данных SQLite|Сверить [схему](DATABASE_REFERENCE.md) с [monitor/store.py](../../monitor/store.py) и [monitor/intelligence.py](../../monitor/intelligence.py). Подготовить явное обновление и резервную копию до новой записи.|Пустая БД, существующая версия, отказ от более новой, внешние ключи и восстановление.|

## Как проверить гипотезу

Пример автономного теста для обсуждения на основе [monitor/risk.py](../../monitor/risk.py). Здесь специально оставлены только два известных фактора. Код приведён как пример для будущего файла тестов.

~~~python
from monitor.risk import weighted


def test_missing_factor_does_not_dilute_score():
    result = weighted({"S": 90, "A": None, "H": 0}, {"S": 30, "A": 10, "H": 5})
    assert result == {"S": 2700 / 35, "H": 0}
~~~

Используйте tmp_path для файлов, monkeypatch для границ сети, фиксируйте время при тесте TTL. В [conftest](../../tests/conftest.py) сетевые вызовы запрещены. Сначала проверьте узкий модуль `python -m pytest tests/test_risk_release.py -q`, затем [полный цикл](TESTING_REFERENCE.md). Сравнивайте числовое содержимое, не UUID и время. Для оценки ресурсоёмкости [benchmark](../../scripts/benchmark.py) принимает 10000, 50000, 100000 и --core. Это отдельное измерение, не часть тестов.

## Контроль изменений

Исходный снимок — master 5d6d03c. Команды чтения `git status -sb`, `git rev-parse HEAD`, `git diff --stat`, `git diff --check`. [Рабочий процесс CI](../../.github/workflows/windows.yml) реагирует на push, pull_request и ручной запуск. [Локальные хуки](../../.pre-commit-config.yaml) не означают, что они установлены. Для будущей доработки отделяйте ветку и тесты изменения от публикации. Перед передачей проверьте состав diff, исключите .env, локальные базы, частные отчёты и состояние IDE. В текущей задаче операции публикации не выполнялись.

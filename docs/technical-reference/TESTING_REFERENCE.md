# Тестовые сценарии и контроль качества

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

## Состав тестов

`pytest --collect-only` обнаруживает 943 тестовых случая. Параметризованная функция `test_*` может включать несколько случаев. В таблицах ниже приведены имена функций, ссылки, число вариантов и проверяемые условия. В раскрываемых списках сохранены все идентификаторы для запуска через pytest с именем узла в одинарных кавычках. Тела вспомогательных фикстур и классов тестов доступны по ссылкам. [conftest](../../tests/conftest.py) на всю сессию подменяет сетевые операции socket и предоставляет dns_frame. tmp_path отделяет файлы, monkeypatch и Mock заменяют транспорт или системный исполнитель. Проверка mock подтверждает вызов и реакцию на заданный ответ, не доступность внешнего сервиса.

- Unit — изолированный расчёт, например [риск](../../tests/test_risk_release.py) и [DNS](../../tests/test_dns_detectors.py). Важны границы равенства, некорректные типы и пустые данные.
- Интеграция — [test_all_detectors_and_replay и test_cross_batch](../../tests/test_integration.py), реальные локальные файлы и SQLite с контролируемыми внешними входами. [Релизные каналы](../../tests/test_release_channels.py) используют подмену POST и обработчика.
- Регрессия — [основной синтетический журнал](../../tests/test_training_log.py) и [дополнительный набор](../../tests/test_threat_intelligence_log.py). Сравниваются ожидаемые структуры и метрики. Защита проверяется отказом на плохих входах, отсутствием секрета в представлении и запретом передачи.
- [Графики](../../tests/test_visualization.py) проверяют обе темы, независимость результата, цвета риска и фактические значения, дискретные оси, отсутствие данных, очистку после сбоя.

## Воспроизведение проверок

Команды из [windows.yml](../../.github/workflows/windows.yml) в окружении из [requirements](../../requirements.txt). Coverage со сбором ветвей учитывает также исходы переходов. Для контрольного прогона в чистой копии на Windows с CPython 3.15 прошли 943 теста. Покрыты 3241/3382 строк (95,83%) и 1042/1166 ветвей (89,37%), всего 94,17%. Проверки Ruff, Mypy, Bandit и pip check завершились без ошибок.

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pytest --collect-only -q -p no:cacheprovider
& $py -m pytest tests/test_visualization.py -q
& $py -m coverage run --branch --source=monitor,suricata,virustotal,configuration,enums,main -m pytest -q
& $py -m coverage report -m
& $py -m pip check
& $py -m ruff check .
& $py -m ruff format --check .
& $py -m mypy monitor virustotal suricata main.py configuration.py enums.py
& $py -m bandit -r monitor virustotal suricata main.py configuration.py -ll
& $py -m build
& .\.venv\Scripts\cyclonedx-py.exe environment --output-format JSON -o dist/sbom.json
~~~

Ruff проверяет стиль, импорты и формат без исправлений. Mypy проверяет типы без strict, настройки в pyproject. Bandit -ll отбирает средний и высокий уровни, не исключает других рисков. SBOM описывает окружение, включая средства разработки. Сборка может загружать зависимости. Отдельная сетевая операция CI — `& $py -m pip_audit --local --skip-editable`, не выполняйте при запрете внешних запросов. --dry-run даёт только инвентарь. GitHub Actions на push, pull_request и ручном запуске также запускает две демонстрации и публикует dist, PNG и JSON из output/demo. [.pre-commit-config.yaml](../../.pre-commit-config.yaml) ограничен Ruff и pytest.

## Контрольные наборы и измерения

В предыдущем автономном прогоне на чистой базе training дал 15 866 событий, 804 срабатывания и 217 инцидентов, дополнительный журнал — 50 000, 92 и 89 соответственно. Сравнивайте при одинаковом профиле и пустой истории. [Методика и входы](../../scripts/benchmark.py).

Замеры версии 2.0 на Windows 11 Pro, Python 3.15.2 x64, pandas 3.1.2, NumPy 2.5.5. Отдельные процессы, perf_counter после импорта, пиковая память процесса. Числа характеризуют тот стенд, не нормативы текущего компьютера.

|Строк|Анализ, с|В том числе save, с|Экспорт, с|Всего, с|Событий/с|Пик, МиБ|
|---:|---:|---:|---:|---:|---:|---:|
|10 000|3,322|0,129|0,945|4,267|2344|181,7|
|50 000|7,613|0,046|0,701|8,314|6014|441,9|
|100 000|18,847|0,101|0,811|19,658|5087|785,0|

Первые 10 тысяч строк training, затем полный дополнительный набор и две его копии. Число промахов кеша 362, 203 и 202, внешних запросов 0. Повторные строки меняют распределение сигналов. Нет доверительных интервалов, гарантии линейного масштабирования и доказательства ускорения.

## Распределение

| Модуль | Область | Узлов |
| --- | --- | --- |
| [tests/conftest.py](../../tests/conftest.py) | Сетевой запрет и DNS-фикстура | 0 |
| [tests/test_analyzer.py](../../tests/test_analyzer.py) | Копии и статистика | 106 |
| [tests/test_configuration.py](../../tests/test_configuration.py) | Параметры VT | 4 |
| [tests/test_dns_detectors.py](../../tests/test_dns_detectors.py) | Семь правил DNS | 88 |
| [tests/test_enums.py](../../tests/test_enums.py) | Константы EVE | 10 |
| [tests/test_extended.py](../../tests/test_extended.py) | Расширенная обработка | 12 |
| [tests/test_integration.py](../../tests/test_integration.py) | Сквозной конвейер | 17 |
| [tests/test_json_environment.py](../../tests/test_json_environment.py) | JSON и окружение | 40 |
| [tests/test_main.py](../../tests/test_main.py) | Вход и CLI | 3 |
| [tests/test_normalizer.py](../../tests/test_normalizer.py) | Схема, время и типы | 55 |
| [tests/test_port_scanning.py](../../tests/test_port_scanning.py) | Сканирование TCP | 44 |
| [tests/test_reader.py](../../tests/test_reader.py) | Чтение строк | 18 |
| [tests/test_release.py](../../tests/test_release.py) | Регрессии поставки | 31 |
| [tests/test_release_channels.py](../../tests/test_release_channels.py) | Каналы доставки | 5 |
| [tests/test_risk_release.py](../../tests/test_risk_release.py) | Формула риска | 9 |
| [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py) | Дополнительный журнал | 59 |
| [tests/test_training_log.py](../../tests/test_training_log.py) | Основной набор событий | 12 |
| [tests/test_virustotal_client.py](../../tests/test_virustotal_client.py) | Транспорт VT | 332 |
| [tests/test_visualization.py](../../tests/test_visualization.py) | Графики | 15 |
| [tests/test_vulners_epss.py](../../tests/test_vulners_epss.py) | Привязка EPSS | 20 |

## Сетевой запрет и DNS-фикстура

[tests/conftest.py](../../tests/conftest.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [forbid_network](../../tests/conftest.py#L8-L22) | 0 |  | См. тело и вызываемые проверки |
| [dns_frame](../../tests/conftest.py#L26-L44) | 0 |  | См. тело и вызываемые проверки |
| [blocked](../../tests/conftest.py#L9-L10) | 0 |  | См. тело и вызываемые проверки |
| [build](../../tests/conftest.py#L29-L42) | 0 |  | См. тело и вызываемые проверки |

## Копии и статистика

[tests/test_analyzer.py](../../tests/test_analyzer.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [event_frame](../../tests/test_analyzer.py#L12-L23) | 0 |  | См. тело и вызываемые проверки |
| [test_analyzer_copies_table_and_counts_event_types](../../tests/test_analyzer.py#L26-L31) | 1 | event_frame | counts == {'dns': 2, 'alert': 1, 'flow': 1}; all((type(count) is int for count in counts.values())) |
| [test_get_event_statistics_returns_empty_mapping_for_missing_types](../../tests/test_analyzer.py#L34-L36) | 1 | event_frame | Analyzer(event_frame).get_event_statistics() == {} |
| [test_get_events_by_type_and_get_alerts_return_independent_selections](../../tests/test_analyzer.py#L39-L45) | 1 | event_frame | analyzer.get_events_by_type('dns').at[0, 'src_ip'] == '192.0.2.1' |
| [test_get_events_by_type_accepts_string_and_enum_member](../../tests/test_analyzer.py#L49-L54) | 4 | event_frame, dtype | См. тело и вызываемые проверки |
| [test_analyzer_returns_empty_selections_for_missing_events](../../tests/test_analyzer.py#L57-L66) | 1 | event_frame | См. тело и вызываемые проверки |
| [test_get_events_by_type_rejects_non_string](../../tests/test_analyzer.py#L70-L72) | 4 | event_frame, event_type | pytest.raises(TypeError, match='event_type должен быть строкой') |
| [test_analyzer_rejects_empty_log](../../tests/test_analyzer.py#L75-L77) | 1 |  | pytest.raises(ValueError, match='DataFrame пуст') |
| [test_analyzer_requires_core_columns](../../tests/test_analyzer.py#L81-L83) | 2 | event_frame, column | pytest.raises(KeyError, match=f'Отсутствуют столбцы: {column}') |
| [test_top_ips_counts_present_addresses_and_applies_limit](../../tests/test_analyzer.py#L93-L98) | 2 | event_frame, method, expected | top() == expected; top(limit=1) == dict(list(expected.items())[:1]) |
| [test_get_top_values_ignores_missing_values_and_sorts_by_frequency](../../tests/test_analyzer.py#L101-L105) | 1 | event_frame | list(analyzer._get_top_values('event_type', 2).values()) == [2, 1]; analyzer._get_top_values('alert.signature', 5) == {'Synthetic': 1} |
| [test_top_ips_reports_missing_column](../../tests/test_analyzer.py#L112-L114) | 2 | event_frame, method, column | pytest.raises(KeyError, match=f'Отсутствуют столбцы: {column}') |
| [test_get_top_values_reports_invalid_limit](../../tests/test_analyzer.py#L126-L128) | 4 | event_frame, limit, exception, message | pytest.raises(exception, match=message) |
| [test_validate_dataframe_checks_type](../../tests/test_analyzer.py#L132-L134) | 4 | value | pytest.raises(TypeError, match='pandas DataFrame') |
| [test_validate_dataframe_accepts_empty_table_and_validate_columns_reports_all_missing](../../tests/test_analyzer.py#L137-L145) | 1 |  | 'timestamp' not in str(error.value); pytest.raises(KeyError, match='Отсутствуют столбцы: src_ip, dest_port') |
| [test_validate_integer_accepts_values_at_or_above_minimum](../../tests/test_analyzer.py#L151-L152) | 4 | value, minimum | См. тело и вызываемые проверки |
| [test_validate_integer_rejects_non_integer_values](../../tests/test_analyzer.py#L158-L160) | 7 | value | pytest.raises(TypeError, match='size должен быть целым числом') |
| [test_validate_integer_reports_minimum](../../tests/test_analyzer.py#L164-L166) | 3 | value, minimum | pytest.raises(ValueError, match=f'Минимальное значение size равно {minimum}') |
| [test_validate_real_accepts_finite_number](../../tests/test_analyzer.py#L170-L171) | 5 | value | См. тело и вызываемые проверки |
| [test_validate_real_rejects_non_numeric_values](../../tests/test_analyzer.py#L175-L177) | 6 | value | pytest.raises(TypeError, match='threshold должен быть числом') |
| [test_validate_real_rejects_non_finite_values](../../tests/test_analyzer.py#L181-L183) | 3 | value | pytest.raises(ValueError, match='threshold должен быть конечным числом') |
| [test_validate_ratio_accepts_positive_fraction_and_one](../../tests/test_analyzer.py#L187-L188) | 3 | value | См. тело и вызываемые проверки |
| [test_validate_ratio_rejects_values_outside_half_open_range](../../tests/test_analyzer.py#L192-L196) | 3 | value | pytest.raises(ValueError, match=re.escape('ratio должен быть в диапазоне (0, 1]')) |
| [test_parse_window_returns_positive_timedelta](../../tests/test_analyzer.py#L202-L203) | 2 | window, nanoseconds | Analyzer._parse_window(window) == pd.Timedelta(nanoseconds, unit='ns') |
| [test_parse_window_rejects_invalid_interval](../../tests/test_analyzer.py#L221-L223) | 10 | window, exception, message | pytest.raises(exception, match=message) |
| [test_select_dns_messages_ignores_legacy_dns_and_nested_non_dns](../../tests/test_analyzer.py#L230-L245) | 2 | dns_frame, message_type, expected_index | См. тело и вызываемые проверки |
| [test_select_dns_messages_returns_empty_when_dns_metadata_missing](../../tests/test_analyzer.py#L249-L254) | 2 | dns_frame, column | См. тело и вызываемые проверки |
| [test_select_dns_messages_accepts_preselected_dns_without_event_type](../../tests/test_analyzer.py#L257-L262) | 1 | dns_frame | См. тело и вызываемые проверки |
| [test_normalize_domain_name](../../tests/test_analyzer.py#L292-L293) | 19 | value, expected | Analyzer._normalize_domain_name(value) == expected |
| [test_prepare_dns_questions_expands_valid_questions_and_preserves_event_context](../../tests/test_analyzer.py#L296-L324) | 1 | dns_frame | result.index.tolist() == [10, 10, 10]; result['dns.rrname'].tolist() == ['first.test', 'second.test', 'third.test'] |
| [test_prepare_dns_questions_returns_empty_question_schema](../../tests/test_analyzer.py#L328-L339) | 3 | dns_frame, case | result.empty; list(result) == [*frame.columns, 'dns.rrname', 'dns.rrtype'] |
| [test_timed_dns_rows_requires_nonblank_string_client_and_present_timestamp](../../tests/test_analyzer.py#L342-L357) | 1 | dns_frame | См. тело и вызываемые проверки |
| [test_timed_dns_rows_adds_missing_client_column_to_empty_result](../../tests/test_analyzer.py#L360-L364) | 1 | dns_frame | См. тело и вызываемые проверки |
| [test_timed_dns_rows_requires_timestamp_even_when_empty](../../tests/test_analyzer.py#L367-L369) | 1 | dns_frame | pytest.raises(KeyError, match='Отсутствуют столбцы: timestamp') |


<details><summary>Все варианты (106)</summary>

~~~text
tests/test_analyzer.py::test_analyzer_copies_table_and_counts_event_types
tests/test_analyzer.py::test_get_event_statistics_returns_empty_mapping_for_missing_types
tests/test_analyzer.py::test_get_events_by_type_and_get_alerts_return_independent_selections
tests/test_analyzer.py::test_get_events_by_type_accepts_string_and_enum_member[object]
tests/test_analyzer.py::test_get_events_by_type_accepts_string_and_enum_member[string]
tests/test_analyzer.py::test_get_events_by_type_accepts_string_and_enum_member[str]
tests/test_analyzer.py::test_get_events_by_type_accepts_string_and_enum_member[category]
tests/test_analyzer.py::test_analyzer_returns_empty_selections_for_missing_events
tests/test_analyzer.py::test_get_events_by_type_rejects_non_string[None]
tests/test_analyzer.py::test_get_events_by_type_rejects_non_string[event_type1]
tests/test_analyzer.py::test_get_events_by_type_rejects_non_string[42]
tests/test_analyzer.py::test_get_events_by_type_rejects_non_string[event_type3]
tests/test_analyzer.py::test_analyzer_rejects_empty_log
tests/test_analyzer.py::test_analyzer_requires_core_columns[event_type]
tests/test_analyzer.py::test_analyzer_requires_core_columns[timestamp]
tests/test_analyzer.py::test_top_ips_counts_present_addresses_and_applies_limit[get_top_source_ips-expected0]
tests/test_analyzer.py::test_top_ips_counts_present_addresses_and_applies_limit[get_top_destination_ips-expected1]
tests/test_analyzer.py::test_get_top_values_ignores_missing_values_and_sorts_by_frequency
tests/test_analyzer.py::test_top_ips_reports_missing_column[get_top_source_ips-src_ip]
tests/test_analyzer.py::test_top_ips_reports_missing_column[get_top_destination_ips-dest_ip]
tests/test_analyzer.py::test_get_top_values_reports_invalid_limit[0-ValueError-\u041c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\u043e\u0435 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435 limit \u0440\u0430\u0432\u043d\u043e 1]
tests/test_analyzer.py::test_get_top_values_reports_invalid_limit[-1-ValueError-\u041c\u0438\u043d\u0438\u043c\u0430\u043b\u044c\u043d\u043e\u0435 \u0437\u043d\u0430\u0447\u0435\u043d\u0438\u0435 limit \u0440\u0430\u0432\u043d\u043e 1]
tests/test_analyzer.py::test_get_top_values_reports_invalid_limit[True-TypeError-limit \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c]
tests/test_analyzer.py::test_get_top_values_reports_invalid_limit[1.5-TypeError-limit \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c]
tests/test_analyzer.py::test_validate_dataframe_checks_type[None]
tests/test_analyzer.py::test_validate_dataframe_checks_type[value1]
tests/test_analyzer.py::test_validate_dataframe_checks_type[value2]
tests/test_analyzer.py::test_validate_dataframe_checks_type[value3]
tests/test_analyzer.py::test_validate_dataframe_accepts_empty_table_and_validate_columns_reports_all_missing
tests/test_analyzer.py::test_validate_integer_accepts_values_at_or_above_minimum[1-1]
tests/test_analyzer.py::test_validate_integer_accepts_values_at_or_above_minimum[value1-2]
tests/test_analyzer.py::test_validate_integer_accepts_values_at_or_above_minimum[0-0]
tests/test_analyzer.py::test_validate_integer_accepts_values_at_or_above_minimum[3-1]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[True]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[value1]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[1.0]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[1]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[None]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[nan]
tests/test_analyzer.py::test_validate_integer_rejects_non_integer_values[value6]
tests/test_analyzer.py::test_validate_integer_reports_minimum[0-1]
tests/test_analyzer.py::test_validate_integer_reports_minimum[-1-1]
tests/test_analyzer.py::test_validate_integer_reports_minimum[1-2]
tests/test_analyzer.py::test_validate_real_accepts_finite_number[0]
tests/test_analyzer.py::test_validate_real_accepts_finite_number[-0.5]
tests/test_analyzer.py::test_validate_real_accepts_finite_number[value2]
tests/test_analyzer.py::test_validate_real_accepts_finite_number[0.25]
tests/test_analyzer.py::test_validate_real_accepts_finite_number[3]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[True]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[value1]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[0.5]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[None]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[value4]
tests/test_analyzer.py::test_validate_real_rejects_non_numeric_values[1j]
tests/test_analyzer.py::test_validate_real_rejects_non_finite_values[nan]
tests/test_analyzer.py::test_validate_real_rejects_non_finite_values[inf]
tests/test_analyzer.py::test_validate_real_rejects_non_finite_values[-inf]
tests/test_analyzer.py::test_validate_ratio_accepts_positive_fraction_and_one[0.01]
tests/test_analyzer.py::test_validate_ratio_accepts_positive_fraction_and_one[0.5]
tests/test_analyzer.py::test_validate_ratio_accepts_positive_fraction_and_one[1]
tests/test_analyzer.py::test_validate_ratio_rejects_values_outside_half_open_range[-0.1]
tests/test_analyzer.py::test_validate_ratio_rejects_values_outside_half_open_range[0]
tests/test_analyzer.py::test_validate_ratio_rejects_values_outside_half_open_range[1.0001]
tests/test_analyzer.py::test_parse_window_returns_positive_timedelta[ 1min -60000000000]
tests/test_analyzer.py::test_parse_window_returns_positive_timedelta[1ns-1]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[None-TypeError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0441\u0442\u0440\u043e\u043a\u043e\u0439]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[30-TypeError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0441\u0442\u0440\u043e\u043a\u043e\u0439]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[window2-TypeError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0441\u0442\u0440\u043e\u043a\u043e\u0439]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[-ValueError-window \u043d\u0435 \u043c\u043e\u0436\u0435\u0442 \u0431\u044b\u0442\u044c \u043f\u0443\u0441\u0442\u043e\u0439 \u0441\u0442\u0440\u043e\u043a\u043e\u0439]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[   -ValueError-window \u043d\u0435 \u043c\u043e\u0436\u0435\u0442 \u0431\u044b\u0442\u044c \u043f\u0443\u0441\u0442\u043e\u0439 \u0441\u0442\u0440\u043e\u043a\u043e\u0439]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[bad interval-ValueError-\u041d\u0435\u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u044b\u0439 window]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[9999999D-ValueError-\u041d\u0435\u043a\u043e\u0440\u0440\u0435\u043a\u0442\u043d\u044b\u0439 window]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[0s-ValueError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0431\u043e\u043b\u044c\u0448\u0435 \u043d\u0443\u043b\u044f]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[-1ns-ValueError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0431\u043e\u043b\u044c\u0448\u0435 \u043d\u0443\u043b\u044f]
tests/test_analyzer.py::test_parse_window_rejects_invalid_interval[NaT-ValueError-window \u0434\u043e\u043b\u0436\u0435\u043d \u0431\u044b\u0442\u044c \u0431\u043e\u043b\u044c\u0448\u0435 \u043d\u0443\u043b\u044f]
tests/test_analyzer.py::test_select_dns_messages_ignores_legacy_dns_and_nested_non_dns[request-expected_index0]
tests/test_analyzer.py::test_select_dns_messages_ignores_legacy_dns_and_nested_non_dns[response-expected_index1]
tests/test_analyzer.py::test_select_dns_messages_returns_empty_when_dns_metadata_missing[dns.version]
tests/test_analyzer.py::test_select_dns_messages_returns_empty_when_dns_metadata_missing[dns.type]
tests/test_analyzer.py::test_select_dns_messages_accepts_preselected_dns_without_event_type
tests/test_analyzer.py::test_normalize_domain_name[WWW.Example.TEST.-www.example.test]
tests/test_analyzer.py::test_normalize_domain_name[\u041f\u0420\u0418\u041c\u0415\u0420.\u0420\u0424.-xn--e1afmkfd.xn--p1ai]
tests/test_analyzer.py::test_normalize_domain_name[_SERVICE._TCP.EXAMPLE.-_service._tcp.example]
tests/test_analyzer.py::test_normalize_domain_name[-bad.test-None]
tests/test_analyzer.py::test_normalize_domain_name[bad-.test-None]
tests/test_analyzer.py::test_normalize_domain_name[bad..test-None]
tests/test_analyzer.py::test_normalize_domain_name[bad.test..-None]
tests/test_analyzer.py::test_normalize_domain_name[bad test-None]
tests/test_analyzer.py::test_normalize_domain_name[\u200d.test-None]
tests/test_analyzer.py::test_normalize_domain_name[.-None]
tests/test_analyzer.py::test_normalize_domain_name[-None]
tests/test_analyzer.py::test_normalize_domain_name[None-None]
tests/test_analyzer.py::test_normalize_domain_name[value12-None]
tests/test_analyzer.py::test_normalize_domain_name[nan-None]
tests/test_analyzer.py::test_normalize_domain_name[1-None]
tests/test_analyzer.py::test_normalize_domain_name[aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]
tests/test_analyzer.py::test_normalize_domain_name[aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-None]
tests/test_analyzer.py::test_normalize_domain_name[value17-expected17]
tests/test_analyzer.py::test_normalize_domain_name[value18-None]
tests/test_analyzer.py::test_prepare_dns_questions_expands_valid_questions_and_preserves_event_context
tests/test_analyzer.py::test_prepare_dns_questions_returns_empty_question_schema[empty]
tests/test_analyzer.py::test_prepare_dns_questions_returns_empty_question_schema[missing_queries]
tests/test_analyzer.py::test_prepare_dns_questions_returns_empty_question_schema[missing_names]
tests/test_analyzer.py::test_timed_dns_rows_requires_nonblank_string_client_and_present_timestamp
tests/test_analyzer.py::test_timed_dns_rows_adds_missing_client_column_to_empty_result
tests/test_analyzer.py::test_timed_dns_rows_requires_timestamp_even_when_empty
~~~

</details>

## Параметры VT

[tests/test_configuration.py](../../tests/test_configuration.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_configuration_dataclass_defaults_and_immutability](../../tests/test_configuration.py#L10-L15) | 1 |  | set(asdict(config).values()) == {''}; 'private-marker' not in repr(VirusTotalConfiguration('private-marker')) |
| [test_configuration_displays_key_presence_without_exposing_values](../../tests/test_configuration.py#L19-L35) | 2 | tmp_path, monkeypatch, capsys, provider | cli(['doctor']) == 0; 'private-marker' not in out |
| [test_configuration_reports_missing_file](../../tests/test_configuration.py#L38-L41) | 1 | tmp_path, monkeypatch, capsys | cli(['config', '--config', 'missing.json']) == 2; 'FileNotFoundError' in capsys.readouterr().out |


<details><summary>Все варианты (4)</summary>

~~~text
tests/test_configuration.py::test_configuration_dataclass_defaults_and_immutability
tests/test_configuration.py::test_configuration_displays_key_presence_without_exposing_values[vt]
tests/test_configuration.py::test_configuration_displays_key_presence_without_exposing_values[vulners]
tests/test_configuration.py::test_configuration_reports_missing_file
~~~

</details>

## Семь правил DNS

[tests/test_dns_detectors.py](../../tests/test_dns_detectors.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_dns_detectors_return_empty_results_without_applicable_events](../../tests/test_dns_detectors.py#L26-L32) | 14 | dns_frame, detector, case | isinstance(result, pd.DataFrame); result.empty |
| [test_timed_detectors_require_timestamp_column](../../tests/test_dns_detectors.py#L36-L38) | 5 | dns_frame, detector | pytest.raises(KeyError, match='Отсутствуют столбцы: timestamp') |
| [test_timed_detectors_return_empty_when_client_column_absent](../../tests/test_dns_detectors.py#L42-L47) | 5 | dns_frame, detector | result.empty; expected_client in result |
| [test_question_detectors_return_empty_if_queries_field_is_absent](../../tests/test_dns_detectors.py#L59-L62) | 4 | dns_frame, detector | getattr(Analyzer, detector)(dns_frame({}).drop(columns='dns.queries')).empty |
| [test_detectors_reject_invalid_parameters](../../tests/test_dns_detectors.py#L93-L97) | 23 | dns_frame, detector, param, value, exception | pytest.raises(exception, match=param) |
| [test_detect_long_dns_names_counts_normalized_full_name](../../tests/test_dns_detectors.py#L103-L121) | 3 | dns_frame, threshold, lengths | result['domain_length'].tolist() == lengths; pd.api.types.is_integer_dtype(result['domain_length']) |
| [test_calculate_entropy_matches_shannon_formula](../../tests/test_dns_detectors.py#L128-L131) | 4 | text, expected | isinstance(result, float); result == pytest.approx(expected) |
| [test_calculate_entropy_requires_a_string](../../tests/test_dns_detectors.py#L135-L137) | 4 | value | pytest.raises(TypeError, match='ожидается строка') |
| [test_detect_high_entropy_domains_uses_only_normalized_left_label](../../tests/test_dns_detectors.py#L144-L165) | 3 | dns_frame, threshold, names | result['dns.rrname'].tolist() == names; result['dns_label'].tolist() == [name.split('.')[0] for name in names] |
| [test_dns_flood_counts_messages_per_client_and_window](../../tests/test_dns_detectors.py#L175-L198) | 2 | dns_frame, method, expected | list(result) == ['src_ip', 'timestamp', 'request_count']; list(result.itertuples(index=False, name=None)) == expected_rows |
| [test_dns_flood_accepts_minimum_threshold_without_questions](../../tests/test_dns_detectors.py#L204-L210) | 2 | dns_frame, method | result['request_count'].tolist() == [1] |
| [test_sliding_flood_collapses_equal_client_timestamps_and_counts_all_messages](../../tests/test_dns_detectors.py#L213-L221) | 1 | dns_frame | list(result.itertuples(index=False, name=None)) == [('192.0.2.10', pd.Timestamp(0, unit='s', tz='UTC'), 3)] |
| [test_sliding_flood_handles_simultaneous_requests_at_window_boundaries](../../tests/test_dns_detectors.py#L224-L245) | 1 | dns_frame | list(result.itertuples(index=False, name=None)) == [('192.0.2.10', pd.Timestamp(1, unit='s', tz='UTC'), 3), ('192.0 |
| [test_dga_counts_normalized_unique_names_per_client_and_window](../../tests/test_dns_detectors.py#L252-L281) | 3 | dns_frame, min_domains, ratio, expected_times | result['timestamp'].tolist() == [pd.Timestamp(time, unit='s', tz='UTC') for time in expected_times]; result['src_ip'].tolist() == ['192.0.2.10'] * len(expected_times) |
| [test_dga_reports_request_count_including_requests_without_questions](../../tests/test_dns_detectors.py#L284-L298) | 1 | dns_frame | result[['question_count', 'unique_domain_count', 'unique_domain_ratio']].iloc[0].to_dict() == {'question_count': 1,; 'request_count' in result.columns |
| [test_dga_joins_request_counts_by_client_and_window](../../tests/test_dns_detectors.py#L301-L317) | 1 | dns_frame | list(result.itertuples(index=False, name=None)) == [('192.0.2.10', pd.Timestamp(0, unit='s', tz='UTC'), 1, 1, 1, 1. |
| [test_dga_preserves_empty_result_schema_without_valid_questions](../../tests/test_dns_detectors.py#L321-L340) | 3 | dns_frame, queries | result.empty; list(result) == ['src_ip', 'timestamp', 'request_count', 'question_count', 'unique_domain_count', 'unique_domain_ra |
| [test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination](../../tests/test_dns_detectors.py#L347-L401) | 4 | dns_frame, count, ratio, expected_time | list(result) == ['dest_ip', 'timestamp', 'response_count', 'nxdomain_count', 'nxdomain_ratio']; list(result.itertuples(index=False, name=None)) == expected_rows |
| [test_nxdomain_accepts_one_response_and_handles_missing_rcode](../../tests/test_dns_detectors.py#L404-L412) | 1 | dns_frame | Analyzer._detect_dns_nxdomain(frame, **params)['nxdomain_count'].tolist() == [1]; Analyzer._detect_dns_nxdomain(frame.drop(columns='dns.rcode'), **params).empty |
| [test_beaconing_groups_by_client_and_domain_and_calculates_sample_variation](../../tests/test_dns_detectors.py#L415-L476) | 1 | dns_frame | list(result) == ['src_ip', 'dns.rrname', 'request_count', 'interval_count', 'mean_interval', 'std_interval', 'coeff; row['src_ip'] == '192.0.2.10' |
| [test_beaconing_accepts_exact_period_with_zero_allowed_variation](../../tests/test_dns_detectors.py#L479-L487) | 1 | dns_frame | result['coefficient_variation'].tolist() == [0.0]; result['mean_interval'].tolist() == [5.0] |
| [test_detect_dns_anomalies_runs_all_detectors_on_dns_only](../../tests/test_dns_detectors.py#L491-L504) | 2 | dns_frame, with_dns | set(results) == {name.removeprefix('_detect_') for name in DNS_DETECTORS}; results['long_dns_names']['dns.rrname'].tolist() == expected |


<details><summary>Все варианты (88)</summary>

~~~text
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_long_dns_names]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_high_entropy_domains]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_dns_flood_fixed_window]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_dns_flood_sliding_window]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_dns_dga]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_dns_nxdomain]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[empty-_detect_dns_beaconing]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_long_dns_names]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_high_entropy_domains]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_dns_flood_fixed_window]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_dns_flood_sliding_window]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_dns_dga]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_dns_nxdomain]
tests/test_dns_detectors.py::test_dns_detectors_return_empty_results_without_applicable_events[no_dns_messages-_detect_dns_beaconing]
tests/test_dns_detectors.py::test_timed_detectors_require_timestamp_column[_detect_dns_flood_fixed_window]
tests/test_dns_detectors.py::test_timed_detectors_require_timestamp_column[_detect_dns_flood_sliding_window]
tests/test_dns_detectors.py::test_timed_detectors_require_timestamp_column[_detect_dns_dga]
tests/test_dns_detectors.py::test_timed_detectors_require_timestamp_column[_detect_dns_nxdomain]
tests/test_dns_detectors.py::test_timed_detectors_require_timestamp_column[_detect_dns_beaconing]
tests/test_dns_detectors.py::test_timed_detectors_return_empty_when_client_column_absent[_detect_dns_flood_fixed_window]
tests/test_dns_detectors.py::test_timed_detectors_return_empty_when_client_column_absent[_detect_dns_flood_sliding_window]
tests/test_dns_detectors.py::test_timed_detectors_return_empty_when_client_column_absent[_detect_dns_dga]
tests/test_dns_detectors.py::test_timed_detectors_return_empty_when_client_column_absent[_detect_dns_nxdomain]
tests/test_dns_detectors.py::test_timed_detectors_return_empty_when_client_column_absent[_detect_dns_beaconing]
tests/test_dns_detectors.py::test_question_detectors_return_empty_if_queries_field_is_absent[_detect_long_dns_names]
tests/test_dns_detectors.py::test_question_detectors_return_empty_if_queries_field_is_absent[_detect_high_entropy_domains]
tests/test_dns_detectors.py::test_question_detectors_return_empty_if_queries_field_is_absent[_detect_dns_dga]
tests/test_dns_detectors.py::test_question_detectors_return_empty_if_queries_field_is_absent[_detect_dns_beaconing]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_long_dns_names-threshold-0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_long_dns_names-threshold-True-TypeError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_high_entropy_domains-threshold-0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_high_entropy_domains-threshold--0.5-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_high_entropy_domains-threshold-nan-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_high_entropy_domains-threshold-4-TypeError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_fixed_window-threshold--1-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_fixed_window-threshold-2.5-TypeError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_fixed_window-window-0s-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_sliding_window-threshold-0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_sliding_window-threshold-None-TypeError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_flood_sliding_window-window-invalid-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_dga-min_unique_domains-0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_dga-unique_ratio_threshold-1.01-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_dga-window-60-TypeError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_nxdomain-min_nxdomain_count--1-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_nxdomain-nxdomain_ratio_threshold-0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_nxdomain-window--2min-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_beaconing-min_request_count-2-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_beaconing-min_mean_interval-0.0-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_beaconing-min_mean_interval-inf-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_beaconing-max_coefficient_variation--0.01-ValueError]
tests/test_dns_detectors.py::test_detectors_reject_invalid_parameters[_detect_dns_beaconing-max_coefficient_variation-value22-TypeError]
tests/test_dns_detectors.py::test_detect_long_dns_names_counts_normalized_full_name[1-lengths0]
tests/test_dns_detectors.py::test_detect_long_dns_names_counts_normalized_full_name[6-lengths1]
tests/test_dns_detectors.py::test_detect_long_dns_names_counts_normalized_full_name[8-lengths2]
tests/test_dns_detectors.py::test_calculate_entropy_matches_shannon_formula[-0.0]
tests/test_dns_detectors.py::test_calculate_entropy_matches_shannon_formula[aaaa-0.0]
tests/test_dns_detectors.py::test_calculate_entropy_matches_shannon_formula[abcd-2.0]
tests/test_dns_detectors.py::test_calculate_entropy_matches_shannon_formula[aaab-0.8112781244591328]
tests/test_dns_detectors.py::test_calculate_entropy_requires_a_string[abc]
tests/test_dns_detectors.py::test_calculate_entropy_requires_a_string[None]
tests/test_dns_detectors.py::test_calculate_entropy_requires_a_string[123]
tests/test_dns_detectors.py::test_calculate_entropy_requires_a_string[value3]
tests/test_dns_detectors.py::test_detect_high_entropy_domains_uses_only_normalized_left_label[2.0-names0]
tests/test_dns_detectors.py::test_detect_high_entropy_domains_uses_only_normalized_left_label[2.01-names1]
tests/test_dns_detectors.py::test_detect_high_entropy_domains_uses_only_normalized_left_label[3.01-names2]
tests/test_dns_detectors.py::test_dns_flood_counts_messages_per_client_and_window[_detect_dns_flood_fixed_window-expected0]
tests/test_dns_detectors.py::test_dns_flood_counts_messages_per_client_and_window[_detect_dns_flood_sliding_window-expected1]
tests/test_dns_detectors.py::test_dns_flood_accepts_minimum_threshold_without_questions[_detect_dns_flood_fixed_window]
tests/test_dns_detectors.py::test_dns_flood_accepts_minimum_threshold_without_questions[_detect_dns_flood_sliding_window]
tests/test_dns_detectors.py::test_sliding_flood_collapses_equal_client_timestamps_and_counts_all_messages
tests/test_dns_detectors.py::test_sliding_flood_handles_simultaneous_requests_at_window_boundaries
tests/test_dns_detectors.py::test_dga_counts_normalized_unique_names_per_client_and_window[2-0.5-expected_times0]
tests/test_dns_detectors.py::test_dga_counts_normalized_unique_names_per_client_and_window[2-0.51-expected_times1]
tests/test_dns_detectors.py::test_dga_counts_normalized_unique_names_per_client_and_window[3-0.5-expected_times2]
tests/test_dns_detectors.py::test_dga_reports_request_count_including_requests_without_questions
tests/test_dns_detectors.py::test_dga_joins_request_counts_by_client_and_window
tests/test_dns_detectors.py::test_dga_preserves_empty_result_schema_without_valid_questions[queries0]
tests/test_dns_detectors.py::test_dga_preserves_empty_result_schema_without_valid_questions[queries1]
tests/test_dns_detectors.py::test_dga_preserves_empty_result_schema_without_valid_questions[None]
tests/test_dns_detectors.py::test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination[2-0.5-expected_time0]
tests/test_dns_detectors.py::test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination[2-0.51-expected_time1]
tests/test_dns_detectors.py::test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination[3-0.5-expected_time2]
tests/test_dns_detectors.py::test_nxdomain_uses_only_responses_with_codes_and_groups_by_destination[4-0.5-expected_time3]
tests/test_dns_detectors.py::test_nxdomain_accepts_one_response_and_handles_missing_rcode
tests/test_dns_detectors.py::test_beaconing_groups_by_client_and_domain_and_calculates_sample_variation
tests/test_dns_detectors.py::test_beaconing_accepts_exact_period_with_zero_allowed_variation
tests/test_dns_detectors.py::test_detect_dns_anomalies_runs_all_detectors_on_dns_only[False]
tests/test_dns_detectors.py::test_detect_dns_anomalies_runs_all_detectors_on_dns_only[True]
~~~

</details>

## Константы EVE

[tests/test_enums.py](../../tests/test_enums.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_eve_enum_members_are_string_values](../../tests/test_enums.py#L94-L106) | 5 | enum, members | issubclass(enum, StrEnum); {name: member.value for name, member in enum.__members__.items()} == members |
| [test_pandas_looks_up_existing_columns_and_compares_enum_values](../../tests/test_enums.py#L110-L120) | 4 | dtype | frame.loc[mask, column].tolist() == ['dns']; frame[column].value_counts().get(member) == 1 |
| [test_suricata_package_exports_public_classes](../../tests/test_enums.py#L123-L131) | 1 |  | set(suricata.__all__) == set(public); getattr(suricata, name) is cls |


<details><summary>Все варианты (10)</summary>

~~~text
tests/test_enums.py::test_eve_enum_members_are_string_values[EventType-members0]
tests/test_enums.py::test_eve_enum_members_are_string_values[TransportProtocol-members1]
tests/test_enums.py::test_eve_enum_members_are_string_values[DnsMessageType-members2]
tests/test_enums.py::test_eve_enum_members_are_string_values[DnsResponseCode-members3]
tests/test_enums.py::test_eve_enum_members_are_string_values[LogColumnName-members4]
tests/test_enums.py::test_pandas_looks_up_existing_columns_and_compares_enum_values[object]
tests/test_enums.py::test_pandas_looks_up_existing_columns_and_compares_enum_values[string]
tests/test_enums.py::test_pandas_looks_up_existing_columns_and_compares_enum_values[str]
tests/test_enums.py::test_pandas_looks_up_existing_columns_and_compares_enum_values[category]
tests/test_enums.py::test_suricata_package_exports_public_classes
~~~

</details>

## Расширенная обработка

[tests/test_extended.py](../../tests/test_extended.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [cfg](../../tests/test_extended.py#L34-L40) | 0 | tmp_path | См. тело и вызываемые проверки |
| [test_watch](../../tests/test_extended.py#L43-L59) | 1 | cfg, tmp_path | first['count'] == 1 and tick(app) is None; tick(ApplicationPipeline(cfg, {}))['count'] == 1 |
| [test_watch_interrupted_export](../../tests/test_extended.py#L62-L70) | 1 | cfg | tick(app)['count'] == 4; tick(app) is None |
| [test_lifecycle_and_cli](../../tests/test_extended.py#L73-L105) | 1 | cfg, tmp_path | command(cmd) == 0; command('analyze') == 0 |
| [test_extended_report](../../tests/test_extended.py#L108-L124) | 1 | cfg | len(list(p.glob('*.png'))) == 14; (p / 'analysis.pdf').read_bytes().startswith(b'%PDF') |
| [test_firewall_only_mock](../../tests/test_extended.py#L127-L160) | 1 | cfg | 'DRY_RUN' in do('block', False); do('undo') == rid and fn.call_count == 2 |
| [test_delivery](../../tests/test_extended.py#L163-L182) | 1 | cfg | not notify.deliver(case); set(notify.deliver(case).values()) == {'SENT'} |
| [test_vulners](../../tests/test_extended.py#L185-L219) | 1 | cfg, monkeypatch | not obj.vulnerabilities[0].applicable; VulnersClient.lookup(item, cfg, 'fake', 0) == raw |
| [test_retry_cache](../../tests/test_extended.py#L222-L243) | 1 | cfg, monkeypatch | m.lookup(i)['status'] == 'NOT_FOUND'; m.lookup(i)['status'] == 'STALE' |
| [test_breaker](../../tests/test_extended.py#L246-L255) | 1 | cfg | m.lookup(canonical('ip', '8.8.8.8'))['status'] == 'UNAVAILABLE' |
| [test_http_bounds](../../tests/test_extended.py#L258-L274) | 1 | cfg | bounded(s, 'GET', 'https://example.test', cfg, time.monotonic() + 2) == {}; s.request.call_args.kwargs['verify'] and (not s.request.call_args.kwargs['allow_redirects']) |
| [test_extract](../../tests/test_extended.py#L277-L290) | 1 |  | {i.kind for i in IOCExtractor.extract(row, {})} == {'domain', 'hash', 'ip', 'cve'} |
| [test_invalid_config_and_log](../../tests/test_extended.py#L293-L302) | 1 | cfg, tmp_path | cli(['config', '--config', str(p)]) == 2; ApplicationPipeline(cfg, {}).run()['errors'] == {'dns_version': 1} |
| [command](../../tests/test_extended.py#L78-L79) | 0 | cmd | См. тело и вызываемые проверки |
| [do](../../tests/test_extended.py#L140-L147) | 0 | action, real, confirm | См. тело и вызываемые проверки |


<details><summary>Все варианты (12)</summary>

~~~text
tests/test_extended.py::test_watch
tests/test_extended.py::test_watch_interrupted_export
tests/test_extended.py::test_lifecycle_and_cli
tests/test_extended.py::test_extended_report
tests/test_extended.py::test_firewall_only_mock
tests/test_extended.py::test_delivery
tests/test_extended.py::test_vulners
tests/test_extended.py::test_retry_cache
tests/test_extended.py::test_breaker
tests/test_extended.py::test_http_bounds
tests/test_extended.py::test_extract
tests/test_extended.py::test_invalid_config_and_log
~~~

</details>

## Сквозной конвейер

[tests/test_integration.py](../../tests/test_integration.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [cfg](../../tests/test_integration.py#L29-L35) | 0 | tmp_path | См. тело и вызываемые проверки |
| [test_all_detectors_and_replay](../../tests/test_integration.py#L38-L56) | 1 | cfg | all(first['detectors'].values()) and first['count'] == 15866; first['detectors']['dns_flood_sliding_window'] == 349 |
| [test_cross_batch](../../tests/test_integration.py#L59-L77) | 1 | cfg | not tick(app)['incidents']; result['count'] == 1 and result['detectors']['dns_flood_fixed_window'] == 1 |
| [test_inventory_and_flow_join](../../tests/test_integration.py#L80-L135) | 1 | cfg, tmp_path | {'CR-07', 'CR-08', 'CR-09', 'CR-10', 'CR-13'} <= item['correlations'].keys(); item['risk']['factors']['A'] == 75 and item['risk']['factors']['V'] == 90 |
| [test_policy](../../tests/test_integration.py#L148-L160) | 5 | cfg, kind, value, ok | not policy.allowed(i); policy.allowed(i) == ok |
| [test_http_transport](../../tests/test_integration.py#L163-L182) | 1 | cfg, monkeypatch | vt_lookup(i, cfg, 'test', time.monotonic() + 1) == {'data': {}}; send.call_args.args[1].endswith('/ip_addresses/8.8.8.8') |
| [test_failure_state](../../tests/test_integration.py#L194-L203) | 4 | cfg, exc, status | m.lookup(i)['status'] == 'DISABLED'; m.lookup(i)['status'] == status |
| [test_invalid_records](../../tests/test_integration.py#L206-L231) | 1 | cfg | r['count'] == 2 and sum(r['errors'].values()) == 9; len(r['incidents']) == 2 |
| [test_notify_failures](../../tests/test_integration.py#L234-L251) | 1 | cfg, monkeypatch | notify.deliver(items[0]) == {'telegram': 'SENT', 'webhook': 'TIMEOUT'}; set(notify.deliver(items[1]).values()) == {'LIMIT'} |
| [test_cli_modes](../../tests/test_integration.py#L254-L291) | 1 | cfg, tmp_path | cli(['monitor', '--config', str(p), '--once', '--plain']) == 0; cli(['analyze', '--config', str(p), '--threshold', '0']) == 2 |
| [test_cpe_validation](../../tests/test_integration.py#L294-L309) | 1 |  | pytest.raises(ValueError); pytest.raises(ValueError) |


<details><summary>Все варианты (17)</summary>

~~~text
tests/test_integration.py::test_all_detectors_and_replay
tests/test_integration.py::test_cross_batch
tests/test_integration.py::test_inventory_and_flow_join
tests/test_integration.py::test_policy[domain-www.python.org-True]
tests/test_integration.py::test_policy[domain-org-False]
tests/test_integration.py::test_policy[hash-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-True]
tests/test_integration.py::test_policy[ip-8.8.8.8-True]
tests/test_integration.py::test_policy[ip-8.8.8.255-False]
tests/test_integration.py::test_http_transport
tests/test_integration.py::test_failure_state[exc0-ERROR]
tests/test_integration.py::test_failure_state[exc1-ERROR]
tests/test_integration.py::test_failure_state[exc2-INVALID]
tests/test_integration.py::test_failure_state[exc3-RATE_LIMITED]
tests/test_integration.py::test_invalid_records
tests/test_integration.py::test_notify_failures
tests/test_integration.py::test_cli_modes
tests/test_integration.py::test_cpe_validation
~~~

</details>

## JSON и окружение

[tests/test_json_environment.py](../../tests/test_json_environment.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [workspace](../../tests/test_json_environment.py#L26-L37) | 0 | tmp_path, monkeypatch | См. тело и вызываемые проверки |
| [test_cfg01_template](../../tests/test_json_environment.py#L40-L43) | 1 | workspace | cli(['config', '--config', 'config.json']) == 0; workspace.keys() == Settings.model_fields.keys() |
| [test_cfg02_dotenv](../../tests/test_json_environment.py#L46-L53) | 1 | workspace, capsys | load_secrets() == {'VT_API_KEY': MARK, 'VULNERS_API_KEY': 'x${Y}'}; cli(['doctor']) == 0 |
| [test_cfg03_absent](../../tests/test_json_environment.py#L56-L58) | 1 | workspace | load_secrets() == {}; cli(['analyze', '--plain']) == 0 |
| [test_cfg04_missing](../../tests/test_json_environment.py#L62-L64) | 5 | workspace, monkeypatch, value | not load_secrets() |
| [test_cfg05_priority](../../tests/test_json_environment.py#L67-L72) | 1 | workspace, monkeypatch | load_secrets()['VULNERS_API_KEY'] == MARK; not load_secrets() |
| [test_cfg06_json](../../tests/test_json_environment.py#L78-L80) | 4 | workspace, payload | cli(['analyze', '--threshold', '22']) == 2 |
| [test_cfg07_types](../../tests/test_json_environment.py#L84-L86) | 3 | bad | pytest.raises(ValidationError) |
| [test_cfg08_limits](../../tests/test_json_environment.py#L99-L101) | 5 | bad | pytest.raises(ValidationError) |
| [test_cfg09_required](../../tests/test_json_environment.py#L104-L108) | 1 |  | pytest.raises(ValidationError); pytest.raises(ValidationError) |
| [test_cfg10_defaults](../../tests/test_json_environment.py#L111-L114) | 1 |  | c.mode == 'OFFLINE' and c.log == 'data/eve_training_v3.json'; c.vt.run == c.vulners.run == 1 |
| [test_cfg11_override](../../tests/test_json_environment.py#L117-L134) | 1 | workspace | cli(['analyze', '--plain', '--log', str(ROOT / 'data/demo.jsonl'), '--output', 'other', '--mode', 'CACHE_ONLY']) ==; r['count'] == 4 and r['mode'] == 'CACHE_ONLY' |
| [test_cfg12_cfg13_no_leaks](../../tests/test_json_environment.py#L137-L159) | 1 | workspace, monkeypatch, capsys | cli(['analyze', '--mode', 'ONLINE', '--plain']) == 1; send.call_count == 2 |
| [test_cfg14_secret_in_json](../../tests/test_json_environment.py#L162-L169) | 1 | workspace, capsys | MARK not in str(error.value); cli(['analyze']) == 2 |
| [test_cfg15_independent](../../tests/test_json_environment.py#L173-L199) | 4 | workspace, providers, monkeypatch | cli(['analyze', '--mode', 'ONLINE', '--plain']) == 0; len(r['incidents']) == 1 |
| [test_cfg16_demo](../../tests/test_json_environment.py#L202-L215) | 1 | workspace | cli(['analyze', '--config', 'demo.json', '--plain']) == 0; len(read_json('output/demo/analysis.json')['incidents']) == 4 |
| [test_cfg17_migration](../../tests/test_json_environment.py#L218-L234) | 1 | workspace | c.log == 'data/eve_training_v3.json' and (ROOT / c.log).exists(); (ROOT / 'data/eve_threat_intelligence_v3.json').exists() |
| [test_cfg18_endpoints](../../tests/test_json_environment.py#L247-L265) | 5 | kind, value, path, monkeypatch | send.call_args.args == ('GET' if vt else 'POST', base + path); send.call_args.kwargs['verify'] and (not send.call_args.kwargs['allow_redirects']) |
| [test_cfg19_cfg20_offline](../../tests/test_json_environment.py#L268-L279) | 1 | workspace, monkeypatch | cli(['analyze', '--plain']) == 0; r['mode'] == 'OFFLINE' and r['incidents'][0]['response']['dry_run'] |
| [test_cfg18_single_request_profile](../../tests/test_json_environment.py#L283-L306) | 2 | workspace, monkeypatch, provider | c.mode == 'OFFLINE' and c.retries == 0 and c.synthetic; len(c.allowlist) == 1 and getattr(c, provider).run == 1 |
| [reply](../../tests/test_json_environment.py#L177-L189) | 0 | session, method, url | session.headers['x-apikey'] == MARK; kwargs['headers']['X-Api-Key'] == MARK |


<details><summary>Все варианты (40)</summary>

~~~text
tests/test_json_environment.py::test_cfg01_template
tests/test_json_environment.py::test_cfg02_dotenv
tests/test_json_environment.py::test_cfg03_absent
tests/test_json_environment.py::test_cfg04_missing[]
tests/test_json_environment.py::test_cfg04_missing[  ]
tests/test_json_environment.py::test_cfg04_missing[key with space]
tests/test_json_environment.py::test_cfg04_missing[abc\nxyz]
tests/test_json_environment.py::test_cfg04_missing[\u043d\u0435-ascii]
tests/test_json_environment.py::test_cfg05_priority
tests/test_json_environment.py::test_cfg06_json[{]
tests/test_json_environment.py::test_cfg06_json[[]]
tests/test_json_environment.py::test_cfg06_json[{"detectors":null}]
tests/test_json_environment.py::test_cfg06_json[{"detectors":{"long_dns_names":[]}}]
tests/test_json_environment.py::test_cfg07_types[bad0]
tests/test_json_environment.py::test_cfg07_types[bad1]
tests/test_json_environment.py::test_cfg07_types[bad2]
tests/test_json_environment.py::test_cfg08_limits[bad0]
tests/test_json_environment.py::test_cfg08_limits[bad1]
tests/test_json_environment.py::test_cfg08_limits[bad2]
tests/test_json_environment.py::test_cfg08_limits[bad3]
tests/test_json_environment.py::test_cfg08_limits[bad4]
tests/test_json_environment.py::test_cfg09_required
tests/test_json_environment.py::test_cfg10_defaults
tests/test_json_environment.py::test_cfg11_override
tests/test_json_environment.py::test_cfg12_cfg13_no_leaks
tests/test_json_environment.py::test_cfg14_secret_in_json
tests/test_json_environment.py::test_cfg15_independent[providers0]
tests/test_json_environment.py::test_cfg15_independent[providers1]
tests/test_json_environment.py::test_cfg15_independent[providers2]
tests/test_json_environment.py::test_cfg15_independent[providers3]
tests/test_json_environment.py::test_cfg16_demo
tests/test_json_environment.py::test_cfg17_migration
tests/test_json_environment.py::test_cfg18_endpoints[ip-8.8.8.8-ip_addresses/8.8.8.8]
tests/test_json_environment.py::test_cfg18_endpoints[domain-python.org-domains/python.org]
tests/test_json_environment.py::test_cfg18_endpoints[hash-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-files/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]
tests/test_json_environment.py::test_cfg18_endpoints[cve-CVE-2021-44228-cve]
tests/test_json_environment.py::test_cfg18_endpoints[software-example:demo:1.0-software]
tests/test_json_environment.py::test_cfg19_cfg20_offline
tests/test_json_environment.py::test_cfg18_single_request_profile[vt]
tests/test_json_environment.py::test_cfg18_single_request_profile[vulners]
~~~

</details>

## Вход и CLI

[tests/test_main.py](../../tests/test_main.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_main_reads_local_log_and_prints_detector_results](../../tests/test_main.py#L12-L56) | 2 | tmp_path, monkeypatch, capsys, with_dns | main.main() == 0; 'Событий' in capsys.readouterr().out |
| [test_main_script_guard_invokes_cli_with_local_config](../../tests/test_main.py#L59-L68) | 1 | tmp_path, monkeypatch, capsys | result.value.code == 0 and 'Событий 1' in capsys.readouterr().out; pytest.raises(SystemExit) |


<details><summary>Все варианты (3)</summary>

~~~text
tests/test_main.py::test_main_reads_local_log_and_prints_detector_results[detections]
tests/test_main.py::test_main_reads_local_log_and_prints_detector_results[without-dns]
tests/test_main.py::test_main_script_guard_invokes_cli_with_local_config
~~~

</details>

## Схема, время и типы

[tests/test_normalizer.py](../../tests/test_normalizer.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_normalize_combines_flattening_types_utc_and_dns_roles](../../tests/test_normalizer.py#L8-L54) | 1 |  | normalized.index.tolist() == [5, 9]; {'dns', 'flow', 'unused'}.isdisjoint(normalized.columns) |
| [test_validate_dataframe_rejects_non_dataframe](../../tests/test_normalizer.py#L58-L60) | 4 | data | pytest.raises(TypeError, match='pandas DataFrame') |
| [test_validate_dataframe_rejects_empty_index_but_accepts_empty_event](../../tests/test_normalizer.py#L63-L66) | 1 |  | pytest.raises(ValueError, match='DataFrame пуст') |
| [test_normalize_supports_event_without_optional_fields](../../tests/test_normalizer.py#L69-L73) | 1 |  | list(result) == ['dns_client_ip', 'dns_server_ip']; result.shape == (1, 2) |
| [test_flatten_dict_expands_nested_keys_and_copies_lists](../../tests/test_normalizer.py#L76-L89) | 1 |  | flattened == {'eve.dns.queries': [{'rrname': 'example.test'}], 'eve.flag': None}; source['dns']['queries'][0]['rrname'] == 'example.test' |
| [test_flatten_events_preserves_event_order_index_and_objects](../../tests/test_normalizer.py#L92-L103) | 1 |  | См. тело и вызываемые проверки |
| [test_normalize_data_types_accepts_unsigned_bounds_and_missing_values](../../tests/test_normalizer.py#L128-L136) | 17 | column, dtype, top | См. тело и вызываемые проверки |
| [test_normalize_data_types_rejects_non_integer_values](../../tests/test_normalizer.py#L142-L145) | 8 | value | pytest.raises(TypeError, match="'dest_port'.*целые числа.*UInt16") |
| [test_normalize_data_types_rejects_out_of_range_values](../../tests/test_normalizer.py#L158-L162) | 5 | column, value, dtype | column in str(error.value); pytest.raises(ValueError, match=f'выходят за диапазон {dtype}') |
| [test_normalize_string_columns_converts_only_populated_string_only_columns](../../tests/test_normalizer.py#L165-L183) | 1 |  | См. тело и вызываемые проверки |
| [test_normalize_timestamp_handles_offsets_fractional_seconds_and_missing_values](../../tests/test_normalizer.py#L187-L211) | 3 | column | str(frame[column].dt.tz) == 'UTC'; frame[column].iloc[:3].tolist() == [pd.Timestamp('2026-01-02T00:00:00.123456Z'), pd.Timestamp('2026-01-02T00:00:00Z |
| [test_normalize_timestamp_rejects_invalid_values](../../tests/test_normalizer.py#L230-L233) | 6 | column, value, exception, message | pytest.raises(exception, match=message) |
| [test_normalize_dns_endpoints_assigns_roles_without_changing_original_addresses](../../tests/test_normalizer.py#L236-L287) | 1 |  | См. тело и вызываемые проверки |
| [test_normalize_reports_unsupported_legacy_dns_version](../../tests/test_normalizer.py#L291-L312) | 2 | version | pytest.raises(ValueError, match=f'Неподдерживаемый формат EVE DNS v{version}.*EVE DNS v3') |
| [test_normalize_reports_legacy_dns_message_without_version](../../tests/test_normalizer.py#L316-L321) | 2 | direction | pytest.raises(ValueError, match=f'EVE DNS v1/v2.*{direction}.*EVE DNS v3') |
| [test_normalize_limits_legacy_dns_validation_to_standalone_dns_events](../../tests/test_normalizer.py#L324-L342) | 1 |  | result['dns.version'].tolist() == [1, 2, pd.NA, pd.NA, 4, 3]; result['dns_client_ip'].iloc[:-1].isna().all() |


<details><summary>Все варианты (55)</summary>

~~~text
tests/test_normalizer.py::test_normalize_combines_flattening_types_utc_and_dns_roles
tests/test_normalizer.py::test_validate_dataframe_rejects_non_dataframe[None]
tests/test_normalizer.py::test_validate_dataframe_rejects_non_dataframe[data1]
tests/test_normalizer.py::test_validate_dataframe_rejects_non_dataframe[data2]
tests/test_normalizer.py::test_validate_dataframe_rejects_non_dataframe[data3]
tests/test_normalizer.py::test_validate_dataframe_rejects_empty_index_but_accepts_empty_event
tests/test_normalizer.py::test_normalize_supports_event_without_optional_fields
tests/test_normalizer.py::test_flatten_dict_expands_nested_keys_and_copies_lists
tests/test_normalizer.py::test_flatten_events_preserves_event_order_index_and_objects
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[flow_id-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[tx_id-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[src_port-UInt16-65535]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[dest_port-UInt16-65535]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[http.status-UInt16-65535]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[alert.gid-UInt32-4294967295]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[alert.signature_id-UInt32-4294967295]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[alert.rev-UInt32-4294967295]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[alert.severity-UInt8-255]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[dns.version-UInt8-255]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[dns.id-UInt16-65535]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[dns.tx_id-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[dns.opcode-UInt8-255]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[flow.pkts_toserver-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[flow.pkts_toclient-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[flow.bytes_toserver-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_accepts_unsigned_bounds_and_missing_values[flow.bytes_toclient-UInt64-18446744073709551615]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[True]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[value1]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[1.0]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[1.5]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[53]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[value6]
tests/test_normalizer.py::test_normalize_data_types_rejects_non_integer_values[inf]
tests/test_normalizer.py::test_normalize_data_types_rejects_out_of_range_values[dns.opcode--1-UInt8]
tests/test_normalizer.py::test_normalize_data_types_rejects_out_of_range_values[dns.opcode-256-UInt8]
tests/test_normalizer.py::test_normalize_data_types_rejects_out_of_range_values[dest_port-65536-UInt16]
tests/test_normalizer.py::test_normalize_data_types_rejects_out_of_range_values[alert.signature_id-4294967296-UInt32]
tests/test_normalizer.py::test_normalize_data_types_rejects_out_of_range_values[flow_id-18446744073709551616-UInt64]
tests/test_normalizer.py::test_normalize_string_columns_converts_only_populated_string_only_columns
tests/test_normalizer.py::test_normalize_timestamp_handles_offsets_fractional_seconds_and_missing_values[timestamp]
tests/test_normalizer.py::test_normalize_timestamp_handles_offsets_fractional_seconds_and_missing_values[flow.start]
tests/test_normalizer.py::test_normalize_timestamp_handles_offsets_fractional_seconds_and_missing_values[flow.end]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[timestamp-2026-01-02T00:00:00-ValueError-\u0447\u0430\u0441\u043e\u0432\u043e\u0439 \u043f\u043e\u044f\u0441]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[flow.start--ValueError-\u0447\u0430\u0441\u043e\u0432\u043e\u0439 \u043f\u043e\u044f\u0441]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[flow.end-2026-02-30T00:00:00Z-ValueError-2026-02-30]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[flow.start-nonsenseZ-ValueError-nonsenseZ]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[flow.end-37-TypeError-\u0434\u043e\u043b\u0436\u043d\u044b \u0431\u044b\u0442\u044c \u0441\u0442\u0440\u043e\u043a\u0430\u043c\u0438]
tests/test_normalizer.py::test_normalize_timestamp_rejects_invalid_values[timestamp-value5-TypeError-\u0434\u043e\u043b\u0436\u043d\u044b \u0431\u044b\u0442\u044c \u0441\u0442\u0440\u043e\u043a\u0430\u043c\u0438]
tests/test_normalizer.py::test_normalize_dns_endpoints_assigns_roles_without_changing_original_addresses
tests/test_normalizer.py::test_normalize_reports_unsupported_legacy_dns_version[1]
tests/test_normalizer.py::test_normalize_reports_unsupported_legacy_dns_version[2]
tests/test_normalizer.py::test_normalize_reports_legacy_dns_message_without_version[query]
tests/test_normalizer.py::test_normalize_reports_legacy_dns_message_without_version[answer]
tests/test_normalizer.py::test_normalize_limits_legacy_dns_validation_to_standalone_dns_events
~~~

</details>

## Сканирование TCP

[tests/test_port_scanning.py](../../tests/test_port_scanning.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [flow_frame](../../tests/test_port_scanning.py#L25-L47) | 0 |  | См. тело и вызываемые проверки |
| [test_prepare_tcp_flows_filters_event_type_protocol_and_incomplete_rows](../../tests/test_port_scanning.py#L50-L69) | 1 | flow_frame | См. тело и вызываемые проверки |
| [test_prepare_tcp_flows_excludes_non_string_ip_addresses](../../tests/test_port_scanning.py#L72-L78) | 1 | flow_frame | См. тело и вызываемые проверки |
| [test_prepare_tcp_flows_supports_text_dtypes_and_protocol_enum](../../tests/test_port_scanning.py#L82-L89) | 3 | flow_frame, dtype | См. тело и вызываемые проверки |
| [test_prepare_tcp_flows_rejects_non_dataframe](../../tests/test_port_scanning.py#L93-L95) | 2 | data | pytest.raises(TypeError, match='pandas DataFrame') |
| [test_prepare_tcp_flows_validates_columns_needed_for_tcp](../../tests/test_port_scanning.py#L101-L105) | 6 | flow_frame, column | column in str(error.value); pytest.raises(KeyError, match='Отсутствуют столбцы') |
| [test_port_detectors_return_empty_results_without_eligible_tcp](../../tests/test_port_scanning.py#L111-L130) | 5 | flow_frame, case | isinstance(result, pd.DataFrame); result.empty |
| [test_vertical_scan_counts_distinct_ports_by_source_destination_and_window](../../tests/test_port_scanning.py#L136-L170) | 3 | flow_frame, minimum, expected_ports | list(result) == VERTICAL_COLUMNS; list(result.itertuples(index=False, name=None)) == expected |
| [test_horizontal_scan_counts_distinct_hosts_by_source_port_and_window](../../tests/test_port_scanning.py#L176-L205) | 3 | flow_frame, minimum, expected_hosts | list(result) == HORIZONTAL_COLUMNS; list(result.itertuples(index=False, name=None)) == expected |
| [test_port_detectors_reject_invalid_thresholds](../../tests/test_port_scanning.py#L225-L229) | 10 | flow_frame, name, parameter, value, exception, message | pytest.raises(exception, match=f'{parameter}.*{message}') |
| [test_port_detectors_reject_invalid_intervals](../../tests/test_port_scanning.py#L240-L242) | 6 | flow_frame, name, window, exception | pytest.raises(exception, match='window') |
| [test_detect_port_scanning_applies_both_default_thresholds](../../tests/test_port_scanning.py#L246-L267) | 3 | flow_frame, size, expected_matches | set(result) == {'vertical_port_scan', 'horizontal_port_scan'}; list(table) == columns |
| [test_detect_port_scanning_returns_empty_results_for_log_without_flows](../../tests/test_port_scanning.py#L270-L275) | 1 | flow_frame | list(result['vertical_port_scan']) == VERTICAL_COLUMNS; list(result['horizontal_port_scan']) == HORIZONTAL_COLUMNS |
| [build](../../tests/test_port_scanning.py#L26-L45) | 0 |  | См. тело и вызываемые проверки |


<details><summary>Все варианты (44)</summary>

~~~text
tests/test_port_scanning.py::test_prepare_tcp_flows_filters_event_type_protocol_and_incomplete_rows
tests/test_port_scanning.py::test_prepare_tcp_flows_excludes_non_string_ip_addresses
tests/test_port_scanning.py::test_prepare_tcp_flows_supports_text_dtypes_and_protocol_enum[object]
tests/test_port_scanning.py::test_prepare_tcp_flows_supports_text_dtypes_and_protocol_enum[string]
tests/test_port_scanning.py::test_prepare_tcp_flows_supports_text_dtypes_and_protocol_enum[category]
tests/test_port_scanning.py::test_prepare_tcp_flows_rejects_non_dataframe[None]
tests/test_port_scanning.py::test_prepare_tcp_flows_rejects_non_dataframe[data1]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[event_type]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[proto]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[src_ip]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[dest_ip]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[dest_port]
tests/test_port_scanning.py::test_prepare_tcp_flows_validates_columns_needed_for_tcp[flow.start]
tests/test_port_scanning.py::test_port_detectors_return_empty_results_without_eligible_tcp[empty]
tests/test_port_scanning.py::test_port_detectors_return_empty_results_without_eligible_tcp[no_flows]
tests/test_port_scanning.py::test_port_detectors_return_empty_results_without_eligible_tcp[udp_only]
tests/test_port_scanning.py::test_port_detectors_return_empty_results_without_eligible_tcp[filtered_tcp]
tests/test_port_scanning.py::test_port_detectors_return_empty_results_without_eligible_tcp[numeric_tcp]
tests/test_port_scanning.py::test_vertical_scan_counts_distinct_ports_by_source_destination_and_window[2-expected_ports0]
tests/test_port_scanning.py::test_vertical_scan_counts_distinct_ports_by_source_destination_and_window[3-expected_ports1]
tests/test_port_scanning.py::test_vertical_scan_counts_distinct_ports_by_source_destination_and_window[4-expected_ports2]
tests/test_port_scanning.py::test_horizontal_scan_counts_distinct_hosts_by_source_port_and_window[2-expected_hosts0]
tests/test_port_scanning.py::test_horizontal_scan_counts_distinct_hosts_by_source_port_and_window[3-expected_hosts1]
tests/test_port_scanning.py::test_horizontal_scan_counts_distinct_hosts_by_source_port_and_window[4-expected_hosts2]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[1-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_horizontal_port_scan-min_unique_hosts]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[1-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_vertical_port_scan-min_unique_ports]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[0-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_horizontal_port_scan-min_unique_hosts]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[0-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_vertical_port_scan-min_unique_ports]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[-1-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_horizontal_port_scan-min_unique_hosts]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[-1-ValueError-\u0440\u0430\u0432\u043d\u043e 2-_detect_vertical_port_scan-min_unique_ports]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[True-TypeError-\u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c-_detect_horizontal_port_scan-min_unique_hosts]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[True-TypeError-\u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c-_detect_vertical_port_scan-min_unique_ports]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[2-TypeError-\u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c-_detect_horizontal_port_scan-min_unique_hosts]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_thresholds[2-TypeError-\u0446\u0435\u043b\u044b\u043c \u0447\u0438\u0441\u043b\u043e\u043c-_detect_vertical_port_scan-min_unique_ports]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[None-TypeError-_detect_vertical_port_scan]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[None-TypeError-_detect_horizontal_port_scan]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[bad window-ValueError-_detect_vertical_port_scan]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[bad window-ValueError-_detect_horizontal_port_scan]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[0s-ValueError-_detect_vertical_port_scan]
tests/test_port_scanning.py::test_port_detectors_reject_invalid_intervals[0s-ValueError-_detect_horizontal_port_scan]
tests/test_port_scanning.py::test_detect_port_scanning_applies_both_default_thresholds[19-0]
tests/test_port_scanning.py::test_detect_port_scanning_applies_both_default_thresholds[20-1]
tests/test_port_scanning.py::test_detect_port_scanning_applies_both_default_thresholds[21-1]
tests/test_port_scanning.py::test_detect_port_scanning_returns_empty_results_for_log_without_flows
~~~

</details>

## Чтение строк

[tests/test_reader.py](../../tests/test_reader.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_reader_loads_utf8_records_and_reports_metadata](../../tests/test_reader.py#L11-L45) | 2 | tmp_path, monkeypatch, relative | reader.path_suricata_log == log_path; reader.event_count == 4 |
| [test_reader_copies_nested_records_and_tabular_cells](../../tests/test_reader.py#L48-L61) | 1 | tmp_path | fresh.at[0, 'event_type'] == 'dns'; fresh.at[0, 'dns']['queries'] == [{'rrname': 'example.test'}] |
| [test_reader_reports_empty_log](../../tests/test_reader.py#L65-L73) | 2 | tmp_path, contents | reader.is_empty; reader.event_count == 0 |
| [test_reader_requires_event_type_only_to_list_types](../../tests/test_reader.py#L76-L82) | 1 | tmp_path | reader.event_count == 1; pytest.raises(KeyError, match='event_type') |
| [test_reader_rejects_non_file_paths](../../tests/test_reader.py#L86-L92) | 2 | tmp_path, kind | str(path) in str(error.value); pytest.raises(FileNotFoundError, match='Не найден журнал Suricata') |
| [test_read_events_reports_bad_record_location](../../tests/test_reader.py#L109-L120) | 9 | tmp_path, bad_line, exception, message | type(error.value) is exception; str(path) in str(error.value) |
| [test_reject_json_constant_names_the_rejected_token](../../tests/test_reader.py#L123-L125) | 1 |  | pytest.raises(ValueError, match="Недопустимая константа JSON 'NaN'") |


<details><summary>Все варианты (18)</summary>

~~~text
tests/test_reader.py::test_reader_loads_utf8_records_and_reports_metadata[absolute]
tests/test_reader.py::test_reader_loads_utf8_records_and_reports_metadata[relative]
tests/test_reader.py::test_reader_copies_nested_records_and_tabular_cells
tests/test_reader.py::test_reader_reports_empty_log[]
tests/test_reader.py::test_reader_reports_empty_log[  \n\t\n]
tests/test_reader.py::test_reader_requires_event_type_only_to_list_types
tests/test_reader.py::test_reader_rejects_non_file_paths[missing]
tests/test_reader.py::test_reader_rejects_non_file_paths[directory]
tests/test_reader.py::test_read_events_reports_bad_record_location[{"event_type":}-JSONDecodeError-Expecting value]
tests/test_reader.py::test_read_events_reports_bad_record_location[{} {}-JSONDecodeError-Extra data]
tests/test_reader.py::test_read_events_reports_bad_record_location[\xff-UnicodeDecodeError-utf-8]
tests/test_reader.py::test_read_events_reports_bad_record_location[[]-ValueError-\u043e\u0436\u0438\u0434\u0430\u0435\u0442\u0441\u044f \u043e\u0431\u044a\u0435\u043a\u0442 JSON]
tests/test_reader.py::test_read_events_reports_bad_record_location[null-ValueError-\u043e\u0436\u0438\u0434\u0430\u0435\u0442\u0441\u044f \u043e\u0431\u044a\u0435\u043a\u0442 JSON]
tests/test_reader.py::test_read_events_reports_bad_record_location[42-ValueError-\u043e\u0436\u0438\u0434\u0430\u0435\u0442\u0441\u044f \u043e\u0431\u044a\u0435\u043a\u0442 JSON]
tests/test_reader.py::test_read_events_reports_bad_record_location[{"x": NaN}-ValueError-\u041d\u0435\u0434\u043e\u043f\u0443\u0441\u0442\u0438\u043c\u0430\u044f \u043a\u043e\u043d\u0441\u0442\u0430\u043d\u0442\u0430 JSON 'NaN']
tests/test_reader.py::test_read_events_reports_bad_record_location[{"x": Infinity}-ValueError-\u041d\u0435\u0434\u043e\u043f\u0443\u0441\u0442\u0438\u043c\u0430\u044f \u043a\u043e\u043d\u0441\u0442\u0430\u043d\u0442\u0430 JSON 'Infinity']
tests/test_reader.py::test_read_events_reports_bad_record_location[{"x": -Infinity}-ValueError-\u041d\u0435\u0434\u043e\u043f\u0443\u0441\u0442\u0438\u043c\u0430\u044f \u043a\u043e\u043d\u0441\u0442\u0430\u043d\u0442\u0430 JSON '-Infinity']
tests/test_reader.py::test_reject_json_constant_names_the_rejected_token
~~~

</details>

## Регрессии поставки

[tests/test_release.py](../../tests/test_release.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [demo](../../tests/test_release.py#L26-L32) | 0 | tmp_path | См. тело и вызываемые проверки |
| [test_cli_demo](../../tests/test_release.py#L35-L55) | 1 | demo, tmp_path | cli(['analyze', '--plain', '--config', str(p)]) == 0; r['synthetic'] and r['count'] == 4 |
| [test_partial](../../tests/test_release.py#L58-L66) | 1 | demo, tmp_path | ApplicationPipeline(demo, {}).run()['errors'] == {'FileNotFoundError': 1}; r['count'] == 2 and r['errors'] == {'invalid': 1} |
| [test_private](../../tests/test_release.py#L91-L95) | 12 | kind, value | not IOCPolicy(Settings(allowlist=[i.value], trusted_domains=['example.com'])).allowed(i) |
| [test_idna_and_copy](../../tests/test_release.py#L98-L109) | 1 |  | SuricataLogAnalyzer._normalize_domain_name('faß.de') == canonical('domain', 'faß.de').value; x.get_events_by_type('dns').a[0] == [1] |
| [test_hash](../../tests/test_release.py#L113-L120) | 3 | length, alg | VirusTotalNormalizer.normalize(i, data).successful is None; pytest.raises(ValueError) |
| [test_errors](../../tests/test_release.py#L133-L144) | 5 | code, state, demo | r['status'] == state and 'private' not in str(r); m.limits['vt'].used == 1 |
| [test_manager_cache_and_wrong_object](../../tests/test_release.py#L147-L160) | 1 | demo | m.lookup(i)['status'] == 'SUCCESS'; m.lookup(i)['origin'] == 'cache' |
| [test_score](../../tests/test_release.py#L175-L180) | 7 | score, level | r.level == level and r.score == score; r.completeness == (0 if score is None else pytest.approx(3000 / 55)) |
| [send](../../tests/test_release.py#L134-L135) | 0 |  | См. тело и вызываемые проверки |


<details><summary>Все варианты (31)</summary>

~~~text
tests/test_release.py::test_cli_demo
tests/test_release.py::test_partial
tests/test_release.py::test_private[ip-127.0.0.1]
tests/test_release.py::test_private[ip-10.0.0.1]
tests/test_release.py::test_private[ip-192.0.2.1]
tests/test_release.py::test_private[ip-224.0.0.1]
tests/test_release.py::test_private[ip-100.64.0.1]
tests/test_release.py::test_private[ip-::1]
tests/test_release.py::test_private[ip-fc00::1]
tests/test_release.py::test_private[ip-fe80::1]
tests/test_release.py::test_private[ip-::ffff:10.0.0.1]
tests/test_release.py::test_private[domain-host.local]
tests/test_release.py::test_private[domain-example.test]
tests/test_release.py::test_private[domain-internal.example.com]
tests/test_release.py::test_idna_and_copy
tests/test_release.py::test_hash[32-md5]
tests/test_release.py::test_hash[40-sha1]
tests/test_release.py::test_hash[64-sha256]
tests/test_release.py::test_errors[401-UNAUTHORIZED]
tests/test_release.py::test_errors[403-UNAUTHORIZED]
tests/test_release.py::test_errors[429-RATE_LIMITED]
tests/test_release.py::test_errors[500-UNAVAILABLE]
tests/test_release.py::test_errors[0-UNAVAILABLE]
tests/test_release.py::test_manager_cache_and_wrong_object
tests/test_release.py::test_score[0-LOW]
tests/test_release.py::test_score[24.99-LOW]
tests/test_release.py::test_score[25-MEDIUM]
tests/test_release.py::test_score[50-HIGH]
tests/test_release.py::test_score[75-CRITICAL]
tests/test_release.py::test_score[100-CRITICAL]
tests/test_release.py::test_score[None-UNKNOWN]
~~~

</details>

## Каналы доставки

[tests/test_release_channels.py](../../tests/test_release_channels.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_telegram_requires_application_success](../../tests/test_release_channels.py#L16-L25) | 3 | ok, expected, monkeypatch | post('telegram', 'test', Settings(), env) == expected; not send.call_args.kwargs['allow_redirects'] |
| [test_firewall_scope_and_failure](../../tests/test_release_channels.py#L28-L75) | 1 | tmp_path | executor.call_args.args[2:] == ('192.0.2.4', 443); db.execute("SELECT COUNT(*) FROM incident_responses WHERE outcome LIKE 'FAILED %'").fetchone() == (1,) |
| [test_monitor_interrupt_after_commit](../../tests/test_release_channels.py#L78-L91) | 1 | tmp_path, monkeypatch | monitor(ApplicationPipeline(c, {})) is None; monitor(ApplicationPipeline(c, {}), True) is None |
| [block](../../tests/test_release_channels.py#L42-L53) | 0 |  | См. тело и вызываемые проверки |


<details><summary>Все варианты (5)</summary>

~~~text
tests/test_release_channels.py::test_telegram_requires_application_success[True-200]
tests/test_release_channels.py::test_telegram_requires_application_success[False-400]
tests/test_release_channels.py::test_telegram_requires_application_success[None-400]
tests/test_release_channels.py::test_firewall_scope_and_failure
tests/test_release_channels.py::test_monitor_interrupt_after_commit
~~~

</details>

## Формула риска

[tests/test_risk_release.py](../../tests/test_risk_release.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_alert_without_severity](../../tests/test_risk_release.py#L11-L28) | 1 | tmp_path | risk['score'] == 35 and risk['level'] == 'MEDIUM'; risk['estimated'] == {'S': 52.5} and risk['factors']['S'] is None |
| [test_factor_sensitivity](../../tests/test_risk_release.py#L34-L43) | 6 | factor, weight | score(100).score == weight; score(None).completeness == pytest.approx(100 - weight) |
| [test_missing_reputation_is_distinct_from_clean](../../tests/test_risk_release.py#L46-L56) | 1 |  | evaluate(0).score == pytest.approx(2700 / 70); evaluate(None).score == 60 |
| [test_median_tracks_custom_scale](../../tests/test_risk_release.py#L59-L63) | 1 |  | r.score == 40 and r.estimated == {'S': 60} |
| [case](../../tests/test_risk_release.py#L15-L18) | 0 |  | См. тело и вызываемые проверки |
| [score](../../tests/test_risk_release.py#L38-L39) | 0 | value | См. тело и вызываемые проверки |
| [evaluate](../../tests/test_risk_release.py#L49-L50) | 0 | t | См. тело и вызываемые проверки |


<details><summary>Все варианты (9)</summary>

~~~text
tests/test_risk_release.py::test_alert_without_severity
tests/test_risk_release.py::test_factor_sensitivity[S-30]
tests/test_risk_release.py::test_factor_sensitivity[T-25]
tests/test_risk_release.py::test_factor_sensitivity[V-20]
tests/test_risk_release.py::test_factor_sensitivity[A-10]
tests/test_risk_release.py::test_factor_sensitivity[C-10]
tests/test_risk_release.py::test_factor_sensitivity[H-5]
tests/test_risk_release.py::test_missing_reputation_is_distinct_from_clean
tests/test_risk_release.py::test_median_tracks_custom_scale
~~~

</details>

## Дополнительный журнал

[tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [_reject_constant](../../tests/test_threat_intelligence_log.py#L21-L22) | 0 | value | См. тело и вызываемые проверки |
| [_unique_keys](../../tests/test_threat_intelligence_log.py#L25-L29) | 0 | pairs | См. тело и вызываемые проверки |
| [raw_records](../../tests/test_threat_intelligence_log.py#L33-L40) | 0 |  | См. тело и вызываемые проверки |
| [ti_reader](../../tests/test_threat_intelligence_log.py#L44-L45) | 0 |  | См. тело и вызываемые проверки |
| [normalized](../../tests/test_threat_intelligence_log.py#L49-L50) | 0 | ti_reader | См. тело и вызываемые проверки |
| [ti_analyzer](../../tests/test_threat_intelligence_log.py#L54-L55) | 0 | normalized | См. тело и вызываемые проверки |
| [detections](../../tests/test_threat_intelligence_log.py#L59-L60) | 0 | ti_analyzer | См. тело и вызываемые проверки |
| [test_dataset_structure_and_digest](../../tests/test_threat_intelligence_log.py#L63-L84) | 1 | raw_records | METADATA['dataset_sha256_line_endings'] == 'LF'; b'\r' not in payload |
| [test_record_blocks_cover_every_event_and_match_distribution](../../tests/test_threat_intelligence_log.py#L87-L109) | 1 | raw_records | assigned == counts.keys(); category_counts == {'normal': 37500, 'suspicious': 10000, 'boundary': 2500} |
| [_direction](../../tests/test_threat_intelligence_log.py#L112-L118) | 0 | event | См. тело и вызываемые проверки |
| [test_flow_consistency_and_dns_v3_transactions](../../tests/test_threat_intelligence_log.py#L121-L209) | 1 | raw_records | timestamps == sorted(timestamps); all((value.utcoffset() == UTC.utcoffset(None) for value in timestamps)) |
| [test_ioc_and_ordinary_inventories_are_distinct_and_present](../../tests/test_threat_intelligence_log.py#L212-L250) | 1 | raw_records | {obj['value'] for obj in inventories[0]}.isdisjoint((obj['value'] for obj in inventories[1])); sum((address.is_private for address in ips)) == 200 |
| [test_reader_normalizer_and_analyzer_preserve_full_log](../../tests/test_threat_intelligence_log.py#L253-L306) | 1 | raw_records, ti_reader, normalized, ti_analyzer | ti_reader.event_count == METADATA['event_count'] == 50000; not ti_reader.is_empty |
| [test_scenario_inventory_covers_each_detector_and_references_inputs](../../tests/test_threat_intelligence_log.py#L309-L328) | 1 |  | len(cases_by_detector) == len(positive) == 9; all((kinds == {'positive', 'negative', 'boundary'} for kinds in cases_by_detector.values())) |
| [_result_scope](../../tests/test_threat_intelligence_log.py#L331-L340) | 0 | result, rules | См. тело и вызываемые проверки |
| [test_detector_matches_independently_specified_scenario](../../tests/test_threat_intelligence_log.py#L344-L360) | 52 | case, detections | len(result) == len(expected); row[column] == pd.Timestamp(value) |
| [test_published_iocs_are_in_results_and_across_event_types](../../tests/test_threat_intelligence_log.py#L363-L390) | 1 | detections, raw_records | {event['event_type'] for event in raw_records if repeated_ip in {event['src_ip'], event['dest_ip']}} >= {'alert', '; {event['event_type'] for event in raw_records if event.get('tls', {}).get('sni') == repeated_domain or any((q['rrna |


<details><summary>Все варианты (59)</summary>

~~~text
tests/test_threat_intelligence_log.py::test_dataset_structure_and_digest
tests/test_threat_intelligence_log.py::test_record_blocks_cover_every_event_and_match_distribution
tests/test_threat_intelligence_log.py::test_flow_consistency_and_dns_v3_transactions
tests/test_threat_intelligence_log.py::test_ioc_and_ordinary_inventories_are_distinct_and_present
tests/test_threat_intelligence_log.py::test_reader_normalizer_and_analyzer_preserve_full_log
tests/test_threat_intelligence_log.py::test_scenario_inventory_covers_each_detector_and_references_inputs
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-length-16]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-length-49]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-length-50]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-length-51]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-length-64]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-entropy-6]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-entropy-15]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-entropy-16]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-entropy-17]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-entropy-32]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-01-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-01-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-02-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-02-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-03-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-03-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-04-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-04-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-05-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-05-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-06-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-06-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-07-fixed]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-flood-07-sliding]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-01]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-02]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-03]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-04]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-05]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-dga-06]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-nxdomain-01]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-nxdomain-02]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-nxdomain-03]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-nxdomain-04]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-nxdomain-05]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-01]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-02]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-03]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-04]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-05]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-06]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[dns-beacon-07]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-vertical-4]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-vertical-19]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-vertical-20]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-vertical-21]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-vertical-27]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-horizontal-4]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-horizontal-19]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-horizontal-20]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-horizontal-21]
tests/test_threat_intelligence_log.py::test_detector_matches_independently_specified_scenario[tcp-horizontal-27]
tests/test_threat_intelligence_log.py::test_published_iocs_are_in_results_and_across_event_types
~~~

</details>

## Основной набор событий

[tests/test_training_log.py](../../tests/test_training_log.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [training_reader](../../tests/test_training_log.py#L24-L25) | 0 |  | См. тело и вызываемые проверки |
| [normalized_training_log](../../tests/test_training_log.py#L29-L30) | 0 | training_reader | См. тело и вызываемые проверки |
| [training_analyzer](../../tests/test_training_log.py#L34-L35) | 0 | normalized_training_log | См. тело и вызываемые проверки |
| [dns_results](../../tests/test_training_log.py#L39-L40) | 0 | training_analyzer | См. тело и вызываемые проверки |
| [scan_results](../../tests/test_training_log.py#L44-L45) | 0 | training_analyzer | См. тело и вызываемые проверки |
| [test_training_log_reader_counts_all_json_lines_and_preserves_raw_fields](../../tests/test_training_log.py#L48-L74) | 1 | training_reader | counts == EVENT_COUNTS; sum(counts.values()) == training_reader.event_count == 15866 |
| [test_training_log_normalization_preserves_values_and_assigns_nullable_types](../../tests/test_training_log.py#L77-L147) | 1 | training_reader, normalized_training_log | len(normalized) == 15866; normalized[list(expected_dtypes)].dtypes.astype(str).to_dict() == expected_dtypes |
| [test_training_log_analyzer_reports_event_types_counts_and_alerts](../../tests/test_training_log.py#L150-L159) | 1 | training_analyzer | training_analyzer.get_event_statistics() == EVENT_COUNTS; len(alerts) == EVENT_COUNTS['alert'] |
| [test_training_log_dns_detector_results](../../tests/test_training_log.py#L212-L224) | 7 | dns_results, key, columns, metric, minimum | isinstance(result, pd.DataFrame); {*columns, metric} <= set(result.columns) |
| [test_training_log_port_scan_detector_results](../../tests/test_training_log.py#L242-L251) | 2 | scan_results, key, columns, metric | set(scan_results) == {'vertical_port_scan', 'horizontal_port_scan'}; isinstance(result, pd.DataFrame) |


<details><summary>Все варианты (12)</summary>

~~~text
tests/test_training_log.py::test_training_log_reader_counts_all_json_lines_and_preserves_raw_fields
tests/test_training_log.py::test_training_log_normalization_preserves_values_and_assigns_nullable_types
tests/test_training_log.py::test_training_log_analyzer_reports_event_types_counts_and_alerts
tests/test_training_log.py::test_training_log_dns_detector_results[long_dns_names-columns0-domain_length-50]
tests/test_training_log.py::test_training_log_dns_detector_results[high_entropy_domains-columns1-domain_entropy-4.0]
tests/test_training_log.py::test_training_log_dns_detector_results[dns_flood_fixed_window-columns2-request_count-100]
tests/test_training_log.py::test_training_log_dns_detector_results[dns_flood_sliding_window-columns3-request_count-100]
tests/test_training_log.py::test_training_log_dns_detector_results[dns_dga-columns4-unique_domain_count-50]
tests/test_training_log.py::test_training_log_dns_detector_results[dns_nxdomain-columns5-nxdomain_count-20]
tests/test_training_log.py::test_training_log_dns_detector_results[dns_beaconing-columns6-request_count-10]
tests/test_training_log.py::test_training_log_port_scan_detector_results[vertical_port_scan-columns0-unique_port_count]
tests/test_training_log.py::test_training_log_port_scan_detector_results[horizontal_port_scan-columns1-unique_host_count]
~~~

</details>

## Транспорт VT

[tests/test_virustotal_client.py](../../tests/test_virustotal_client.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [vt_configuration](../../tests/test_virustotal_client.py#L31-L37) | 0 |  | См. тело и вызываемые проверки |
| [session_factory](../../tests/test_virustotal_client.py#L41-L47) | 0 | monkeypatch | См. тело и вызываемые проверки |
| [client](../../tests/test_virustotal_client.py#L51-L52) | 0 | session_factory, vt_configuration | См. тело и вызываемые проверки |
| [check_log_redaction](../../tests/test_virustotal_client.py#L56-L66) | 0 | caplog | secret not in repr(log_data).lower() |
| [report_payload](../../tests/test_virustotal_client.py#L70-L79) | 0 |  | См. тело и вызываемые проверки |
| [http_response](../../tests/test_virustotal_client.py#L82-L90) | 0 | status, body | См. тело и вызываемые проверки |
| [stub_get](../../tests/test_virustotal_client.py#L93-L95) | 0 | session, response | См. тело и вызываемые проверки |
| [assert_client_log](../../tests/test_virustotal_client.py#L98-L101) | 0 | caplog, level, fragment | [record.levelno for record in records] == [level]; fragment in records[0].getMessage().lower() |
| [test_network_guard_is_active](../../tests/test_virustotal_client.py#L104-L107) | 1 | forbid_network | socket.getaddrinfo is socket.gethostbyname; socket.getaddrinfo is socket.socket.connect |
| [test_package_exports_client](../../tests/test_virustotal_client.py#L110-L111) | 1 |  | getattr(virustotal, 'VirusTotalClient', None) is VirusTotalClient |
| [test_constructor_configures_one_session](../../tests/test_virustotal_client.py#L123-L140) | 4 | vt_configuration, session_factory, kwargs, expected | client._session is session_factory.return_value; client._configuration is vt_configuration |
| [test_constructor_rejects_non_configuration](../../tests/test_virustotal_client.py#L144-L147) | 4 | value, session_factory | pytest.raises(TypeError) |
| [test_constructor_accepts_unpadded_api_key](../../tests/test_virustotal_client.py#L150-L154) | 1 | vt_configuration, session_factory | client._session.headers['x-apikey'] == config.api_key == API_KEY |
| [test_constructor_rejects_invalid_api_key](../../tests/test_virustotal_client.py#L176-L185) | 14 | vt_configuration, session_factory, key, error | config.api_key == key; key not in str(caught.value) |
| [test_constructor_rejects_invalid_timeout](../../tests/test_virustotal_client.py#L204-L209) | 11 | vt_configuration, session_factory, timeout, error | pytest.raises(error) |
| [test_validate_ip_normalizes_without_filtering](../../tests/test_virustotal_client.py#L228-L229) | 11 | value, expected | VirusTotalClient._validate_ip(value) == expected |
| [test_validate_ip_rejects_invalid_text](../../tests/test_virustotal_client.py#L252-L255) | 15 | value | isinstance(caught.value.__cause__, ValueError); pytest.raises(ValueError) |
| [test_validate_ip_preserves_supported_ipaddress_zone_syntax](../../tests/test_virustotal_client.py#L258-L259) | 1 |  | VirusTotalClient._validate_ip('FE80::1%eth0') == 'fe80::1%eth0' |
| [test_validators_reject_non_text](../../tests/test_virustotal_client.py#L266-L268) | 12 | validator, value | pytest.raises(TypeError) |
| [test_validate_domain_normalizes_idna](../../tests/test_virustotal_client.py#L284-L285) | 8 | value, expected | VirusTotalClient._validate_domain(value) == expected |
| [test_validate_domain_chains_idna_error](../../tests/test_virustotal_client.py#L308-L311) | 15 | value | isinstance(caught.value.__cause__, idna.IDNAError); pytest.raises(ValueError) |
| [test_validate_domain_rejects_empty_single_label_and_ip](../../tests/test_virustotal_client.py#L315-L317) | 5 | value | pytest.raises(ValueError) |
| [test_validate_domain_sets_explicit_idna_rules](../../tests/test_virustotal_client.py#L320-L324) | 1 | monkeypatch | VirusTotalClient._validate_domain(' bücher.test ') == 'xn--bcher-kva.test' |
| [test_validate_domain_accepts_maximum_ascii_length](../../tests/test_virustotal_client.py#L328-L331) | 2 | trailing_dot | len(domain) == 253; VirusTotalClient._validate_domain(domain + trailing_dot) == domain |
| [test_validate_domain_rejects_oversize_ascii_name](../../tests/test_virustotal_client.py#L335-L340) | 2 | trailing_dot | len(domain) == 254; isinstance(caught.value.__cause__, idna.IDNAError) |
| [test_validate_domain_rejects_oversize_ascii_label](../../tests/test_virustotal_client.py#L343-L346) | 1 |  | isinstance(caught.value.__cause__, idna.IDNAError); pytest.raises(ValueError) |
| [test_validate_domain_applies_length_limits_after_punycode](../../tests/test_virustotal_client.py#L349-L359) | 1 |  | label.startswith('xn--'); len(label) == 63 |
| [test_validate_hash_normalizes_supported_algorithms](../../tests/test_virustotal_client.py#L364-L366) | 9 | length, pair | VirusTotalClient._validate_hash(f' \t{raw_hash}\n') == raw_hash.lower() |
| [test_validate_hash_rejects_wrong_lengths](../../tests/test_virustotal_client.py#L370-L372) | 8 | length | pytest.raises(ValueError) |
| [test_validate_hash_rejects_empty_or_non_ascii_hex](../../tests/test_virustotal_client.py#L386-L388) | 9 | value | pytest.raises(ValueError) |
| [test_request_returns_full_payload_and_passes_get_options](../../tests/test_virustotal_client.py#L402-L411) | 3 | client, report_payload, raw_url, expected_url, caplog | client._request(raw_url) == report_payload; not [record for record in caplog.records if record.name == LOGGER] |
| [test_request_rejects_invalid_url_before_get](../../tests/test_virustotal_client.py#L455-L458) | 30 | client, raw_url, error | pytest.raises(error) |
| [test_requests_preparation_keeps_official_origin](../../tests/test_virustotal_client.py#L473-L487) | 4 | client, url, expected_path | (destination.scheme, destination.hostname, destination.port) == (parsed.scheme, parsed.hostname, parsed.port) == ('; prepared.path_url == expected_path |
| [test_request_rejects_url_changed_by_requests_before_get](../../tests/test_virustotal_client.py#L490-L498) | 1 | client, monkeypatch | pytest.raises(ValueError, match='подготовке запроса') |
| [test_request_rejects_interior_controls_and_backslashes](../../tests/test_virustotal_client.py#L510-L514) | 4 | client, url | pytest.raises(ValueError) |
| [test_real_requests_session_does_not_dispatch_redirect](../../tests/test_virustotal_client.py#L518-L548) | 4 | monkeypatch, vt_configuration, status | caught.value.response is response; isinstance(prepared, requests.PreparedRequest) |
| [test_real_requests_preserves_environment_proxy_and_ca_configuration](../../tests/test_virustotal_client.py#L551-L574) | 1 | monkeypatch, vt_configuration, tmp_path | prepared.url == REPORT_URL; prepared.headers['x-apikey'] == API_KEY |
| [test_request_raises_http_error_without_decoding_or_retry](../../tests/test_virustotal_client.py#L606-L630) | 24 | client, status, caplog | caught.value.response is response; caught.value.response.status_code == status |
| [test_request_returns_none_for_documented_not_found](../../tests/test_virustotal_client.py#L633-L640) | 1 | client, caplog | client._request(REPORT_URL) is None |
| [test_request_does_not_treat_unverified_404_as_missing_object](../../tests/test_virustotal_client.py#L656-L663) | 8 | client, body, caplog | caught.value.response is response; pytest.raises(http_errors.HTTPError) |
| [test_request_reraises_original_network_error](../../tests/test_virustotal_client.py#L678-L691) | 7 | client, error_type, message_fragment, caplog | caught.value is error; secret not in str(caught.value) |
| [test_request_preserves_network_error_message_without_api_key](../../tests/test_virustotal_client.py#L694-L702) | 1 | client | caught.value is error; pytest.raises(http_errors.ReadTimeout, match='Synthetic timeout') |
| [test_request_reraises_requests_json_decode_error](../../tests/test_virustotal_client.py#L710-L716) | 3 | client, caplog, body | pytest.raises(http_errors.JSONDecodeError) |
| [test_request_rejects_wrong_json_shape](../../tests/test_virustotal_client.py#L737-L744) | 13 | client, caplog, payload, message_fragment | not isinstance(caught.value, http_errors.JSONDecodeError); pytest.raises(ValueError) |
| [test_request_returns_original_dictionary_with_empty_attributes](../../tests/test_virustotal_client.py#L747-L755) | 1 | client, report_payload | client._request(REPORT_URL) is report_payload |
| [test_request_rejects_invalid_report_descriptor](../../tests/test_virustotal_client.py#L771-L775) | 8 | client, descriptor | pytest.raises(ValueError) |
| [test_public_methods_accept_report_descriptor](../../tests/test_virustotal_client.py#L787-L792) | 3 | client, method, indicator, object_id, object_type | getattr(client, method)(indicator) == payload |
| [test_public_methods_use_the_correct_validator_and_configured_endpoint](../../tests/test_virustotal_client.py#L801-L829) | 9 | vt_configuration, session_factory, monkeypatch, method, validator, field, collection, indicator, outcome, report_payload | caught.value is error; getattr(client, method)('raw input') is request.return_value |
| [test_public_methods_use_normalized_values](../../tests/test_virustotal_client.py#L842-L849) | 5 | client, method, raw_value, collection, normalized | getattr(client, method)(raw_value) is None |
| [test_public_methods_reject_invalid_indicators_without_get](../../tests/test_virustotal_client.py#L860-L863) | 3 | client, method, invalid | pytest.raises(ValueError) |
| [test_get_ip_report_rejects_interface_scope_before_get](../../tests/test_virustotal_client.py#L866-L870) | 1 | client | pytest.raises(ValueError) |
| [test_nonpublic_ip_filtering_is_not_applied_by_client](../../tests/test_virustotal_client.py#L876-L881) | 4 | client, address | client.get_ip_report(address) is None |
| [test_public_methods_reject_bad_configured_endpoint_before_get](../../tests/test_virustotal_client.py#L914-L949) | 51 | session_factory, vt_configuration, method, field, collection, indicator, kind, error | pytest.raises(error) |
| [test_close_delegates_each_call_without_suppressing_errors](../../tests/test_virustotal_client.py#L952-L958) | 1 | client, caplog | client.close() is None; client.close() is None |
| [test_close_propagates_session_close_error](../../tests/test_virustotal_client.py#L961-L969) | 1 | client, caplog | caught.value is error; pytest.raises(OSError) |
| [test_enter_returns_same_instance_without_allocating_or_touching_session](../../tests/test_virustotal_client.py#L972-L977) | 1 | client, session_factory | client.__enter__() is client; not client._session.mock_calls |
| [test_context_manager_closes_once_without_suppressing_body_error](../../tests/test_virustotal_client.py#L981-L1000) | 2 | client, monkeypatch, body_raises, caplog | caught.value is error; entered is client |
| [test_exit_returns_none_and_delegates_to_close](../../tests/test_virustotal_client.py#L1003-L1007) | 1 | client, monkeypatch | client.__exit__(None, None, None) is None |
| [test_close_error_propagates_with_body_error_as_context](../../tests/test_virustotal_client.py#L1010-L1019) | 1 | client, caplog | caught.value is close_error; caught.value.__context__ is body_error |
| [fake_send](../../tests/test_virustotal_client.py#L524-L528) | 0 | prepared | См. тело и вызываемые проверки |


<details><summary>Все варианты (332)</summary>

~~~text
tests/test_virustotal_client.py::test_network_guard_is_active
tests/test_virustotal_client.py::test_package_exports_client
tests/test_virustotal_client.py::test_constructor_configures_one_session[kwargs0-10.0]
tests/test_virustotal_client.py::test_constructor_configures_one_session[kwargs1-4.0]
tests/test_virustotal_client.py::test_constructor_configures_one_session[kwargs2-1.25]
tests/test_virustotal_client.py::test_constructor_configures_one_session[kwargs3-5e-324]
tests/test_virustotal_client.py::test_constructor_rejects_non_configuration[None]
tests/test_virustotal_client.py::test_constructor_rejects_non_configuration[value1]
tests/test_virustotal_client.py::test_constructor_rejects_non_configuration[config]
tests/test_virustotal_client.py::test_constructor_rejects_non_configuration[value3]
tests/test_virustotal_client.py::test_constructor_accepts_unpadded_api_key
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[ \t -ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[None-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[17-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[True-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[lf]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[cr]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[nul]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[del]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[non-latin-1]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[interior-space]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[leading-tab]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[trailing-line-feed]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_api_key[non-ascii-latin-1]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[0-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[-1-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[-0.25-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[True-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[False-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[None-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[2.5-TypeError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[nan-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[inf-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[-inf-ValueError]
tests/test_virustotal_client.py::test_constructor_rejects_invalid_timeout[out-of-float-range]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[192.0.2.1-192.0.2.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[ \t192.0.2.1\n-192.0.2.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[2001:0DB8:0000:0000:0000:0000:0000:0001-2001:db8::1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[2001:DB8::A-2001:db8::a]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[10.0.0.1-10.0.0.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[240.0.0.1-240.0.0.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[127.0.0.1-127.0.0.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[169.254.0.1-169.254.0.1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[fd00::1-fd00::1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[::1-::1]
tests/test_virustotal_client.py::test_validate_ip_normalizes_without_filtering[fe80::1-fe80::1]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[  ]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[192.0.2.256]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[192.0.2]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[2001:::1]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[2001:db8::gg]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[example.test]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[https://192.0.2.1]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[192.000.2.1]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[192.0.2.0/24]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[2001:db8::/32]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[192.0.2.1:443]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[[2001:db8::1]]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[[2001:db8::1]:443]
tests/test_virustotal_client.py::test_validate_ip_rejects_invalid_text[fe80::1%]
tests/test_virustotal_client.py::test_validate_ip_preserves_supported_ipaddress_zone_syntax
tests/test_virustotal_client.py::test_validators_reject_non_text[None-_validate_ip]
tests/test_virustotal_client.py::test_validators_reject_non_text[None-_validate_domain]
tests/test_virustotal_client.py::test_validators_reject_non_text[None-_validate_hash]
tests/test_virustotal_client.py::test_validators_reject_non_text[True-_validate_ip]
tests/test_virustotal_client.py::test_validators_reject_non_text[True-_validate_domain]
tests/test_virustotal_client.py::test_validators_reject_non_text[True-_validate_hash]
tests/test_virustotal_client.py::test_validators_reject_non_text[123-_validate_ip]
tests/test_virustotal_client.py::test_validators_reject_non_text[123-_validate_domain]
tests/test_virustotal_client.py::test_validators_reject_non_text[123-_validate_hash]
tests/test_virustotal_client.py::test_validators_reject_non_text[example.test-_validate_ip]
tests/test_virustotal_client.py::test_validators_reject_non_text[example.test-_validate_domain]
tests/test_virustotal_client.py::test_validators_reject_non_text[example.test-_validate_hash]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[example.test-example.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[WWW.Sub.Example.TEST-www.sub.example.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[ \tEXAMPLE.TEST. \n-example.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[b\xfccher.test-xn--bcher-kva.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[XN--BCHER-KVA.TEST-xn--bcher-kva.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[bu\u0308cher.test-xn--bcher-kva.test]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[\uff22\xdc\uff23\uff28\uff25\uff32\u3002test\uff0esub\uff61-xn--bcher-kva.test.sub]
tests/test_virustotal_client.py::test_validate_domain_normalizes_idna[fa\xdf.test-xn--fa-hia.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example..test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[.example.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example.test..]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[bad name.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[_srv.example.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[-example.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example-.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example!.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[2001:db8::1]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[https://example.test]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example.test:443]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example.test/path]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example.test?x=1]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[example.test#section]
tests/test_virustotal_client.py::test_validate_domain_chains_idna_error[xn--.test]
tests/test_virustotal_client.py::test_validate_domain_rejects_empty_single_label_and_ip[]
tests/test_virustotal_client.py::test_validate_domain_rejects_empty_single_label_and_ip[  ]
tests/test_virustotal_client.py::test_validate_domain_rejects_empty_single_label_and_ip[localhost]
tests/test_virustotal_client.py::test_validate_domain_rejects_empty_single_label_and_ip[192.0.2.1]
tests/test_virustotal_client.py::test_validate_domain_rejects_empty_single_label_and_ip[192.0.2.1.]
tests/test_virustotal_client.py::test_validate_domain_sets_explicit_idna_rules
tests/test_virustotal_client.py::test_validate_domain_accepts_maximum_ascii_length[]
tests/test_virustotal_client.py::test_validate_domain_accepts_maximum_ascii_length[.]
tests/test_virustotal_client.py::test_validate_domain_rejects_oversize_ascii_name[]
tests/test_virustotal_client.py::test_validate_domain_rejects_oversize_ascii_name[.]
tests/test_virustotal_client.py::test_validate_domain_rejects_oversize_ascii_label
tests/test_virustotal_client.py::test_validate_domain_applies_length_limits_after_punycode
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[a0-md5]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[a0-sha1]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[a0-sha256]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[AF-md5]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[AF-sha1]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[AF-sha256]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[Ab-md5]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[Ab-sha1]
tests/test_virustotal_client.py::test_validate_hash_normalizes_supported_algorithms[Ab-sha256]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[1]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[31]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[33]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[39]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[41]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[63]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[65]
tests/test_virustotal_client.py::test_validate_hash_rejects_wrong_lengths[128]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[  ]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa aaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa\taaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa\naaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaagaaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa\u0430aaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa\uff21aaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_validate_hash_rejects_empty_or_non_ascii_hex[aaaaaaaaaaaaaaa\u0661aaaaaaaaaaaaaaaa]
tests/test_virustotal_client.py::test_request_returns_full_payload_and_passes_get_options[https://www.virustotal.com/api/v3/domains/example.test-https://www.virustotal.com/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_request_returns_full_payload_and_passes_get_options[HTTPS://WWW.virustotal.com/api/v3/domains/example.test-https://www.virustotal.com/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_request_returns_full_payload_and_passes_get_options[https://www.virustotal.com:443/api/v3/domains/example.test-https://www.virustotal.com:443/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[ \t -ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[ \thttps://www.virustotal.com/api/v3/domains/example.test \n-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/domains/example.test?-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/domains/example.test#-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/domains//example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/domains/example.test/-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/domains/.-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3/unknown/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[None-TypeError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[3-TypeError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[True-TypeError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://example.test-TypeError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[http://www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[//www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://example.test/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustota1.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com.example.test/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com:8443/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com:65536/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com:port/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://visitor@www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://visitor:fake@www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://@www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://:@www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://:fake@www.virustotal.com/api/v3/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v2/domains/example.test-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/api/v3-ValueError]
tests/test_virustotal_client.py::test_request_rejects_invalid_url_before_get[https://www.virustotal.com/reports/example.test-ValueError]
tests/test_virustotal_client.py::test_requests_preparation_keeps_official_origin[https://www.virustotal.com/api/v3/domains/example.test-/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_requests_preparation_keeps_official_origin[https://www.virustotal.com/api/v3/domains/./example.test-/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_requests_preparation_keeps_official_origin[https://www.virustotal.com/api/v3/domains/ex%61mple.test-/api/v3/domains/example.test]
tests/test_virustotal_client.py::test_requests_preparation_keeps_official_origin[https://www.virustotal.com/api/v3/domains/example.test?view=brief#details-/api/v3/domains/example.test?view=brief]
tests/test_virustotal_client.py::test_request_rejects_url_changed_by_requests_before_get
tests/test_virustotal_client.py::test_request_rejects_interior_controls_and_backslashes[line-feed]
tests/test_virustotal_client.py::test_request_rejects_interior_controls_and_backslashes[tab]
tests/test_virustotal_client.py::test_request_rejects_interior_controls_and_backslashes[c0]
tests/test_virustotal_client.py::test_request_rejects_interior_controls_and_backslashes[backslash]
tests/test_virustotal_client.py::test_real_requests_session_does_not_dispatch_redirect[301]
tests/test_virustotal_client.py::test_real_requests_session_does_not_dispatch_redirect[302]
tests/test_virustotal_client.py::test_real_requests_session_does_not_dispatch_redirect[307]
tests/test_virustotal_client.py::test_real_requests_session_does_not_dispatch_redirect[308]
tests/test_virustotal_client.py::test_real_requests_preserves_environment_proxy_and_ca_configuration
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[100]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[201]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[204]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[299]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[301]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[302]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[304]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[307]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[308]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[399]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[400]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[401]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[403]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[405]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[408]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[409]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[424]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[429]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[500]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[502]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[503]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[504]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[599]
tests/test_virustotal_client.py::test_request_raises_http_error_without_decoding_or_retry[600]
tests/test_virustotal_client.py::test_request_returns_none_for_documented_not_found
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[no-body]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[html]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[other-api-code]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[invalid-json]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[non-object]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[no-error-object]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[non-object-error]
tests/test_virustotal_client.py::test_request_does_not_treat_unverified_404_as_missing_object[nonstring-code]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[Timeout-\u0432\u0440\u0435\u043c\u044f \u043e\u0436\u0438\u0434\u0430\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[ConnectTimeout-\u0432\u0440\u0435\u043c\u044f \u043e\u0436\u0438\u0434\u0430\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[ReadTimeout-\u0432\u0440\u0435\u043c\u044f \u043e\u0436\u0438\u0434\u0430\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[ConnectionError-\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[SSLError-\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[ProxyError-\u043f\u043e\u0434\u043a\u043b\u044e\u0447\u0435\u043d\u0438\u044f]
tests/test_virustotal_client.py::test_request_reraises_original_network_error[RequestException-http-\u0437\u0430\u043f\u0440\u043e\u0441\u0430]
tests/test_virustotal_client.py::test_request_preserves_network_error_message_without_api_key
tests/test_virustotal_client.py::test_request_reraises_requests_json_decode_error[empty]
tests/test_virustotal_client.py::test_request_reraises_requests_json_decode_error[broken]
tests/test_virustotal_client.py::test_request_reraises_requests_json_decode_error[html]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload0-\u0441\u0442\u0440\u0443\u043a\u0442\u0443\u0440]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[text-\u0441\u0442\u0440\u0443\u043a\u0442\u0443\u0440]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[1-\u0441\u0442\u0440\u0443\u043a\u0442\u0443\u0440]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[None-\u0441\u0442\u0440\u0443\u043a\u0442\u0443\u0440]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[True-\u0441\u0442\u0440\u0443\u043a\u0442\u0443\u0440]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload5-data]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload6-data]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload7-data]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload8-data]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload9-attributes]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload10-attributes]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload11-attributes]
tests/test_virustotal_client.py::test_request_rejects_wrong_json_shape[payload12-attributes]
tests/test_virustotal_client.py::test_request_returns_original_dictionary_with_empty_attributes
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[missing-id]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[missing-type]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[nonstring-id]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[nonstring-type]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[empty-id]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[blank-id]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[empty-type]
tests/test_virustotal_client.py::test_request_rejects_invalid_report_descriptor[wrong-type]
tests/test_virustotal_client.py::test_public_methods_accept_report_descriptor[ipv6]
tests/test_virustotal_client.py::test_public_methods_accept_report_descriptor[md5-to-sha256]
tests/test_virustotal_client.py::test_public_methods_accept_report_descriptor[sha1-to-sha256]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[found-ip]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[found-domain]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[found-file]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[missing-ip]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[missing-domain]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[missing-file]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[error-ip]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[error-domain]
tests/test_virustotal_client.py::test_public_methods_use_the_correct_validator_and_configured_endpoint[error-file]
tests/test_virustotal_client.py::test_public_methods_use_normalized_values[get_ip_report- 2001:0DB8:0::A -ip_addresses-2001:db8::a]
tests/test_virustotal_client.py::test_public_methods_use_normalized_values[get_domain_report- B\xdcCHER.TEST. -domains-xn--bcher-kva.test]
tests/test_virustotal_client.py::test_public_methods_use_normalized_values[get_file_report-AbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAb-files-abababababababababababababababab]
tests/test_virustotal_client.py::test_public_methods_use_normalized_values[get_file_report-AbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAb-files-abababababababababababababababababababab]
tests/test_virustotal_client.py::test_public_methods_use_normalized_values[get_file_report-AbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAbAb-files-abababababababababababababababababababababababababababababababab]
tests/test_virustotal_client.py::test_public_methods_reject_invalid_indicators_without_get[get_ip_report-invalid]
tests/test_virustotal_client.py::test_public_methods_reject_invalid_indicators_without_get[get_domain_report-single_label]
tests/test_virustotal_client.py::test_public_methods_reject_invalid_indicators_without_get[get_file_report-not-a-hash]
tests/test_virustotal_client.py::test_get_ip_report_rejects_interface_scope_before_get
tests/test_virustotal_client.py::test_nonpublic_ip_filtering_is_not_applied_by_client[10.0.0.1]
tests/test_virustotal_client.py::test_nonpublic_ip_filtering_is_not_applied_by_client[127.0.0.1]
tests/test_virustotal_client.py::test_nonpublic_ip_filtering_is_not_applied_by_client[169.254.0.1]
tests/test_virustotal_client.py::test_nonpublic_ip_filtering_is_not_applied_by_client[240.0.0.1]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[empty-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[empty-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[empty-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[none-TypeError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[none-TypeError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[none-TypeError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[integer-TypeError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[integer-TypeError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[integer-TypeError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[bytes-TypeError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[bytes-TypeError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[bytes-TypeError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[space-only-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[space-only-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[space-only-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[trailing-space-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[trailing-space-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[trailing-space-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[query-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[query-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[query-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[fragment-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[fragment-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[fragment-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-collection-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-collection-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-collection-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[leading-space-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[leading-space-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[leading-space-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[http-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[http-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[http-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-host-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-host-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-host-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-port-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-port-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[other-port-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[user-info-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[user-info-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[user-info-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[control-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[control-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[control-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[backslash-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[backslash-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[backslash-ValueError-file]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[extra-segment-ValueError-ip]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[extra-segment-ValueError-domain]
tests/test_virustotal_client.py::test_public_methods_reject_bad_configured_endpoint_before_get[extra-segment-ValueError-file]
tests/test_virustotal_client.py::test_close_delegates_each_call_without_suppressing_errors
tests/test_virustotal_client.py::test_close_propagates_session_close_error
tests/test_virustotal_client.py::test_enter_returns_same_instance_without_allocating_or_touching_session
tests/test_virustotal_client.py::test_context_manager_closes_once_without_suppressing_body_error[False]
tests/test_virustotal_client.py::test_context_manager_closes_once_without_suppressing_body_error[True]
tests/test_virustotal_client.py::test_exit_returns_none_and_delegates_to_close
tests/test_virustotal_client.py::test_close_error_propagates_with_body_error_as_context
~~~

</details>

## Графики

[tests/test_visualization.py](../../tests/test_visualization.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [test_defaults_and_templates](../../tests/test_visualization.py#L23-L31) | 1 |  | Settings().visualization.model_dump() == {'theme': 'dark', 'dpi': 300, 'language': 'ru'}; cfg.visualization == Visualization() |
| [test_bad_options](../../tests/test_visualization.py#L45-L47) | 6 | bad | pytest.raises(ValidationError) |
| [analyze](../../tests/test_visualization.py#L50-L55) | 0 | tmp_path, theme | См. тело и вызываемые проверки |
| [test_export](../../tests/test_visualization.py#L59-L91) | 2 | tmp_path, theme | len(numbers) == 14 and set(numbers) == set(METRICS); numbers['events'][1] == {'alert': 5, 'dns': 10} |
| [test_theme_independent](../../tests/test_visualization.py#L94-L105) | 1 | tmp_path, monkeypatch | datasets(a, True) == datasets(b, True); results(a) == results(b) |
| [test_risk_colors_and_exact_values](../../tests/test_visualization.py#L108-L117) | 1 |  | [t.get_text() for t in ax.get_yticklabels()] == list(counts); [p.get_width() for p in ax.patches] == list(counts.values()) |
| [test_discrete_time_and_ioc](../../tests/test_visualization.py#L120-L136) | 1 |  | [p.get_height() for p in fig.axes[0].patches] == list(range(2, 14)); list(ax.collections[-1].get_offsets()[:, 0]) == [1200345678, 0] |
| [test_no_data](../../tests/test_visualization.py#L140-L143) | 2 | counts | not fig.axes and fig.texts[-1].get_text() == 'Нет данных' |
| [test_cleanup_on_error](../../tests/test_visualization.py#L146-L168) | 1 | monkeypatch, tmp_path | refs[0]() is None; mpl.rcParams.copy() == state |
| [results](../../tests/test_visualization.py#L102-L103) | 0 | r | См. тело и вызываемые проверки |
| [fail](../../tests/test_visualization.py#L149-L151) | 0 | fig | См. тело и вызываемые проверки |


<details><summary>Все варианты (15)</summary>

~~~text
tests/test_visualization.py::test_defaults_and_templates
tests/test_visualization.py::test_bad_options[bad0]
tests/test_visualization.py::test_bad_options[bad1]
tests/test_visualization.py::test_bad_options[bad2]
tests/test_visualization.py::test_bad_options[bad3]
tests/test_visualization.py::test_bad_options[bad4]
tests/test_visualization.py::test_bad_options[bad5]
tests/test_visualization.py::test_export[light]
tests/test_visualization.py::test_export[dark]
tests/test_visualization.py::test_theme_independent
tests/test_visualization.py::test_risk_colors_and_exact_values
tests/test_visualization.py::test_discrete_time_and_ioc
tests/test_visualization.py::test_no_data[counts0]
tests/test_visualization.py::test_no_data[counts1]
tests/test_visualization.py::test_cleanup_on_error
~~~

</details>

## Привязка EPSS

[tests/test_vulners_epss.py](../../tests/test_vulners_epss.py)

| Функция | Узлов | Входы | Примеры условий или ожидаемых ошибок |
| --- | --- | --- | --- |
| [normalize](../../tests/test_vulners_epss.py#L10-L19) | 0 |  | См. тело и вызываемые проверки |
| [test_epss_formats](../../tests/test_vulners_epss.py#L36-L37) | 9 | value, score | normalize(metrics={'epss': value})[0].epss == score |
| [test_invalid_epss](../../tests/test_vulners_epss.py#L53-L55) | 8 | value | pytest.raises(ValueError) |
| [test_multiple_cves_never_inherit_advisory_maximum](../../tests/test_vulners_epss.py#L58-L83) | 1 |  | (a.cve, a.cvss, a.epss, a.details['percentile'], a.known) == (CODE, 7, 0.2, 0.75, True); b.cve == OTHER and b.cvss is b.epss is b.known is None |
| [test_live_software_envelope_and_identity](../../tests/test_vulners_epss.py#L86-L112) | 1 |  | (row.cvss, row.epss, row.known, row.applicable) == (9.2, 0.83, True, True); pytest.raises(ValueError) |
| [test_direct_cve_precedes_related_advisories](../../tests/test_vulners_epss.py#L115-L134) | 1 |  | row.cve == CODE and row.epss == 0.2 |


<details><summary>Все варианты (20)</summary>

~~~text
tests/test_vulners_epss.py::test_epss_formats[None-None]
tests/test_vulners_epss.py::test_epss_formats[value1-None]
tests/test_vulners_epss.py::test_epss_formats[value2-None]
tests/test_vulners_epss.py::test_epss_formats[0-0]
tests/test_vulners_epss.py::test_epss_formats[value4-0.4]
tests/test_vulners_epss.py::test_epss_formats[value5-0.4]
tests/test_vulners_epss.py::test_epss_formats[value6-None]
tests/test_vulners_epss.py::test_epss_formats[value7-None]
tests/test_vulners_epss.py::test_epss_formats[value8-0.1]
tests/test_vulners_epss.py::test_invalid_epss[True]
tests/test_vulners_epss.py::test_invalid_epss[1.1]
tests/test_vulners_epss.py::test_invalid_epss[-1]
tests/test_vulners_epss.py::test_invalid_epss[0.1]
tests/test_vulners_epss.py::test_invalid_epss[value4]
tests/test_vulners_epss.py::test_invalid_epss[value5]
tests/test_vulners_epss.py::test_invalid_epss[value6]
tests/test_vulners_epss.py::test_invalid_epss[value7]
tests/test_vulners_epss.py::test_multiple_cves_never_inherit_advisory_maximum
tests/test_vulners_epss.py::test_live_software_envelope_and_identity
tests/test_vulners_epss.py::test_direct_cve_precedes_related_advisories
~~~

</details>

## Консоль Rich

[tests/test_presentation.py](../../tests/test_presentation.py) содержит 34 случая. Для воспроизведения используйте `python -m pytest -q tests/test_presentation.py`. Фиксированная ширина терминала позволяет проверить таблицы и вертикальную раскладку независимо от размера окна.

|Группа|Проверяемое поведение|
|---|---|
|summary, empty, unknown_and_limit|Порядок, пропуски, ширина от 38 до 132 колонок, лимит 20 строк, неизменность снимка|
|intelligence, separate_origins|Все значения SourceStatus, кеш, пропуски и происхождение|
|delivery, diagnostics, literal_untrusted_input|Различие регистрации и доставки, управляющие символы, секреты и длина|
|plain_and_log, demo_redirected, color_and_theme|Полные ID в журнале, старые файлы, обе демонстрации, отсутствие ANSI в файле и цвет терминала|
|admin, monitor, invalid|Команды SQLite, безопасная имитация, непустой и пустой цикл, ошибки входа и аргументов|

<details><summary>Идентификаторы pytest</summary>

~~~text
tests/test_presentation.py::test_summary[38]
tests/test_presentation.py::test_summary[64]
tests/test_presentation.py::test_summary[80]
tests/test_presentation.py::test_summary[96]
tests/test_presentation.py::test_summary[132]
tests/test_presentation.py::test_intelligence[SUCCESS]
tests/test_presentation.py::test_intelligence[NOT_FOUND]
tests/test_presentation.py::test_intelligence[INSUFFICIENT_DATA]
tests/test_presentation.py::test_intelligence[ERROR]
tests/test_presentation.py::test_intelligence[RATE_LIMITED]
tests/test_presentation.py::test_intelligence[UNAUTHORIZED]
tests/test_presentation.py::test_intelligence[SKIPPED]
tests/test_presentation.py::test_intelligence[STALE]
tests/test_presentation.py::test_intelligence[INVALID]
tests/test_presentation.py::test_intelligence[DISABLED]
tests/test_presentation.py::test_intelligence[UNAVAILABLE]
tests/test_presentation.py::test_separate_origins
tests/test_presentation.py::test_empty[0]
tests/test_presentation.py::test_empty[9]
tests/test_presentation.py::test_unknown_and_limit
tests/test_presentation.py::test_delivery[SENT-\u041e\u0442\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u043e]
tests/test_presentation.py::test_delivery[FAILED-\u041e\u0448\u0438\u0431\u043a\u0430 \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0438]
tests/test_presentation.py::test_delivery[TIMEOUT-\u0422\u0430\u0439\u043c-\u0430\u0443\u0442]
tests/test_presentation.py::test_delivery[LIMIT-\u041b\u0438\u043c\u0438\u0442 \u043e\u0442\u043f\u0440\u0430\u0432\u043a\u0438]
tests/test_presentation.py::test_delivery[DUPLICATE-\u041f\u043e\u0432\u0442\u043e\u0440 \u043f\u0440\u043e\u043f\u0443\u0449\u0435\u043d]
tests/test_presentation.py::test_literal_untrusted_input
tests/test_presentation.py::test_diagnostics
tests/test_presentation.py::test_plain_and_log
tests/test_presentation.py::test_admin
tests/test_presentation.py::test_monitor
tests/test_presentation.py::test_invalid
tests/test_presentation.py::test_demo_redirected[demo-4-2]
tests/test_presentation.py::test_demo_redirected[demo-extended-6-14]
tests/test_presentation.py::test_color_and_theme
~~~

</details>

## Управление запусками

[29 случаев](../../tests/test_runs.py) запускаются отдельно через `python -m pytest -q tests/test_runs.py`. Временные базы разделяют рабочее состояние и общий бюджет. Проверки охватывают одинаковое время начала, параллельные процессы и профили, смену интервалов квоты, аварийный выход дочернего процесса, прерывание, ошибку диска, снимки мониторинга и отсутствие новых событий. Проверки целостности изменяют только тестовые файлы. Сценарий сравнения использует подмену транспорта ONLINE, затем проверяет попадание в кеш.

Для сравнения с контрольным выпуском используйте одинаковые входы и чистое состояние. Из анализа исключите только run, time, elapsed, observations.*.fetched и incidents[].risk.calculated. Сверяйте CSV и каждый файл charts по байтам. Базовый профиль даёт 4 события, 4 инцидента и 2 PNG. Расширенный даёт 15 событий, 6 инцидентов и 14 PNG.

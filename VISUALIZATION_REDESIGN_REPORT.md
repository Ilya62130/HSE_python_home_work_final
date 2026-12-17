# SuricataLogAnalyzer · визуальная приёмка

**[Открыть автономную галерею](output/visualization-review/index.html)** · [Сравнить риск](output/visualization-review/extended/compare/risk.png) · [Сравнить активность по минутам](output/visualization-review/training/compare/timeline.png)

Все 14 графиков обновлены. На четырёх наборах проверены 56 пар исходных и новых таблиц частот. Значения совпали во всех случаях. Регрессия завершилась успешно, 880 тестов прошли. Следующий шаг — визуальная приёмка владельцем.

Ветка `feature/seaborn-visualization-redesign` создана от `38ba379ecb94c40578df1db11c5de8fdf4182501`. Перед началом работ подтверждены слияние PR № 1 и совпадение master с origin/master. Изменения этого этапа сохранены локально.

## Как смотреть сравнения

В каждой строке галереи слева исходная версия, в центре светлая тема, справа тёмная. Нажмите на изображение для увеличения, затем Esc для возврата. В граничных сценариях показаны две новые темы. Все 184 изображения встроены в HTML, поэтому для просмотра можно перенести один index.html без остальных файлов.

Ссылки на PNG в таблице рассчитаны на локальный каталог `output/visualization-review/` или распакованный комплект приёмки. Этот каталог исключён из Git. В чистом клоне без комплекта доступны [пример событий](reports/events.png) и [пример риска](reports/risk.png).

## Инвентаризация и сравнения

В столбцах с числом событий представлены учебные журналы. Для Academic Demo полный комплект построен из того же снимка специально для ревью. Обычная команда демонстрации по-прежнему создаёт два PNG.

| Файл | Как читать обновлённый график | 15 866 | 50 000 | Academic | Extended |
|---|---|---|---|---|---|
| events.png | Типы событий отсортированы по частоте. Числа вынесены за горизонтальные полосы. | [PNG](output/visualization-review/training/compare/events.png) | [PNG](output/visualization-review/threat_intelligence/compare/events.png) | [PNG](output/visualization-review/demo/compare/events.png) | [PNG](output/visualization-review/extended/compare/events.png) |
| risk.png | Фиксированный порядок и цвет уровня, подпись уровня и число инцидентов. | [PNG](output/visualization-review/training/compare/risk.png) | [PNG](output/visualization-review/threat_intelligence/compare/risk.png) | [PNG](output/visualization-review/demo/compare/risk.png) | [PNG](output/visualization-review/extended/compare/risk.png) |
| detectors.png | Русские названия девяти детекторов и отдельная строка сигнатур. Нули видны на общей шкале. | [PNG](output/visualization-review/training/compare/detectors.png) | [PNG](output/visualization-review/threat_intelligence/compare/detectors.png) | [PNG](output/visualization-review/demo/compare/detectors.png) | [PNG](output/visualization-review/extended/compare/detectors.png) |
| timeline.png | Вертикальные столбцы по минутам. Время и дата расположены в две строки. | [PNG](output/visualization-review/training/compare/timeline.png) | [PNG](output/visualization-review/threat_intelligence/compare/timeline.png) | [PNG](output/visualization-review/demo/compare/timeline.png) | [PNG](output/visualization-review/extended/compare/timeline.png) |
| incident_time.png | Столбцы показывают число инцидентов по часу начала, включая одиночный час. | [PNG](output/visualization-review/training/compare/incident_time.png) | [PNG](output/visualization-review/threat_intelligence/compare/incident_time.png) | [PNG](output/visualization-review/demo/compare/incident_time.png) | [PNG](output/visualization-review/extended/compare/incident_time.png) |
| sources.png | Точки с отрезками от нуля показывают частоты по адресам источников. | [PNG](output/visualization-review/training/compare/sources.png) | [PNG](output/visualization-review/threat_intelligence/compare/sources.png) | [PNG](output/visualization-review/demo/compare/sources.png) | [PNG](output/visualization-review/extended/compare/sources.png) |
| indicators.png | Точки с числовыми подписями. Длинные метки переносятся, ранг остаётся видимым. | [PNG](output/visualization-review/training/compare/indicators.png) | [PNG](output/visualization-review/threat_intelligence/compare/indicators.png) | [PNG](output/visualization-review/demo/compare/indicators.png) | [PNG](output/visualization-review/extended/compare/indicators.png) |
| scores.png | Числовая сортировка интервалов Risk Score. Верхняя граница десятка исключена, 100 выделено при наличии. | [PNG](output/visualization-review/training/compare/scores.png) | [PNG](output/visualization-review/threat_intelligence/compare/scores.png) | [PNG](output/visualization-review/demo/compare/scores.png) | [PNG](output/visualization-review/extended/compare/scores.png) |
| vt.png | Число проверок по каждому статусу VirusTotal, включая пропущенные. | [PNG](output/visualization-review/training/compare/vt.png) | [PNG](output/visualization-review/threat_intelligence/compare/vt.png) | [PNG](output/visualization-review/demo/compare/vt.png) | [PNG](output/visualization-review/extended/compare/vt.png) |
| vulners.png | Та же шкала представления статусов Vulners с отдельной подписью при отсутствии данных. | [PNG](output/visualization-review/training/compare/vulners.png) | [PNG](output/visualization-review/threat_intelligence/compare/vulners.png) | [PNG](output/visualization-review/demo/compare/vulners.png) | [PNG](output/visualization-review/extended/compare/vulners.png) |
| cvss.png | Точки показывают частоту каждого наблюдаемого балла CVSS. Баллы отсортированы, десятичный разделитель — запятая. | [PNG](output/visualization-review/training/compare/cvss.png) | [PNG](output/visualization-review/threat_intelligence/compare/cvss.png) | [PNG](output/visualization-review/demo/compare/cvss.png) | [PNG](output/visualization-review/extended/compare/cvss.png) |
| cache.png | Попадания и промахи подписаны по-русски, указано число обращений. | [PNG](output/visualization-review/training/compare/cache.png) | [PNG](output/visualization-review/threat_intelligence/compare/cache.png) | [PNG](output/visualization-review/demo/compare/cache.png) | [PNG](output/visualization-review/extended/compare/cache.png) |
| availability.png | Результаты запросов к API по статусам. При пустой выборке убраны фиктивные деления. | [PNG](output/visualization-review/training/compare/availability.png) | [PNG](output/visualization-review/threat_intelligence/compare/availability.png) | [PNG](output/visualization-review/demo/compare/availability.png) | [PNG](output/visualization-review/extended/compare/availability.png) |
| actions.png | Решения по инцидентам подписаны по-русски. Имитация блокировки названа явно. | [PNG](output/visualization-review/training/compare/actions.png) | [PNG](output/visualization-review/threat_intelligence/compare/actions.png) | [PNG](output/visualization-review/demo/compare/actions.png) | [PNG](output/visualization-review/extended/compare/actions.png) |

## Данные и оформление

[Сбор счётчиков](monitor/reporting.py) остался прежним. Для 11 диаграмм [модуль визуализации](monitor/visualization.py) вызывает Seaborn barplot. Каждой позиции соответствует одно готовое число. Функция single извлекает его через item(), поэтому несколько значений в одной позиции вызовут ошибку вместо скрытого усреднения. Интервалы отключены через errorbar=None. Для sources, indicators и cvss применены scatterplot и горизонтальные отрезки Matplotlib от нуля. Прямые подписи показывают категорию и число без дублирующей легенды.

Время указано в UTC. Период в заголовке получен из первой и последней минуты наблюдений. Метки у столбцов показывают фактические интервалы. Данные не интерполируются. При отсутствии наблюдений график выводит «Нет данных» без фиктивной шкалы. Нулевые значения в заполненных рядах подписаны явно.

Заголовок набран кеглем 19 пт, значения — 11 пт, подписи — 9–11 пт. Шрифт DejaVu Sans поддерживает кириллицу. Высота зависит от количества строк и переносов. Числа разделены на группы по три цифры. Настройки Matplotlib ограничены rc_context. Используется FigureCanvasAgg, после сохранения фигура очищается, в том числе при ошибке записи.

| Элемент | Светлая тема | Тёмная тема |
|---|---|---|
| Фон | #FFFFFF | #101D30 |
| Основной текст | #102743 | #F1F6FF |
| Подписи | #475E76 | #B5C8DF |
| Сетка | #DCE5ED | #30445E |
| Основной цвет | #2863B6 | #79ABFF |
| Время и сервисы | #007D76 | #41D5C2 |

Уровни риска подписаны текстом. LOW — #22C55E, MEDIUM — #EAB308, HIGH — #F97316, CRITICAL — #EF4444, UNKNOWN — #94A3B8. Контур отделяет заливку от фона. UNKNOWN проверен синтетическим примером без изменения классификатора.

## Настройки и зависимости

В [pyproject.toml](pyproject.toml) добавлен `seaborn>=0.13.2,<0.14`. requirements.txt уже устанавливает проект через -e . и не дублирует зависимости. Проверено на Python 3.15.2, Seaborn 0.13.2, pandas 3.1.2, NumPy 2.5.5 и Matplotlib 3.11.2. Модуль и требование Seaborn присутствуют в wheel.

[Шаблон](config.example.json) и обе демонстрации содержат объект `"visualization": {"theme": "light", "dpi": 300, "language": "ru"}`. Эти же значения используются при отсутствии блока. Для тёмного фона задайте `dark`. Разрешены целые 72–600 dpi, язык ru. См. [инструкцию повторного экспорта](docs/CONFIGURATION.md#оформление-png). Контрольные суммы рабочих .env и config.json совпали с исходными.

## Результаты визуального ревью

До замены отрисовки получены 56 PNG по сохранённым JSON-снимкам автономного анализа исходного master. По тем же снимкам построены 112 новых PNG при 300 dpi. Изменился только порядок отображения некоторых рядов, например сортировка типов событий по частоте. Для образцов в reports использован прежний analysis.json. Хеши PNG в SHA256SUMS обновлены. JSON и CSV образца остались побайтово прежними.

| Снимок | События | Срабатывания | Инциденты | Наблюдение |
|---|---:|---:|---:|---|
| Основной | 15 866 | 804 | 217 | Подписаны единичные срабатывания рядом с сотнями |
| Дополнительный | 50 000 | 92 | 89 | Видны адреса IPv6 и границы многодневного периода |
| Academic | 4 | 4 | 4 | Одинаковые частоты четырёх уровней читаются по названиям и числам |
| Extended | 15 | 6 | 6 | Проверены одиночный час, одна оценка CVSS и пропуски в активности |

Все варианты просмотрены на сравнительных листах. Для новых изображений отдельно проверены прямоугольники видимых текстовых элементов рендерером Agg. В проверенных примерах пересечений и выхода текста за границы холста не обнаружено.

Дополнительно просмотрены 16 вариантов в двух темах. Проверены [пустая выборка](output/visualization-review/edges/compare/0-availability.png), [одно значение и кириллица](output/visualization-review/edges/compare/1-events.png), [длинный IOC](output/visualization-review/edges/compare/2-indicators.png), [пропуск](output/visualization-review/edges/compare/3-vt.png), [UNKNOWN](output/visualization-review/edges/compare/4-risk.png), [нули](output/visualization-review/edges/compare/5-events.png), [32 категории](output/visualization-review/edges/compare/6-events.png) и [крупные числа](output/visualization-review/edges/compare/7-timeline.png).

## Автоматические проверки

| Проверка | Результат |
|---|---|
| pytest в чистой копии | 880 PASS за 33,18 с. Сохранены 865 исходных тестов и добавлены [15 проверок](tests/test_visualization.py) |
| Coverage | Строки 96,22%, ветви 89,89%, совокупно 94,59% |
| Ruff Check и Format | PASS, формат проверен для 78 файлов |
| Mypy | PASS, 29 файлов приложения |
| Bandit и pip check | PASS |
| pip-audit --local --skip-editable | PASS, для установленных зависимостей известных уязвимостей не найдено |
| Сборка | wheel и sdist созданы |
| Автономные демонстрации | Коды 0. Все 2 и 14 PNG в чистой копии побайтово совпали с соответствующими светлыми вариантами галереи |
| Экспорт | Обе темы прошли проверку PNG, JSON, CSV, HTML, PDF, XLSX и манифеста |

Тест смены темы выполняет два независимых анализа с одинаковым временем расчёта риска и сравнивает счётчики, идентификаторы, оценки и решения. Проверено восстановление настроек Matplotlib и освобождение фигуры при ошибке записи.

## Ограничения

- Временные графики сохраняют до 12 последних интервалов с данными. Промежутки времени между столбцами могут различаться. Пропущенные интервалы не заполнены нулями.
- Для индикаторов сохранён исходный предел первых 45 символов и первых 10 позиций. Полная запись доступна в JSON. При большом числе категорий изображение становится выше и требует больше памяти.
- Пустые графики отдельных сервисов ожидаемы для автономных данных. Реальные обращения к VirusTotal, Vulners и Telegram не выполнялись.
- Обновлены PNG. Оформление HTML, PDF и XLSX приложения осталось прежним. Удалённый CI и публикация в рамках этого этапа не запускались.

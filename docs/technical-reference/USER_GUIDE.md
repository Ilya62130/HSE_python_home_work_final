# Руководство оператора

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

Команды выполняются из корня исходников после [установки](INSTALLATION_GUIDE.md). Параметры сверены с [monitor/cli.py](../../monitor/cli.py) и [monitor/commands.py](../../monitor/commands.py). Команды, меняющие статус, пишут в локальную базу. Для изоляции используйте новые имена файлов и папок.

## Чтение консоли

Для analyze сопоставляйте идентификатор запуска с полем run в analysis.json. События — обработанные записи EVE. Срабатывания суммируются по девяти детекторам и сигнатурам. Несколько свидетельств могут относиться к одному инциденту. В таблице риска длина полосы сравнивается с самым частым уровнем. В узком окне записи выводятся вертикально.

В сводке ID сокращён до десяти символов. Скопируйте полный ID из incidents или JSON для команды incident. Решение об уведомлении и его доставка отражаются отдельно. «Решение зарегистрировано» обозначает локальную запись. Только «Отправлено» означает успешный ответ внешнего канала. Имитация оставляет сетевые правила без изменений.

В monitor важные предупреждения поступают сразу, сводка появляется после обработки нового пакета и сохранения позиции. Пустые циклы не печатаются. Для записи без цветов и анимации выполните `python main.py analyze --config demo.json --plain > demo.txt`. Предупреждения передаются через stderr. При необходимости добавьте `2>&1`.

## Автономные демонстрационные профили

~~~powershell
$py = '.\.venv\Scripts\python.exe'
& $py main.py config --config demo.json
& $py main.py doctor --config demo.json
& $py main.py analyze --config demo.json --mode OFFLINE --plain
& $py main.py analyze --config demo-extended.json --mode OFFLINE --plain
~~~

[Базовый демонстрационный сценарий](../../demo.json) — четыре инцидента, output/demo/runs/<запуск>, analysis.json, incidents.csv, charts/events.png, charts/risk.png и SHA256SUMS. [Расширенный демонстрационный сценарий](../../demo-extended.json) — 15 событий, 6 инцидентов, 14 PNG, дополнительно analysis.xlsx, analysis.html и analysis.pdf в output/extended/runs/<запуск>. Результаты фикстур имитируют ответы провайдеров. Отсутствие ключей не мешает. Сообщение NOTIFY в логе означает решение, не факт доставки.

~~~powershell
$dir = (Get-ChildItem output/extended/runs -Directory | Sort-Object CreationTimeUtc -Descending | Select-Object -First 1).FullName
$r = Get-Content "$dir/analysis.json" -Encoding UTF8 -Raw | ConvertFrom-Json
$r.count
$r.incidents.Count
$r.errors
$r.statistics
$r.incidents | ForEach-Object { $_.risk | Select-Object score,level,confidence,completeness }
Get-Content "$dir/SHA256SUMS" | ForEach-Object {
    $hash,$file = $_ -split '  ',2
    if ((Get-FileHash (Join-Path $dir $file) -Algorithm SHA256).Hash -ne $hash) { throw $file }
}
~~~

Контрольная сумма подтверждает совпадение с манифестом, не его происхождение. Структура в [monitor/reporting.py](../../monitor/reporting.py). JSON хранит свидетельства, наблюдения, ошибки, историю расчёта конкретного запуска. CSV UTF-8 BOM и XLSX дают реестр, колонка rules содержит ключи correlations. В XLSX два листа, HTML — сводка с таблицей, PDF — страницы до 24 инцидентов. Старые файлы в каталоге не убираются автоматически. Ориентируйтесь на текущий манифест.

## Основной и дополнительный наборы

~~~powershell
& $py main.py analyze --config config.example.json --mode OFFLINE --output output/training --plain
& $py main.py analyze --config config.example.json --log data/eve_threat_intelligence_v3.json --output output/ti --mode OFFLINE --extended --plain
~~~

Ожидайте сводку по журналам [training](../../data/eve_training_v3_readme.md) и [TI](../../data/eve_threat_intelligence_metadata.json). [Конвейер](../../monitor/pipeline.py) помечает результаты обоих наборов как синтетические по имени входного файла. Первый даёт базовый экспорт, второй расширенный. Эти команды делят output/state.sqlite. Изменение output не отделяет историю. Для строгого сравнения задайте отдельный database на каждый профиль.

## Собственный EVE, OFFLINE и CACHE_ONLY

Сохраните копию журнала как data/own.jsonl. Нужен один объект UTF-8 на строку, например из [описания алгоритмов](ALGORITHMS_REFERENCE.md). Используйте отдельный новый профиль. Пример проверяет, что ещё не существует файла с этим именем.

~~~powershell
$profilePath = 'config.local.study.json'
if (Test-Path $profilePath) { throw 'Выберите новое имя профиля' }
$p = Get-Content config.example.json -Encoding UTF8 -Raw | ConvertFrom-Json
$p.log = 'data/own.jsonl'
$p.output = 'output/study'
$p.database = 'output/study/state.sqlite'
$p.sensor = 'study'
$p.mode = 'OFFLINE'
$p.telegram = $false
$p.webhook = $false
$p.firewall_lab = $false
$p | ConvertTo-Json -Depth 20 | Set-Content -Encoding UTF8 $profilePath
& $py main.py config --config $profilePath
& $py main.py doctor --config $profilePath
& $py main.py analyze --config $profilePath --mode OFFLINE --extended --plain
& $py main.py analyze --config $profilePath --mode CACHE_ONLY --output output/study-cache --plain
~~~

В OFFLINE доступны локальные детекторы и свежий кеш. CACHE_ONLY тоже читает кеш, но не разрешает fixture. Промах обычно SKIPPED, устаревшие данные STALE. Проверьте errors, sources и observations. При коде 1 результат может быть частичным. Не используйте демонстрационный профиль с fixture для подстановки своего журнала.

## Мониторинг и повторный запуск

~~~powershell
& $py main.py monitor --config $profilePath --mode OFFLINE --once --plain
& $py main.py monitor --config $profilePath --mode OFFLINE --plain
~~~

Первая команда читает до batch новых полных строк. Вторая продолжает до Ctrl+C. Повторите вторую с теми же sensor, путём и базой для продолжения. Пакетный analyze не создаёт такой позиции. Нет новых полных строк — нет нового экспорта. При замене или усечении файла возможен старт с нуля. Сводка относится к текущему пакету. Каждый снимок сохраняется в каталоге сессии. Проверяйте output/study/monitor.log. Подробности в [monitor/watch.py](../../monitor/watch.py).

## Карточки, кеш, повторный экспорт

~~~powershell
$demo = 'demo-extended.json'
& $py main.py incidents --config $demo
$id = $r.incidents[0].id
& $py main.py incident --config $demo --id $id
~~~

Сопоставьте идентификатор с полной строкой из JSON и текущим состоянием. Только для OPEN либо REOPENED разрешён переход в IN_PROGRESS.

~~~powershell
& $py main.py incident --config $demo --id $id --set-status IN_PROGRESS
& $py main.py incident --config $demo --id $id
& $py main.py cache --config $demo
& $py main.py status --config $demo
& $py main.py report --config $demo --output output/reprint --extended
~~~

При успешном изменении статуса обновляется `body` и добавляется запись истории. cache показывает число записей, даже ноль при фикстурах. Подробности смотрите [запросами SQLite](DATABASE_REFERENCE.md). report читает последний сохранённый комплект с данными либо указанный --run-id. Позднейшее изменение статуса относится к карточке, не к снимку. Источник — [monitor/store.py](../../monitor/store.py).

## Визуализация без повторного анализа

~~~powershell
$view = Get-Content demo-extended.json -Encoding UTF8 -Raw | ConvertFrom-Json
$view.visualization.theme = 'dark'
$view.visualization.dpi = 300
$view.visualization.language = 'ru'
if (Test-Path config.local.view.json) { throw 'Профиль уже существует' }
$view | ConvertTo-Json -Depth 20 | Set-Content config.local.view.json -Encoding UTF8
& $py main.py report --config config.local.view.json --output output/view --extended
(Get-ChildItem output/view/exports -Recurse -Filter *.png).Count
~~~

После расширенного демонстрационного сценария команда должна вернуть 14. Без явного блока действует dark, для светлой темы доступно light. charts=false отключает отдельные PNG. График availability может сообщать «Нет данных» при отсутствии сетевых результатов. См. [monitor/visualization.py](../../monitor/visualization.py) и [формирование графиков](ALGORITHMS_REFERENCE.md).

## Проверка интеграций VirusTotal и Vulners

**Эти примеры могут расходовать квоты.** Для автономной проверки используйте профили OFFLINE. [Проверка интеграции VirusTotal](../../config.vt.example.json) и [проверка интеграции Vulners](../../config.vulners.example.json) используют data/api-check.jsonl, раздельные базы, выключенные каналы, allowlist и по одному включённому провайдеру. До запуска проверьте разрешение на передачу соответствующего индикатора, заполните нужный ключ, оставьте fixture пустым. synthetic сам по себе не выключает TI.

~~~powershell
& $py main.py doctor --config config.vt.example.json
& $py main.py analyze --config config.vt.example.json --mode ONLINE --plain
& $py main.py doctor --config config.vulners.example.json
& $py main.py analyze --config config.vulners.example.json --mode REFRESH --plain
~~~

ONLINE использует свежий кеш до запроса. REFRESH пытается обновить даже свежий ответ, но не обходит политику, бюджет и тайм-ауты. Проверьте origin, status, refresh_error в JSON соответствующего output. Успех сервиса не гарантирован. Для собственных данных замените allowlist точными согласованными значениями, ограничьте бюджет и прочитайте [контракт](API_INTEGRATION_REFERENCE.md).

## Уведомления и безопасное реагирование

Для включения уведомлений создайте отдельную копию профиля своего несинтетического журнала, например config.local.notify.json. В редакторе задайте telegram=true с TELEGRAM_TOKEN и TELEGRAM_CHAT либо webhook=true с WEBHOOK_URL и точным webhook_host. Оставьте notify_min=HIGH, проверьте notify_limit, notify_retries и template. Можно отключить оба источника TI через vt.enabled и vulners.enabled. Доставка возможна только при ONLINE или REFRESH, подходящем уровне и новом ключе доставки. Следующие две проверки сами сообщений не отправляют.

~~~powershell
& $py main.py config --config config.local.notify.json
& $py main.py doctor --config config.local.notify.json
~~~

Команда запуска с доставкой при выполнении условий — `& $py main.py analyze --config config.local.notify.json --mode ONLINE --plain`. Итог смотрят в delivery и notification_history, возможны LIMIT, DUPLICATE или ошибка. Отдельной команды проверки отправки нет. [Условия](../../monitor/notify.py).

Для предварительной проверки ручного реагирования используйте только предварительный расчёт. Значение `$id` берётся из реестра демонстрационного профиля.

~~~powershell
& $py main.py response --config $demo --id $id --target 192.0.2.4 --port 443 --action block
& $py main.py response --config $demo --id $id --target 192.0.2.4 --port 443 --action undo
~~~

Обе команды без --execute возвращают DRY_RUN и вычисленный SLA-ID. Это не проверка допустимости реального действия. Безопасные границы и условия описаны в [разделе безопасности](SECURITY_REFERENCE.md).

## История запусков

Сохраните путь к профилю и его базе. Сначала выполните `runs --latest`, затем `run ID --verify` с тем же профилем. Сверьте input_sha256, sensor, mode и synthetic. Для analyze хеш вычисляется по считанным байтам EVE. Если чтение прервалось, размер и хеш могут быть неизвестны. Для мониторинга используйте поколения, диапазоны [begin, end) и хеши отдельных пакетов. Итоги сессии суммируют счётчики пакетов, включая повторные появления одного IOC или инцидента.

При сравнении OFFLINE и ONLINE выбирайте уже сохранённые результаты одного журнала. Проверьте предупреждения о различиях в версиях, настройках, истории и кеше. Одинаковое количество записей не доказывает совпадение их содержимого. Отсутствие инцидента в B не подтверждает устранение угрозы. В JSON и CSV доступны списки before и after с оценками, решениями и наблюдениями. Неизвестные баллы исключаются из статистики. При отсутствии оценок выводится прочерк.

Для повторного экспорта укажите `report --run-id ID`. Файл source.json связывает производные документы с исходным запуском. Графики используют настройки текущего профиля. Оригиналы остаются без изменений.

При переходе на новую версию сделайте резервную копию SQLite и каталога результатов. Старые файлы остаются на месте. Снимки из analysis_runs доступны как LEGACY без проверки исходных файлов. Сохраняйте абсолютные пути при восстановлении новой базы. При переносе только SQLite пути к комплектам сами не изменятся.

Автоматической очистки нет. `runs --cleanup` выводит возраст, размер, состояние и причину отбора. После резервирования укажите `runs --cleanup --confirm ПОЛНЫЙ_ID`. Удаляется только один проверенный каталог. Удаление необратимо. Повреждённые, активные, старые LEGACY и посторонние каталоги остаются на диске. Общая история инцидентов и кеш сохраняются. После аварии проверьте `runs --status RUNNING`. Свободная блокировка .active указывает на возможное аварийное завершение. Программа не присваивает таким запускам статус успеха.

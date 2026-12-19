# Оператору

После [установки](../README.md) используйте Python из окружения проекта. Ниже `python` обозначает этот интерпретатор. Работайте из корня проекта.

## Первое чтение

```text
python main.py --help
python main.py config
python main.py doctor --plain
python main.py demo
python main.py analyze --log data/eve_training_v3.json --mode OFFLINE --plain
python main.py runs --limit 5
python main.py incidents --limit 5
```

`doctor` проверяет наличие ключей и доступность файла локально. `--output` меняет путь результатов, база задаётся отдельным параметром профиля. `--threshold` задаёт положительный порог длины DNS. `--plain` удобен для перенаправления вывода.

## От результата к событию

В каталоге запуска откройте analysis.html, перейдите к «Свидетельства и расчёт риска», раскройте карточку по адресу. Сверьте ID из incidents.csv, признаки, веса и доставку. В `analysis.json` ищите `evidence`, `observations` и `incidents`. Неизвестный фактор не означает отсутствие угрозы. RECORDED означает регистрацию, SIMULATED — имитацию, SENT — подтверждение канала. Строгое совпадение ID зависит от снимка журнала. После изменения даже пробельных строк не переносите автоматически старые статусы.

В командах ниже замените обозначения в угловых скобках. Для демонстрации добавляйте `--config output/demos/<каталог>/profile.json`. Используйте полный ID инцидента и полный либо однозначный префикс ID запуска.

```text
python main.py risk explain --id <incident_id>
python main.py incident --id <incident_id>
python main.py incident --id <incident_id> --set-status IN_PROGRESS
python main.py run <run_id> --verify
python main.py compare <offline_id> <online_id> --export
python main.py runs --cleanup
```

Статусы проходят OPEN, IN_PROGRESS, RESOLVED, CLOSED, затем возможен REOPENED. Сравнивайте одинаковые входы из одной базы. Для удаления только после предпросмотра повторите `runs --cleanup --confirm <полный_ID>`. Неизвестные файлы или несовпадение сумм блокируют очистку. Копия базы создаётся командой `status --backup <новый_путь>`. Команда `cache` показывает состояние кеша.

## Реестр

Перед первым использованием создайте шаблон в новом файле и заполните его по [описанию](CONFIGURATION.md). Подставьте существующие ID и адреса. Повторяйте `--id` для нескольких активов.

```text
python main.py assets template --format json --file assets.json
python main.py assets validate
python main.py assets statistics
python main.py assets list --importance CRITICAL
python main.py assets show --id AST-0001
python main.py assets search --ip 192.168.10.100
python main.py assets software --id AST-0001
python main.py assets audit --id AST-0001 --mode OFFLINE
python main.py assets audit --all --mode OFFLINE
python main.py assets export --format xlsx --file registry.xlsx
```

Аудит объединяет одинаковые версии и показывает результаты по каждому узлу. Для неизвестного ID команда завершается ошибкой. Существующий файл экспорта защищён от перезаписи.

## Мониторинг и диагностика

`python main.py monitor --once --plain` обрабатывает один пакет. Повторный запуск без новых завершённых строк не создаёт снимок. Для постоянного чтения уберите `--once`, остановка по Ctrl+C. При отсутствии результатов проверьте завершающий перевод строки, размер пакета и журнал приложения. Для ошибочных записей проверьте timestamp, event_type, версию DNS 3 и поля TCP. Ошибки источника не отменяют доступный локальный анализ. Проверьте раздел диагностики, прежде чем использовать частичный результат.

Для реального ONLINE подготовьте отдельный профиль и разрешения по [инструкции](CONFIGURATION.md), ограничьте run одной попыткой, retries нулём и оставьте доставку отключённой. Проверьте вход OFFLINE, затем запустите `python main.py analyze --config <профиль> --mode ONLINE` только в рамках разрешений. Проверьте источник api, статус, счётчик HTTP и повторное чтение cache. Не повторяйте отправку с неопределённым исходом. При отказе demo.bat проверьте версию Python, совместимость существующей .venv, доступ к зависимостям и приложение для открытия HTML.

# Руководство оператора Windows

Начните с [установки](../README.md) и [демонстрации](DEMONSTRATION.md). Выполняйте команды в корне с активным venv. Пути разрешаются относительно рабочего каталога. Не используйте output как место хранения исходных данных. При каждом экспорте файлы с теми же именами заменяются. Используйте отдельные каталог и database для испытаний.

```powershell
python main.py --help
python main.py config --config config.example.json
python main.py doctor --config demo.json
python main.py analyze --config demo.json --plain
python main.py analyze --log data/eve_threat_intelligence_v3.json --mode OFFLINE
python main.py analyze --config demo-extended.json
python main.py incidents --config demo-extended.json
python main.py incident --config demo-extended.json --id ID
python main.py incident --config demo-extended.json --id ID --set-status IN_PROGRESS
python main.py status --config demo-extended.json
python main.py status --config demo-extended.json --backup output/backup.sqlite
python main.py cache --config demo-extended.json
python main.py report --config demo-extended.json --extended
python main.py monitor --config config.example.json --once --plain
python main.py response --config demo.json --id ID --target 192.0.2.4 --port 443
```

Замените ID полным отпечатком из JSON или incidents. Вызов response выше только показывает Dry Run. Реальное исполнение не входит в демонстрацию. Любой переход в RESOLVED и CLOSED только вручную. report экспортирует последний снимок запуска, актуальный статус смотрите через incident. cache --purge удаляет просроченные записи, status --purge — устаревшие снимки запусков, историю инцидентов не удаляет. backup требует нового пути.

При monitor без --once приложение ожидает дописывания файла. Завершайте Ctrl+C. Подтверждённая позиция меняется только после сохранения результатов. Для безопасного повторения используйте неизменённые sensor, путь и БД. При пустом файле analyze формирует пустые результаты. При недоступном файле не создаёт фиктивные IOC. Проверьте errors, sources, статус в observations и файл monitor.log.

Проверка SHA256SUMS — сравнить SHA256 каждого перечисленного файла через Get-FileHash. Сверяйте с известной доверенной копией манифеста. Вне --extended ранее записанные дополнительные файлы могут остаться в каталоге, руководствуйтесь текущим манифестом.

## Работа с локальной конфигурацией

После [подготовки файлов](../README.md) выполните из корня

```powershell
python main.py config --config config.json
python main.py doctor --config config.json
python main.py analyze --config config.json --mode OFFLINE --plain
python main.py analyze --config config.json --log data/eve_threat_intelligence_v3.json --mode OFFLINE --output output/ti --plain
```

--output меняет каталог экспорта. История и квоты используют database из JSON. Для отдельной истории задайте отдельный путь в локальном JSON. Секреты вводятся в .env через редактор. Для будущего ONLINE используйте [инструкцию владельца](archive/CONFIGURATION_MIGRATION_REPORT.md). До отдельного разрешения оставьте режим OFFLINE.

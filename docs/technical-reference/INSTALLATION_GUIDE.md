# Установка и перенос на Windows

[Оглавление](README.md) · 5d6d03c

## Что понадобится

Windows, PowerShell, локальная папка с правом чтения и записи, CPython **3.15** с venv и pip. В [pyproject.toml](../../pyproject.toml) требуется ≥3.15, на этой машине проверена 3.15.3. Используйте именно её или другую совместимую сборку 3.15. Интерпретатор 3.13 недостаточен. Git нужен для клонирования и обновления через Git. Для установки пакетов нужен доступ к индексу Python или заранее собранный совместимый набор колёс. Работа OFFLINE относится к анализу. Установка зависимостей — отдельная операция.

Выберите один из вариантов A–E, затем выполните общий блок проверки. Команды рассчитаны на новую рабочую папку. Все относительные пути разрешаются от текущего каталога процесса в [local](../../monitor/settings.py), не от каталога JSON.

### A. Клон

~~~powershell
git clone https://github.com/Ilya62130/HSE_python_home_work_final.git SuricataLogAnalyzer
Set-Location SuricataLogAnalyzer
git switch master
git status -sb
git rev-parse HEAD
~~~

Для этой редакции нужен `5d6d03cf72730aceb2ec41cb0c14253f0bcd220e`. Если master уже ушёл вперёд, для изучения именно снимка в новом клоне используйте `git switch --detach 5d6d03cf72730aceb2ec41cb0c14253f0bcd220e`. Далее блок F.

### B. ZIP с GitHub

Скачайте архив исходников указанного коммита, сохраните как Suricata.zip в текущей папке. Для закрытого репозитория понадобится доступ владельца.

~~~powershell
Expand-Archive -LiteralPath .\Suricata.zip -DestinationPath .\Suricata-src
Set-Location (Get-ChildItem .\Suricata-src -Directory | Select-Object -First 1).FullName
Test-Path .\pyproject.toml
Test-Path .\data\demo-extended.jsonl
~~~

Оба ответа должны быть True. Если архив распакован иначе, перейдите в каталог с main.py. ZIP не содержит истории .git. Далее блок F, обновление заменой исходников в новой папке.

### C. Wheel и внешние ресурсы

Проверен локальный архив hse_python_homework_final-2.0.0-py3-none-any.whl. По [tool.setuptools](../../pyproject.toml) в поставке три пакета, main, configuration, enums и служебные dist-info. Отдельных config*.json, demo*.json, data, .env.example, tests, scripts и requirements.txt в wheel нет. При проверке установленного wheel в пустой рабочей папке --help завершился с кодом 0, config без файла с кодом 2 (FileNotFoundError). После копирования профиля и data консольная команда Extended Demo завершилась с кодом 0 и создала 14 PNG. Для своего файла достаточно дополнительно подготовить JSON конфигурации и EVE, для демонстраций удобнее взять ресурсы того же коммита. Ниже запуск из корня исходников с готовым dist. В отдельной папке нет main.py.

~~~powershell
$src = (Get-Location).Path
$wheel = (Resolve-Path .\dist\hse_python_homework_final-2.0.0-py3-none-any.whl).Path
py -3.15 -m zipfile -l $wheel
New-Item -ItemType Directory .\wheel-work
Set-Location .\wheel-work
py -3.15 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install $wheel
Copy-Item "$src\data" . -Recurse
Copy-Item "$src\config.example.json","$src\demo.json","$src\demo-extended.json","$src\.env.example" .
& $py -m pip check
~~~

Далее G. Для каждой команды `& $py main.py ...` используйте `& .\.venv\Scripts\suricata-monitor.exe ...` с явным именем команды. Можно использовать `& $py -I -m main analyze --config demo.json --plain`. Установка из requirements.txt здесь не нужна, её строка -e . рассчитана на исходники. При отсутствии py -3.15 используйте полный путь к установленному python.exe 3.15 через оператор &.

### D. Перенос

На старой машине завершите monitor, сохраните БД через [backup](DATABASE_REFERENCE.md). Сверьте SHA. В новом клоне или ZIP выполните F. Верните рабочий JSON и необходимые журналы, inventory, fixture и резервную копию по согласованным путям. Передавайте .env отдельно через защищённый канал. Не копируйте .venv, кеши и открытые SQLite-файлы. Смена абсолютного пути изменяет ключ checkpoint [watch.tick](../../monitor/watch.py) и может привести к повторному чтению. Для проверки используйте демо с отдельной базой. Далее G.

### E. Обновление

Проверьте чистоту дерева и резервную копию. Сохраните локальные профили вне заменяемой папки. Для обычной синхронизации master при отсутствии локальных расхождений в будущем:

~~~powershell
git status -sb
git fetch origin
git log --oneline HEAD..origin/master
~~~

После согласования новой версии предпочтителен новый каталог по A/B с новым venv. Для существующей чистой ветки возможен `git pull --ff-only origin master`. При расхождении остановитесь и разберите историю, не сбрасывайте изменения. Для wheel повторите C с новой версией. Сверьте ключи с новым шаблоном, не затирайте значения владельца. Отработайте G на копии данных. [Репозиторий](../../monitor/store.py) не поддерживает произвольное понижение версии схемы.

### F. Подготовка окружения из исходников

~~~powershell
py -0p
py -3.15 -m venv .venv
$py = '.\.venv\Scripts\python.exe'
& $py --version
& $py -m pip install -r requirements.txt
& $py -m pip check
~~~

[requirements.txt](../../requirements.txt) устанавливает редактируемый проект и инструменты разработки. Если нужно только выполнение из исходников, достаточно `& $py -m pip install .` в подготовленном окружении. Активация и изменение политики PowerShell не требуются.

### G. Рабочие данные и первый запуск для всех вариантов

~~~powershell
if (!(Test-Path config.json)) { Copy-Item config.example.json config.json }
if (!(Test-Path .env)) { Copy-Item .env.example .env }
New-Item -ItemType Directory -Force output | Out-Null
& $py main.py config --config config.json
& $py main.py doctor --config config.json
& $py main.py status --config config.json
& $py main.py analyze --config demo.json --plain
$LASTEXITCODE
~~~

Для wheel используйте замену команды из C. Ожидаются «Конфигурация корректна», доступный журнал, quick_check ok, 4 инцидента и 2 PNG в output/demo. [connect](../../monitor/pipeline.py) создаёт каталог database, [configure](../../monitor/cli.py) — output. Отдельной миграционной команды нет. status инициализирует базовую схему рабочего профиля. Демо использует собственную БД.

Для первого запуска ключи не нужны. Для будущей интеграции откройте .env в локальном редакторе и заполните соответствующие имена из [справочника](CONFIGURATION_REFERENCE.md). Для Telegram нужны и токен, и chat, дополнительно разрешение канала в JSON. Сначала оставьте OFFLINE и оба канала выключенными. Проверьте doctor. Он проверяет наличие, не права сервиса. Подготовьте свой UTF-8 EVE JSON Lines с зоной времени и DNS v3, задайте log, sensor, database, output, при необходимости inventory. Клон, зависимости и ключи **сами по себе не включают внешние операции**. Нужны данные, разрешённые IOC, бюджет, режим, настройки каналов и права на каталоги. См. [сценарии](USER_GUIDE.md).

|Симптом|Как проверить и устранить|
|---|---|
|py не видит 3.15|Проверьте полный путь и --version. В этом окружении системный launcher может показывать только 3.13 вне venv.|
|No module named dotenv или seaborn|Сверьте `& $py -c "import sys; print(sys.executable)"` и повторите F именно этим интерпретатором.|
|Не найден config или data|Проверьте Get-Location, структуру архива, для wheel выполните перенос ресурсов.|
|Ошибка валидации|Сравните типы, обязательные ключи словарей и сочетание fixture/synthetic/mode с [Settings](../../monitor/settings.py).|
|doctor не видит переменные|Проверьте точное имя .env без .txt и имена из шаблона, учтите приоритет окружения.|
|Ошибка записи или SQLite|Используйте обычный локальный каталог без переходов .., ссылок и junction, проверьте права и конкурирующие процессы.|
|Нет нового отчёта monitor|Проверьте завершающий LF и уже сохранённое смещение. Для разовой перепроверки используйте analyze.|

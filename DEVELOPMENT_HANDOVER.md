# SuricataLogAnalyzer · передача разработки

## Состояние проекта

- Репозиторий [Ilya62130/HSE_python_home_work_final](https://github.com/Ilya62130/HSE_python_home_work_final).
- Рабочая ветка `feature/seaborn-visualization-redesign`. [Pull Request № 2](https://github.com/Ilya62130/HSE_python_home_work_final/pull/2) открыт в `master`. Слияние требует отдельного решения владельца.
- Последний коммит с изменениями приложения на момент подготовки документа — [690d0672886d3dcd514707d310dad722f5a4751c](https://github.com/Ilya62130/HSE_python_home_work_final/commit/690d0672886d3dcd514707d310dad722f5a4751c). Следующий коммит добавляет только эту инструкцию.
- База разработки — `38ba379ecb94c40578df1db11c5de8fdf4182501`. При передаче локальный и удалённый master совпадали.
- Узнать точный SHA коммита инструкции можно командой `git log -1 --format=%H -- DEVELOPMENT_HANDOVER.md`. Вершину рабочей ветки показывает `git rev-parse HEAD`. Сверяйте её с GitHub перед началом новых изменений.

Владелец согласовал тёмное оформление для всех 14 графиков. В настройках по умолчанию используются `dark`, 300 dpi и русский язык. Для светлого варианта задайте `"theme": "light"` внутри объекта `visualization`. Старые конфигурации без этого объекта получают тёмную тему. Явное значение light в старом локальном файле продолжит действовать.

Изменились оформление PNG, шаблоны, настройки, документация и тесты. Детекторы, Risk Score, корреляция, реагирование и внешние интеграции не менялись. Код визуализации находится в `monitor/visualization.py`, сбор данных и экспорт в `monitor/reporting.py`, схема в `monitor/settings.py`.

## Продолжение дома

Нужны Git и Python 3.15 с модулем venv. Проверено на Python 3.15.2, Seaborn 0.13.2, pandas 3.1.2 и Matplotlib 3.11.2. Выполните в PowerShell в каталоге, где будет создана папка проекта.

~~~powershell
git clone --branch feature/seaborn-visualization-redesign https://github.com/Ilya62130/HSE_python_home_work_final.git
Set-Location HSE_python_home_work_final
~~~

Если копия уже есть, сначала откройте её и выполните `git status -sb`. При локальных изменениях сохраните их отдельно до переключения. Для чистой существующей копии вместо клонирования выполните следующие команды.

~~~powershell
git fetch origin
git switch feature/seaborn-visualization-redesign
git pull --ff-only origin feature/seaborn-visualization-redesign
~~~

Проверьте синхронизацию. Две строки SHA должны совпасть. Если ветки разошлись, разберите различия до продолжения работы.

~~~powershell
git status -sb
git rev-parse HEAD origin/feature/seaborn-visualization-redesign
git log -2 --oneline
~~~

Создайте окружение на новом компьютере. Команды используют интерпретатор напрямую, без изменения политики PowerShell.

~~~powershell
py -3.15 -m venv .venv
$python = ".\.venv\Scripts\python.exe"
& $python -m pip install -r requirements.txt
& $python -m pip check
if (!(Test-Path config.json)) { Copy-Item config.example.json config.json }
if (!(Test-Path .env)) { Copy-Item .env.example .env }
& $python main.py config --config config.json
& $python main.py doctor --config config.json
~~~

## Что хранить локально

| Файл | Назначение |
|---|---|
| config.json | Рабочая копия шаблона. Проверьте log, database, output, настройки защитных ограничений и visualization. Для привычного оформления выберите dark. Оставьте OFFLINE и отключённые уведомления для локальной проверки. |
| .env | Ключи VT_API_KEY, VULNERS_API_KEY и, при необходимости, TELEGRAM_TOKEN, TELEGRAM_CHAT и WEBHOOK_URL. Для автономной работы значения не нужны. При необходимости перенесите их через защищённое хранилище. |
| demo.json и demo-extended.json | Готовые профили в Git. Используют синтетические данные и не требуют ключей. |
| config.local.*.json | Необязательные локальные профили. Для проверки светлой темы можно создать копию config.json с visualization.theme равным light. |

Не переносите виртуальное окружение и кеши. База SQLite с историей, пользовательские журналы, секреты и каталог output не синхронизируются через Git. На новом компьютере история начинается заново. Для сравнения старого и нового дизайна автономный index.html из output/visualization-review можно перенести отдельно. Для проверки графиков оставьте внешние запросы и уведомления отключёнными.

## Быстрая проверка

~~~powershell
& $python main.py analyze --config demo.json --plain
& $python main.py analyze --config demo-extended.json --plain
& $python -m pytest -q
~~~

В новом окне PowerShell снова задайте переменную `$python`. В output/demo должны появиться два тёмных PNG, JSON и CSV для четырёх инцидентов. В output/extended ожидаются 14 тёмных PNG и отчёты JSON, CSV, HTML, PDF, XLSX для шести инцидентов. Для проверки больших журналов используйте режим OFFLINE и отдельные каталоги вывода. Повторный экспорт перезаписывает одноимённые файлы.

## Результаты проверок

| Проверка | Результат |
|---|---|
| Pytest в чистой копии | 880 PASS за 43,09 с |
| Coverage | Строки 96,22%, ветви 89,89%, совокупно 94,59% |
| Ruff Check и Format, Mypy, Bandit, pip check | PASS |
| Сборка wheel и sdist | PASS |
| Демонстрации | Обе завершились с кодом 0. Два PNG Academic и 14 PNG Extended побайтово совпали с согласованными тёмными изображениями |
| Состав изменений | Совпадений с локальными секретами не обнаружено. Рабочие настройки, временные файлы и локальные базы исключены |
| Windows CI | Для 690d067 оба запуска успешны — [push](https://github.com/Ilya62130/HSE_python_home_work_final/actions/runs/50082101587) и [pull_request](https://github.com/Ilya62130/HSE_python_home_work_final/actions/runs/50082173446) |

Итоговые проверки каждого следующего коммита доступны на [вкладке Checks](https://github.com/Ilya62130/HSE_python_home_work_final/pull/2/checks). Проверяйте последний SHA перед слиянием.

## Ограничения и дальнейшая работа

1. На новом компьютере подтвердите воспроизводимость демонстраций и отображение кириллицы. Различия версий шрифтов и библиотек могут влиять на пиксели. Для сопоставления чисел используйте JSON и CSV.
2. При необходимости подберите dpi для печати в локальном профиле. Увеличение разрешения повышает расход памяти. Временные графики сохраняют до 12 интервалов с наблюдениями, индикаторы ограничены десятью позициями.
3. Реальные обращения к VirusTotal, Vulners и Telegram в рамках этого этапа не выполнялись. doctor проверяет наличие настроек, действительность ключей требует отдельной проверки.
4. После проверки дома просмотрите изменения PR № 2 и примите решение о слиянии. Новые функции в этот этап не входят.

# Руководство разработчика

Используйте Python 3.15 и venv из README. В примерах используются исходники из корня. В wheel включены модули приложения, JSON-настройки и корпуса поставляются с репозиторием. Для установленной команды suricata-monitor передайте --config и используйте корректный рабочий каталог.

```powershell
python -m pip check
ruff check .
ruff format --check .
mypy monitor virustotal suricata main.py configuration.py enums.py
bandit -r monitor virustotal suricata main.py configuration.py
python -m coverage run --branch --source=monitor,suricata,virustotal,configuration,enums,main -m pytest -q
python -m coverage report
python -m build --no-isolation
cyclonedx-py environment --output-format JSON -o output/sbom.json
pre-commit validate-config
```

Проверка `python -m pip_audit --local --skip-editable` обращается к базе уязвимостей с метаданными зависимостей. Не запускать в изолированной сети. При необходимости pre-commit run --all-files запускает локальные hooks, установка hook в .git автоматически не выполнялась. GitHub Actions собирает wheel и sdist и артефакты на Windows без публикации пакета.

Встраивание тестового транспорта — ApplicationPipeline(settings, keys, lookup). Контракт для VT принимает Indicator, Settings, ключ и deadline монотонных часов. Возвращает словарь v3 либо None для подтверждённого отсутствия. Для Vulners адаптер заменяется в providers. Не использовать ключи из рабочей среды в тестах. Для нового детектора обновить публичный analyze, DEFAULTS, выбор доказательств, priorities, scores и тесты. Для изменения формулы версионировать расчёт и проверить границы.

Зависимости по метаданным окружения — rich и Pydantic MIT, python-dotenv BSD-3-Clause, openpyxl MIT, publicsuffix2 MIT и MPL-2.0. Содержимое списка PSL имеет собственные условия. Для HTML используется html.escape, PDF создаётся Matplotlib PdfPages с тем же шрифтовым стеком, openpyxl позволяет проверить типы ячеек. Внешний браузер и офисный пакет не требуются. Полный состав сборки проверять по SBOM и лицензиям конкретных версий. Исходники исследованных систем не включены.

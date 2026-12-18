# Зависимости и границы поставки

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

[Метаданные приложения](../../pyproject.toml), [дополнительная установка](../../requirements.txt), [CI](../../.github/workflows/windows.yml). Если диапазона нет, проект не фиксирует версию. В столбце «Установлено» приведены версии контрольного окружения Python 3.15.3. При повторной установке pip может выбрать другие совместимые выпуски. Все runtime-пакеты обязательны для штатной установки, даже если импорт отложен до экспорта. Библиотеки стандартной поставки Python (sqlite3, argparse, logging, ipaddress, hashlib и другие) pip не устанавливает. Инструменты разработки не требуются при обычном запуске. Setuptools ≥77 требуется также для сборки из исходников.

| Требование | Установлено | Группа | Операции | Где |
| --- | --- | --- | --- | --- |
| idna>=3.20 | 3.22 | Приложение | IDNA encode с UTS46, доменные метки | [monitor/indicators.py](../../monitor/indicators.py), [suricata/analyzer.py](../../suricata/analyzer.py) |
| numpy>=2.5.4 | 2.5.4 | Приложение | Проверка типов и диапазонов чисел | [suricata/normalizer.py](../../suricata/normalizer.py) |
| pandas>=3.1.1 | 3.1.1 | Приложение | DataFrame, concat, groupby, rolling, Timedelta, to_datetime | [monitor/events.py](../../monitor/events.py), [suricata/analyzer.py](../../suricata/analyzer.py) |
| requests | 2.34.2 | Приложение | Session, request, post, ошибки транспорта | [monitor/intelligence.py](../../monitor/intelligence.py), [monitor/notify.py](../../monitor/notify.py), [monitor/vulners.py](../../monitor/vulners.py), [virustotal/client.py](../../virustotal/client.py) |
| rich | 15.0.0 | Приложение | Console, Panel, Table, Text и Status | [monitor/presentation.py](../../monitor/presentation.py) |
| pydantic>=2 | 2.14.4 | Приложение | BaseModel, Field, model_validator и ConfigDict | [monitor/settings.py](../../monitor/settings.py) |
| publicsuffix2 | 2.20191221 | Приложение | PublicSuffixList, get_sld и get_tld | [monitor/indicators.py](../../monitor/indicators.py) |
| python-dotenv | 1.2.4 | Приложение | dotenv_values без интерполяции | [monitor/cli.py](../../monitor/cli.py) |
| matplotlib | 3.11.2 | Приложение | Figure, FigureCanvasAgg, PdfPages, rc_context | [monitor/reporting.py](../../monitor/reporting.py), [monitor/visualization.py](../../monitor/visualization.py) |
| seaborn>=0.13.2,<0.14 | 0.13.2 | Приложение | barplot и scatterplot | [monitor/visualization.py](../../monitor/visualization.py) |
| openpyxl | 3.1.5 | Приложение | Workbook и листы XLSX | [monitor/reporting.py](../../monitor/reporting.py) |
| pandas-stubs | 3.1.2.261202 | Разработка | Аннотации pandas для статической проверки | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| ruff>=0.17.7 | 0.17.7 | Разработка | check и format --check | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| pytest | 9.2.0 | Разработка | fixture, mark.parametrize, raises, monkeypatch | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| coverage | 7.18.0 | Разработка | run --branch и report | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| mypy | 2.5.0 | Разработка | Анализ типов | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| types-requests | 2.33.0.20261030 | Разработка | Аннотации requests | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| bandit | 1.9.4 | Разработка | Сканирование Python с -ll | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| pip-audit | 2.10.1 | Разработка | Сопоставление версий и бюллетеней | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| pre-commit | 4.7.0 | Разработка | Локальные хуки проверок | [.pre-commit-config.yaml](../../.pre-commit-config.yaml) |
| cyclonedx-bom | 9.0.2 | Разработка | cyclonedx-py environment, JSON SBOM | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| build | 1.6.1 | Сборка | Изолированная сборка wheel и sdist | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |
| setuptools>=77 | 84.2.1 | Сборка | setuptools.build_meta, backend сборки | [.github/workflows/windows.yml](../../.github/workflows/windows.yml) |

## Транзитивные пакеты

Срез метаданных requires установленного окружения, обычные маркеры без дополнительных extras. Показаны достижимые зависимости с непосредственными родителями. Это не lock-файл, дополнительные пакеты среды не объявляются требованиями проекта.

| Имя | Версия | Через |
| --- | --- | --- |
| annotated-types | 0.8.0 | pydantic |
| ast-serialize | 0.13.1 | mypy |
| boolean-py | 5.0 | license-expression |
| cachecontrol | 0.15.0 | pip-audit |
| certifi | 2026.11.20 | requests |
| cfgv | 3.5.0 | pre-commit |
| chardet | 7.7.0 | cyclonedx-bom |
| charset-normalizer | 3.5.3 | requests |
| colorama | 0.4.6 | bandit, build, pytest |
| contourpy | 1.4.0 | matplotlib |
| cycler | 0.12.1 | matplotlib |
| cyclonedx-python-lib | 11.14.0 | cyclonedx-bom, pip-audit |
| defusedxml | 0.7.1 | py-serializable |
| distlib | 0.4.5 | virtualenv |
| et-xmlfile | 2.0.0 | openpyxl |
| filelock | 4.6.1 | python-discovery, virtualenv |
| fonttools | 4.69.1 | matplotlib |
| identify | 2.6.20 | pre-commit |
| iniconfig | 2.3.1 | pytest |
| kiwisolver | 1.5.1 | matplotlib |
| librt | 0.17.0 | mypy |
| license-expression | 30.4.4 | cyclonedx-python-lib |
| markdown-it-py | 4.4.0 | rich |
| mdurl | 0.1.2 | markdown-it-py |
| msgpack | 1.2.4 | cachecontrol |
| mypy-extensions | 1.2.0 | librt, mypy |
| nodeenv | 1.12.0 | pre-commit |
| packageurl-python | 0.17.6 | cyclonedx-bom, cyclonedx-python-lib |
| packaging | 26.4 | build, cyclonedx-bom, matplotlib, pip-audit, pip-requirements-parser, pytest, virtualenv |
| pathspec | 1.1.1 | mypy |
| pillow | 13.0.0 | matplotlib |
| pip | 26.3 | pip-api |
| pip-api | 0.0.35 | pip-audit |
| pip-requirements-parser | 32.0.1 | cyclonedx-bom, pip-audit |
| platformdirs | 4.15.1 | pip-audit, virtualenv |
| pluggy | 1.7.0 | pytest |
| py-serializable | 2.2.0 | cyclonedx-python-lib |
| pydantic-core | 2.50.5 | pydantic |
| pygments | 2.21.0 | pytest, rich |
| pyparsing | 3.3.3 | matplotlib, pip-requirements-parser |
| pyproject-hooks | 1.3.3 | build |
| python-dateutil | 4.0.0 | matplotlib, pandas |
| python-discovery | 1.9.14 | virtualenv |
| pyyaml | 6.0.5 | bandit, pre-commit |
| sortedcontainers | 2.4.0 | cyclonedx-python-lib |
| stevedore | 5.10.0 | bandit |
| tomli | 2.5.0 | pip-audit |
| tomli-w | 1.2.0 | pip-audit |
| typing-extensions | 4.16.0 | mypy, pydantic, pydantic-core, typing-inspection |
| typing-inspection | 0.4.5 | pydantic |
| tzdata | 2026.6 | pandas, python-dateutil |
| urllib3 | 2.8.0 | requests, types-requests |
| virtualenv | 21.18.1 | pre-commit |

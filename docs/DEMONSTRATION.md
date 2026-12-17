# Показ преподавателю

В корне после установки выполните `python main.py analyze --config demo.json --plain`. Четыре синтетические записи alert показывают разные уровни. У последней адрес связан с учебным словарём VT, что видно по origin=synthetic. Покажите status, factors, contributions, evidence и decision в output/demo/analysis.json. Сопоставьте с incidents.csv, events.png и risk.png. Никаких блокировок.

Затем `python main.py analyze --plain` на учебном журнале покажет все девять эвристик. Для недоступного файла выполните `python main.py analyze --log missing.json --plain`, ожидается диагностический отчёт и код 1. Для сетевых отказов `python -m pytest tests/test_release.py -k errors -v`. В конце `python -m pytest -q`.

Отдельно для подтверждения API подготовьте собственный обезличенный EVE alert с заранее согласованным глобальным IP и явно разрешите только этот адрес в allowlist. Используйте настройки без fixture и собственный VT_API_KEY. Запуск `python main.py analyze --config config.json --mode ONLINE --log approved.jsonl --plain`. До показа убедитесь, что получено origin=api и SUCCESS. Кеш или mock не доказывают живой запрос. Не показывайте .env и приватные данные.

## Extended Release

Запустите `python main.py analyze --config demo-extended.json --plain`. В output/extended будут 14 PNG, HTML, PDF, XLSX, CSV и JSON. Все события и ответы искусственные. Учебный идентификатор CVE не утверждает существование реальной уязвимости. Контрольные числа — 15 событий, 13 IOC и 6 случаев. Найдите CR-08, CR-09, T1071.004. Покажите `python main.py incidents --config demo-extended.json`, повторите анализ, проверьте стабильность ID. Для контроля monitor и каналов без внешней отправки выполните `python -m pytest -q tests/test_extended.py -k "watch or delivery or firewall"`. Никаких действующих токенов, команд с --execute и сетевых подключений для показа не требуется.

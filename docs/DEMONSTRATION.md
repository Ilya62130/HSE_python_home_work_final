# Показ преподавателю

В корне после установки выполните `python main.py analyze --config demo.json --plain`. Четыре синтетические записи alert показывают разные уровни. У последней адрес связан с учебным словарём VT, что видно по origin=synthetic. Покажите status, factors, contributions, evidence и decision в output/demo/analysis.json. Сопоставьте с incidents.csv, events.png и risk.png. Никаких блокировок.

Затем `python main.py analyze --plain` на учебном журнале покажет все девять эвристик. Для недоступного файла выполните `python main.py analyze --log missing.json --plain`, ожидается диагностический отчёт и код 1. Для сетевых отказов `python -m pytest tests/test_release.py -k errors -v`. В конце `python -m pytest -q`.

Отдельно для подтверждения API подготовьте собственный обезличенный EVE alert с заранее согласованным глобальным IP и явно разрешите только этот адрес в allowlist. Используйте настройки без fixture и собственный VT_API_KEY. Запуск `python main.py analyze --config config.json --mode ONLINE --log approved.jsonl --plain`. До показа убедитесь, что получено origin=api и SUCCESS. Кеш или mock не доказывают живой запрос. Не показывайте .env и приватные данные.

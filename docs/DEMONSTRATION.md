# Показ преподавателю

В корне после установки выполните `python main.py analyze --config demo.json --plain`. Четыре синтетические записи alert показывают разные уровни. У последней адрес связан с учебным словарём VT, что видно по origin=synthetic. Покажите status, factors, contributions, evidence и decision в output/demo/analysis.json. Сопоставьте с incidents.csv, events.png и risk.png. Никаких блокировок.

Затем `python main.py analyze --mode OFFLINE --plain` на учебном журнале покажет все девять эвристик. Для недоступного файла выполните `python main.py analyze --mode OFFLINE --log missing.json --plain`, ожидается диагностический отчёт и код 1. Для сетевых отказов `python -m pytest tests/test_release.py -k errors -v`. В конце `python -m pytest -q`.

Для подтверждения второго источника нужен отдельный согласованный показ. См. [профили проверки API](../README.md#онлайн-режим). Демонстрационные фикстуры несовместимы с ONLINE. До показа проверьте origin=api и SUCCESS для разрешённого IOC, скройте .env, журналы и приватные данные. Для учебного журнала с чистой БД контрольные числа составляют 15 866 событий, 804 срабатывания и 217 инцидентов.

## Extended Release

Запустите `python main.py analyze --config demo-extended.json --plain`. В output/extended будут 14 PNG, HTML, PDF, XLSX, CSV и JSON. Все события и ответы искусственные. Учебный идентификатор CVE не утверждает существование реальной уязвимости. Контрольные числа — 15 событий, 13 IOC и 6 случаев. Найдите CR-08, CR-09, T1071.004. Покажите `python main.py incidents --config demo-extended.json`, повторите анализ, проверьте стабильность ID. Для контроля monitor и каналов без внешней отправки выполните `python -m pytest -q tests/test_extended.py -k "watch or delivery or firewall"`. Никаких действующих токенов, команд с --execute и сетевых подключений для показа не требуется.

## Как отличить происхождение данных

В демонстрации найдите observations с origin=synthetic. Для подтверждённой интеграции покажите [протокол](TEST_REPORT.md) и при необходимости только обезличенные поля из локальной проверки, где origin=api. На повторном запуске origin=cache означает чтение сохранённого ответа. Сырые ответы, адреса получателей и ключи в публичные материалы не включайте. Примеры в reports получены заново из demo.json, текст приведён к LF и SHA256SUMS пересчитан.

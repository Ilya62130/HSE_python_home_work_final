# Функции по модулям

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

Справочник охватывает 78 функций верхнего уровня и 12 вложенных функций приложения, а также две функции верхнего уровня и одну вложенную функцию в [сценарии измерения производительности](../../scripts/benchmark.py). Обозначения соответствуют [справочнику классов](CLASS_REFERENCE.md). Локальные функции перечислены под своим модулем.

## [main.py](../../main.py)

#### [main](../../main.py#L8-L9) · публичный

Передаёт argv либо analyze


~~~python
def main(argv=None) -> int: ...
~~~

Результат — `cli(argv or ['analyze'])`. Явный raise — нет.

## [monitor/cli.py](../../monitor/cli.py)

#### [configure](../../monitor/cli.py#L37-L64) · публичный

Пересоздаёт обработчики логов и каталог


~~~python
def configure(c, diagnostics=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `h.close, handler.close, log.setLevel, out.mkdir`.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285).

#### [load_secrets](../../monitor/cli.py#L78-L90) · публичный

Читаем только поддерживаемые переменные без интерполяции.


~~~python
def load_secrets() -> dict[str, str]: ...
~~~

Результат — `result`. Явный raise — нет.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285).

#### [cli](../../monitor/cli.py#L93-L285) · публичный

Разбирает параметры и возвращает код


~~~python
def cli(argv=None): ...
~~~

Результат — `int(bool(result['errors']))` / `0` / `int(not available)` / `int(bool(result and result['errors']))` / `admin(args, c, view)` / `2`. Явный raise — TypeError, ValueError.

Операции с состоянием или данными — `app.run, logging.getLogger('monitor').warning`.

Места вызова по имени — [main.main](../../main.py#L8-L9).

Вложенная функция [completed](../../monitor/cli.py#L211-L214) передаёт сводку и каталог отчётов в Presentation при включённом console.

## [monitor/presentation.py](../../monitor/presentation.py)

|Функция|Назначение|
|---|---|
|[terminal(plain, *, stderr=False)](../../monitor/presentation.py#L92-L105)|Создаёт Console для выбранного потока, запрещает интерпретацию разметки и отключает цвет при перенаправлении.|
|[metric(value, digits=2)](../../monitor/presentation.py#L108-L109)|Форматирует число с заданной точностью. Возвращает прочерк для None.|
|[grid(*names)](../../monitor/presentation.py#L112-L129)|Создаёт таблицу с согласованным заголовком и выравниванием чисел.|

## [monitor/commands.py](../../monitor/commands.py)

#### [admin](../../monitor/commands.py#L16-L125) · публичный

Обслуживает команды SQLite и ручной ответ


~~~python
def admin(args, c, view: Presentation) -> int: ...
~~~

Результат — `0`. Явный raise — ValueError.

Операции с состоянием или данными — `view.fields, db.execute, repo.backup`.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285).

Локальная функция [root](../../monitor/correlation.py#L21-L25) — `x`.

## [monitor/events.py](../../monitor/events.py)

#### [unique_pairs](../../monitor/events.py#L39-L45) · публичный

Собирает словарь с запретом дублей


~~~python
def unique_pairs(items): ...
~~~

Результат — `d`. Явный raise — ValueError.

#### [finite_float](../../monitor/events.py#L48-L54) · публичный

Принимает только конечное число


~~~python
def finite_float(s): ...
~~~

Результат — `n`. Явный raise — ValueError.

#### [read_batch](../../monitor/events.py#L57-L77) · публичный

Возвращает хеш и пары смещение–байты


~~~python
def read_batch(c): ...
~~~

Результат — `(h.hexdigest(), rows)`. Явный raise — FileNotFoundError, ValueError.

Операции с состоянием или данными — `h.update, path.open, rows.append`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

#### [normalize](../../monitor/events.py#L80-L176) · публичный

Отбраковывает строки и строит DataFrame


~~~python
def normalize(c, source, rows, errors): ...
~~~

Результат — `batch(events)` / `pd.DataFrame()` / `normalizer.normalize(pd.DataFrame(items, dtype=object))` / `pd.concat([batch(items[:mid]), batch(items[mid:])], ignore_index=True)`. Явный raise — TypeError, ValueError.

Операции с состоянием или данными — `columns.update, event['event_type'].replace, events.append`.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [events.batch](../../monitor/events.py#L162-L172), [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.decode](../../monitor/intelligence.py#L264-L271).

#### [match_group](../../monitor/events.py#L179-L205) · публичный

Находит события окна по ключу группы


~~~python
def match_group(df, rule, row, opts): ...
~~~

Результат — `df.loc[mask, '_id'].tolist()` / `names.loc[names['dns.rrname'].eq(row['dns.rrname']), '_id'].unique().tolist()`. Явный raise — нет.

Места вызова по имени — [events.analyze](../../monitor/events.py#L208-L315).

#### [analyze](../../monitor/events.py#L208-L315) · публичный

Строит сигналы, свидетельства и счётчики


~~~python
def analyze(df, c, assets): ...
~~~

Результат — `(signals, evidence, counts)` / `str(x) if type(x) in (str, int, float) and pd.notna(x) else ''`. Явный raise — нет.

Операции с состоянием или данными — `context.setdefault((fid, *sorted((src, dst))), []).append, signals.append`.

Места вызова по имени — [events.analyze](../../monitor/events.py#L208-L315), [pipeline.run](../../monitor/pipeline.py#L44-L176).

#### [candidates](../../monitor/events.py#L318-L366) · публичный

Ранжирует уникальные IOC


~~~python
def candidates(signals, evidence, c): ...
~~~

Результат — `(index, [items[k] for k in sorted(items, key=lambda k: (index[k]['priority'], k))])`. Явный raise — нет.

Операции с состоянием или данными — `r.replace, rec['rules'].update`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

Локальная функция [batch](../../monitor/events.py#L162-L172) — `items`.

Локальная функция [field](../../monitor/events.py#L301-L303) — `k, r=r`.

## [monitor/firewall.py](../../monitor/firewall.py)

#### [windows](../../monitor/firewall.py#L28-L52) · публичный

Вызывает фиксированный PowerShell с проверкой прав


~~~python
def windows(action, rid, ip, port): ...
~~~

Результат — нет явного значения (None). Явный raise — PermissionError.

Операции с состоянием или данными — `subprocess.run`.

#### [manual](../../monitor/firewall.py#L55-L128) · публичный

Валидирует цель, имитирует или подтверждает действие


~~~python
def manual(
    db, c, iid, action, target, port, execute=False, confirm=input, backend=windows
): ...
~~~

Результат — `rid` / `'DRY_RUN ' + rid`. Явный raise — OSError, PermissionError, ValueError.

Операции с состоянием или данными — `db.execute`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125).

## [monitor/indicators.py](../../monitor/indicators.py)

#### [canonical](../../monitor/indicators.py#L15-L50) · публичный

Приводит IOC к Indicator


~~~python
def canonical(kind: str, value: str, role: str = "") -> Indicator: ...
~~~

Результат — `Indicator(kind, v, role, registered)`. Явный raise — ValueError.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [indicators.allowed](../../monitor/indicators.py#L57-L113), [indicators.extract](../../monitor/indicators.py#L118-L166), [indicators.add](../../monitor/indicators.py#L121-L126).

Локальная функция [add](../../monitor/indicators.py#L121-L126) — `k, v, r`.

## [monitor/intelligence.py](../../monitor/intelligence.py)

#### [bounded](../../monitor/intelligence.py#L34-L68) · публичный

Ограничивает чтение HTTP и декодирует JSON


~~~python
def bounded(session, method, url, c, deadline, **kwargs): ...
~~~

Результат — `data` / `None`. Явный raise — HTTPFailure, ValueError, requests.Timeout.

Операции с состоянием или данными — `session.request`.

Места вызова по имени — [intelligence._request](../../monitor/intelligence.py#L83-L85), [vulners.lookup](../../monitor/vulners.py#L18-L40).

#### [vt_lookup](../../monitor/intelligence.py#L88-L94) · публичный

Выбирает метод ReportClient


~~~python
def vt_lookup(i, c, key, end): ...
~~~

Результат — отчёт из выбранного метода клиента либо `None`. Явный raise — нет.

Локальная функция [result](../../monitor/intelligence.py#L255-L258) — `status, data=None, origin='local'`.

Локальная функция [decode](../../monitor/intelligence.py#L264-L271) — `payload, origin`.

Локальная функция [fallback](../../monitor/intelligence.py#L283-L290) — `status`.

## [monitor/models.py](../../monitor/models.py)

#### [utc](../../monitor/models.py#L14-L15) · публичный

Строка времени UTC


~~~python
def utc() -> str: ...
~~~

Результат — `datetime.now(UTC).isoformat()`. Явный raise — нет.

Места вызова по имени — [cli.format](../../monitor/cli.py#L24-L34), [firewall.manual](../../monitor/firewall.py#L55-L128), [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.result](../../monitor/intelligence.py#L255-L258).

#### [digest](../../monitor/models.py#L18-L21) · публичный

SHA-256 сериализованных аргументов


~~~python
def digest(*values) -> str: ...
~~~

Результат — `sha256(json.dumps(values, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()).hexdigest()`. Явный raise — нет.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244), [events.normalize](../../monitor/events.py#L80-L176), [firewall.manual](../../monitor/firewall.py#L55-L128), [notify.deliver](../../monitor/notify.py#L58-L122).

## [monitor/notify.py](../../monitor/notify.py)

#### [post](../../monitor/notify.py#L13-L48) · публичный

Выполняет отправку и возвращает HTTP код


~~~python
def post(channel, text, c, env): ...
~~~

Результат — `resp.status_code` / `400`. Явный raise — ValueError.

Операции с состоянием или данными — `s.post`.

Места вызова по имени — [notify.post](../../monitor/notify.py#L13-L48).

## [monitor/pipeline.py](../../monitor/pipeline.py)

#### [connect](../../monitor/pipeline.py#L25-L30) · публичный

Открывает SQLite с FK


~~~python
def connect(c): ...
~~~

Результат — `db`. Явный raise — нет.

Операции с состоянием или данными — `db.execute, p.parent.mkdir`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125), [pipeline.connect](../../monitor/pipeline.py#L25-L30), [pipeline.run](../../monitor/pipeline.py#L44-L176), [store.backup](../../monitor/store.py#L145-L150).

## [monitor/reporting.py](../../monitor/reporting.py)

#### [safe_cell](../../monitor/reporting.py#L14-L17) · публичный

Экранирует формульный префикс


~~~python
def safe_cell(v): ...
~~~

Результат — `v` / `"'" + v`. Явный raise — нет.

Места вызова по имени — [reporting.table](../../monitor/reporting.py#L20-L51), [reporting.documents](../../monitor/reporting.py#L167-L261).

#### [table](../../monitor/reporting.py#L20-L51) · публичный

Генератор заголовка и строк реестра


~~~python
def table(r): ...
~~~

Результат — генератор, `['id', 'asset', 'start', 'end', 'rules', 'score', 'level', 'confidence', 'completeness', 'action', 'status']` / `[safe_cell(…)`. Явный raise — нет.

Места вызова по имени — [reporting.export](../../monitor/reporting.py#L141-L164), [reporting.documents](../../monitor/reporting.py#L167-L261).

#### [datasets](../../monitor/reporting.py#L54-L131) · публичный

Готовит агрегаты для графиков


~~~python
def datasets(r, extended=False): ...
~~~

Результат — `data`. Явный raise — нет.

Операции с состоянием или данными — `data.update`.

Места вызова по имени — [reporting.charts](../../monitor/reporting.py#L134-L138), [reporting.documents](../../monitor/reporting.py#L167-L261).

#### [charts](../../monitor/reporting.py#L134-L138) · публичный

Сохраняет набор PNG


~~~python
def charts(r, p, extended=False, visualization=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Места вызова по имени — [reporting.export](../../monitor/reporting.py#L141-L164).

#### [export](../../monitor/reporting.py#L141-L164) · публичный

Публикует файлы и контрольные суммы


~~~python
def export(r, c): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `(p / 'SHA256SUMS').write_text, (p / 'analysis.json').write_text, (p / 'incidents.csv').open, f.replace, out.mkdir`.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285), [commands.admin](../../monitor/commands.py#L16-L125).

#### [documents](../../monitor/reporting.py#L167-L261) · публичный

Сводка и реестр. Подробные доказательства остаются в JSON.


~~~python
def documents(r, p): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `(p / 'analysis.html').open, book.close, book.save, pdf.savefig, sheet.append, summary.append`.

Места вызова по имени — [reporting.export](../../monitor/reporting.py#L141-L164).

## [monitor/risk.py](../../monitor/risk.py)

#### [weighted](../../monitor/risk.py#L12-L15) · публичный

Перенормирует известные вклады


~~~python
def weighted(parts, weights): ...
~~~

Результат — `{k: v * weights[k] / total for k, v in known.items()}`. Явный raise — нет.

Места вызова по имени — [risk.vulnerability](../../monitor/risk.py#L31-L49), [risk.assess](../../monitor/risk.py#L75-L110).

## [monitor/settings.py](../../monitor/settings.py)

#### [local](../../monitor/settings.py#L290-L298) · публичный

Отклоняет небезопасные пути


~~~python
def local(path: str | Path) -> Path: ...
~~~

Результат — `p`. Явный raise — ValueError.

Места вызова по имени — [cli.configure](../../monitor/cli.py#L37-L64), [cli.load_secrets](../../monitor/cli.py#L78-L90), [cli.cli](../../monitor/cli.py#L93-L285), [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [read_json](../../monitor/settings.py#L301-L305) · публичный

Читает ограниченный JSON


~~~python
def read_json(path): ...
~~~

Результат — `json.loads(p.read_text(encoding='utf-8-sig'))`. Явный raise — ValueError.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285), [intelligence.__init__](../../monitor/intelligence.py#L233-L248), [settings.inventory](../../monitor/settings.py#L308-L314).

#### [inventory](../../monitor/settings.py#L308-L314) · публичный

Строит индекс активов по IP


~~~python
def inventory(c): ...
~~~

Результат — `{str(ip_address(a.ip)): a for a in map(Asset.model_validate, read_json(c.inventory) if c.inventory else [])}`. Явный raise — нет.

Места вызова по имени — [firewall.manual](../../monitor/firewall.py#L55-L128), [pipeline.run](../../monitor/pipeline.py#L44-L176).

## [monitor/visualization.py](../../monitor/visualization.py)

#### [number](../../monitor/visualization.py#L81-L82) · публичный

Валидирует числовой диапазон


~~~python
def number(value): ...
~~~

Результат — `f'{value:,}'.replace(',', '\u202f')`. Явный raise — нет.

Операции с состоянием или данными — `f'{value:,}'.replace`.

Места вызова по имени — [visualization.draw](../../monitor/visualization.py#L114-L199), [visualization.render](../../monitor/visualization.py#L202-L268), [vulners.normalize](../../monitor/vulners.py#L116-L199).

#### [period](../../monitor/visualization.py#L85-L94) · публичный

Форматирует границы UTC


~~~python
def period(times): ...
~~~

Результат — `f'{a:%d.%m.%Y %H:%M} – {b:%d.%m.%Y %H:%M} UTC'` / `''` / `f'{a:%d.%m.%Y %H:%M} UTC'` / `f'{a:%d.%m.%Y} {a:%H:%M} – {b:%H:%M} UTC'`. Явный raise — нет.

Места вызова по имени — [visualization.render](../../monitor/visualization.py#L202-L268).

#### [label](../../monitor/visualization.py#L97-L106) · публичный

Подписывает категорию


~~~python
def label(name, key): ...
~~~

Результат — `fill(LABELS.get(name, {}).get(key, key), width=30, break_on_hyphens=False)` / `f'{t:%H:%M}\n{t:%d.%m}'` / `f'{n} – <{n + 10}' if n < 100 else str(n)` / `key.replace('.', ',')`. Явный raise — нет.

Операции с состоянием или данными — `key.replace`.

Места вызова по имени — [visualization.draw](../../monitor/visualization.py#L114-L199), [visualization.render](../../monitor/visualization.py#L202-L268).

#### [single](../../monitor/visualization.py#L109-L111) · публичный

Каждая координата уже агрегирована. Не усреднять повторные точки.


~~~python
def single(values): ...
~~~

Результат — `values.item()`. Явный raise — нет.

#### [draw](../../monitor/visualization.py#L114-L199) · публичный

Заполняет оси и подписи


~~~python
def draw(ax, name, items, colors, unit): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Места вызова по имени — [visualization.render](../../monitor/visualization.py#L202-L268).

#### [render](../../monitor/visualization.py#L202-L268) · публичный

Строит Figure и рассчитывает отступы


~~~python
def render(name, title, counts, report, style): ...
~~~

Результат — `fig`. Явный raise — нет.

Места вызова по имени — [visualization.save_chart](../../monitor/visualization.py#L271-L294).

#### [save_chart](../../monitor/visualization.py#L271-L294) · публичный

Пишет PNG и освобождает фигуру


~~~python
def save_chart(path, name, title, counts, report, style=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `fig.savefig`.

Места вызова по имени — [reporting.charts](../../monitor/reporting.py#L134-L138).

## [monitor/vulners.py](../../monitor/vulners.py)

#### [product](../../monitor/vulners.py#L9-L13) · публичный

Преобразует IOC в CPE либо карточку


~~~python
def product(i): ...
~~~

Результат — `{'vendor': vendor, 'product': name, 'version': version}` / `i.value`. Явный raise — нет.

Места вызова по имени — [vulners.lookup](../../monitor/vulners.py#L18-L40), [vulners.normalize](../../monitor/vulners.py#L116-L199).

#### [number](../../monitor/vulners.py#L59-L64) · публичный

Валидирует числовой диапазон


~~~python
def number(x, limit): ...
~~~

Результат — `x` / `None`. Явный raise — ValueError.

Места вызова по имени — [visualization.draw](../../monitor/visualization.py#L114-L199), [visualization.render](../../monitor/visualization.py#L202-L268), [vulners.normalize](../../monitor/vulners.py#L116-L199).

#### [epss_for](../../monitor/vulners.py#L67-L81) · публичный

Исключаем оценки чужой CVE и неоднозначные дубликаты.


~~~python
def epss_for(code, raw): ...
~~~

Результат — `matches[0] if matches else {}` / `{}` / `{'score': raw}` / `entries[0]`. Явный raise — ValueError.

Места вызова по имени — [vulners.normalize](../../monitor/vulners.py#L116-L199).

#### [per_cve](../../monitor/vulners.py#L84-L111) · публичный

Разворачивает бюллетени без повторов


~~~python
def per_cve(rows): ...
~~~

Результат — генератор, `str(row.get('cve', row.get('id', ''))).startswith('CVE-')` / `{**{k: row[k] for k in ('references', 'href', 'reasons') if k in row}, **entry}` / `row`. Явный raise — TypeError, ValueError.

Места вызова по имени — [vulners.normalize](../../monitor/vulners.py#L116-L199).

Локальная функция [direct](../../monitor/vulners.py#L88-L89) — `row`.

## [monitor/watch.py](../../monitor/watch.py)

#### [anchor](../../monitor/watch.py#L15-L17) · публичный

Хеширует хвост перед смещением


~~~python
def anchor(f, pos): ...
~~~

Результат — `sha256(f.read(min(pos, 256))).hexdigest()`. Явный raise — нет.

Места вызова по имени — [watch.tick](../../monitor/watch.py#L20-L87).

#### [tick](../../monitor/watch.py#L20-L87) · публичный

Обрабатывает порцию и фиксирует позицию


~~~python
def tick(app, writer=export, *, interval=None): ...
~~~

Результат — `result` / `None`. Явный raise — ValueError.

Операции с состоянием или данными — `app.run, context.append, db.execute, path.open, rows.append`.

Места вызова по имени — [watch.monitor](../../monitor/watch.py#L90-L114).

#### [monitor](../../monitor/watch.py#L90-L114) · публичный

Опрашивает файл до остановки. on_result получает готовый снимок после сохранения позиции.


~~~python
def monitor(app, once=False, *, on_result=None, session=None): ...
~~~

Результат — `None` / `result`. Явный raise — нет.

Операции с состоянием или данными — `time.sleep`.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285).

## [scripts/benchmark.py](../../scripts/benchmark.py)

#### [peak](../../scripts/benchmark.py#L19-L27) · публичный

Локальная операция


~~~python
def peak(): ...
~~~

Результат — `counters[1] / 1048576` / `None`. Явный raise — нет.

#### [measure](../../scripts/benchmark.py#L30-L88) · публичный

Локальная операция


~~~python
def measure(n, core): ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Операции с состоянием или данными — `ApplicationPipeline(c, {}).run, costs.append, src.open, target.open`.

Локальная функция [timed](../../scripts/benchmark.py#L50-L53) — `store, r`.

## Управление запусками

|Модуль|Функции|
|---|---|
|[runs](../../monitor/runs.py)|snapshot отбирает настройки, metrics извлекает счётчики, render изолирует экспорт. lease и activity используют блокировку ОС. atomic и write_json заменяют файл в одном каталоге. files, checksum, manifest, seal и verify защищают комплект|
|[runs](../../monitor/runs.py)|initialize и save регистрируют сессию. records объединяет каталог со старыми снимками, select_runs фильтрует, resolve проверяет префикс, load_results читает снимки, reexport создаёт производные документы|
|[comparison](../../monitor/comparison.py)|summarize группирует по ID, flatten разворачивает метрики, compare вычисляет разности и изменения, export_comparison создаёт JSON и CSV|
|[retention](../../monitor/retention.py)|candidates отбирает проверенные комплекты, remove требует полный ID|

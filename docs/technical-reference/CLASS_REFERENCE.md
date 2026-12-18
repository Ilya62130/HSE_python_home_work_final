# Классы, модели и перечисления

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

## Состав интерфейсов

55 классов приложения определяют 138 методов, включая свойства. Из 55 классов 20 описывают данные и настройки (12 dataclass, 2 TypedDict и 6 моделей Pydantic). Базовый класс строгой валидации учитывается отдельно. Ещё шесть классов задают перечисления StrEnum. HTTPFailure представляет ошибку HTTP.

## Обозначения

Ссылки на сигнатуры открывают полное определение в исходном модуле. В результатах перечислены выражения возврата, включая локальные функции, длинные выражения сокращены. Список операций показывает и локальные мутации. Вызовы по имени помогают навигации, возможны совпадения разных получателей. Передача функции как callback, свойства и магические методы могут не иметь прямого вызова. Исключения библиотек могут распространяться выше, в частности OSError при работе с файлами, sqlite3.Error при SQL, ValidationError у Pydantic и RequestException в транспорте. См. [обработку ошибок](CLI_REFERENCE.md), [пошаговые алгоритмы](ALGORITHMS_REFERENCE.md) и [контракты поставщиков](API_INTEGRATION_REFERENCE.md).

Конструктор dataclass принимает поля в порядке объявления с указанными умолчаниями. frozen ограничивает присваивание, но не делает вложенные словари неизменяемыми. TypedDict описывает обычный dict без проверки типов при выполнении. StrEnum принимает значение элемента, неизвестное вызывает ValueError. Модели Strict принимают именованные поля или model_validate. Неявные конструкторы и стандартные методы базовых классов не считаются определёнными в коде. Пустой список баз означает object. Отдельных формальных Protocol в этих определениях нет. Клиент VT реализует контекстный менеджер, SafeFormatter переопределяет logging.Formatter.format.

## Кто создаёт объекты и передаёт управление

Ссылки на вызывающие методы ниже дополняют автоматический индекс. В таблице отмечены также свойства, callback и типы, которые создаются не прямым вызовом в прикладном коде.

|Узел|Фактические связи и побочные эффекты|
|---|---|
|[cli и configure](../../monitor/cli.py)|Settings.model_validate запускает validate_options через Pydantic. Вложенные Budget и Visualization строятся из значений или умолчаний. SafeFormatter.format вызывается logging при записи. Конструктор ApplicationPipeline получает настройки, ключи и окружение.|
|[inventory](../../monitor/settings.py)|Asset.model_validate строит вложенные SoftwareProduct. Неверный IP прерывает построение индекса. Внешнего запроса нет.|
|[normalize и analyze](../../monitor/events.py)|Создаются SuricataLogNormalizer и SuricataLogAnalyzer, затем Detection и Evidence. IOCExtractor.extract использует canonical для Indicator. Свойство key читается при отборе и корреляции. SuricataLogReader — самостоятельный публичный путь из [benchmark](../../scripts/benchmark.py) и тестов.|
|[run](../../monitor/pipeline.py)|Создаёт ThreatIntelligenceManager, IncidentRepository, CorrelationEngine и Notifier. Передаёт bound method previous для истории. AnalysisResult и ProcessingStatistics аннотируют словари, отдельных экземпляров ORM нет.|
|[lookup](../../monitor/intelligence.py)|Менеджер владеет политикой, кешем, лимитами и защитой от повторных сбоев. Пары вызываемых объектов выбираются через providers. Ветка VT передаёт ReportClient в контекстный менеджер, методы родителя вызывают переопределённый _request. HTTPFailure перехватывается менеджером. Декодирование создаёт ThreatIntelligence с исходом SourceStatus.|
|[Нормализация](../../monitor/vulners.py)|VulnersClient.lookup обращается к bounded. VulnersNormalizer.normalize создаёт Vulnerability и VulnersReport. Аналогично [VirusTotalNormalizer](../../virustotal/normalizer.py) возвращает VirusTotalReport. Сетевой ввод отделён от обоих нормализаторов.|
|[correlate](../../monitor/correlation.py)|Движок создаёт RiskScorer и вызывает assess для RiskAssessment. Статические decide и execute возвращают ResponseDecision и ResponseResult. Incident содержит результат, счётчики и ссылки на свидетельства. Непосредственное сохранение выполняет run.|
|[admin](../../monitor/commands.py)|Создаёт репозиторий и при необходимости кеш. Использует latest, change, backup, cleanup и purge вне цикла обогащения. SQLite и файловые ошибки переходят в обработчик cli.|

## configuration.VirusTotalConfiguration

[configuration.py](../../configuration.py#L7-L13) · dataclass · Неизменяемые ключ и три базовых пути VT, ключ исключён из repr.

Базы — object. Декораторы — dataclass(frozen=True).

Поля и константы

~~~python
api_key: str = field(default="", repr=False)
url_ip: str = ""
url_hash: str = ""
url_domain: str = ""
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [intelligence.__init__](../../monitor/intelligence.py#L72-L81). Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py), [virustotal/client.py](../../virustotal/client.py).

Пример из [tests/test_configuration.py](../../tests/test_configuration.py#L11-L11)

~~~python
VirusTotalConfiguration()
~~~

Тесты — [tests/test_configuration.py](../../tests/test_configuration.py), [tests/test_virustotal_client.py](../../tests/test_virustotal_client.py).

## enums.LogColumnName

[enums.py](../../enums.py#L6-L49) · StrEnum · Имена полей плоской таблицы.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
TIMESTAMP = "timestamp"
FLOW_ID = "flow_id"
TX_ID = "tx_id"
EVENT_TYPE = "event_type"
SOURCE_IP = "src_ip"
SOURCE_PORT = "src_port"
DESTINATION_IP = "dest_ip"
DESTINATION_PORT = "dest_port"
PROTOCOL = "proto"
HTTP = "http"
ALERT = "alert"
DNS = "dns"
FLOW = "flow"
APP_PROTO = "app_proto"
INTERFACE_ID = "in_iface"
VLAN_ID = "vlan"
HTTP_STATUS = "http.status"
ALERT_GID = "alert.gid"
ALERT_SIGNATURE_ID = "alert.signature_id"
ALERT_REVISION = "alert.rev"
ALERT_SEVERITY = "alert.severity"
FLOW_PKTS_TOSERVER = "flow.pkts_toserver"
FLOW_PKTS_TOCLIENT = "flow.pkts_toclient"
FLOW_BYTES_TOSERVER = "flow.bytes_toserver"
FLOW_BYTES_TOCLIENT = "flow.bytes_toclient"
DNS_VERSION = "dns.version"
DNS_TYPE = "dns.type"
DNS_ID = "dns.id"
DNS_TX_ID = "dns.tx_id"
DNS_OPCODE = "dns.opcode"
DNS_RCODE = "dns.rcode"
DNS_QUERIES = "dns.queries"
DNS_ANSWERS = "dns.answers"
DNS_CLIENT_IP = "dns_client_ip"
DNS_SERVER_IP = "dns_server_ip"
FLOW_START = "flow.start"
FLOW_END = "flow.end"
DNS_RRNAME = "dns.rrname"
DNS_RRTYPE = "dns.rrtype"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/analyzer.py](../../suricata/analyzer.py), [suricata/normalizer.py](../../suricata/normalizer.py), [suricata/reader.py](../../suricata/reader.py).

Пример из [tests/test_enums.py](../../tests/test_enums.py#L111-L111)

~~~python
LogColumnName.EVENT_TYPE
~~~

Тесты — [tests/test_enums.py](../../tests/test_enums.py).

## enums.EventType

[enums.py](../../enums.py#L52-L61) · StrEnum · Типы строк EVE для отбора.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
ALERT = "alert"
DNS = "dns"
HTTP = "http"
FLOW = "flow"
TLS = "tls"
ANOMALY = "anomaly"
FILEINFO = "fileinfo"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/analyzer.py](../../suricata/analyzer.py), [suricata/normalizer.py](../../suricata/normalizer.py).

Пример из [tests/test_analyzer.py](../../tests/test_analyzer.py#L53-L53)

~~~python
EventType.DNS
~~~

Тесты — [tests/test_analyzer.py](../../tests/test_analyzer.py), [tests/test_enums.py](../../tests/test_enums.py), [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py), [tests/test_training_log.py](../../tests/test_training_log.py).

## enums.TransportProtocol

[enums.py](../../enums.py#L64-L68) · StrEnum · Обозначения транспортных протоколов.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
TCP = "TCP"
UDP = "UDP"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/analyzer.py](../../suricata/analyzer.py).

Пример из [tests/test_port_scanning.py](../../tests/test_port_scanning.py#L56-L56)

~~~python
TransportProtocol.UDP
~~~

Тесты — [tests/test_enums.py](../../tests/test_enums.py), [tests/test_port_scanning.py](../../tests/test_port_scanning.py).

## enums.DnsMessageType

[enums.py](../../enums.py#L71-L75) · StrEnum · Направление DNS для выбора клиента.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
REQUEST = "request"
RESPONSE = "response"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/analyzer.py](../../suricata/analyzer.py), [suricata/normalizer.py](../../suricata/normalizer.py).

Пример из [tests/test_analyzer.py](../../tests/test_analyzer.py#L228-L228)

~~~python
DnsMessageType.REQUEST
~~~

Тесты — [tests/test_analyzer.py](../../tests/test_analyzer.py), [tests/test_enums.py](../../tests/test_enums.py).

## enums.DnsResponseCode

[enums.py](../../enums.py#L78-L86) · StrEnum · Коды ответа для подсчёта NXDOMAIN.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
NOERROR = "NOERROR"
NXDOMAIN = "NXDOMAIN"
SERVFAIL = "SERVFAIL"
REFUSED = "REFUSED"
FORMERR = "FORMERR"
NOTIMP = "NOTIMP"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/analyzer.py](../../suricata/analyzer.py).

Пример из [suricata/analyzer.py](../../suricata/analyzer.py#L493-L493)

~~~python
DnsResponseCode.NXDOMAIN
~~~

Тесты — [tests/test_enums.py](../../tests/test_enums.py).

## monitor.cli.SafeFormatter

[monitor/cli.py](../../monitor/cli.py#L23-L34) · класс · JSON строка журнальной записи.

Базы — logging.Formatter. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [cli.configure](../../monitor/cli.py#L37-L64). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/cli.py](../../monitor/cli.py#L53-L53)

~~~python
SafeFormatter()
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [format](../../monitor/cli.py#L24-L34) · публичный

Возвращает JSON для обработчика


~~~python
def format(self, record): ...
~~~

Результат — `json.dumps(…)`. Явный raise — нет.

## monitor.correlation.CorrelationEngine

[monitor/correlation.py](../../monitor/correlation.py#L11-L244) · класс · Объединяет сигналы и строит дела с оценками и объяснениями.

Базы — object. Декораторы — нет.

Состояние экземпляра — `assets, c, history, scorer`.

Связанные типы в теле — Incident, ResponseManager, RiskScorer.

Создание — [pipeline.run](../../monitor/pipeline.py#L44-L176). Потребители в других модулях — [monitor/pipeline.py](../../monitor/pipeline.py).

Пример из [monitor/pipeline.py](../../monitor/pipeline.py#L92-L92)

~~~python
CorrelationEngine(c, assets, repo.previous)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/correlation.py#L12-L16) · служебный

Инициализация состояния


~~~python
def __init__(self, c, assets, history=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [groups](../../monitor/correlation.py#L18-L51) · публичный

Возвращает компоненты связности сигналов


~~~python
def groups(self, signals, ev): ...
~~~

Результат — `result.values()` / `x`. Явный raise — нет.

Операции с состоянием или данными — `result.setdefault(root(n), []).append`.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [correlate](../../monitor/correlation.py#L53-L244) · публичный

Собирает список Incident и регистрирует решения


~~~python
def correlate(self, signals, ev, ti): ...
~~~

Результат — `out`. Явный raise — нет.

Операции с состоянием или данными — `ResponseManager.execute, ages.append, out.append`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

## monitor.indicators.IOCPolicy

[monitor/indicators.py](../../monitor/indicators.py#L53-L113) · класс · Решает, допустима ли передача одного IOC.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c`.

Связанные типы в теле — Indicator.

Создание — [intelligence.__init__](../../monitor/intelligence.py#L233-L248). Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример из [tests/test_integration.py](../../tests/test_integration.py#L150-L150)

~~~python
IOCPolicy(cfg)
~~~

Тесты — [tests/test_integration.py](../../tests/test_integration.py), [tests/test_release.py](../../tests/test_release.py).

#### [__init__](../../monitor/indicators.py#L54-L55) · служебный

Инициализация состояния


~~~python
def __init__(self, c): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [allowed](../../monitor/indicators.py#L57-L113) · публичный

Проверяет каноническое значение и запреты, возвращает bool


~~~python
def allowed(self, i: Indicator) -> bool: ...
~~~

Результат — `True` / `False`. Явный raise — нет.

Места вызова по имени — [intelligence.lookup](../../monitor/intelligence.py#L250-L359).

## monitor.indicators.IOCExtractor

[monitor/indicators.py](../../monitor/indicators.py#L116-L166) · класс · Собирает наблюдаемые значения и их роли без сети.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — Indicator.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/events.py](../../monitor/events.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L285-L285)

~~~python
IOCExtractor.extract
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py).

#### [extract](../../monitor/indicators.py#L118-L166) · публичный

Возвращает кортеж Indicator с ролями


~~~python
@staticmethod def extract(row: dict, assets: dict) -> tuple[Indicator, ...]: ...
~~~

Результат — `tuple(found)`. Явный raise — нет.

Места вызова по имени — [events.analyze](../../monitor/events.py#L208-L315).

## monitor.intelligence.HTTPFailure

[monitor/intelligence.py](../../monitor/intelligence.py#L27-L31) · Exception · Переносит HTTP статус и Retry-After в политику повторов.

Базы — Exception. Декораторы — нет.

Состояние экземпляра — `after, status`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [intelligence.bounded](../../monitor/intelligence.py#L34-L68). Потребители в других модулях — нет явных упоминаний.

Пример из [tests/test_extended.py](../../tests/test_extended.py#L229-L229)

~~~python
HTTPFailure(429, "1")
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py), [tests/test_release.py](../../tests/test_release.py).

#### [__init__](../../monitor/intelligence.py#L28-L31) · служебный

Инициализация состояния


~~~python
def __init__(self, status, after=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

## monitor.intelligence.ReportClient

[monitor/intelligence.py](../../monitor/intelligence.py#L71-L85) · класс · Специализация клиента VT с общим бюджетом времени.

Базы — VirusTotalClient. Декораторы — нет.

Состояние экземпляра — `c, end`.

Связанные типы в теле — VirusTotalClient, VirusTotalConfiguration.

Создание — [intelligence.vt_lookup](../../monitor/intelligence.py#L88-L94). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/intelligence.py](../../monitor/intelligence.py#L89-L89)

~~~python
ReportClient(c, key, end)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/intelligence.py#L72-L81) · служебный

Инициализация состояния


~~~python
def __init__(self, c, key, end): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [_request](../../monitor/intelligence.py#L83-L85) · внутренний

Читает ограниченный ответ VT


~~~python
def _request(self, url): ...
~~~

Результат — `bounded(self._session, 'GET', url, self.c, self.end)`. Явный raise — нет.

Места вызова по имени — [client.get_ip_report](../../virustotal/client.py#L240-L250), [client.get_domain_report](../../virustotal/client.py#L252-L258), [client.get_file_report](../../virustotal/client.py#L260-L266).

## monitor.intelligence.RateLimiter

[monitor/intelligence.py](../../monitor/intelligence.py#L101-L161) · класс · Резервирует одну попытку в SQLite и памяти.

Базы — object. Декораторы — нет.

Состояние экземпляра — `b, db, name, used`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [intelligence.__init__](../../monitor/intelligence.py#L233-L248). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/intelligence.py](../../monitor/intelligence.py#L202-L202)

~~~python
RateLimiter(db, n, getattr(c, n), keys.get(n))
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/intelligence.py#L102-L111) · служебный

Инициализация состояния


~~~python
def __init__(self, db, name, budget, token=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

#### [reserve](../../monitor/intelligence.py#L144-L161) · публичный

Проверяет три бюджета и записывает разрешённую попытку, возвращает bool


~~~python
def reserve(self): ...
~~~

Результат — `True` / `False`. Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [intelligence.lookup](../../monitor/intelligence.py#L250-L359).

## monitor.intelligence.ThreatIntelligenceCache

[monitor/intelligence.py](../../monitor/intelligence.py#L164-L198) · класс · Хранит нормализованные ответы по ключу IOC.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c, db`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [commands.admin](../../monitor/commands.py#L16-L125), [intelligence.__init__](../../monitor/intelligence.py#L233-L248). Потребители в других модулях — [monitor/commands.py](../../monitor/commands.py).

Пример из [monitor/commands.py](../../monitor/commands.py#L84-L84)

~~~python
ThreatIntelligenceCache(db, c)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/intelligence.py#L165-L170) · служебный

Инициализация состояния


~~~python
def __init__(self, db, c): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `db.execute`.

#### [get](../../monitor/intelligence.py#L172-L177) · публичный

Пара свежесть и декодированное значение


~~~python
def get(self, key): ...
~~~

Результат — `(row[0] > time.time(), json.loads(row[1])) if row else (False, None)`. Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

#### [put](../../monitor/intelligence.py#L179-L192) · публичный

Заменяет запись и ограничивает размер кеша


~~~python
def put(self, key, value, kind): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [intelligence.lookup](../../monitor/intelligence.py#L250-L359).

#### [purge](../../monitor/intelligence.py#L194-L198) · публичный

Удаляет просроченные строки, возвращает число


~~~python
def purge(self): ...
~~~

Результат — `self.db.execute('DELETE FROM intelligence_cache WHERE expires<=?', (time.time(),)).rowcount`. Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125).

## monitor.intelligence.CircuitBreaker

[monitor/intelligence.py](../../monitor/intelligence.py#L201-L211) · класс · Считает последовательные сбои и время запрета.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c, errors, until`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [intelligence.__init__](../../monitor/intelligence.py#L233-L248). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/intelligence.py](../../monitor/intelligence.py#L248-L248)

~~~python
CircuitBreaker(c)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/intelligence.py#L202-L205) · служебный

Инициализация состояния


~~~python
def __init__(self, c): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [fail](../../monitor/intelligence.py#L207-L211) · публичный

Увеличивает счётчик, при пороге открывает цепь


~~~python
def fail(self): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Места вызова по имени — [intelligence.lookup](../../monitor/intelligence.py#L250-L359).

## monitor.intelligence.RetryPolicy

[monitor/intelligence.py](../../monitor/intelligence.py#L214-L229) · класс · Определяет паузу после временного сбоя.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — нет явных упоминаний.

Пример из [tests/test_extended.py](../../tests/test_extended.py#L238-L238)

~~~python
RetryPolicy.delay
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py).

#### [delay](../../monitor/intelligence.py#L216-L229) · публичный

Возвращает секунды ожидания


~~~python
@staticmethod def delay(c, k, after): ...
~~~

Результат — `min(c.max_delay, c.delay * c.multiplier ** k + secrets.randbelow(1000) / 1000)` / `max(0, int(after))` / `max(0, parsedate_to_datetime(after).timestamp() - time.time())` / `float('inf')`. Явный raise — нет.

Места вызова по имени — [intelligence.lookup](../../monitor/intelligence.py#L250-L359).

## monitor.intelligence.ThreatIntelligenceManager

[monitor/intelligence.py](../../monitor/intelligence.py#L232-L359) · класс · Выбирает источник и управляет получением наблюдения.

Базы — object. Декораторы — нет.

Состояние экземпляра — `breakers, c, cache, demo, disabled, keys, limits, policy, providers, stats`.

Связанные типы в теле — CircuitBreaker, HTTPFailure, IOCPolicy, RateLimiter, RetryPolicy, ThreatIntelligence, ThreatIntelligenceCache, VirusTotalNormalizer, VulnersClient, VulnersNormalizer.

Создание — [pipeline.run](../../monitor/pipeline.py#L44-L176). Потребители в других модулях — [monitor/pipeline.py](../../monitor/pipeline.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L215-L215)

~~~python
ThreatIntelligenceManager(cfg, db, {"vulners": "fake"})
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py), [tests/test_release.py](../../tests/test_release.py).

#### [__init__](../../monitor/intelligence.py#L233-L248) · служебный

Инициализация состояния


~~~python
def __init__(self, c, db, keys, lookup=vt_lookup): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [lookup](../../monitor/intelligence.py#L250-L359) · публичный

Получает ответ для одного индикатора


~~~python
def lookup(self, i): ...
~~~

Результат — `fallback(Status.ERROR)` / `asdict(ThreatIntelligence(name, key, status, data or {}, utc(), origin))` / `result(Status.DISABLED)` / `result(Status.SUCCESS if ok else Status.INSUFFICIENT_DATA, obj, origin)` / `old | {'origin': 'cache'}` / `result(status)` / `fallback(Status.SKIPPED)` / `fallback(Status.DISABLED)` / `result(Status.NOT_FOUND, origin=origin)` / `decode(self.demo[key], 'synthetic')` / `old | {'origin': 'cache', 'status': Status.STALE if not fresh else old['status'], 'refresh_error': status}` / `fallback(self.disabled[name])` / `fallback(Status.UNAVAILABLE)` / `fallback(Status.RATE_LIMITED)` / `value` / `fallback(status)` / `result(Status.INVALID)` / `fallback(Status.INVALID)` / `fallback(Status.UNAUTHORIZED)`. Явный raise — нет.

Операции с состоянием или данными — `self.cache.put, self.limits[name].reserve, time.sleep`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

## monitor.models.SourceStatus

[monitor/models.py](../../monitor/models.py#L24-L35) · StrEnum · Словарь исходов проверки IOC.

Базы — StrEnum. Декораторы — нет.

Поля и константы

~~~python
SUCCESS = "SUCCESS"
NOT_FOUND = "NOT_FOUND"
INSUFFICIENT_DATA = "INSUFFICIENT_DATA"
ERROR = "ERROR"
RATE_LIMITED = "RATE_LIMITED"
UNAUTHORIZED = "UNAUTHORIZED"
SKIPPED = "SKIPPED"
STALE = "STALE"
INVALID = "INVALID"
DISABLED = "DISABLED"
UNAVAILABLE = "UNAVAILABLE"
~~~

Создание — по значению либо через имя элемента.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример в контексте вызывающего кода

~~~python
SourceStatus.SUCCESS.value
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.Indicator

[monitor/models.py](../../monitor/models.py#L39-L47) · dataclass · Тип, значение, роль и регистрируемый домен.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
kind: str
value: str
role: str
registered: str | None = None
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [indicators.canonical](../../monitor/indicators.py#L15-L50). Потребители в других модулях — [monitor/indicators.py](../../monitor/indicators.py), [virustotal/normalizer.py](../../virustotal/normalizer.py).

Пример из [monitor/indicators.py](../../monitor/indicators.py#L50-L50)

~~~python
Indicator(kind, v, role, registered)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [key](../../monitor/models.py#L46-L47) · публичный

Вычисляет строку тип и значение


~~~python
@property def key(self): ...
~~~

Результат — `self.kind + ':' + self.value`. Явный raise — нет.

## monitor.models.Evidence

[monitor/models.py](../../monitor/models.py#L51-L58) · dataclass · Связь события с потоком, адресами и IOC.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
id: str
time: str
flow: str
src: str
dst: str
event: str
indicators: tuple[Indicator, ...]
~~~

Создание — по полям выше.

Связанные типы в теле — Indicator.

Создание — [events.analyze](../../monitor/events.py#L208-L315). Потребители в других модулях — [monitor/events.py](../../monitor/events.py).

Пример из [monitor/events.py](../../monitor/events.py#L306-L314)

~~~python
Evidence(
    eid,
    r["timestamp"].isoformat(),
    field("flow_id"),
    field("src_ip"),
    field("dest_ip"),
    field("event_type"),
    IOCExtractor.extract(r, assets),
)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.Detection

[monitor/models.py](../../monitor/models.py#L62-L68) · dataclass · Сигнал правила с метриками и ссылками.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
rule: str
evidence: tuple[str, ...]
metrics: dict
thresholds: dict
reason: str
version: str = "1"
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [events.analyze](../../monitor/events.py#L208-L315). Потребители в других модулях — [monitor/events.py](../../monitor/events.py).

Пример из [monitor/events.py](../../monitor/events.py#L259-L259)

~~~python
Detection(rule, tuple(sorted(ids)), metrics, opts, reason)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.ThreatIntelligence

[monitor/models.py](../../monitor/models.py#L72-L78) · dataclass · Нормализованное наблюдение об IOC.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
provider: str
key: str
status: str
data: dict
fetched: str
origin: str
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.result](../../monitor/intelligence.py#L255-L258). Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример из [monitor/intelligence.py](../../monitor/intelligence.py#L257-L257)

~~~python
ThreatIntelligence(name, key, status, data or {}, utc(), origin)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.RiskAssessment

[monitor/models.py](../../monitor/models.py#L82-L95) · dataclass · Оценка с разложением по факторам.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
score: float | None
level: str
confidence: float
completeness: float
factors: dict
weights: dict
contributions: dict
missing: list
inapplicable: list
confidence_parts: list
calculated: str
formula: str = "expert-1.1"
estimated: dict[str, float] = field(default_factory=dict)
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [risk.assess](../../monitor/risk.py#L75-L110). Потребители в других модулях — [monitor/risk.py](../../monitor/risk.py).

Пример из [monitor/risk.py](../../monitor/risk.py#L97-L110)

~~~python
RiskAssessment(
    score,
    level,
    confidence,
    completeness,
    parts,
    w,
    contributions,
    [k for k in parts if parts[k] is None],
    sorted(w.keys() - parts.keys()),
    list(quality),
    utc(),
    estimated=estimated,
)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.ResponseDecision

[monitor/models.py](../../monitor/models.py#L99-L102) · dataclass · Объяснимый выбор действия.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
level: str
action: str
recommendation: str
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [response.decide](../../monitor/response.py#L10-L21). Потребители в других модулях — [monitor/response.py](../../monitor/response.py).

Пример из [monitor/response.py](../../monitor/response.py#L21-L21)

~~~python
ResponseDecision(r.level, action, advice)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.ResponseResult

[monitor/models.py](../../monitor/models.py#L106-L109) · dataclass · Запись результата имитации.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
decision: ResponseDecision
outcome: str
dry_run: bool = True
~~~

Создание — по полям выше.

Связанные типы в теле — ResponseDecision.

Создание — [response.execute](../../monitor/response.py#L24-L37). Потребители в других модулях — [monitor/response.py](../../monitor/response.py).

Пример из [monitor/response.py](../../monitor/response.py#L35-L37)

~~~python
ResponseResult(d, "SIMULATED" if d.action == "SIMULATE_BLOCK" else "RECORDED")
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.Incident

[monitor/models.py](../../monitor/models.py#L113-L125) · dataclass · Карточка группы сигналов и исходное состояние.

Базы — object. Декораторы — dataclass(slots=True).

Поля и константы

~~~python
id: str
asset: str
start: str
end: str
evidence: list[str]
detections: list[Detection]
indicators: list[str]
correlations: dict
mitre: dict
risk: RiskAssessment
response: ResponseResult
status: str = "OPEN"
~~~

Создание — по полям выше.

Связанные типы в теле — Detection, ResponseResult, RiskAssessment.

Создание — [correlation.correlate](../../monitor/correlation.py#L53-L244). Потребители в других модулях — [monitor/correlation.py](../../monitor/correlation.py).

Пример из [monitor/correlation.py](../../monitor/correlation.py#L230-L242)

~~~python
Incident(iid, asset, start, end, ids, group, keys, reasons, mitre, risk, action)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.ProcessingStatistics

[monitor/models.py](../../monitor/models.py#L128-L132) · TypedDict · Необязательные счётчики обращений и кеша.

Базы — TypedDict. Декораторы — нет.

Поля и константы

~~~python
hit: int
miss: int
vt_requests: int
vulners_requests: int
~~~

Создание — словарь с указанными ключами.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/pipeline.py](../../monitor/pipeline.py).

Пример в контексте вызывающего кода

~~~python
stats: ProcessingStatistics = {"hit": 1}
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.models.AnalysisResult

[monitor/models.py](../../monitor/models.py#L135-L160) · TypedDict · Контракт снимка одного запуска.

Базы — TypedDict. Декораторы — нет.

Поля и константы

~~~python
schema: int
correlation_version: str
limitations: list[str]
version: str
run: str
time: str
synthetic: bool
sensor: str
source: str
mode: str
input_bytes: int
input_sha256: str
count: int
timeline: dict
top: dict
events: dict
detectors: dict
indicators: dict
observations: dict
statistics: ProcessingStatistics
sources: dict
evidence: dict
incidents: list[dict]
errors: dict
elapsed: float
~~~

Создание — словарь с указанными ключами.

Связанные типы в теле — ProcessingStatistics.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/pipeline.py](../../monitor/pipeline.py).

Пример в контексте вызывающего кода

~~~python
snapshot: AnalysisResult = app.run()
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.notify.Notifier

[monitor/notify.py](../../monitor/notify.py#L51-L122) · класс · Бронирование и доставка кратких сообщений.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c, db, env, send`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [pipeline.run](../../monitor/pipeline.py#L44-L176). Потребители в других модулях — [monitor/pipeline.py](../../monitor/pipeline.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L173-L173)

~~~python
Notifier(db, cfg, {}, send)
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py).

#### [__init__](../../monitor/notify.py#L52-L56) · служебный

Инициализация состояния


~~~python
def __init__(self, db, c, env, send=post): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [deliver](../../monitor/notify.py#L58-L122) · публичный

Регистрирует отправку и возвращает статусы каналов


~~~python
def deliver(self, item): ...
~~~

Результат — `results`. Явный raise — нет.

Операции с состоянием или данными — `db.execute, self.send, time.sleep`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

## monitor.pipeline.ApplicationPipeline

[monitor/pipeline.py](../../monitor/pipeline.py#L33-L176) · класс · Координация анализа и сохранения состояния между пакетами.

Базы — object. Декораторы — нет.

Состояние экземпляра — `breakers, c, disabled, env, keys, lookup, usage`.

Связанные типы в теле — AnalysisResult, CorrelationEngine, IncidentRepository, Notifier, ProcessingStatistics, ThreatIntelligenceManager.

Создание — [cli.cli](../../monitor/cli.py#L93-L285). Потребители в других модулях — [monitor/cli.py](../../monitor/cli.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L47-L47)

~~~python
ApplicationPipeline(cfg, {})
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py), [tests/test_release.py](../../tests/test_release.py), [tests/test_release_channels.py](../../tests/test_release_channels.py), [tests/test_risk_release.py](../../tests/test_risk_release.py), [tests/test_visualization.py](../../tests/test_visualization.py).

#### [__init__](../../monitor/pipeline.py#L34-L42) · служебный

Инициализация состояния


~~~python
def __init__(self, c, keys, lookup=vt_lookup, env=None, *, stage=None): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [run](../../monitor/pipeline.py#L44-L176) · публичный

Возвращает AnalysisResult после сохранения и возможной доставки


~~~python
def run(
    self, batch=None, context=None, *, identifier: str | None = None
) -> AnalysisResult: ...
~~~

Результат — `result`. Явный raise — нет.

Операции с состоянием или данными — `db.execute, logging.getLogger('monitor').info, logging.getLogger('monitor').warning, notifier.deliver, repo.save`.

Места вызова по имени — [cli.cli](../../monitor/cli.py#L93-L285), [firewall.windows](../../monitor/firewall.py#L28-L52), [watch.tick](../../monitor/watch.py#L20-L87).

## monitor.response.ResponseManager

[monitor/response.py](../../monitor/response.py#L8-L37) · класс · Выбор и регистрация безопасного действия.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — ResponseDecision, ResponseResult.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/correlation.py](../../monitor/correlation.py).

Пример из [monitor/correlation.py](../../monitor/correlation.py#L228-L228)

~~~python
ResponseManager.execute
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

#### [decide](../../monitor/response.py#L10-L21) · публичный

Выбирает ResponseDecision по уровню


~~~python
@staticmethod def decide(r): ...
~~~

Результат — `ResponseDecision(r.level, action, advice)`. Явный raise — нет.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [execute](../../monitor/response.py#L24-L37) · публичный

Логирует и возвращает ResponseResult


~~~python
@staticmethod def execute(iid, d): ...
~~~

Результат — `ResponseResult(d, 'SIMULATED' if d.action == 'SIMULATE_BLOCK' else 'RECORDED')`. Явный raise — нет.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125), [correlation.correlate](../../monitor/correlation.py#L53-L244), [firewall.manual](../../monitor/firewall.py#L55-L128), [intelligence.__init__](../../monitor/intelligence.py#L102-L111).

## monitor.risk.RiskScorer

[monitor/risk.py](../../monitor/risk.py#L18-L110) · класс · Математика локального и совокупного риска.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c`.

Связанные типы в теле — RiskAssessment.

Создание — [correlation.__init__](../../monitor/correlation.py#L12-L16). Потребители в других модулях — [monitor/correlation.py](../../monitor/correlation.py).

Пример из [tests/test_release.py](../../tests/test_release.py#L176-L176)

~~~python
RiskScorer(Settings())
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_release.py](../../tests/test_release.py), [tests/test_risk_release.py](../../tests/test_risk_release.py).

#### [__init__](../../monitor/risk.py#L19-L20) · служебный

Инициализация состояния


~~~python
def __init__(self, c): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

#### [vt](../../monitor/risk.py#L23-L28) · публичный

Вычисляет балл VT или None


~~~python
@staticmethod def vt(data): ...
~~~

Результат — `100 * sqrt((s['malicious'] + 0.5 * s['suspicious']) / n)` / `None`. Явный raise — нет.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [vulnerability](../../monitor/risk.py#L31-L49) · публичный

Вычисляет балл уязвимости или None


~~~python
@staticmethod def vulnerability(v, weights=None): ...
~~~

Результат — `sum(weighted(values, weights or {'B': 50, 'E': 25, 'X': 15, 'K': 10}).values()) if values else None`. Явный raise — нет.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [local](../../monitor/risk.py#L51-L73) · публичный

Оценивает один сигнал или возвращает None


~~~python
def local(self, d, duration): ...
~~~

Результат — `min(100, self.c.scores[d.rule] + min(5, max(0, ratio - 1) * 5) + min(3, duration / 300) + min(2, (len(set(d.evidence)) - 1) / 100))` / `self.c.scores['severity' + str(min(n, 4))]` / `None`. Явный raise — нет.

Места вызова по имени — [cli.configure](../../monitor/cli.py#L37-L64), [cli.load_secrets](../../monitor/cli.py#L78-L90), [cli.cli](../../monitor/cli.py#L93-L285), [correlation.correlate](../../monitor/correlation.py#L53-L244).

#### [assess](../../monitor/risk.py#L75-L110) · публичный

Строит RiskAssessment из применимых факторов


~~~python
def assess(self, factors, applicable, quality, *, estimate_alert=False): ...
~~~

Результат — `RiskAssessment(…)`. Явный raise — нет.

Места вызова по имени — [correlation.correlate](../../monitor/correlation.py#L53-L244).

## monitor.settings.Strict

[monitor/settings.py](../../monitor/settings.py#L18-L21) · BaseModel · Общие ограничения валидируемых моделей.

Базы — BaseModel. Декораторы — нет.

Поля и константы

~~~python
model_config = ConfigDict(
    extra="forbid", allow_inf_nan=False, strict=True, hide_input_in_errors=True
)
~~~

Создание — базовая модель для наследования.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — нет явных упоминаний.

Пример в контексте вызывающего кода

~~~python
class Profile(Strict):
    name: str
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.settings.SoftwareProduct

[monitor/settings.py](../../monitor/settings.py#L24-L28) · Strict · Паспорт версии продукта в инвентаре.

Базы — Strict. Декораторы — нет.

Поля и константы

~~~python
vendor: str
product: str
version: str
cpe: str = ""
~~~

Создание — по полям модели.

Связанные типы в теле — Strict.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — нет явных упоминаний.

Пример в контексте вызывающего кода

~~~python
SoftwareProduct(vendor="demo", product="app", version="1")
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.settings.Asset

[monitor/settings.py](../../monitor/settings.py#L31-L40) · Strict · Инвентарная запись для IP.

Базы — Strict. Декораторы — нет.

Поля и константы

~~~python
ip: str
host: str = ""
purpose: str = ""
owner: str = ""
category: str = ""
cia: dict[str, str] = {}
exposure: Literal["public", "internal", "unknown"] = "unknown"
importance: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] = "UNKNOWN"
software: list[SoftwareProduct] = []
~~~

Создание — по полям модели.

Связанные типы в теле — SoftwareProduct, Strict.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/settings.py](../../monitor/settings.py#L312-L312)

~~~python
Asset.model_validate
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.settings.Budget

[monitor/settings.py](../../monitor/settings.py#L43-L47) · Strict · Пределы обращений провайдера.

Базы — Strict. Декораторы — нет.

Поля и константы

~~~python
minute: PositiveInt = 4
day: PositiveInt = 500
run: PositiveInt = 1
enabled: bool = True
~~~

Создание — по полям модели.

Связанные типы в теле — Strict.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/settings.py](../../monitor/settings.py#L170-L170)

~~~python
Budget()
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.settings.Visualization

[monitor/settings.py](../../monitor/settings.py#L50-L53) · Strict · Параметры PNG.

Базы — Strict. Декораторы — нет.

Поля и константы

~~~python
theme: Literal["light", "dark"] = "dark"
dpi: int = Field(default=300, ge=72, le=600)
language: Literal["ru"] = "ru"
~~~

Создание — по полям модели.

Связанные типы в теле — Strict.

Создание — [visualization.save_chart](../../monitor/visualization.py#L271-L294). Потребители в других модулях — [monitor/visualization.py](../../monitor/visualization.py).

Пример из [tests/test_visualization.py](../../tests/test_visualization.py#L54-L54)

~~~python
Visualization(theme=theme, dpi=80)
~~~

Тесты — [tests/test_visualization.py](../../tests/test_visualization.py).

## monitor.settings.Settings

[monitor/settings.py](../../monitor/settings.py#L61-L287) · Strict · Единая проверка пользовательского JSON.

Базы — Strict. Декораторы — нет.

Поля и константы

~~~python
overlap: int = Field(default=2000, ge=0, le=50000)
batch: PositiveInt = 5000
telegram: bool = False
webhook: bool = False
webhook_host: str = ""
notify_min: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
notify_limit: PositiveInt = 5
notify_retries: int = Field(default=1, ge=0, le=3)
template: str = "Suricata {id} {level}"
firewall_lab: bool = False
lab_networks: list[str] = []
min_confidence: float = Field(default=80, ge=0, le=100)
min_completeness: float = Field(default=75, ge=0, le=100)
extended: bool = False
file_logging: bool = True
log: str = "data/eve_training_v3.json"
output: str = "output"
database: str = "output/state.sqlite"
inventory: str = ""
fixture: str = ""
synthetic: bool = False
sensor: str = "local"
mode: Literal["OFFLINE", "ONLINE", "CACHE_ONLY", "REFRESH"] = "OFFLINE"
extraction: Literal["ALERTS", "ANOMALIES", "SUSPICIOUS", "ALL"] = "SUSPICIOUS"
allowlist: list[str] = []
denylist: list[str] = []
excluded_indicators: list[str] = []
trusted_domains: list[str] = []
trusted_networks: list[str] = []
protected_assets: list[str] = []
internal_domain_suffixes: list[str] = [
    "internal",
    "local",
    "localhost",
    "home.arpa",
    "test",
    "example",
    "invalid",
    "arpa",
    "corp",
    "lan",
    "onion",
]
detectors: dict[str, dict] = {}
priorities: list[str] = [
    "severity1",
    "severity2",
    "multiple",
    "dns_beaconing",
    "dns_dga",
    "high_entropy_domains",
    "horizontal_port_scan",
    "vertical_port_scan",
    "dns_flood_fixed_window",
    "dns_flood_sliding_window",
    "dns_nxdomain",
    "long_dns_names",
]
vuln_weights: dict[str, PositiveFloat] = {"B": 50, "E": 25, "X": 15, "K": 10}
scores: dict[str, float] = {
    "long_dns_names": 25,
    "high_entropy_domains": 40,
    "dns_flood_fixed_window": 45,
    "dns_flood_sliding_window": 45,
    "dns_nxdomain": 45,
    "vertical_port_scan": 55,
    "horizontal_port_scan": 60,
    "dns_dga": 65,
    "dns_beaconing": 75,
    "severity1": 90,
    "severity2": 65,
    "severity3": 40,
    "severity4": 20,
}
weights: dict[str, PositiveFloat] = {
    "S": 30,
    "T": 25,
    "V": 20,
    "A": 10,
    "C": 10,
    "H": 5,
}
confidence_weights: list[PositiveFloat] = [30, 25, 20, 15, 10]
asset_scores: dict[str, float] = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 100}
group_scores: list[float] = [0, 35, 60, 80, 100]
history_scores: list[float] = [0, 25, 50, 75, 100]
history_bounds: list[int] = [1, 2, 4, 10]
levels: list[float] = [25, 50, 75]
windows: dict[str, PositiveInt] = {
    "network": 300,
    "dns": 900,
    "scan": 300,
    "c2": 3600,
    "multi": 3600,
    "repeat": 86400,
    "history": 2592000,
}
max_bytes: PositiveInt = 67108864
max_line: PositiveInt = 1048576
max_events: PositiveInt = 120000
poll: PositiveFloat = 5
vt: Budget = Budget()
vulners: Budget = Budget(minute=1, day=10)
vt_url: Literal["https://www.virustotal.com/api/v3"] = (
    "https://www.virustotal.com/api/v3"
)
vulners_url: Literal["https://vulners.com/api"] = "https://vulners.com/api"
ttl: dict[str, PositiveInt] = {
    "ip": 86400,
    "domain": 86400,
    "hash": 604800,
    "cve": 86400,
    "software": 86400,
    "cpe": 86400,
    "not_found": 21600,
}
cache_limit: PositiveInt = 10000
retries: int = Field(default=3, ge=0, le=5)
delay: PositiveFloat = 1
multiplier: PositiveFloat = 2
max_delay: PositiveFloat = 30
connect: PositiveFloat = 5
read: PositiveFloat = 15
deadline: PositiveFloat = 60
response_bytes: PositiveInt = 10485760
failures: PositiveInt = 5
recovery: PositiveInt = 60
log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
log_bytes: PositiveInt = 5000000
backups: PositiveInt = 5
retention_days: PositiveInt = 30
console: bool = True
color: bool = True
charts: bool = True
visualization: Visualization = Field(default_factory=Visualization)
~~~

Создание — по полям модели.

Связанные типы в теле — Budget, Strict, Visualization.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/cli.py](../../monitor/cli.py).

Пример из [tests/test_configuration.py](../../tests/test_configuration.py#L29-L29)

~~~python
Settings(log=str(path))
~~~

Тесты — [tests/test_configuration.py](../../tests/test_configuration.py), [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py), [tests/test_json_environment.py](../../tests/test_json_environment.py), [tests/test_release.py](../../tests/test_release.py), [tests/test_release_channels.py](../../tests/test_release_channels.py), [tests/test_risk_release.py](../../tests/test_risk_release.py), [tests/test_visualization.py](../../tests/test_visualization.py).

#### [validate_options](../../monitor/settings.py#L206-L287) · публичный

Проверяет взаимосвязи и возвращает модель


~~~python
@model_validator(mode='after') def validate_options(self): ...
~~~

Результат — `self`. Явный raise — ValueError.

Операции с состоянием или данными — `self.template.replace, self.template.replace('{id}', '').replace`.

## monitor.store.IncidentRepository

[monitor/store.py](../../monitor/store.py#L35-L157) · класс · Жизненный цикл и история в SQLite.

Базы — object. Декораторы — нет.

Состояние экземпляра — `c, db, source`.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [commands.admin](../../monitor/commands.py#L16-L125), [pipeline.run](../../monitor/pipeline.py#L44-L176), [watch.tick](../../monitor/watch.py#L20-L87). Потребители в других модулях — [monitor/commands.py](../../monitor/commands.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/watch.py](../../monitor/watch.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L92-L92)

~~~python
IncidentRepository(db, cfg)
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py).

#### [__init__](../../monitor/store.py#L36-L42) · служебный

Инициализация состояния


~~~python
def __init__(self, db, c): ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Операции с состоянием или данными — `db.execute, db.executescript`.

#### [previous](../../monitor/store.py#L44-L66) · публичный

Возвращает числа связанных и недавних дел


~~~python
def previous(self, iid, asset, start, keys, rules): ...
~~~

Результат — `(related, recent)`. Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

#### [save](../../monitor/store.py#L68-L120) · публичный

Записывает снимок и связанные строки в транзакции


~~~python
def save(self, r): ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Операции с состоянием или данными — `db.execute`.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176), [reporting.documents](../../monitor/reporting.py#L167-L261).

#### [latest](../../monitor/store.py#L122-L128) · публичный

Декодирует последний снимок


~~~python
def latest(self): ...
~~~

Результат — `json.loads(row[0])`. Явный raise — ValueError.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125).

#### [change](../../monitor/store.py#L130-L143) · публичный

Меняет статус в двух представлениях и пишет историю


~~~python
def change(self, iid, status): ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125).

#### [backup](../../monitor/store.py#L145-L150) · публичный

Копирует БД в новый файл


~~~python
def backup(self, path): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `p.open, self.db.backup`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125), [store.backup](../../monitor/store.py#L145-L150).

#### [cleanup](../../monitor/store.py#L152-L157) · публичный

Удаляет старые снимки


~~~python
def cleanup(self): ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `self.db.execute`.

Места вызова по имени — [commands.admin](../../monitor/commands.py#L16-L125).

## monitor.vulners.VulnersClient

[monitor/vulners.py](../../monitor/vulners.py#L16-L40) · класс · Один запрос аудита CVE или продукта.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L210-L210)

~~~python
VulnersClient.lookup
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_json_environment.py](../../tests/test_json_environment.py).

#### [lookup](../../monitor/vulners.py#L18-L40) · публичный

Получает ответ для одного индикатора


~~~python
@staticmethod def lookup(i, c, key, end): ...
~~~

Результат — `bounded(session, 'POST', c.vulners_url + '/v4/audit/' + endpoint, c, end, headers={'X-Api-Key': key}, json=body)`. Явный raise — нет.

Места вызова по имени — [pipeline.run](../../monitor/pipeline.py#L44-L176).

## monitor.vulners.Vulnerability

[monitor/vulners.py](../../monitor/vulners.py#L44-L51) · dataclass · Метрики одной CVE и применимость.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
cve: str
applicable: bool
cvss: float | None
epss: float | None
exploit: bool | None
known: bool | None
details: dict
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [vulners.normalize](../../monitor/vulners.py#L116-L199). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/vulners.py](../../monitor/vulners.py#L189-L197)

~~~python
Vulnerability(
    code,
    matched is not None,
    number(cv.get("score", cv.get("baseScore")), 10),
    number(epss.get("score", epss.get("epss")), 1),
    x if type(x) is bool else None,
    known if type(known) is bool else None,
    details,
)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.vulners.VulnersReport

[monitor/vulners.py](../../monitor/vulners.py#L55-L56) · dataclass · Набор проверенных записей Vulners.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
vulnerabilities: tuple[Vulnerability, ...]
~~~

Создание — по полям выше.

Связанные типы в теле — Vulnerability.

Создание — [vulners.normalize](../../monitor/vulners.py#L116-L199). Потребители в других модулях — нет явных упоминаний.

Пример из [monitor/vulners.py](../../monitor/vulners.py#L199-L199)

~~~python
VulnersReport(tuple(out))
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## monitor.vulners.VulnersNormalizer

[monitor/vulners.py](../../monitor/vulners.py#L114-L199) · класс · Проверка соответствия продукта и извлечение метрик.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — Vulnerability, VulnersReport.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример из [tests/test_extended.py](../../tests/test_extended.py#L187-L187)

~~~python
VulnersNormalizer.normalize
~~~

Тесты — [tests/test_extended.py](../../tests/test_extended.py), [tests/test_integration.py](../../tests/test_integration.py), [tests/test_vulners_epss.py](../../tests/test_vulners_epss.py).

#### [normalize](../../monitor/vulners.py#L116-L199) · публичный

Проверяет и преобразует ответ в модель провайдера


~~~python
@staticmethod def normalize(i, payload): ...
~~~

Результат — `VulnersReport(tuple(out))`. Явный raise — ValueError.

Операции с состоянием или данными — `details.update, out.append`.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [events.batch](../../monitor/events.py#L162-L172), [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.decode](../../monitor/intelligence.py#L264-L271).

## suricata.analyzer.SuricataLogAnalyzer

[suricata/analyzer.py](../../suricata/analyzer.py#L22-L711) · класс · Статистика и девять эвристик над таблицей событий.

Базы — object. Декораторы — нет.

Поля и константы

~~~python
_DOMAIN_LABEL = re.compile("[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
~~~

Состояние экземпляра — `_dataframe`.

Связанные типы в теле — DnsMessageType, DnsResponseCode, EventType, LogColumnName, TransportProtocol.

Создание — [events.analyze](../../monitor/events.py#L208-L315). Потребители в других модулях — [monitor/events.py](../../monitor/events.py), [suricata/__init__.py](../../suricata/__init__.py).

Пример из [tests/test_release.py](../../tests/test_release.py#L104-L104)

~~~python
SuricataLogAnalyzer(df)
~~~

Тесты — [tests/test_analyzer.py](../../tests/test_analyzer.py), [tests/test_dns_detectors.py](../../tests/test_dns_detectors.py), [tests/test_enums.py](../../tests/test_enums.py), [tests/test_port_scanning.py](../../tests/test_port_scanning.py), [tests/test_release.py](../../tests/test_release.py), [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py), [tests/test_training_log.py](../../tests/test_training_log.py).

#### [__init__](../../suricata/analyzer.py#L27-L38) · служебный

Сохраняет копию нормализованного журнала.


~~~python
def __init__(self, dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

#### [_isolated](../../suricata/analyzer.py#L41-L52) · внутренний

Копирует таблицу с изоляцией вложенных данных


~~~python
@staticmethod def _isolated(frame: pd.DataFrame) -> pd.DataFrame: ...
~~~

Результат — `result`. Явный raise — нет.

Места вызова по имени — [analyzer.__init__](../../suricata/analyzer.py#L27-L38), [analyzer.get_events_by_type](../../suricata/analyzer.py#L59-L65).

#### [get_event_statistics](../../suricata/analyzer.py#L54-L57) · публичный

Возвращает количество событий каждого типа.


~~~python
def get_event_statistics(self) -> dict[str, int]: ...
~~~

Результат — `cast(dict[str, int], event_types.value_counts().to_dict())`. Явный raise — нет.

#### [get_events_by_type](../../suricata/analyzer.py#L59-L65) · публичный

Возвращает копию событий по строке или элементу EventType.


~~~python
def get_events_by_type(self, event_type: str) -> pd.DataFrame: ...
~~~

Результат — `self._isolated(self._dataframe.loc[mask])`. Явный raise — TypeError.

Места вызова по имени — [analyzer.get_alerts](../../suricata/analyzer.py#L67-L69), [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [get_alerts](../../suricata/analyzer.py#L67-L69) · публичный

Возвращает предупреждения Suricata.


~~~python
def get_alerts(self) -> pd.DataFrame: ...
~~~

Результат — `self.get_events_by_type(EventType.ALERT)`. Явный raise — нет.

Места вызова по имени — [analyzer.analyze](../../suricata/analyzer.py#L125-L131).

#### [get_top_source_ips](../../suricata/analyzer.py#L71-L73) · публичный

Возвращает наиболее частые IP-адреса источников.


~~~python
def get_top_source_ips(self, limit: int = 5) -> dict[str, int]: ...
~~~

Результат — `self._get_top_values(LogColumnName.SOURCE_IP, limit)`. Явный raise — нет.

#### [get_top_destination_ips](../../suricata/analyzer.py#L75-L77) · публичный

Возвращает наиболее частые IP-адреса назначения.


~~~python
def get_top_destination_ips(self, limit: int = 5) -> dict[str, int]: ...
~~~

Результат — `self._get_top_values(LogColumnName.DESTINATION_IP, limit)`. Явный raise — нет.

#### [detect_dns_anomalies](../../suricata/analyzer.py#L79-L106) · публичный

Выявляет аномалии DNS-трафика и возвращает результаты всех детекторов.


~~~python
def detect_dns_anomalies(self, settings=None) -> dict[str, pd.DataFrame]: ...
~~~

Результат — `{'long_dns_names': self._detect_long_dns_names(…)`. Явный raise — нет.

Места вызова по имени — [analyzer.analyze](../../suricata/analyzer.py#L125-L131).

#### [detect_port_scanning](../../suricata/analyzer.py#L108-L123) · публичный

Выявляет признаки вертикального и горизонтального сканирования портов.


~~~python
def detect_port_scanning(self, settings=None) -> dict[str, pd.DataFrame]: ...
~~~

Результат — `{'vertical_port_scan': self._detect_vertical_port_scan(…)`. Явный raise — нет.

Места вызова по имени — [analyzer.analyze](../../suricata/analyzer.py#L125-L131).

#### [analyze](../../suricata/analyzer.py#L125-L131) · публичный

Единый запуск правил и сигнатур.


~~~python
def analyze(self, settings=None): ...
~~~

Результат — `self.detect_dns_anomalies(settings) | self.detect_port_scanning(settings) | {'alert': self.get_alerts()}`. Явный raise — нет.

Места вызова по имени — [events.analyze](../../monitor/events.py#L208-L315), [pipeline.run](../../monitor/pipeline.py#L44-L176).

#### [_validate_dataframe](../../suricata/analyzer.py#L134-L137) · внутренний

Проверяет тип входной таблицы.


~~~python
@staticmethod def _validate_dataframe(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError.

Места вызова по имени — [analyzer.__init__](../../suricata/analyzer.py#L27-L38), [analyzer._select_dns_messages](../../suricata/analyzer.py#L200-L217), [analyzer._prepare_dns_questions](../../suricata/analyzer.py#L242-L274), [analyzer._prepare_tcp_flows](../../suricata/analyzer.py#L586-L619).

#### [_validate_columns](../../suricata/analyzer.py#L140-L144) · внутренний

Проверяет наличие обязательных столбцов.


~~~python
@staticmethod def _validate_columns(dataframe: pd.DataFrame, *columns: str) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — KeyError.

Места вызова по имени — [analyzer.__init__](../../suricata/analyzer.py#L27-L38), [analyzer._get_top_values](../../suricata/analyzer.py#L191-L197), [analyzer._timed_dns_rows](../../suricata/analyzer.py#L277-L293), [analyzer._prepare_tcp_flows](../../suricata/analyzer.py#L586-L619).

#### [_validate_integer](../../suricata/analyzer.py#L147-L155) · внутренний

Проверяет тип и нижнюю границу целого параметра.


~~~python
@staticmethod def _validate_integer(name: str, value: int, minimum: int=1) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Места вызова по имени — [analyzer._get_top_values](../../suricata/analyzer.py#L191-L197), [analyzer._detect_long_dns_names](../../suricata/analyzer.py#L303-L318), [analyzer._detect_dns_flood_fixed_window](../../suricata/analyzer.py#L360-L379), [analyzer._detect_dns_flood_sliding_window](../../suricata/analyzer.py#L382-L413).

#### [_validate_real](../../suricata/analyzer.py#L158-L166) · внутренний

Проверяет, что параметр является конечным числом.


~~~python
@staticmethod def _validate_real(name: str, value: float) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Места вызова по имени — [analyzer._validate_ratio](../../suricata/analyzer.py#L169-L173), [analyzer._detect_high_entropy_domains](../../suricata/analyzer.py#L335-L357), [analyzer._detect_dns_beaconing](../../suricata/analyzer.py#L513-L583).

#### [_validate_ratio](../../suricata/analyzer.py#L169-L173) · внутренний

Проверяет порог доли в диапазоне (0, 1].


~~~python
@classmethod def _validate_ratio(cls, name: str, value: float) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Места вызова по имени — [analyzer._detect_dns_dga](../../suricata/analyzer.py#L416-L461), [analyzer._detect_dns_nxdomain](../../suricata/analyzer.py#L464-L510).

#### [_parse_window](../../suricata/analyzer.py#L176-L189) · внутренний

Преобразует строку в положительный временной интервал.


~~~python
@staticmethod def _parse_window(window: str) -> pd.Timedelta: ...
~~~

Результат — `interval`. Явный raise — TypeError, ValueError.

Места вызова по имени — [analyzer._detect_dns_flood_fixed_window](../../suricata/analyzer.py#L360-L379), [analyzer._detect_dns_flood_sliding_window](../../suricata/analyzer.py#L382-L413), [analyzer._detect_dns_dga](../../suricata/analyzer.py#L416-L461), [analyzer._detect_dns_nxdomain](../../suricata/analyzer.py#L464-L510).

#### [_get_top_values](../../suricata/analyzer.py#L191-L197) · внутренний

Возвращает наиболее частые значения столбца.


~~~python
def _get_top_values(self, column: str, limit: int) -> dict[str, int]: ...
~~~

Результат — `cast(dict[str, int], self._dataframe[column].value_counts().head(limit).to_dict())`. Явный raise — нет.

Места вызова по имени — [analyzer.get_top_source_ips](../../suricata/analyzer.py#L71-L73), [analyzer.get_top_destination_ips](../../suricata/analyzer.py#L75-L77).

#### [_select_dns_messages](../../suricata/analyzer.py#L200-L217) · внутренний

Отбирает самостоятельные DNS-сообщения v3 заданного направления.


~~~python
@classmethod def _select_dns_messages(cls, dataframe: pd.DataFrame, message_type: DnsMessageType) -> pd.DataFrame: ...
~~~

Результат — `dataframe.loc[mask]` / `dataframe.iloc[:0]`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106), [analyzer._detect_long_dns_names](../../suricata/analyzer.py#L303-L318), [analyzer._detect_high_entropy_domains](../../suricata/analyzer.py#L335-L357), [analyzer._detect_dns_flood_fixed_window](../../suricata/analyzer.py#L360-L379).

#### [_normalize_domain_name](../../suricata/analyzer.py#L220-L239) · внутренний

Приводит DNS-имя к нижнему регистру и убирает конечную точку.


~~~python
@classmethod def _normalize_domain_name(cls, value: object) -> str | None: ...
~~~

Результат — `domain` / `None`. Явный raise — нет.

#### [_prepare_dns_questions](../../suricata/analyzer.py#L242-L274) · внутренний

Разворачивает вопросы, сохраняя индекс и поля исходного события.


~~~python
@classmethod def _prepare_dns_questions(cls, dataframe: pd.DataFrame) -> pd.DataFrame: ...
~~~

Результат — `prepared.loc[names.notna()]` / `dataframe.iloc[:0].assign(**empty_fields)`. Явный raise — нет.

Места вызова по имени — [events.match_group](../../monitor/events.py#L179-L205), [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106), [analyzer._detect_long_dns_names](../../suricata/analyzer.py#L303-L318), [analyzer._detect_high_entropy_domains](../../suricata/analyzer.py#L335-L357).

#### [_timed_dns_rows](../../suricata/analyzer.py#L277-L293) · внутренний

Отбирает сообщения с указанными временем и адресом клиента.


~~~python
@classmethod def _timed_dns_rows(cls, messages: pd.DataFrame, client_column: str) -> pd.DataFrame: ...
~~~

Результат — `messages.loc[valid_client & messages[timestamp].notna()]` / `empty` / `messages`. Явный raise — нет.

Места вызова по имени — [analyzer._detect_dns_flood_fixed_window](../../suricata/analyzer.py#L360-L379), [analyzer._detect_dns_flood_sliding_window](../../suricata/analyzer.py#L382-L413), [analyzer._detect_dns_dga](../../suricata/analyzer.py#L416-L461), [analyzer._detect_dns_nxdomain](../../suricata/analyzer.py#L464-L510).

#### [_nonblank_strings](../../suricata/analyzer.py#L296-L300) · внутренний

Строит булеву маску непустых строк, включая категориальные столбцы.


~~~python
@staticmethod def _nonblank_strings(values: pd.Series) -> pd.Series: ...
~~~

Результат — `values.map(lambda value: isinstance(value, str) and bool(value.strip())).eq(True)`. Явный raise — нет.

Места вызова по имени — [analyzer._timed_dns_rows](../../suricata/analyzer.py#L277-L293), [analyzer._prepare_tcp_flows](../../suricata/analyzer.py#L586-L619).

#### [_detect_long_dns_names](../../suricata/analyzer.py#L303-L318) · внутренний

Выявляет DNS-запросы с длинными доменными именами.


~~~python
@classmethod def _detect_long_dns_names(cls, dataframe: pd.DataFrame, threshold: int=50, *, prepared: pd.DataFrame | None=None) -> pd.DataFrame: ...
~~~

Результат — `questions.assign(domain_length=lengths).loc[matches]`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_calculate_entropy](../../suricata/analyzer.py#L321-L332) · внутренний

Вычисляет энтропию Шеннона для строки.


~~~python
@staticmethod def _calculate_entropy(value: str) -> float: ...
~~~

Результат — `entropy` / `0.0`. Явный raise — TypeError.

#### [_detect_high_entropy_domains](../../suricata/analyzer.py#L335-L357) · внутренний

Выявляет DNS-запросы с высокой энтропией первой метки имени.


~~~python
@classmethod def _detect_high_entropy_domains(cls, dataframe: pd.DataFrame, threshold: float=4.0, *, prepared: pd.DataFrame | None=None) -> pd.DataFrame: ...
~~~

Результат — `questions.assign(dns_label=labels, domain_entropy=entropies).loc[entropies.ge(threshold)]`. Явный raise — ValueError.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_detect_dns_flood_fixed_window](../../suricata/analyzer.py#L360-L379) · внутренний

Выявляет всплески числа DNS-запросов в фиксированных окнах.


~~~python
@classmethod def _detect_dns_flood_fixed_window(cls, dataframe: pd.DataFrame, threshold: int=100, window: str='1min') -> pd.DataFrame: ...
~~~

Результат — `counts.loc[counts['request_count'].ge(threshold)].copy()`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_detect_dns_flood_sliding_window](../../suricata/analyzer.py#L382-L413) · внутренний

Выявляет всплески числа DNS-запросов в скользящем окне.


~~~python
@classmethod def _detect_dns_flood_sliding_window(cls, dataframe: pd.DataFrame, threshold: int=100, window: str='1min') -> pd.DataFrame: ...
~~~

Результат — `counts.loc[counts['request_count'].ge(threshold)].copy()` / `requests[[client, timestamp]].assign(request_count=pd.Series(dtype='int64'))`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_detect_dns_dga](../../suricata/analyzer.py#L416-L461) · внутренний

Выявляет окна с высокой долей уникальных доменных имён.


~~~python
@classmethod def _detect_dns_dga(cls, dataframe: pd.DataFrame, min_unique_domains: int=50, unique_ratio_threshold: float=0.8, window: str='1min') -> pd.DataFrame: ...
~~~

Результат — `counts.loc[matches].copy()`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_detect_dns_nxdomain](../../suricata/analyzer.py#L464-L510) · внутренний

Выявляет аномально высокую долю ответов NXDOMAIN.


~~~python
@classmethod def _detect_dns_nxdomain(cls, dataframe: pd.DataFrame, min_nxdomain_count: int=20, nxdomain_ratio_threshold: float=0.5, window: str='1min') -> pd.DataFrame: ...
~~~

Результат — `counts.loc[matches].copy()`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_detect_dns_beaconing](../../suricata/analyzer.py#L513-L583) · внутренний

Выявляет периодические DNS-запросы по коэффициенту вариации интервалов.


~~~python
@classmethod def _detect_dns_beaconing(cls, dataframe: pd.DataFrame, min_request_count: int=10, min_mean_interval: float=5.0, max_coefficient_variation: float=0.1) -> pd.DataFrame: ...
~~~

Результат — `aggregated_df.loc[matches].copy()`. Явный raise — ValueError.

Места вызова по имени — [analyzer.detect_dns_anomalies](../../suricata/analyzer.py#L79-L106).

#### [_prepare_tcp_flows](../../suricata/analyzer.py#L586-L619) · внутренний

Отбирает и подготавливает TCP-потоки для анализа.


~~~python
@classmethod def _prepare_tcp_flows(cls, dataframe: pd.DataFrame) -> pd.DataFrame: ...
~~~

Результат — `tcp_df.loc[valid_source & valid_destination].copy()` / `flow_df.copy()` / `tcp_df.copy()`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_port_scanning](../../suricata/analyzer.py#L108-L123), [analyzer._detect_vertical_port_scan](../../suricata/analyzer.py#L622-L667), [analyzer._detect_horizontal_port_scan](../../suricata/analyzer.py#L670-L711).

#### [_detect_vertical_port_scan](../../suricata/analyzer.py#L622-L667) · внутренний

Выявляет признаки вертикального сканирования портов.


~~~python
@classmethod def _detect_vertical_port_scan(cls, dataframe: pd.DataFrame, min_unique_ports: int=20, window: str='1min', *, prepared: pd.DataFrame | None=None) -> pd.DataFrame: ...
~~~

Результат — `aggregated_df.loc[matches].copy()` / `pd.DataFrame(columns=[col_src_ip, col_dest_ip, col_flow_start, 'flow_count', 'unique_port_count'])`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_port_scanning](../../suricata/analyzer.py#L108-L123).

#### [_detect_horizontal_port_scan](../../suricata/analyzer.py#L670-L711) · внутренний

Выявляет признаки горизонтального сканирования портов.


~~~python
@classmethod def _detect_horizontal_port_scan(cls, dataframe: pd.DataFrame, min_unique_hosts: int=20, window: str='1min', *, prepared: pd.DataFrame | None=None) -> pd.DataFrame: ...
~~~

Результат — `aggregated_df.loc[matches].copy()` / `pd.DataFrame(columns=[col_src_ip, col_dest_port, col_flow_start, 'flow_count', 'unique_host_count'])`. Явный raise — нет.

Места вызова по имени — [analyzer.detect_port_scanning](../../suricata/analyzer.py#L108-L123).

## suricata.normalizer.SuricataLogNormalizer

[suricata/normalizer.py](../../suricata/normalizer.py#L12-L223) · класс · Преобразование вложенных объектов и типов в таблицу.

Базы — object. Декораторы — нет.

Поля и константы

~~~python
COLUMN_DTYPES: ClassVar[dict[str, str]] = {
    LogColumnName.FLOW_ID.value: "UInt64",
    LogColumnName.TX_ID.value: "UInt64",
    LogColumnName.SOURCE_PORT.value: "UInt16",
    LogColumnName.DESTINATION_PORT.value: "UInt16",
    LogColumnName.HTTP_STATUS.value: "UInt16",
    LogColumnName.ALERT_GID.value: "UInt32",
    LogColumnName.ALERT_SIGNATURE_ID.value: "UInt32",
    LogColumnName.ALERT_REVISION.value: "UInt32",
    LogColumnName.ALERT_SEVERITY.value: "UInt8",
    LogColumnName.DNS_VERSION.value: "UInt8",
    LogColumnName.DNS_ID.value: "UInt16",
    LogColumnName.DNS_TX_ID.value: "UInt64",
    LogColumnName.DNS_OPCODE.value: "UInt8",
    LogColumnName.FLOW_PKTS_TOSERVER.value: "UInt64",
    LogColumnName.FLOW_PKTS_TOCLIENT.value: "UInt64",
    LogColumnName.FLOW_BYTES_TOSERVER.value: "UInt64",
    LogColumnName.FLOW_BYTES_TOCLIENT.value: "UInt64",
}
~~~

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — DnsMessageType, EventType, LogColumnName.

Создание — [events.normalize](../../monitor/events.py#L80-L176). Потребители в других модулях — [monitor/events.py](../../monitor/events.py), [suricata/__init__.py](../../suricata/__init__.py).

Пример из [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py#L50-L50)

~~~python
SuricataLogNormalizer()
~~~

Тесты — [tests/test_enums.py](../../tests/test_enums.py), [tests/test_normalizer.py](../../tests/test_normalizer.py), [tests/test_release.py](../../tests/test_release.py), [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py), [tests/test_training_log.py](../../tests/test_training_log.py).

#### [normalize](../../suricata/normalizer.py#L35-L45) · публичный

Подготавливает данные из журнала Suricata к анализу.


~~~python
def normalize(self, dataframe: pd.DataFrame) -> pd.DataFrame: ...
~~~

Результат — `normalized_df`. Явный raise — нет.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [events.batch](../../monitor/events.py#L162-L172), [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.decode](../../monitor/intelligence.py#L264-L271).

#### [_validate_dataframe](../../suricata/normalizer.py#L48-L54) · внутренний

Проверяет корректность DataFrame.


~~~python
@staticmethod def _validate_dataframe(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Места вызова по имени — [analyzer.__init__](../../suricata/analyzer.py#L27-L38), [analyzer._select_dns_messages](../../suricata/analyzer.py#L200-L217), [analyzer._prepare_dns_questions](../../suricata/analyzer.py#L242-L274), [analyzer._prepare_tcp_flows](../../suricata/analyzer.py#L586-L619).

#### [_flatten_events](../../suricata/normalizer.py#L57-L68) · внутренний

Раскрывает вложенные словари журнала Suricata.


~~~python
@staticmethod def _flatten_events(dataframe: pd.DataFrame) -> pd.DataFrame: ...
~~~

Результат — `pd.DataFrame(flattened_records, index=dataframe.index, dtype=object)`. Явный raise — нет.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

#### [_flatten_dict](../../suricata/normalizer.py#L71-L88) · внутренний

Рекурсивно раскрывает вложенные словари.


~~~python
@staticmethod def _flatten_dict(data: dict[str, Any], parent_key: str='') -> dict[str, Any]: ...
~~~

Результат — `result`. Явный raise — ValueError.

Операции с состоянием или данными — `result.update`.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [normalizer._flatten_events](../../suricata/normalizer.py#L57-L68), [normalizer._flatten_dict](../../suricata/normalizer.py#L71-L88).

#### [_normalize_data_types](../../suricata/normalizer.py#L90-L117) · внутренний

Приводит целые числа EVE к типам pandas без округления.


~~~python
def _normalize_data_types(self, dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

#### [_validate_dns_version](../../suricata/normalizer.py#L120-L145) · внутренний

Отклоняет события DNS в устаревшем формате v1 или v2.


~~~python
@staticmethod def _validate_dns_version(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

#### [_normalize_string_columns](../../suricata/normalizer.py#L148-L158) · внутренний

Преобразует строковые столбцы в тип string.


~~~python
@staticmethod def _normalize_string_columns(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

#### [_normalize_timestamp](../../suricata/normalizer.py#L161-L187) · внутренний

Нормализует указанные временные метки в UTC, сохраняя пропуски.


~~~python
@staticmethod def _normalize_timestamp(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

#### [_normalize_dns_endpoints](../../suricata/normalizer.py#L190-L223) · внутренний

Определяет IP-адреса DNS-клиента и сервера по типу сообщения.


~~~python
@staticmethod def _normalize_dns_endpoints(dataframe: pd.DataFrame) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Места вызова по имени — [normalizer.normalize](../../suricata/normalizer.py#L35-L45).

## suricata.reader.SuricataLogReader

[suricata/reader.py](../../suricata/reader.py#L13-L117) · класс · Самостоятельное строгое чтение файла целиком.

Базы — object. Декораторы — нет.

Состояние экземпляра — `_dataframe_log, _path_suricata_log`.

Связанные типы в теле — LogColumnName.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [suricata/__init__.py](../../suricata/__init__.py).

Пример из [tests/test_reader.py](../../tests/test_reader.py#L32-L32)

~~~python
SuricataLogReader(log_path.name if relative else str(log_path))
~~~

Тесты — [tests/test_enums.py](../../tests/test_enums.py), [tests/test_reader.py](../../tests/test_reader.py), [tests/test_threat_intelligence_log.py](../../tests/test_threat_intelligence_log.py), [tests/test_training_log.py](../../tests/test_training_log.py).

#### [__init__](../../suricata/reader.py#L16-L28) · служебный

Формирует путь до журнала и загружает его при создании объекта.


~~~python
def __init__(self, path_suricata_log: str) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — FileNotFoundError.

#### [event_types](../../suricata/reader.py#L31-L41) · публичный

Возвращает список уникальных типов событий в журнале Suricata.


~~~python
@property def event_types(self) -> list[str]: ...
~~~

Результат — `self._dataframe_log[column_name].dropna().unique().tolist()` / `[]`. Явный raise — KeyError.

#### [is_empty](../../suricata/reader.py#L44-L46) · публичный

Проверяет, является ли журнал Suricata пустым.


~~~python
@property def is_empty(self) -> bool: ...
~~~

Результат — `self.event_count == 0`. Явный raise — нет.

#### [columns](../../suricata/reader.py#L49-L51) · публичный

Возвращает список имен столбцов журнала Suricata.


~~~python
@property def columns(self) -> list[str]: ...
~~~

Результат — `self._dataframe_log.columns.tolist()`. Явный raise — нет.

#### [event_count](../../suricata/reader.py#L54-L56) · публичный

Возвращает количество событий в журнале Suricata.


~~~python
@property def event_count(self) -> int: ...
~~~

Результат — `len(self._dataframe_log)`. Явный raise — нет.

#### [path_suricata_log](../../suricata/reader.py#L59-L61) · публичный

Возвращает абсолютный путь до журнала Suricata.


~~~python
@property def path_suricata_log(self) -> Path: ...
~~~

Результат — `self._path_suricata_log`. Явный raise — нет.

#### [dataframe_log_copy](../../suricata/reader.py#L64-L71) · публичный

Возвращает копию журнала Suricata в виде таблицы pandas.


~~~python
@property def dataframe_log_copy(self) -> pd.DataFrame: ...
~~~

Результат — `pd.DataFrame(records, index=self._dataframe_log.index, dtype=object)`. Явный raise — нет.

#### [_reject_json_constant](../../suricata/reader.py#L74-L76) · внутренний

Отклоняет не предусмотренные JSON числовые константы.


~~~python
@staticmethod def _reject_json_constant(value: str) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — ValueError.

#### [_read_events](../../suricata/reader.py#L78-L117) · внутренний

Читает журнал JSON Lines с указанием строки при ошибке.


~~~python
def _read_events(self) -> pd.DataFrame: ...
~~~

Результат — `pd.DataFrame(events, dtype=object)`. Явный raise — UnicodeDecodeError, ValueError, json.JSONDecodeError.

Операции с состоянием или данными — `events.append, self._path_suricata_log.open`.

Места вызова по имени — [reader.__init__](../../suricata/reader.py#L16-L28).

## virustotal.client.VirusTotalClient

[virustotal/client.py](../../virustotal/client.py#L23-L284) · класс · Сессионный клиент чтения существующих отчётов VT.

Базы — object. Декораторы — нет.

Состояние экземпляра — `_configuration, _session, _timeout`.

Связанные типы в теле — VirusTotalConfiguration.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py), [virustotal/__init__.py](../../virustotal/__init__.py).

Пример из [tests/test_virustotal_client.py](../../tests/test_virustotal_client.py#L52-L52)

~~~python
VirusTotalClient(vt_configuration, timeout=1.25)
~~~

Тесты — [tests/test_virustotal_client.py](../../tests/test_virustotal_client.py).

#### [__init__](../../virustotal/client.py#L26-L64) · служебный

Инициализация клиента VirusTotal.


~~~python
def __init__(
    self, configuration: VirusTotalConfiguration, timeout: float = 10.0
) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — TypeError, ValueError.

Операции с состоянием или данными — `self._session.headers.update`.

#### [_validate_ip](../../virustotal/client.py#L67-L76) · внутренний

Проверяет и нормализует IP-адрес.


~~~python
@staticmethod def _validate_ip(ip: str) -> str: ...
~~~

Результат — `str(ip_obj)`. Явный raise — TypeError, ValueError.

Места вызова по имени — [client.get_ip_report](../../virustotal/client.py#L240-L250).

#### [_validate_domain](../../virustotal/client.py#L79-L106) · внутренний

Проверяет и нормализует доменное имя.


~~~python
@staticmethod def _validate_domain(domain: str) -> str: ...
~~~

Результат — `normalized_domain`. Явный raise — TypeError, ValueError.

Места вызова по имени — [client.get_domain_report](../../virustotal/client.py#L252-L258).

#### [_validate_hash](../../virustotal/client.py#L109-L125) · внутренний

Проверяет и нормализует хеш файла.


~~~python
@staticmethod def _validate_hash(file_hash: str) -> str: ...
~~~

Результат — `file_hash`. Явный raise — TypeError, ValueError.

Места вызова по имени — [client.get_file_report](../../virustotal/client.py#L260-L266).

#### [_parse_api_url](../../virustotal/client.py#L128-L144) · внутренний

Проверяет исходный URL и разбирает адрес VirusTotal.


~~~python
@staticmethod def _parse_api_url(url: str) -> SplitResult: ...
~~~

Результат — `parsed_url`. Явный raise — TypeError, ValueError.

Места вызова по имени — [intelligence._request](../../monitor/intelligence.py#L83-L85), [client._report_url](../../virustotal/client.py#L146-L152), [client._request](../../virustotal/client.py#L154-L238).

#### [_report_url](../../virustotal/client.py#L146-L152) · внутренний

Проверяет базовый эндпоинт и добавляет нормализованный индикатор.


~~~python
def _report_url(self, base_url: str, collection: str, indicator: str) -> str: ...
~~~

Результат — `f'https://{parsed_url.netloc.lower()}{path}/{indicator}'`. Явный raise — ValueError.

Места вызова по имени — [client.get_ip_report](../../virustotal/client.py#L240-L250), [client.get_domain_report](../../virustotal/client.py#L252-L258), [client.get_file_report](../../virustotal/client.py#L260-L266).

#### [_request](../../virustotal/client.py#L154-L238) · внутренний

Выполняет GET-запрос одиночного отчёта VirusTotal API v3.


~~~python
def _request(self, url: str) -> dict[str, Any] | None: ...
~~~

Результат — `payload` / `None`. Явный raise — ValueError, requests.exceptions.HTTPError.

Операции с состоянием или данными — `logger.warning`.

Места вызова по имени — [client.get_ip_report](../../virustotal/client.py#L240-L250), [client.get_domain_report](../../virustotal/client.py#L252-L258), [client.get_file_report](../../virustotal/client.py#L260-L266).

#### [get_ip_report](../../virustotal/client.py#L240-L250) · публичный

Получает отчёт VirusTotal об IP-адресе.


~~~python
def get_ip_report(self, ip: str) -> dict[str, Any] | None: ...
~~~

Результат — `self._request(full_url)`. Явный raise — ValueError.

#### [get_domain_report](../../virustotal/client.py#L252-L258) · публичный

Получает отчёт VirusTotal о доменном имени.


~~~python
def get_domain_report(self, domain: str) -> dict[str, Any] | None: ...
~~~

Результат — `self._request(full_url)`. Явный raise — нет.

#### [get_file_report](../../virustotal/client.py#L260-L266) · публичный

Получает отчёт VirusTotal о файле по его хешу.


~~~python
def get_file_report(self, file_hash: str) -> dict[str, Any] | None: ...
~~~

Результат — `self._request(full_url)`. Явный raise — нет.

#### [close](../../virustotal/client.py#L268-L271) · публичный

Закрывает HTTP-сессию клиента VirusTotal.


~~~python
def close(self) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `self._session.close`.

Места вызова по имени — [cli.configure](../../monitor/cli.py#L37-L64), [reporting.documents](../../monitor/reporting.py#L167-L261), [client.close](../../virustotal/client.py#L268-L271), [client.__exit__](../../virustotal/client.py#L277-L284).

#### [__enter__](../../virustotal/client.py#L273-L275) · служебный

Возвращает экземпляр клиента для контекстного менеджера.


~~~python
def __enter__(self) -> Self: ...
~~~

Результат — `self`. Явный raise — нет.

#### [__exit__](../../virustotal/client.py#L277-L284) · служебный

Закрывает HTTP-сессию при выходе из контекстного менеджера.


~~~python
def __exit__(
    self,
    exc_type: type[BaseException] | None,
    exc_value: BaseException | None,
    traceback: TracebackType | None,
) -> None: ...
~~~

Результат — нет явного значения (None). Явный raise — нет.

Операции с состоянием или данными — `self.close`.

## virustotal.normalizer.VirusTotalReport

[virustotal/normalizer.py](../../virustotal/normalizer.py#L11-L16) · dataclass · Проверенные счётчики и выбранные атрибуты VT.

Базы — object. Декораторы — dataclass(frozen=True, slots=True).

Поля и константы

~~~python
id: str
stats: dict
successful: int | None
total: int | None
attributes: dict
~~~

Создание — по полям выше.

Связанные типы в теле — нет прямых ссылок на другие классы проекта.

Создание — [normalizer.normalize](../../virustotal/normalizer.py#L21-L65). Потребители в других модулях — нет явных упоминаний.

Пример из [virustotal/normalizer.py](../../virustotal/normalizer.py#L59-L65)

~~~python
VirusTotalReport(
    key,
    stats,
    ok,
    sum(raw.values()) if raw else None,
    {k: deepcopy(a[k]) for k in fields.split() if k in a},
)
~~~

Тесты — косвенные сценарии, см. [tests/test_extended.py](../../tests/test_extended.py) и [tests/test_integration.py](../../tests/test_integration.py).

## virustotal.normalizer.VirusTotalNormalizer

[virustotal/normalizer.py](../../virustotal/normalizer.py#L19-L65) · класс · Проверка идентичности и статистики VT.

Базы — object. Декораторы — нет.

Создание — унаследованный конструктор, статические методы доступны через класс.

Связанные типы в теле — Indicator, VirusTotalReport.

Создание — нет прямого вызова конструктора в функциях приложения. Потребители в других модулях — [monitor/intelligence.py](../../monitor/intelligence.py).

Пример из [tests/test_release.py](../../tests/test_release.py#L120-L120)

~~~python
VirusTotalNormalizer.normalize
~~~

Тесты — [tests/test_release.py](../../tests/test_release.py).

#### [normalize](../../virustotal/normalizer.py#L21-L65) · публичный

Проверяет и преобразует ответ в модель провайдера


~~~python
@staticmethod def normalize(i: Indicator, payload: dict) -> VirusTotalReport: ...
~~~

Результат — `VirusTotalReport(key, stats, ok, sum(raw.values()) if raw else None, {k: deepcopy(a[k]) for k in fields.split() if k in a})`. Явный raise — ValueError.

Места вызова по имени — [events.normalize](../../monitor/events.py#L80-L176), [events.batch](../../monitor/events.py#L162-L172), [intelligence.lookup](../../monitor/intelligence.py#L250-L359), [intelligence.decode](../../monitor/intelligence.py#L264-L271).

## Консольные компоненты

[Parser](../../monitor/cli.py#L67-L72) наследует ArgumentParser. Метод error выводит справку по использованию и код 2 без повтора пользовательских аргументов.

[Diagnostics](../../monitor/presentation.py#L631-L670) наследует logging.Handler. Метод emit передаёт предупреждения в stderr. При мониторинге срочные срабатывания показываются сразу с коротким ID. В пакетном режиме рекомендации и результаты включены в таблицу.

[Presentation](../../monitor/presentation.py#L132-L628) получает Console и значения для маскирования. Методы используют готовые результаты приложения.

|Методы|Ответственность|
|---|---|
|clean, text|Ограничение и безопасный вывод строк|
|section, fields, level|Заголовки, пары полей и цветовые метки|
|busy, stage|Контекст индикатора и обновление текущего этапа|
|header, summary, intelligence|Источник, счётчики анализа и наблюдения внешних сервисов|
|incidents, action|Сортировка для вывода, рекомендации, исходы действий и доставка|
|listing, detail|Реестр и карточка с историей статусов|
|reports, doctor, firewall|Фактические файлы, диагностика и результат ручной команды|

## Управление запусками

|Класс|Ответственность|
|---|---|
|[RunOptions](../../monitor/settings.py)|Вложенная модель Settings.runs и ограничения каталога|
|[RunManager](../../monitor/runs.py)|Владеет ID, каталогом, снимком настроек и метаданными. lifecycle задаёт границы сессии, interval принимает диапазон, publish сохраняет результат и persist обновляет рабочие метаданные|
|[RunError](../../monitor/runs.py)|Предсказуемая ошибка поиска, проверки или политики хранения|

Presentation.record, comparison и finished выводят карточку, сравнение и итог. RateLimiter.shared резервирует межпрофильную квоту.

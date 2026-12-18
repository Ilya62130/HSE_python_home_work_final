# Архитектурные диаграммы

[Техническая документация](README.md) · SuricataLogAnalyzer 2.0.0

Диаграммы Mermaid. C4 представлен в нотации flowchart с указанием границ. У восьми последовательностей есть локальные проекции SVG и PNG из тех же списков вызовов. На них TIManager означает ThreatIntelligenceManager, Repository — IncidentRepository, Pipeline — ApplicationPipeline, VTNormalizer — VirusTotalNormalizer. Стрелки обратно показывают передачу результата.


| № | Схема | Файлы |
| --- | --- | --- |
| 1 | C4 · Контекст | [Mermaid](diagrams/context.mmd) |
| 2 | C4 · Контейнеры | [Mermaid](diagrams/containers.mmd) |
| 3 | Компоненты приложения | [Mermaid](diagrams/components.mmd) |
| 4 | UML · все 55 классов | [Mermaid](diagrams/all-classes.mmd) |
| 5 | UML · Настройки и вход | [Mermaid](diagrams/uml-settings.mmd) |
| 6 | UML · Чтение и анализ EVE | [Mermaid](diagrams/uml-eve.mmd) |
| 7 | UML · Модели инцидента | [Mermaid](diagrams/uml-models.mmd) |
| 8 | UML · Политика и управление TI | [Mermaid](diagrams/uml-ti.mmd) |
| 9 | UML · Адаптеры провайдеров | [Mermaid](diagrams/uml-providers.mmd) |
| 10 | UML · Корреляция и реакция | [Mermaid](diagrams/uml-cases.mmd) |
| 11 | Последовательность · Запуск analyze | [Mermaid](diagrams/seq-start.mmd) · предыдущая схема [SVG](diagrams/seq-start.svg) · [PNG](diagrams/seq-start.png) |
| 12 | Последовательность · Пакетный анализ | [Mermaid](diagrams/seq-batch.mmd) · [SVG](diagrams/seq-batch.svg) · [PNG](diagrams/seq-batch.png) |
| 13 | Последовательность · Непрерывное чтение | [Mermaid](diagrams/seq-watch.mmd) · предыдущая схема [SVG](diagrams/seq-watch.svg) · [PNG](diagrams/seq-watch.png) |
| 14 | Последовательность · VirusTotal при разрешённой отправке | [Mermaid](diagrams/seq-vt.mmd) · [SVG](diagrams/seq-vt.svg) · [PNG](diagrams/seq-vt.png) |
| 15 | Последовательность · Vulners при разрешённой отправке | [Mermaid](diagrams/seq-vulners.mmd) · [SVG](diagrams/seq-vulners.svg) · [PNG](diagrams/seq-vulners.png) |
| 16 | Последовательность · Корреляция группы | [Mermaid](diagrams/seq-correlation.mmd) · [SVG](diagrams/seq-correlation.svg) · [PNG](diagrams/seq-correlation.png) |
| 17 | Последовательность · Решение и доставка | [Mermaid](diagrams/seq-response.mmd) · [SVG](diagrams/seq-response.svg) · [PNG](diagrams/seq-response.png) |
| 18 | Последовательность · Экспорт расширенного отчёта | [Mermaid](diagrams/seq-reports.mmd) · предыдущая схема [SVG](diagrams/seq-reports.svg) · [PNG](diagrams/seq-reports.png) |
| 19 | Действия при analyze | [Mermaid](diagrams/activity.mmd) |
| 20 | Потоки данных | [Mermaid](diagrams/data.mmd) |
| 21 | ER · таблицы SQLite | [Mermaid](diagrams/er.mmd) |
| 22 | Состояния инцидента | [Mermaid](diagrams/state.mmd) |
| 23 | Развёртывание Windows | [Mermaid](diagrams/deployment.mmd) |


## C4 · Контекст

[monitor/cli.py](../../monitor/cli.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/intelligence.py](../../monitor/intelligence.py), [monitor/notify.py](../../monitor/notify.py), [monitor/firewall.py](../../monitor/firewall.py)

Граница системы проходит вокруг приложения. Пунктиром отмечены необязательные внешние взаимодействия.

~~~mermaid
flowchart LR
 user["Аналитик"] -->|команды| app["SuricataLogAnalyzer"]
 eve["Сенсор Suricata"] -->|файл EVE| app
 app -->|сводка и отчёты| user
 app -.->|разрешённые IOC| vt["VirusTotal"]
 app -.->|CVE или продукт| vul["Vulners"]
 app -.->|доставка| msg["Telegram / Webhook"]
 app -.->|ручной режим| win["Windows Firewall"]
~~~


## C4 · Контейнеры

[monitor/pipeline.py](../../monitor/pipeline.py), [monitor/store.py](../../monitor/store.py), [monitor/reporting.py](../../monitor/reporting.py), [monitor/settings.py](../../monitor/settings.py)

SQLite встроена в процесс. Файлы показаны как хранилища, модули Python не являются отдельными сервисами.

~~~mermaid
flowchart LR
 op["Оператор"] --> cli
 subgraph sla["Рабочее место"]
 cli["Приложение Python · CLI"]
 db[("SQLite · состояние")]
 files["Файлы EVE, JSON и .env"]
 reports["runs, exports, comparisons и monitor.log"]
 cli --> quotas[("Общие квоты пользователя")]
 files --> cli
 cli <-->|sqlite3| db
 cli --> reports
 end
 cli -.->|HTTPS| api["Провайдеры и каналы"]
 reports --> op
~~~


## Компоненты приложения

[monitor/cli.py](../../monitor/cli.py), [monitor/commands.py](../../monitor/commands.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/watch.py](../../monitor/watch.py), [monitor/events.py](../../monitor/events.py), [monitor/reporting.py](../../monitor/reporting.py)



~~~mermaid
flowchart TD
 main --> cli
 cli --> admin
 cli --> Presentation
 admin --> Presentation
 Diagnostics --> Presentation
 cli --> watch
 watch --> ApplicationPipeline
 cli --> ApplicationPipeline
 ApplicationPipeline --> events
 events --> SuricataLogNormalizer
 events --> SuricataLogAnalyzer
 events --> IOCExtractor
 ApplicationPipeline --> ThreatIntelligenceManager
 ApplicationPipeline --> CorrelationEngine
 CorrelationEngine --> RiskScorer
 CorrelationEngine --> ResponseManager
 ApplicationPipeline --> IncidentRepository
 ApplicationPipeline --> Notifier
 admin --> IncidentRepository
 admin --> manual
 admin --> comparison
 admin --> retention
 admin --> reexport
 reexport --> export
 cli --> RunManager
 watch --> RunManager
 RunManager --> export
 RunManager --> run_catalog
 comparison --> run_catalog
 export --> save_chart
~~~


## UML · все 55 классов

[monitor/models.py](../../monitor/models.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/settings.py](../../monitor/settings.py), [monitor/intelligence.py](../../monitor/intelligence.py)

Обзор имён и ключевых связей. Отдельно стоящие классы вызываются также из функций. Детали ниже. В карточках подсистем показаны до восьми полей и публичные методы без аргументов. Полные сигнатуры в [справочнике](CLASS_REFERENCE.md).

~~~mermaid
classDiagram
direction LR
class RunManager
class RunError
class RunOptions
Strict <|-- RunOptions
Settings *-- RunOptions
RunManager --> Settings
class VirusTotalConfiguration
class LogColumnName
class EventType
class TransportProtocol
class DnsMessageType
class DnsResponseCode
class SafeFormatter
class Presentation
class Diagnostics
class Parser
Diagnostics --> Presentation
class CorrelationEngine
class IOCPolicy
class IOCExtractor
class HTTPFailure
class ReportClient
class RateLimiter
class ThreatIntelligenceCache
class CircuitBreaker
class RetryPolicy
class ThreatIntelligenceManager
class SourceStatus
class Indicator
class Evidence
class Detection
class ThreatIntelligence
class RiskAssessment
class ResponseDecision
class ResponseResult
class Incident
class ProcessingStatistics
class AnalysisResult
class Notifier
class ApplicationPipeline
class ResponseManager
class RiskScorer
class Strict
class SoftwareProduct
class Asset
class Budget
class Visualization
class Settings
class IncidentRepository
class VulnersClient
class Vulnerability
class VulnersReport
class VulnersNormalizer
class SuricataLogAnalyzer
class SuricataLogNormalizer
class SuricataLogReader
class VirusTotalClient
class VirusTotalReport
class VirusTotalNormalizer
Strict <|-- Settings
Strict <|-- SoftwareProduct
Strict <|-- Asset
Strict <|-- Budget
Strict <|-- Visualization
Asset o-- SoftwareProduct
Settings *-- Visualization
Settings *-- Budget
SuricataLogNormalizer ..> LogColumnName
SuricataLogNormalizer ..> EventType
SuricataLogNormalizer ..> DnsMessageType
SuricataLogAnalyzer ..> LogColumnName
SuricataLogAnalyzer ..> EventType
SuricataLogAnalyzer ..> TransportProtocol
SuricataLogAnalyzer ..> DnsMessageType
SuricataLogAnalyzer ..> DnsResponseCode
SuricataLogReader ..> LogColumnName
Evidence o-- Indicator
Incident o-- Detection
Incident *-- RiskAssessment
Incident *-- ResponseResult
ResponseResult *-- ResponseDecision
AnalysisResult ..> ProcessingStatistics
IOCExtractor ..> Indicator
IOCPolicy ..> Indicator
ThreatIntelligenceManager --> IOCPolicy
ThreatIntelligenceManager --> ThreatIntelligenceCache
ThreatIntelligenceManager --> RateLimiter
ThreatIntelligenceManager --> CircuitBreaker
ThreatIntelligenceManager ..> RetryPolicy
ThreatIntelligenceManager ..> HTTPFailure
ThreatIntelligenceManager ..> SourceStatus
ThreatIntelligenceManager ..> ThreatIntelligence
ThreatIntelligenceManager ..> VirusTotalNormalizer
ThreatIntelligenceManager ..> VulnersClient
ThreatIntelligenceManager ..> VulnersNormalizer
VirusTotalClient <|-- ReportClient
VirusTotalClient --> VirusTotalConfiguration
VirusTotalNormalizer ..> VirusTotalReport
VulnersNormalizer ..> VulnersReport
VulnersReport o-- Vulnerability
ApplicationPipeline ..> ThreatIntelligenceManager
ApplicationPipeline ..> CorrelationEngine
ApplicationPipeline ..> IncidentRepository
ApplicationPipeline ..> Notifier
ApplicationPipeline ..> AnalysisResult
CorrelationEngine --> RiskScorer
CorrelationEngine ..> ResponseManager
CorrelationEngine ..> Incident
RiskScorer ..> RiskAssessment
ResponseManager ..> ResponseDecision
ResponseManager ..> ResponseResult
~~~


## UML · Настройки и вход

[monitor/settings.py](../../monitor/settings.py), [monitor/cli.py](../../monitor/cli.py), [configuration.py](../../configuration.py)



~~~mermaid
classDiagram
direction LR
class Strict
class SoftwareProduct
SoftwareProduct : +vendor
SoftwareProduct : +product
SoftwareProduct : +version
SoftwareProduct : +cpe
class Asset
Asset : +ip
Asset : +host
Asset : +purpose
Asset : +owner
Asset : +category
Asset : +cia
Asset : +exposure
Asset : +importance
class Budget
Budget : +minute
Budget : +day
Budget : +run
Budget : +enabled
class Visualization
Visualization : +theme
Visualization : +dpi
Visualization : +language
class RunOptions
RunOptions : +directory
RunOptions : +max_saved_runs
Strict <|-- RunOptions
Settings *-- RunOptions
class Settings
Settings : +overlap
Settings : +batch
Settings : +telegram
Settings : +webhook
Settings : +webhook_host
Settings : +notify_min
Settings : +notify_limit
Settings : +notify_retries
Settings : +validate_options()
class SafeFormatter
SafeFormatter : +format()
class VirusTotalConfiguration
VirusTotalConfiguration : +api_key
VirusTotalConfiguration : +url_ip
VirusTotalConfiguration : +url_hash
VirusTotalConfiguration : +url_domain
Strict <|-- Settings
Strict <|-- SoftwareProduct
Strict <|-- Asset
Strict <|-- Budget
Strict <|-- Visualization
Asset o-- SoftwareProduct
Settings *-- Visualization
Settings *-- Budget
~~~


## UML · Чтение и анализ EVE

[suricata/reader.py](../../suricata/reader.py), [suricata/normalizer.py](../../suricata/normalizer.py), [suricata/analyzer.py](../../suricata/analyzer.py), [enums.py](../../enums.py)



~~~mermaid
classDiagram
direction LR
class SuricataLogReader
SuricataLogReader : +event_types()
SuricataLogReader : +is_empty()
SuricataLogReader : +columns()
SuricataLogReader : +event_count()
SuricataLogReader : +path_suricata_log()
SuricataLogReader : +dataframe_log_copy()
class SuricataLogNormalizer
SuricataLogNormalizer : +COLUMN_DTYPES
SuricataLogNormalizer : +normalize()
class SuricataLogAnalyzer
SuricataLogAnalyzer : +get_event_statistics()
SuricataLogAnalyzer : +get_events_by_type()
SuricataLogAnalyzer : +get_alerts()
SuricataLogAnalyzer : +get_top_source_ips()
SuricataLogAnalyzer : +get_top_destination_ips()
SuricataLogAnalyzer : +detect_dns_anomalies()
SuricataLogAnalyzer : +detect_port_scanning()
SuricataLogAnalyzer : +analyze()
class LogColumnName
class EventType
class TransportProtocol
class DnsMessageType
class DnsResponseCode
SuricataLogNormalizer ..> LogColumnName
SuricataLogNormalizer ..> EventType
SuricataLogNormalizer ..> DnsMessageType
SuricataLogAnalyzer ..> LogColumnName
SuricataLogAnalyzer ..> EventType
SuricataLogAnalyzer ..> TransportProtocol
SuricataLogAnalyzer ..> DnsMessageType
SuricataLogAnalyzer ..> DnsResponseCode
SuricataLogReader ..> LogColumnName
~~~


## UML · Модели инцидента

[monitor/models.py](../../monitor/models.py)



~~~mermaid
classDiagram
direction LR
class Indicator
Indicator : +kind
Indicator : +value
Indicator : +role
Indicator : +registered
Indicator : +key()
class Evidence
Evidence : +id
Evidence : +time
Evidence : +flow
Evidence : +src
Evidence : +dst
Evidence : +event
Evidence : +indicators
class Detection
Detection : +rule
Detection : +evidence
Detection : +metrics
Detection : +thresholds
Detection : +reason
Detection : +version
class ThreatIntelligence
ThreatIntelligence : +provider
ThreatIntelligence : +key
ThreatIntelligence : +status
ThreatIntelligence : +data
ThreatIntelligence : +fetched
ThreatIntelligence : +origin
class RiskAssessment
RiskAssessment : +score
RiskAssessment : +level
RiskAssessment : +confidence
RiskAssessment : +completeness
RiskAssessment : +factors
RiskAssessment : +weights
RiskAssessment : +contributions
RiskAssessment : +missing
class ResponseDecision
ResponseDecision : +level
ResponseDecision : +action
ResponseDecision : +recommendation
class ResponseResult
ResponseResult : +decision
ResponseResult : +outcome
ResponseResult : +dry_run
class Incident
Incident : +id
Incident : +asset
Incident : +start
Incident : +end
Incident : +evidence
Incident : +detections
Incident : +indicators
Incident : +correlations
class ProcessingStatistics
ProcessingStatistics : +hit
ProcessingStatistics : +miss
ProcessingStatistics : +vt_requests
ProcessingStatistics : +vulners_requests
class AnalysisResult
AnalysisResult : +schema
AnalysisResult : +correlation_version
AnalysisResult : +limitations
AnalysisResult : +version
AnalysisResult : +run
AnalysisResult : +time
AnalysisResult : +synthetic
AnalysisResult : +sensor
class SourceStatus
Evidence o-- Indicator
Incident o-- Detection
Incident *-- RiskAssessment
Incident *-- ResponseResult
ResponseResult *-- ResponseDecision
AnalysisResult ..> ProcessingStatistics
~~~


## UML · Политика и управление TI

[monitor/intelligence.py](../../monitor/intelligence.py), [monitor/indicators.py](../../monitor/indicators.py), [monitor/models.py](../../monitor/models.py)



~~~mermaid
classDiagram
direction LR
class IOCExtractor
IOCExtractor : +extract()
class IOCPolicy
IOCPolicy : +allowed()
class Indicator
Indicator : +kind
Indicator : +value
Indicator : +role
Indicator : +registered
Indicator : +key()
class ThreatIntelligenceManager
ThreatIntelligenceManager : +lookup()
class ThreatIntelligenceCache
ThreatIntelligenceCache : +get()
ThreatIntelligenceCache : +put()
ThreatIntelligenceCache : +purge()
class RateLimiter
RateLimiter : +reserve()
class CircuitBreaker
CircuitBreaker : +fail()
class RetryPolicy
RetryPolicy : +delay()
class HTTPFailure
class ThreatIntelligence
ThreatIntelligence : +provider
ThreatIntelligence : +key
ThreatIntelligence : +status
ThreatIntelligence : +data
ThreatIntelligence : +fetched
ThreatIntelligence : +origin
class SourceStatus
IOCExtractor ..> Indicator
IOCPolicy ..> Indicator
ThreatIntelligenceManager --> IOCPolicy
ThreatIntelligenceManager --> ThreatIntelligenceCache
ThreatIntelligenceManager --> RateLimiter
ThreatIntelligenceManager --> CircuitBreaker
ThreatIntelligenceManager ..> RetryPolicy
ThreatIntelligenceManager ..> HTTPFailure
ThreatIntelligenceManager ..> SourceStatus
ThreatIntelligenceManager ..> ThreatIntelligence
~~~


## UML · Адаптеры провайдеров

[virustotal/client.py](../../virustotal/client.py), [virustotal/normalizer.py](../../virustotal/normalizer.py), [monitor/vulners.py](../../monitor/vulners.py), [monitor/intelligence.py](../../monitor/intelligence.py), [configuration.py](../../configuration.py)



~~~mermaid
classDiagram
direction LR
class VirusTotalConfiguration
VirusTotalConfiguration : +api_key
VirusTotalConfiguration : +url_ip
VirusTotalConfiguration : +url_hash
VirusTotalConfiguration : +url_domain
class VirusTotalClient
VirusTotalClient : +get_ip_report()
VirusTotalClient : +get_domain_report()
VirusTotalClient : +get_file_report()
VirusTotalClient : +close()
class ReportClient
class VirusTotalNormalizer
VirusTotalNormalizer : +normalize()
class VirusTotalReport
VirusTotalReport : +id
VirusTotalReport : +stats
VirusTotalReport : +successful
VirusTotalReport : +total
VirusTotalReport : +attributes
class VulnersClient
VulnersClient : +lookup()
class VulnersNormalizer
VulnersNormalizer : +normalize()
class VulnersReport
VulnersReport : +vulnerabilities
class Vulnerability
Vulnerability : +cve
Vulnerability : +applicable
Vulnerability : +cvss
Vulnerability : +epss
Vulnerability : +exploit
Vulnerability : +known
Vulnerability : +details
class ThreatIntelligenceManager
ThreatIntelligenceManager : +lookup()
ThreatIntelligenceManager ..> VirusTotalNormalizer
ThreatIntelligenceManager ..> VulnersClient
ThreatIntelligenceManager ..> VulnersNormalizer
VirusTotalClient <|-- ReportClient
VirusTotalClient --> VirusTotalConfiguration
VirusTotalNormalizer ..> VirusTotalReport
VulnersNormalizer ..> VulnersReport
VulnersReport o-- Vulnerability
~~~


## UML · Корреляция и реакция

[monitor/pipeline.py](../../monitor/pipeline.py), [monitor/correlation.py](../../monitor/correlation.py), [monitor/risk.py](../../monitor/risk.py), [monitor/response.py](../../monitor/response.py), [monitor/notify.py](../../monitor/notify.py), [monitor/store.py](../../monitor/store.py)



~~~mermaid
classDiagram
direction LR
class ApplicationPipeline
ApplicationPipeline : +run()
class CorrelationEngine
CorrelationEngine : +groups()
CorrelationEngine : +correlate()
class RiskScorer
RiskScorer : +vt()
RiskScorer : +vulnerability()
RiskScorer : +local()
RiskScorer : +assess()
class ResponseManager
ResponseManager : +decide()
ResponseManager : +execute()
class IncidentRepository
IncidentRepository : +previous()
IncidentRepository : +save()
IncidentRepository : +latest()
IncidentRepository : +change()
IncidentRepository : +backup()
IncidentRepository : +cleanup()
class Notifier
Notifier : +deliver()
class Incident
Incident : +id
Incident : +asset
Incident : +start
Incident : +end
Incident : +evidence
Incident : +detections
Incident : +indicators
Incident : +correlations
class RiskAssessment
RiskAssessment : +score
RiskAssessment : +level
RiskAssessment : +confidence
RiskAssessment : +completeness
RiskAssessment : +factors
RiskAssessment : +weights
RiskAssessment : +contributions
RiskAssessment : +missing
class ResponseDecision
ResponseDecision : +level
ResponseDecision : +action
ResponseDecision : +recommendation
class ResponseResult
ResponseResult : +decision
ResponseResult : +outcome
ResponseResult : +dry_run
class ThreatIntelligenceManager
ThreatIntelligenceManager : +lookup()
Incident *-- RiskAssessment
Incident *-- ResponseResult
ResponseResult *-- ResponseDecision
ApplicationPipeline ..> ThreatIntelligenceManager
ApplicationPipeline ..> CorrelationEngine
ApplicationPipeline ..> IncidentRepository
ApplicationPipeline ..> Notifier
CorrelationEngine --> RiskScorer
CorrelationEngine ..> ResponseManager
CorrelationEngine ..> Incident
RiskScorer ..> RiskAssessment
ResponseManager ..> ResponseDecision
ResponseManager ..> ResponseResult
~~~


## Последовательность · Запуск analyze

[main.py](../../main.py), [monitor/cli.py](../../monitor/cli.py), [monitor/settings.py](../../monitor/settings.py), [monitor/pipeline.py](../../monitor/pipeline.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as main
participant P1 as cli
participant P2 as settings
participant P3 as ApplicationPipeline
participant R as RunManager
P0->>P1: cli(argv)
P1->>P2: read_json(path)
P1->>P2: Settings.model_validate(raw)
P2->>P1: Настройки
P1->>P3: Создание с keys и env
P1->>R: Регистрация и снимок настроек
P1->>P3: run(identifier)
P3-->>P1: Результат
P1->>R: publish и завершение
~~~


## Последовательность · Пакетный анализ

[monitor/pipeline.py](../../monitor/pipeline.py), [monitor/events.py](../../monitor/events.py), [monitor/correlation.py](../../monitor/correlation.py), [monitor/store.py](../../monitor/store.py), [monitor/notify.py](../../monitor/notify.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as ApplicationPipeline
participant P1 as events
participant P2 as TIManager
participant P3 as CorrelationEngine
participant P4 as Repository
participant P5 as Notifier
P0->>P1: read_batch(c)
P0->>P1: normalize(...)
P0->>P1: analyze(...)
P0->>P1: candidates(...)
P0->>P2: lookup(i) для каждого IOC
P0->>P3: correlate(signals, ev, obs)
P3->>P4: previous(...)
P3->>P0: Список инцидентов
P0->>P4: save(result)
P0->>P5: deliver при synthetic=false
~~~


## Последовательность · Непрерывное чтение

[monitor/watch.py](../../monitor/watch.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/reporting.py](../../monitor/reporting.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as monitor
participant P1 as tick
participant P2 as SQLite
participant P3 as ApplicationPipeline
participant P4 as RunManager
P0->>P1: tick(app)
P1->>P2: Чтение checkpoint
P2->>P1: Позиция и поколение
P1->>P3: run при наличии новых строк
P3->>P1: Снимок
P1->>P4: publish в snapshots и контрольные суммы
P1->>P2: UPDATE после экспорта
P1->>P0: Результат или None
~~~


## Последовательность · VirusTotal при разрешённой отправке

[monitor/intelligence.py](../../monitor/intelligence.py), [virustotal/client.py](../../virustotal/client.py), [virustotal/normalizer.py](../../virustotal/normalizer.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as TIManager
participant P1 as RateLimiter
participant P2 as vt_lookup
participant P3 as ReportClient
participant P4 as bounded
participant P5 as VTNormalizer
P0->>P1: reserve()
P0->>P2: send(i, c, token, end)
P2->>P3: get_ip_report для ip
P3->>P4: GET по адресу отчёта
P4->>P2: Декодированный ответ через клиент
P2->>P0: Ответ VT
P0->>P5: normalize(i, payload)
P5->>P0: VirusTotalReport
~~~


## Последовательность · Vulners при разрешённой отправке

[monitor/intelligence.py](../../monitor/intelligence.py), [monitor/vulners.py](../../monitor/vulners.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as TIManager
participant P1 as RateLimiter
participant P2 as VulnersClient
participant P3 as bounded
participant P4 as VulnersNormalizer
P0->>P1: reserve()
P0->>P2: lookup(i, c, key, end)
P2->>P3: POST audit/cve или software
P3->>P2: Данные ответа
P2->>P0: payload
P0->>P4: normalize(i, payload)
P4->>P0: VulnersReport
~~~


## Последовательность · Корреляция группы

[monitor/correlation.py](../../monitor/correlation.py), [monitor/store.py](../../monitor/store.py), [monitor/risk.py](../../monitor/risk.py), [monitor/response.py](../../monitor/response.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as Pipeline
participant P1 as CorrelationEngine
participant P2 as RiskScorer
participant P3 as Repository
participant P4 as ResponseManager
P0->>P1: correlate после lookup
P1->>P2: vt и vulnerability при наличии данных
P1->>P2: local для каждого сигнала
P1->>P3: previous по активу
P3->>P1: history и recent
P1->>P2: assess(...)
P1->>P4: decide(risk)
P1->>P4: execute(iid, decision)
P1->>P0: Список Incident
~~~


## Последовательность · Решение и доставка

[monitor/correlation.py](../../monitor/correlation.py), [monitor/response.py](../../monitor/response.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/store.py](../../monitor/store.py), [monitor/notify.py](../../monitor/notify.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as CorrelationEngine
participant P1 as ResponseManager
participant P2 as Pipeline
participant P3 as Repository
participant P4 as Notifier
P0->>P1: decide(risk)
P1->>P0: ResponseDecision
P0->>P1: execute(iid, d)
P1->>P0: ResponseResult
P0->>P2: Готовые инциденты
P2->>P3: save(result)
P2->>P4: deliver при разрешённой доставке
P4->>P2: Статусы каналов
~~~


## Последовательность · Экспорт расширенного отчёта

[monitor/cli.py](../../monitor/cli.py), [monitor/reporting.py](../../monitor/reporting.py), [monitor/visualization.py](../../monitor/visualization.py)

Показан основной путь. Строки с условиями выполняются только при выполнении соответствующего условия.

~~~mermaid
sequenceDiagram
autonumber
participant P0 as RunManager
participant P1 as export
participant P2 as charts
participant P3 as visualization
participant P4 as documents
P0->>P1: export(result, c)
P1->>P2: charts при charts=true
P2->>P3: save_chart для каждой серии
P3->>P1: PNG через charts
P1->>P4: documents при extended
P4->>P1: XLSX, HTML, PDF
P1->>P0: Готовы файлы
P0->>P0: charts, метаданные и SHA256SUMS
~~~


## Действия при analyze

[monitor/cli.py](../../monitor/cli.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/events.py](../../monitor/events.py), [monitor/reporting.py](../../monitor/reporting.py)

Ошибки операций, пойманные внешним обработчиком CLI, также дают 2.

~~~mermaid
flowchart TD
 A([Начало]) --> B{Settings валиден?}
 B -->|нет| X[Код 2]
 B -->|да| C[Чтение и нормализация]
 C --> D{Есть события?}
 D -->|да| E[Детекторы и кандидаты]
 D -->|нет| F[Пустые сигналы]
 E --> G[Обогащение по политике]
 F --> H[Корреляция и сохранение]
 G --> H
 H --> I[Доставка при допуске]
 I --> J[Экспорт]
 J --> K{errors непуст?}
 K -->|да| M[Код 1]
 K -->|нет| N[Код 0]
~~~


## Потоки данных

[monitor/events.py](../../monitor/events.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/intelligence.py](../../monitor/intelligence.py), [monitor/correlation.py](../../monitor/correlation.py), [monitor/reporting.py](../../monitor/reporting.py)



~~~mermaid
flowchart LR
 A["EVE"] -->|байты| B["normalize"]
 B -->|DataFrame| C["analyze"]
 D["inventory"] --> C
 C -->|Evidence и Detection| E["candidates"]
 E -->|Indicator| F["lookup"]
 F <-->|JSON и TTL| G[("SQLite")]
 F -->|observations| H["correlate"]
 C --> H
 H -->|Incident| I["AnalysisResult"]
 I --> G
 I --> R["RunManager"]
 R --> G
 R --> J["export"]
 R --> S["run.json и SHA256SUMS"]
 J --> K["Документы и PNG"]
~~~


## ER · таблицы SQLite

[monitor/store.py](../../monitor/store.py), [monitor/intelligence.py](../../monitor/intelligence.py)

Показаны только внешние ключи. Поля допускают NULL. Логические связи описаны в [справочнике](DATABASE_REFERENCE.md).

~~~mermaid
erDiagram
run_catalog {
 TEXT id PK
 TEXT started
 TEXT directory UK
 TEXT metadata
 TEXT digest
}
run_catalog |o..o{ analysis_runs : snapshots
schema_migrations {
  INTEGER version PK
}
analysis_runs {
  TEXT id PK
  TEXT stamp
  TEXT source
  TEXT result
}
checkpoints {
  TEXT path PK
  TEXT identity
  INTEGER offset
  TEXT anchor
  TEXT generation
}
incidents {
  TEXT id PK
  TEXT sensor
  TEXT asset
  REAL stamp
  TEXT status
  TEXT body
}
incident_sources {
  TEXT id PK
  TEXT source
}
incident_evidence {
  TEXT id PK
  TEXT incident PK, FK
  TEXT hash
}
incident_history {
  TEXT incident FK
  TEXT stamp
  TEXT status
}
incident_responses {
  TEXT id PK
  TEXT incident FK
  TEXT stamp
  TEXT outcome
}
notification_history {
  TEXT id PK
  TEXT incident FK
  REAL stamp
  TEXT channel
  TEXT status
}
firewall {
  TEXT id PK
  TEXT target
  TEXT stamp
  INTEGER active
}
api_usage {
  TEXT provider
  REAL at
}
intelligence_cache {
  TEXT key PK
  REAL expires
  TEXT value
  INTEGER version
}
incidents |o--o{ incident_evidence : incident
incidents |o..o{ incident_history : incident
incidents |o..o{ incident_responses : incident
incidents |o..o{ notification_history : incident
~~~


## Состояния инцидента

[monitor/store.py](../../monitor/store.py), [monitor/commands.py](../../monitor/commands.py)

CLOSED допускает повторное открытие.

~~~mermaid
stateDiagram-v2
[*] --> OPEN
OPEN --> IN_PROGRESS
OPEN --> RESOLVED
IN_PROGRESS --> RESOLVED
RESOLVED --> CLOSED
RESOLVED --> REOPENED
CLOSED --> REOPENED
REOPENED --> IN_PROGRESS
REOPENED --> RESOLVED
~~~


## Развёртывание Windows

[main.py](../../main.py), [monitor/cli.py](../../monitor/cli.py), [monitor/pipeline.py](../../monitor/pipeline.py), [monitor/firewall.py](../../monitor/firewall.py)



~~~mermaid
flowchart TB
 subgraph host["Windows"]
 ps["PowerShell оператора"] --> py["CPython 3.15 в venv"]
 py --> mods["main, monitor, suricata, virustotal"]
 mods --> disk["Файлы и SQLite"]
 mods -.->|подтверждение| lab["PowerShell NetSecurity"]
 end
 mods -.->|HTTPS при допуске| cloud["Внешние сервисы"]
~~~

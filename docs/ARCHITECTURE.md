# Архитектура 2.0

Один локальный процесс. Библиотека suricata работает с DataFrame. Пакет monitor группирует прикладные модули, чтобы не создавать отдельный пакет на каждый класс. Существующий VirusTotalClient сохранён для совместимости. Приложение использует ReportClient с ограниченным чтением. Все команды и main.main() используют Settings. Модуль configuration.py содержит только неизменяемые параметры клиента VirusTotal. Секреты загружает monitor.cli.load_secrets. Поддержаны прямой список и объект result Software Audit. Для отдельных CVE используются cvelistMetrics, прямое совпадение приоритетнее косвенного упоминания.

```mermaid
flowchart LR
 CLI[argparse + Rich] --> C[Settings]
 C --> P[ApplicationPipeline]
 W[Watch и checkpoint] --> P
 P --> E[EVE и UTC]
 E --> D[SuricataLogAnalyzer]
 D --> F[Detection и Evidence]
 F --> I[IOCExtractor]
 I --> M[ThreatIntelligenceManager]
 M --> B[(SQLite TTL и квоты)]
 M --> G{Политика и режим}
 G -->|Разрешено| V[VT v3 / Vulners v4]
 V --> N[Чистая нормализация]
 F --> K[CorrelationEngine]
 N --> K
 K --> R[RiskScorer]
 R --> A[ResponseManager Dry Run]
 A --> S[(IncidentRepository)]
 S --> U[Notifier]
 S --> O[Экспорт]
 H[Явная отдельная команда] --> X[Проверки и подтверждение]
 X --> Z[Windows NetSecurity]
```

Состояния отказа — отдельные значения SourceStatus. Доказательства неизменяемы в памяти и хешируются перед записью. Агрегаты используют ссылки на события. Индикатор отделён от решения о передаче. Оценка не делает HTTP. Новая модель может заменить scorer с тем же assess, не меняя клиент. ML не используется.

## Практики и источники

Проверено 17.12.2026. Применены идеи, исходники сторонних проектов не копировались.

- [Suricata](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html) и [Zeek](https://docs.zeek.org/en/current/frameworks/intel.html) подсказали связь через flow и контекст IOC.
- [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/configuration.html), [CrowdSec](https://docs.crowdsec.net/docs/concepts/) и [Fail2ban](https://github.com/fail2ban/fail2ban/blob/master/config/jail.conf) использованы как примеры разделения политики и исполнения, исключений и окон.
- [Security Onion](https://docs.securityonion.net/en/3/dev/security-onion-console/) и [TheHive](https://docs.strangebee.com/thehive/user-guides/analyst-corner/alerts/add-an-alert-to-an-existing-case/) — переход от сигналов к делу и истории.
- [MISP](https://www.misp-project.org/warninglists/), [OpenCTI](https://docs.opencti.io/7.260512.0/development/connectors/) и [Cortex](https://docs.strangebee.com/cortex/installation-and-configuration/analyzers-responders/) — исключения, независимые адаптеры и отделение обогащения от реакции.
- [Sigma](https://sigmahq.io/sigma-specification/specification/sigma-correlation-rules-specification.html) и [Elastic Security](https://www.elastic.co/docs/solutions/security/detect-and-alert/indicator-match) — условия группировки и типизированное сопоставление полей.

[Решения](ADR/README.md) · [Модель угроз](THREAT_MODEL.md) · [Технический аудит](SECURITY_AUDIT.md)

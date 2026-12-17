# Каталог кандидатов ATT&CK

Проверка названий по MITRE 17.12.2026. Сопоставление объясняется в поле mitre. Указание техники — гипотеза для аналитика.

Техника | Необходимое сочетание
---|---
[T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) | TCP-детектор и сигнатура со словом scan
[T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/) | Beaconing и вредоносный домен в связанном контексте
[T1568.002 Dynamic Resolution: Domain Generation Algorithms](https://attack.mitre.org/techniques/T1568/002/) | DGA и вредоносный домен
[T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | alert с CVE, совпадающий инвентарный результат и подтверждённая публичная цель
[T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) | аналогичная CVE, внутренняя цель и другой источник из инвентаря

Условия находятся в CorrelationEngine.correlate. При добавлении техники требуются положительный и отрицательный контроль. Сетевой порт сам по себе не доказывает установленный продукт или факт эксплуатации.

"""Разбор наблюдаемых значений не требует сетевого разрешения."""

import re
from ipaddress import ip_address, ip_network

import idna
from publicsuffix2 import PSL_FILE, PublicSuffixList

from .models import Indicator

with open(PSL_FILE, encoding="utf-8") as psl_file:
    PSL = PublicSuffixList(psl_file)


def canonical(kind: str, value: str, role: str = "") -> Indicator:
    """Нормализует значение с учётом типа индикатора.

    Args:
        kind: Тип данных.
        value: Исходное значение.
        role: Роль в событии.

    Returns:
        Индикатор с ролью в событии.

    Raises:
        ValueError: Неподдерживаемое значение.
    """
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise ValueError("Формат IOC")
    v = value.strip()
    registered = None
    if kind == "ip":
        if "%" in v:
            raise ValueError("Зона")
        a = ip_address(v)
        v = str(getattr(a, "ipv4_mapped", None) or a)
    elif kind == "domain":
        v = (
            idna.encode(v, uts46=True, std3_rules=True)
            .decode("ascii")
            .removesuffix(".")
        )
        if re.fullmatch(r"[0-9.]+", v):
            raise ValueError("Числовое имя")
        registered = PSL.get_sld(v, strict=True)
    elif kind == "hash":
        v = v.lower()
        if len(v) not in (32, 40, 64) or not re.fullmatch("[0-9a-f]+", v):
            raise ValueError("Хеш")
    elif kind == "cve":
        v = v.upper()
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", v):
            raise ValueError("CVE")
    elif kind == "cpe":
        if not re.fullmatch(r"cpe:(?:2\.3:|/)[aoh]:[a-zA-Z0-9_.:*+~-]+", v):
            raise ValueError("CPE")
    elif kind == "software":
        if not re.fullmatch(r"[\w.+-]+:[\w.+-]+:[\w.+-]+", v):
            raise ValueError("Продукт")
    else:
        raise ValueError("Тип")
    return Indicator(kind, v, role, registered)


class IOCPolicy:
    """Правила передачи индикаторов, включая безусловные исключения."""

    def __init__(self, c):
        """Принимает зависимости IOCPolicy для текущей операции.

        Args:
            c: Проверенные настройки.
        """
        self.c = c

    def allowed(self, i: Indicator) -> bool:
        """Применяет разрешающий список вместе с запретами и адресными ограничениями.

        Args:
            i: Канонический индикатор.

        Returns:
            Разрешена ли передача поставщику.
        """
        c = self.c
        try:
            i = canonical(i.kind, i.value)
        except ValueError, idna.IDNAError:
            return False
        v = i.value
        blocked = c.denylist + c.excluded_indicators + c.protected_assets
        if v not in c.allowlist or v.casefold() in {s.casefold() for s in blocked}:
            return False
        if i.kind == "ip":
            a = ip_address(v)
            if (
                not a.is_global
                or a.is_multicast
                or a.is_reserved
                or a.is_unspecified
                or getattr(a, "sixtofour", None)
                or getattr(a, "teredo", None)
            ):
                return False
            if a.version == 4 and v.endswith(".255"):
                return False
            for net in c.trusted_networks + blocked:
                try:
                    if contains_address(net, a):
                        return False
                except ValueError:
                    continue
        if i.kind == "domain":
            if any(
                v == x or v.endswith("." + x)
                for x in (
                    "localhost",
                    "local",
                    "test",
                    "example",
                    "invalid",
                    "internal",
                    "onion",
                    "arpa",
                    "example.com",
                    "example.org",
                    "example.net",
                )
            ):
                return False
            if not i.registered or PSL.get_tld(v) == v or "." not in v:
                return False
            for s in c.internal_domain_suffixes + c.trusted_domains + blocked:
                try:
                    s = canonical("domain", s.lstrip(".")).value
                except ValueError, idna.IDNAError:
                    continue
                if v == s or v.endswith("." + s):
                    return False
        return True


class IOCExtractor:
    """Преобразование полей события и инвентаря в индикаторы."""

    @staticmethod
    def extract(row: dict, assets: dict) -> tuple[Indicator, ...]:
        """Связывает признаки с источником и назначением.

        Args:
            row: Исходная запись.
            assets: Реестр по каноническому IP.

        Returns:
            Индикаторы события.
        """
        found = {}

        def add(k, v, r):
            try:
                i = canonical(k, v, r)
                found[i] = None
            except ValueError, idna.IDNAError:
                pass

        for role in ("src_ip", "dest_ip"):
            v = row.get(role)
            add("ip", v, role)
            if isinstance(v, str):
                try:
                    v = canonical("ip", v).value
                except ValueError:
                    continue
            if isinstance(v, str) and v in assets:
                for sw in assets[v].software:
                    if not sw.version:
                        continue
                    add(
                        "software",
                        sw.key,
                        role + ".inventory",
                    )
                    add("cpe", sw.cpe, role + ".inventory")
        for key in ("dns.queries", "dns.answers"):
            items = row.get(key)
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict):
                    add("domain", item.get("rrname"), key)
                    if key == "dns.answers":
                        value = item.get("rdata")
                        add(
                            "ip" if item.get("rrtype") in ("A", "AAAA") else "domain",
                            value,
                            "answer",
                        )
        for key in ("http.hostname", "tls.sni"):
            add("domain", row.get(key), key)
        for alg in ("md5", "sha1", "sha256"):
            add("hash", row.get("fileinfo." + alg), alg)
        for key in ("alert.signature", "alert.metadata.cve", "cve"):
            for code in re.findall(
                r"\bCVE-\d{4}-\d{4,19}\b", str(row.get(key)), re.IGNORECASE
            ):
                add("cve", code, key)
        for key in ("alert.metadata.cpe", "cpe"):
            val = row.get(key)
            for x in val if isinstance(val, list) else [val]:
                add("cpe", x, key)
        return tuple(found)


def contains_address(network, address):
    """Проверяет IPv4 также в соответствующем диапазоне mapped IPv6."""
    net = ip_network(network, strict=False)
    return address in net or (
        address.version == 4 and ip_address(f"::ffff:{address}") in net
    )

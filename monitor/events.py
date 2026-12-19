"""Ограниченный пакет EVE и восстановление свидетельств агрегатов."""

import json
from hashlib import sha256

import pandas as pd

from suricata import SuricataLogAnalyzer, SuricataLogNormalizer

from .indicators import IOCExtractor, canonical
from .models import Detection, Evidence, digest
from .rules import DEFAULTS
from .settings import local


def unique_pairs(items):
    """Проверяет отсутствие повторяющихся имён в объекте JSON.

    Args:
        items: Входные элементы.

    Returns:
        Словарь уникальных полей.

    Raises:
        ValueError: Обнаружен повтор.
    """
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError("Повтор ключа")
        d[k] = v
    return d


def finite_float(s):
    """Ограничивает числа JSON конечными значениями.

    Args:
        s: Числовая строка.

    Returns:
        Конечное число.

    Raises:
        ValueError: Число выходит за диапазон.
    """
    import math

    n = float(s)
    if not math.isfinite(n):
        raise ValueError("Нечисловое значение")
    return n


def read_batch(c):
    """Читает журнал в пределах ограничений и сохраняет смещения.

    Args:
        c: Проверенные настройки.

    Returns:
        SHA-256 и пары смещений с исходными строками.

    Raises:
        ValueError: Превышен лимит.
    """
    path = local(c.log)
    if not path.is_file():
        raise FileNotFoundError()
    if path.stat().st_size > c.max_bytes:
        raise ValueError("Размер журнала")
    h = sha256()
    rows = []
    size = 0
    with path.open("rb") as f:
        while line := f.readline(c.max_line + 1):
            if (
                len(line) > c.max_line
                or size + len(line) > c.max_bytes
                or len(rows) >= c.max_events
            ):
                raise ValueError("Лимит журнала")
            h.update(line)
            rows.append((size, line))
            size += len(line)
    return h.hexdigest(), rows


def normalize(c, source, rows, errors):
    """Проверяет структуру EVE и учитывает брак отдельно от принятых событий.

    Args:
        c: Проверенные настройки.
        source: Отпечаток источника.
        rows: Последовательность записей.
        errors: Счётчик отклонённых записей.

    Returns:
        Нормализованный набор событий.
    """
    events = []
    columns = set()
    for pos, line in rows:
        if not line.strip():
            continue
        try:
            event = json.loads(
                line.decode("utf8"),
                object_pairs_hook=unique_pairs,
                parse_constant=finite_float,
                parse_float=finite_float,
            )
            if (
                not isinstance(event, dict)
                or not isinstance(event.get("event_type"), str)
                or not isinstance(event.get("timestamp"), str)
            ):
                raise TypeError()
            if any(
                "." in k
                or k.startswith("_")
                or k in ("message_id", "dns_client_ip", "dns_server_ip")
                for k in event
            ):
                raise ValueError()
            for k in ("src_ip", "dest_ip"):
                if k in event and event[k] is not None:
                    event[k] = canonical("ip", event[k]).value
            if event["event_type"] == "dns":
                dns = event.get("dns")
                if not isinstance(dns, dict) or dns.get("version") != 3:
                    errors["dns_version"] += 1
                    continue
                if dns.get("type") not in ("request", "response"):
                    raise ValueError()
            for k in ("alert", "dns", "flow", "fileinfo", "http", "tls"):
                if k in event and not isinstance(event[k], dict):
                    raise ValueError()
            if event["event_type"] == "flow" and (
                not isinstance(event.get("proto"), str)
                or (
                    event["proto"] == "TCP"
                    and not all(
                        event.get(k) is not None
                        for k in ("src_ip", "dest_ip", "dest_port", "flow")
                    )
                )
            ):
                raise ValueError()
            if (
                event.get("proto") == "TCP"
                and event["event_type"] == "flow"
                and not event["flow"].get("start")
            ):
                raise ValueError()
            if (
                len(event["event_type"]) > 64
                or not event["event_type"].isascii()
                or not event["event_type"].replace("_", "").isalnum()
            ):
                raise ValueError()
            if "alert" in event and not isinstance(
                event["alert"].get("signature", ""), str
            ):
                raise ValueError()
            if "dns" in event:
                for k in ("answers", "queries"):
                    if len(event["dns"].get(k, [])) > 256:
                        raise ValueError()
            fields = set(SuricataLogNormalizer._flatten_dict(event))
            if len(columns | fields) > 512:
                raise ValueError()
            columns.update(fields)
            event["_id"] = digest(c.sensor, source, pos)
            events.append(event)
        except TypeError, ValueError, RecursionError, UnicodeError:
            errors["invalid"] += 1
    if not events:
        return pd.DataFrame()
    normalizer = SuricataLogNormalizer()

    def batch(items):
        try:
            return normalizer.normalize(pd.DataFrame(items, dtype=object))
        except ValueError, TypeError, OverflowError, RecursionError, KeyError:
            if len(items) == 1:
                errors["schema"] += 1
                return pd.DataFrame()
            mid = len(items) // 2
            return pd.concat(
                [batch(items[:mid]), batch(items[mid:])], ignore_index=True
            )

    if len(events) * len(columns) > 16000000:
        raise ValueError("Ширина таблицы")
    return batch(events)


def match_group(df, rule, row, opts):
    """Находит строки, объясняющие результат агрегатного детектора.

    Args:
        df: Нормализованные события.
        rule: Имя правила.
        row: Исходная запись.
        opts: Пороги детектора.

    Returns:
        Идентификаторы исходных событий.
    """
    scan = rule.endswith("scan")
    t = "flow.start" if scan else "timestamp"
    key = "dest_ip" if rule == "dns_nxdomain" else "src_ip"
    mask = df.event_type.eq("flow" if scan else "dns") & df[key].eq(row[key])
    if scan:
        col = "dest_ip" if rule == "vertical_port_scan" else "dest_port"
        mask &= df.proto.eq("TCP") & df[col].eq(row[col])
    else:
        mask &= df["dns.type"].eq("response" if rule == "dns_nxdomain" else "request")
        if rule == "dns_nxdomain":
            mask &= df["dns.rcode"].astype("string").str.strip().ne("")
    if rule == "dns_beaconing":
        sub = df.loc[mask]
        names = SuricataLogAnalyzer._prepare_dns_questions(sub)
        return (
            names.loc[names["dns.rrname"].eq(row["dns.rrname"]), "_id"]
            .unique()
            .tolist()
        )
    span = pd.Timedelta(opts["window"])
    stamp = row[t]
    if rule == "dns_flood_sliding_window":
        mask &= df[t].gt(stamp - span) & df[t].le(stamp)
    else:
        mask &= df[t].ge(stamp) & df[t].lt(stamp + span)
    return df.loc[mask, "_id"].tolist()


def analyze(df, c, assets):
    """Применяет правила к временному окну и связывает их с EVE.

    Args:
        df: Нормализованные события.
        c: Проверенные настройки.
        assets: Реестр по каноническому IP.

    Returns:
        Сигналы, свидетельства и число срабатываний.
    """
    signals = []
    evidence = {}
    counts = dict.fromkeys([*DEFAULTS, "alert"], 0)
    if df.empty:
        return signals, evidence, counts
    results = SuricataLogAnalyzer(df).analyze(c.detectors)
    for rule, frame in results.items():
        counts[rule] = len(frame)
        opts = DEFAULTS.get(rule, {}) | c.detectors.get(rule, {})
        if rule == "dns_flood_sliding_window" and len(frame) > 1000:
            # При длинной серии сохраняем пик каждого непрерывного эпизода.
            group = frame.sort_values(["src_ip", "timestamp"]).copy()
            group["_episode"] = (
                group.groupby("src_ip")["timestamp"]
                .diff()
                .ge(pd.Timedelta(opts["window"]))
                .cumsum()
            )
            frame = group.loc[
                group.groupby(["src_ip", "_episode"])["request_count"].idxmax()
            ]
        for row in frame.to_dict("records"):
            ids = [row["_id"]] if "_id" in row else match_group(df, rule, row, opts)
            metrics = {
                k: v
                for k, v in row.items()
                if k
                in (
                    "domain_length",
                    "domain_entropy",
                    "dns.rrname",
                    "alert.signature_id",
                    "alert.severity",
                    "coefficient_variation",
                    "mean_interval",
                )
                or k.endswith(("_count", "_ratio"))
                if type(v) in (str, int, float) and pd.notna(v)
            }
            reason = (
                (
                    row.get("alert.signature")
                    if isinstance(row.get("alert.signature"), str)
                    else "Сигнатура Suricata"
                )[:250]
                if rule == "alert"
                else f"{rule} — {metrics}, критерии {opts}"
            )
            if ids:
                signals.append(
                    Detection(rule, tuple(sorted(ids)), metrics, opts, reason)
                )
    selected = {eid for s in signals for eid in s.evidence}
    if "flow_id" in df and selected:
        from dataclasses import replace

        context = {}
        for rec in (
            df.reindex(columns=["_id", "flow_id", "src_ip", "dest_ip", "timestamp"])
            .dropna()
            .itertuples(index=False, name=None)
        ):
            eid, fid, src, dst, stamp = rec
            context.setdefault((fid, *sorted((src, dst))), []).append((eid, stamp))
        related = {}
        for items in context.values():
            if len(items) > 1024:
                continue
            for eid, t in items:
                if eid in selected:
                    related[eid] = {
                        k
                        for k, u in items
                        if abs((u - t).total_seconds()) <= c.windows["network"]
                    }
        signals = [
            replace(
                s,
                evidence=tuple(
                    sorted(
                        {key for eid in s.evidence for key in related.get(eid, (eid,))}
                    )
                ),
            )
            if s.rule == "alert"
            else s
            for s in signals
        ]
        selected = {eid for s in signals for eid in s.evidence}
    subset = df if c.extraction == "ALL" else df[df["_id"].isin(selected)]
    for r in subset.to_dict("records"):

        def field(k, r=r):
            x = r.get(k)
            return str(x) if type(x) in (str, int, float) and pd.notna(x) else ""

        eid = r["_id"]
        evidence[eid] = Evidence(
            eid,
            r["timestamp"].isoformat(),
            field("flow_id"),
            field("src_ip"),
            field("dest_ip"),
            field("event_type"),
            IOCExtractor.extract(r, assets),
            c.sensor,
            field("dns.type") or field("direction"),
            field("alert.signature"),
            " ".join(
                str(r.get(k, ""))
                for k in (
                    "alert.metadata.product",
                    "alert.metadata.affected_product",
                    "alert.metadata.software",
                )
            ),
        )
    return signals, evidence, counts


def candidates(signals, evidence, c):
    """Упорядочивает индикаторы по приоритету, исключая повторные запросы.

    Args:
        signals: Срабатывания правил.
        evidence: Свидетельства по ID.
        c: Проверенные настройки.

    Returns:
        Индекс упоминаний и очередь проверки.
    """
    tags = {}
    for s in signals:
        if (c.extraction == "ALERTS" and s.rule != "alert") or (
            c.extraction == "ANOMALIES" and s.rule == "alert"
        ):
            continue
        for eid in s.evidence:
            tags.setdefault(eid, set()).add(
                "severity" + str(s.metrics.get("alert.severity"))
                if s.rule == "alert"
                else s.rule
            )
    index = {}
    items = {}
    for e in evidence.values():
        if e.id not in tags and c.extraction != "ALL":
            continue
        for i in e.indicators:
            items[i.key] = i
            rec = index.setdefault(
                i.key,
                {
                    "roles": set(),
                    "events": set(),
                    "rules": set(),
                    "first": e.time,
                    "last": e.time,
                    "registered": i.registered,
                },
            )
            rec["events"].add(e.id)
            rec["roles"].add(i.role)
            rec["rules"].update(tags.get(e.id, ()))
            rec["first"] = min(rec["first"], e.time)
            rec["last"] = max(rec["last"], e.time)
    for rec in index.values():
        rules = rec["rules"]
        if len({r.replace("fixed", "sliding") for r in rules}) > 1:
            rules.add("multiple")
        rec["priority"] = next(
            (n for n, r in enumerate(c.priorities) if r in rules), len(c.priorities)
        )
        for k in ("roles", "events", "rules"):
            rec[k] = sorted(rec[k])
        rec["count"] = len(rec["events"])
    return index, [
        items[k] for k in sorted(items, key=lambda k: (index[k]["priority"], k))
    ]

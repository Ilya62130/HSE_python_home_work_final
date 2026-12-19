"""Исполнитель только для ручного запуска в изолированной лаборатории."""

import ctypes
import os

# Только фиксированный исполнитель NetSecurity.
import subprocess  # nosec B404
from ipaddress import ip_address, ip_network
from pathlib import Path

from .indicators import contains_address
from .models import digest, utc
from .settings import inventory

CREATE = """
$ErrorActionPreference='Stop'
if(Get-NetFirewallRule -Name $env:SLA_ID -ErrorAction SilentlyContinue){throw 'Duplicate'}
New-NetFirewallRule -Name $env:SLA_ID -Group 'SuricataLab' -DisplayName $env:SLA_ID -Description $env:SLA_ID -Direction Inbound -Action Block -Profile Private -RemoteAddress $env:SLA_IP -Protocol TCP -LocalPort $env:SLA_PORT | Out-Null
"""
UNDO = """
$ErrorActionPreference='Stop'
$r=Get-NetFirewallRule -Name $env:SLA_ID
if($r.Group -ne 'SuricataLab' -or $r.Description -ne $env:SLA_ID -or $r.DisplayName -ne $env:SLA_ID){throw 'Mismatch'}
if(($r | Get-NetFirewallAddressFilter).RemoteAddress -ne $env:SLA_IP){throw 'Address'}
$r | Remove-NetFirewallRule
"""


def windows(action, rid, ip, port):
    """Выполняет явную операцию для лабораторного правила Windows.

    Args:
        action: Запрошенное действие.
        rid: Имя правила.
        ip: Сетевой адрес.
        port: Порт правила.
    """
    if os.name != "nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError()
    exe = (
        Path(os.environ["SystemRoot"])
        / "System32/WindowsPowerShell/v1.0/powershell.exe"
    )
    subprocess.run(
        [
            str(exe),
            "-NonInteractive",
            "-NoProfile",
            "-Command",
            CREATE if action == "block" else UNDO,
        ],
        env={
            "SystemRoot": os.environ["SystemRoot"],
            "SLA_ID": rid,
            "SLA_IP": ip,
            "SLA_PORT": str(port),
        },
        check=True,
        capture_output=True,
        timeout=20,
    )  # nosec B603


def manual(
    db, c, iid, action, target, port, execute=False, confirm=input, backend=windows
):
    """Проверяет принадлежность цели инциденту и разрешённой лаборатории.

    Args:
        db: Открытое соединение SQLite.
        c: Проверенные настройки.
        iid: ID инцидента.
        action: Запрошенное действие.
        target: Проверяемая цель.
        port: Порт правила.
        execute: Признак реального исполнения.
        confirm: Функция подтверждения.
        backend: Исполнитель операции.

    Returns:
        Итог предпросмотра или подтверждённой операции.
    """
    ip = ip_address(target)
    if (
        "%" in target
        or getattr(ip, "ipv4_mapped", None)
        or ip.is_loopback
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_link_local
        or not 1 <= port <= 65535
    ):
        raise ValueError("Недопустимая цель")
    rid = "SLA-" + digest(iid, str(ip), port)[:32]
    if not execute:
        return "DRY_RUN " + rid
    if action not in ("block", "undo") or not c.firewall_lab:
        raise PermissionError()
    if action == "block":
        import json

        row = db.execute(
            "SELECT body,status FROM incidents WHERE id=?", (iid,)
        ).fetchone()
        if not row or row[1] not in ("OPEN", "REOPENED", "IN_PROGRESS"):
            raise PermissionError()
        item = json.loads(row[0])
        risk = item["risk"]
        if (
            "ip:" + str(ip) not in item["indicators"]
            or risk["level"] != "CRITICAL"
            or risk["confidence"] < c.min_confidence
            or risk["completeness"] < c.min_completeness
        ):
            raise PermissionError()
        if (
            str(ip) in inventory(c)
            or str(ip) == item["asset"]
            or not any(ip in ip_network(net) for net in c.lab_networks)
        ):
            raise PermissionError()
        for v in c.protected_assets + c.trusted_networks + c.denylist:
            try:
                network = ip_network(v, strict=False)
            except ValueError:
                continue
            if contains_address(network, ip):
                raise PermissionError()
    active = db.execute("SELECT active FROM firewall WHERE id=?", (rid,)).fetchone()
    if bool(active and active[0]) == (action == "block"):
        raise ValueError("Состояние правила")
    token = f"{action} {rid} {ip} TCP/{port}"
    if confirm("Введите для подтверждения " + token + " > ") != token:
        raise PermissionError()
    try:
        backend(action, rid, str(ip), port)
    except subprocess.SubprocessError, OSError:
        with db:
            db.execute(
                "INSERT OR REPLACE INTO incident_responses VALUES(?,?,?,?)",
                (digest(token, utc()), iid, utc(), "FAILED " + rid),
            )
        raise OSError("Firewall") from None
    with db:
        db.execute(
            "INSERT OR REPLACE INTO firewall VALUES(?,?,?,?)",
            (rid, str(ip), utc(), int(action == "block")),
        )
        db.execute(
            "INSERT INTO incident_responses VALUES(?,?,?,?)",
            (digest(token, utc()), iid, utc(), token),
        )
    return rid

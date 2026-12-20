"""Motor de hallazgos, puntuación de riesgo y estadísticas."""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

SHELL_PATH_TOKEN_RE = re.compile(r"(?<![\w.-])((?:~|/)[^\s;|&<>\"'()]+)")
CORRELATION_WINDOW_SECONDS = 900

SEVERITY_ORDER = {"crítica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}
SEVERITY_WEIGHT = {"crítica": 30, "alta": 15, "media": 8, "baja": 3, "info": 0}

CAPABILITY_CRITICAL = {
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_sys_module",
    "cap_sys_ptrace",
    "cap_dac_read_search",
    "cap_dac_override",
    "cap_bpf",
}
CAPABILITY_WARNING = {
    "cap_net_admin",
    "cap_net_raw",
    "cap_perfmon",
    "cap_chown",
    "cap_fowner",
}
SUSPICIOUS_CATEGORY_LABELS = {
    "ejecutable_temporal": "ejecutable en ruta temporal",
    "oculto_ejecutable": "fichero oculto ejecutable",
    "mundo_escribible": "fichero escribible por todos",
    "nombre_sospechoso": "nombre de fichero sospechoso",
}


def parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        match = re.match(r"^(.*[+-]\d{2})(\d{2})$", text)
        if match:
            try:
                return datetime.fromisoformat(f"{match.group(1)}:{match.group(2)}")
            except ValueError:
                return None
    return None


def _within(value: Any, hours: int, now: datetime) -> bool:
    dt = parse_dt(value)
    if not dt:
        return False
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt >= now - timedelta(hours=hours)


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def command_key(item: dict[str, Any]) -> str:
    """Clave estable para comparar comandos entre auditorías."""
    return f"{item.get('reason') or ''}\x1f{item.get('command') or ''}"


def build_file_baseline(
    payloads: list[dict[str, Any]]
) -> dict[str, str | None]:
    """SHA-256 más reciente por fichero de configuración."""
    baseline: dict[str, str | None] = {}
    for previous in payloads:
        for item in ((previous.get("best_practices") or {}).get("files") or []):
            path = item.get("path")
            digest = item.get("sha256")
            if path and digest and path not in baseline:
                baseline[path] = digest
    return baseline


def build_baseline(payloads: list[dict[str, Any]]) -> Counter[str]:
    """Cuenta en cuántas auditorías previas apareció cada comando.

    Se usa la clave de motivo + comando ya redactado, de modo que los
    secretos nunca forman parte de la comparación. Cada auditoría cuenta una
    sola vez por comando, aunque el historial lo repita.
    """
    counts: Counter[str] = Counter()
    for previous in payloads:
        seen: set[str] = set()
        for item in ((previous.get("shell") or {}).get("commands") or []):
            key = command_key(item)
            if key in seen:
                continue
            seen.add(key)
            counts[key] += 1
    return counts


# ---------------------------------------------------------------------------
# Forensia: deriva, cronología y correlación de sesiones
# ---------------------------------------------------------------------------

FORENSIC_TIMELINE_MAX = 1000
FORENSIC_SESSION_MAX = 300
FORENSIC_LIST_MAX = 100


def _forensic_account_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("username")): item
        for item in payload.get("accounts") or []
        if item.get("username")
    }


def _forensic_suid_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = (payload.get("integrity") or {}).get("suid_sgid") or []
    return {
        str(item.get("path")): item
        for item in items
        if item.get("path")
    }


def _forensic_caps_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = (payload.get("integrity") or {}).get("capabilities") or []
    return {
        str(item.get("path")): item
        for item in items
        if item.get("path")
    }


def _forensic_listener_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = (payload.get("network") or {}).get("listeners") or []
    return {
        f"{item.get('proto')}|{item.get('local')}|{item.get('port')}": item
        for item in items
    }


def _forensic_module_set(payload: dict[str, Any]) -> set[str]:
    modules = (
        (payload.get("hardening") or {}).get("kernel") or {}
    ).get("modules") or []
    return {str(item.get("name")) for item in modules if item.get("name")}


def _forensic_cron_set(payload: dict[str, Any]) -> set[str]:
    items = (payload.get("persistence") or {}).get("cron") or []
    return {
        f"{item.get('source')}|{item.get('user')}|{item.get('schedule')}|"
        f"{item.get('command')}"
        for item in items
    }


def _forensic_services_set(payload: dict[str, Any]) -> set[str]:
    return {
        str(name)
        for name in (payload.get("persistence") or {}).get("services") or []
    }


def _forensic_persistence_map(
    payload: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    items = (
        (payload.get("forensic") or {}).get("persistence") or {}
    ).get("items") or []
    return {
        f"{item.get('path')}|{item.get('line')}|{item.get('detail')}": item
        for item in items
    }


def _forensic_web_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = ((payload.get("forensic") or {}).get("web") or {}).get("items") or []
    return {
        str(item.get("path")): item
        for item in items
        if item.get("path")
    }


def build_forensic_baseline(
    current: dict[str, Any],
    previous_payloads: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Compara el estado forense actual con la auditoría anterior del host."""
    if not previous_payloads:
        return {
            "available": False,
            "reason": "sin auditoría anterior del mismo equipo",
            "counts": {},
            "changes": 0,
        }

    previous = previous_payloads[0]
    cur_accounts = _forensic_account_map(current)
    old_accounts = _forensic_account_map(previous)

    added_accounts = sorted(set(cur_accounts) - set(old_accounts))
    removed_accounts = sorted(set(old_accounts) - set(cur_accounts))
    changed_accounts: list[dict[str, Any]] = []
    for name in sorted(set(cur_accounts) & set(old_accounts)):
        new = cur_accounts[name]
        old = old_accounts[name]
        fields: dict[str, Any] = {}
        for field in ("uid", "shell", "home"):
            if new.get(field) != old.get(field):
                fields[field] = {"from": old.get(field), "to": new.get(field)}
        if sorted(new.get("groups") or []) != sorted(old.get("groups") or []):
            fields["groups"] = {
                "from": sorted(old.get("groups") or []),
                "to": sorted(new.get("groups") or []),
            }
        if bool(new.get("sudo")) != bool(old.get("sudo")):
            fields["sudo"] = {
                "from": bool(old.get("sudo")),
                "to": bool(new.get("sudo")),
            }
        if fields:
            changed_accounts.append({"username": name, "fields": fields})

    new_uid0 = [
        name for name in added_accounts
        if int(cur_accounts[name].get("uid") or -1) == 0
    ]

    cur_sudo = {
        name for name, item in cur_accounts.items() if item.get("sudo")
    }
    old_sudo = {
        name for name, item in old_accounts.items() if item.get("sudo")
    }
    sudo_added = sorted(cur_sudo - old_sudo)
    sudo_removed = sorted(old_sudo - cur_sudo)

    def ssh_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for name, account in _forensic_account_map(payload).items():
            for key in account.get("ssh_keys") or []:
                fingerprint = key.get("fingerprint")
                if not fingerprint:
                    continue
                result[f"{name}|{fingerprint}"] = {
                    "username": name,
                    "type": key.get("type"),
                    "comment": key.get("comment"),
                    "fingerprint": fingerprint,
                }
        return result

    cur_keys = ssh_map(current)
    old_keys = ssh_map(previous)
    ssh_added = [
        cur_keys[key] for key in sorted(set(cur_keys) - set(old_keys))
    ]
    ssh_removed = [
        old_keys[key] for key in sorted(set(old_keys) - set(cur_keys))
    ]

    cur_suid = _forensic_suid_map(current)
    old_suid = _forensic_suid_map(previous)
    suid_added = [
        cur_suid[path] for path in sorted(set(cur_suid) - set(old_suid))
    ]
    suid_removed = [
        old_suid[path] for path in sorted(set(old_suid) - set(cur_suid))
    ]
    suid_changed = [
        {
            "path": path,
            "from": {
                "mode": old_suid[path].get("mode"),
                "owner": old_suid[path].get("owner"),
            },
            "to": {
                "mode": cur_suid[path].get("mode"),
                "owner": cur_suid[path].get("owner"),
            },
        }
        for path in sorted(set(cur_suid) & set(old_suid))
        if (
            cur_suid[path].get("mode") != old_suid[path].get("mode")
            or cur_suid[path].get("owner") != old_suid[path].get("owner")
        )
    ]

    cur_caps = _forensic_caps_map(current)
    old_caps = _forensic_caps_map(previous)
    caps_added = [
        cur_caps[path] for path in sorted(set(cur_caps) - set(old_caps))
    ]
    caps_removed = [
        old_caps[path] for path in sorted(set(old_caps) - set(cur_caps))
    ]
    caps_changed = [
        {
            "path": path,
            "from": old_caps[path].get("capabilities") or [],
            "to": cur_caps[path].get("capabilities") or [],
        }
        for path in sorted(set(cur_caps) & set(old_caps))
        if sorted(cur_caps[path].get("capabilities") or [])
        != sorted(old_caps[path].get("capabilities") or [])
    ]

    cur_services = _forensic_services_set(current)
    old_services = _forensic_services_set(previous)
    services_added = sorted(cur_services - old_services)
    services_removed = sorted(old_services - cur_services)

    cur_listeners = _forensic_listener_map(current)
    old_listeners = _forensic_listener_map(previous)
    listeners_added = [
        cur_listeners[key] for key in sorted(set(cur_listeners) - set(old_listeners))
    ]
    listeners_removed = [
        old_listeners[key] for key in sorted(set(old_listeners) - set(cur_listeners))
    ]

    cur_modules = _forensic_module_set(current)
    old_modules = _forensic_module_set(previous)
    modules_added = sorted(cur_modules - old_modules)
    modules_removed = sorted(old_modules - cur_modules)

    cur_cron = _forensic_cron_set(current)
    old_cron = _forensic_cron_set(previous)
    cron_added = sorted(cur_cron - old_cron)
    cron_removed = sorted(old_cron - cur_cron)

    cur_persistence = _forensic_persistence_map(current)
    old_persistence = _forensic_persistence_map(previous)
    persistence_added = [
        cur_persistence[key]
        for key in sorted(set(cur_persistence) - set(old_persistence))
    ]

    cur_web = _forensic_web_map(current)
    old_web = _forensic_web_map(previous)
    web_added = [
        cur_web[path] for path in sorted(set(cur_web) - set(old_web))
    ]
    web_changed = [
        cur_web[path]
        for path in sorted(set(cur_web) & set(old_web))
        if cur_web[path].get("sha256")
        and cur_web[path].get("sha256") != old_web[path].get("sha256")
    ]

    cur_hash = ((current.get("system") or {}).get("packages_hash"))
    old_hash = ((previous.get("system") or {}).get("packages_hash"))
    packages_changed = bool(cur_hash and old_hash and cur_hash != old_hash)

    counts = {
        "accounts_added": len(added_accounts),
        "accounts_removed": len(removed_accounts),
        "accounts_changed": len(changed_accounts),
        "uid0_added": len(new_uid0),
        "sudo_added": len(sudo_added),
        "ssh_keys_added": len(ssh_added),
        "suid_added": len(suid_added),
        "suid_changed": len(suid_changed),
        "capabilities_added": len(caps_added),
        "capabilities_changed": len(caps_changed),
        "services_added": len(services_added),
        "listeners_added": len(listeners_added),
        "modules_added": len(modules_added),
        "cron_added": len(cron_added),
        "persistence_added": len(persistence_added),
        "web_added": len(web_added),
        "web_changed": len(web_changed),
        "packages_changed": int(packages_changed),
    }
    counts["total"] = sum(
        value for key, value in counts.items()
        if key not in ("accounts_removed", "packages_changed")
    )

    def limit(items: list[Any]) -> list[Any]:
        return items[:FORENSIC_LIST_MAX]

    return {
        "available": True,
        "compared_to": {
            "id": previous.get("id"),
            "started_at": previous.get("started_at"),
        },
        "counts": counts,
        "changes": counts["total"],
        "truncated": {
            key: len(value) > FORENSIC_LIST_MAX
            for key, value in {
                "accounts_added": added_accounts,
                "accounts_changed": changed_accounts,
                "ssh_keys_added": ssh_added,
                "suid_added": suid_added,
                "suid_changed": suid_changed,
                "capabilities_added": caps_added,
                "capabilities_changed": caps_changed,
                "services_added": services_added,
                "listeners_added": listeners_added,
                "modules_added": modules_added,
                "cron_added": cron_added,
                "persistence_added": persistence_added,
                "web_added": web_added,
                "web_changed": web_changed,
            }.items()
        },
        "accounts_added": limit(added_accounts),
        "accounts_removed": limit(removed_accounts),
        "accounts_changed": limit(changed_accounts),
        "uid0_added": limit(new_uid0),
        "sudo_added": limit(sudo_added),
        "sudo_removed": limit(sudo_removed),
        "ssh_keys_added": limit(ssh_added),
        "ssh_keys_removed": limit(ssh_removed),
        "suid_added": limit(suid_added),
        "suid_removed": limit(suid_removed),
        "suid_changed": limit(suid_changed),
        "capabilities_added": limit(caps_added),
        "capabilities_removed": limit(caps_removed),
        "capabilities_changed": limit(caps_changed),
        "services_added": limit(services_added),
        "services_removed": limit(services_removed),
        "listeners_added": limit(listeners_added),
        "listeners_removed": limit(listeners_removed),
        "modules_added": limit(modules_added),
        "modules_removed": limit(modules_removed),
        "cron_added": limit(cron_added),
        "cron_removed": limit(cron_removed),
        "persistence_added": limit(persistence_added),
        "web_added": limit(web_added),
        "web_changed": limit(web_changed),
        "packages_changed": packages_changed,
    }


def _timeline_item(
    items: list[dict[str, Any]],
    when: Any,
    source: str,
    kind: str,
    detail: str,
    user: str = "",
    ip: str = "",
    severity: str = "info",
) -> None:
    parsed = parse_dt(when)
    if not parsed:
        return
    items.append(
        {
            "time": parsed.isoformat(timespec="seconds"),
            "epoch": parsed.timestamp(),
            "source": source,
            "kind": kind,
            "user": user,
            "ip": ip,
            "detail": str(detail)[:300],
            "severity": severity,
        }
    )


def build_forensic_timeline(payload: dict[str, Any]) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    logins = payload.get("logins") or {}
    for entry in logins.get("success") or []:
        _timeline_item(
            items, entry.get("login_at"), "wtmp", "login_ok",
            entry.get("raw") or "", entry.get("username") or "",
            entry.get("host") or "",
        )
    for entry in logins.get("failed") or []:
        _timeline_item(
            items, entry.get("login_at"), "btmp", "login_fail",
            entry.get("raw") or "", entry.get("username") or "",
            entry.get("host") or "", "media",
        )
    journal = (payload.get("auth") or {}).get("journal") or {}
    for event in journal.get("events") or []:
        _timeline_item(
            items, event.get("time"), "journal", f"journal_{event.get('kind')}",
            event.get("raw") or "", event.get("username") or "",
            event.get("ip") or "",
            "media" if event.get("kind") != "ok" else "info",
        )
    for command in (payload.get("shell") or {}).get("commands") or []:
        _timeline_item(
            items, command.get("timestamp"), "shell", "command",
            command.get("command") or "", command.get("user") or "",
            "", "media",
        )
    for process in (payload.get("integrity") or {}).get("processes") or []:
        if not process.get("suspicious"):
            continue
        _timeline_item(
            items, process.get("started_at"), "proceso", "process",
            f"{process.get('name')} pid {process.get('pid')} "
            f"{process.get('exe') or ''}".strip(),
            process.get("user") or "", "", "media",
        )
    for item in ((payload.get("forensic") or {}).get("web") or {}).get("items") or []:
        _timeline_item(
            items, item.get("mtime"), "web", "web_file",
            f"{item.get('path')} {', '.join(item.get('reasons') or [])}".strip(),
            "", "", item.get("severity") or "media",
        )
    forensic = payload.get("forensic") or {}
    for item in (forensic.get("persistence") or {}).get("items") or []:
        if item.get("severity") not in ("alta", "crítica"):
            continue
        _timeline_item(
            items, (forensic.get("volatile") or {}).get("captured_at"),
            "persistencia", item.get("kind") or "item",
            f"{item.get('path')}: {item.get('detail')}",
            "", "", item.get("severity") or "media",
        )
    for event in (forensic.get("packages") or {}).get("events") or []:
        _timeline_item(
            items, event.get("time"), "paquetes",
            event.get("action") or "package",
            event.get("package") or "", "", "", "info",
        )
    for item in ((payload.get("best_practices") or {}).get("files") or []):
        if not item.get("changed") and not item.get("is_new"):
            continue
        _timeline_item(
            items, item.get("mtime"), "config", "config_changed",
            f"{item.get('path')} sha256={str(item.get('sha256') or '')[:16]}",
            "", "", "media",
        )

    items.sort(key=lambda item: item["epoch"])
    total = len(items)
    items = items[-FORENSIC_TIMELINE_MAX:]
    sources = Counter(item["source"] for item in items)
    return {
        "items": items,
        "total": total,
        "truncated": total > FORENSIC_TIMELINE_MAX,
        "sources": dict(sources.most_common()),
    }


def build_forensic_sessions(
    payload: dict[str, Any],
    previous_payloads: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    clients = (payload.get("service_logs") or {}).get("clients") or []
    previous_ips: set[str] = set()
    if previous_payloads:
        for item in (
            (previous_payloads[0].get("service_logs") or {}).get("clients") or []
        ):
            if item.get("ip"):
                previous_ips.add(str(item["ip"]))

    sessions: dict[str, dict[str, Any]] = {}
    for client in clients:
        ip = str(client.get("ip") or "")
        if not ip:
            continue
        entry = sessions.setdefault(
            ip,
            {
                "ip": ip,
                "scope": client.get("scope") or "",
                "services": set(),
                "users": {},
                "ok": 0,
                "fail": 0,
                "total": 0,
                "first_seen": None,
                "last_seen": None,
                "new": bool(previous_ips) and ip not in previous_ips,
            },
        )
        service = str(client.get("service") or "")
        if service:
            entry["services"].add(service)
        for user in client.get("users") or []:
            name = str(user.get("name") or "")
            if name:
                entry["users"][name] = entry["users"].get(name, 0) + int(
                    user.get("count") or 0
                )
        entry["ok"] += int(client.get("ok") or 0)
        entry["fail"] += int(client.get("fail") or 0)
        entry["total"] += int(client.get("total") or 0)
        first = client.get("first_seen")
        if first and (not entry["first_seen"] or first < entry["first_seen"]):
            entry["first_seen"] = first
        last = client.get("last_seen")
        if last and (not entry["last_seen"] or last > entry["last_seen"]):
            entry["last_seen"] = last

    commands = (payload.get("shell") or {}).get("commands") or []
    connections = (payload.get("integrity") or {}).get("connections") or []
    for entry in sessions.values():
        users = set(entry["users"])
        related = []
        for command in commands:
            if command.get("user") not in users or not command.get("timestamp"):
                continue
            when = parse_dt(command.get("timestamp"))
            first = parse_dt(entry.get("first_seen"))
            last = parse_dt(entry.get("last_seen"))
            if not when or not first:
                continue
            window_end = (last or first) + timedelta(
                seconds=CORRELATION_WINDOW_SECONDS
            )
            if (
                first - timedelta(seconds=CORRELATION_WINDOW_SECONDS)
                <= when
                <= window_end
            ):
                related.append(command)
        entry["commands"] = [
            {
                "user": item.get("user"),
                "time": item.get("timestamp"),
                "command": item.get("command"),
                "reason": item.get("reason"),
            }
            for item in related[:50]
        ]
        entry["connections"] = [
            {
                "peer_port": item.get("peer_port"),
                "process": item.get("process"),
                "user": item.get("user"),
            }
            for item in connections
            if str(item.get("peer") or "") == entry["ip"]
        ][:50]
        entry["servicios"] = sorted(entry["services"])
        entry["usuarios"] = [
            {"name": name, "count": count}
            for name, count in sorted(
                entry["users"].items(), key=lambda pair: pair[1], reverse=True
            )[:10]
        ]
        del entry["services"], entry["users"]

    ordered = sorted(
        sessions.values(),
        key=lambda item: (
            item.get("last_seen") or "",
            item.get("total") or 0,
        ),
        reverse=True,
    )[:FORENSIC_SESSION_MAX]
    return {
        "items": ordered,
        "count": len(sessions),
        "new": sum(1 for item in ordered if item.get("new")),
        "with_success": sum(1 for item in ordered if item.get("ok")),
        "with_commands": sum(1 for item in ordered if item.get("commands")),
    }


def analyze(
    payload: dict[str, Any],
    baseline: Counter[str] | None = None,
    file_baseline: dict[str, str | None] | None = None,
    reviewed_commands: set[str] | None = None,
    previous_payloads: list[dict[str, Any]] | None = None,
) -> None:
    accounts: list[dict[str, Any]] = payload.get("accounts") or []
    # El análisis se puede repetir (importación, reanálisis); los hallazgos
    # por cuenta se reconstruyen para no duplicar códigos.
    for account in accounts:
        account["findings"] = []
    baseline = baseline or Counter()
    file_baseline = file_baseline or {}
    has_file_baseline = bool(file_baseline)
    reviewed_commands = reviewed_commands or set()
    success: list[dict[str, Any]] = (payload.get("logins") or {}).get("success") or []
    failed: list[dict[str, Any]] = (payload.get("logins") or {}).get("failed") or []
    sessions: list[dict[str, Any]] = (payload.get("logins") or {}).get("sessions") or []
    sudoers: dict[str, Any] = payload.get("sudoers") or {}
    auth: dict[str, Any] = payload.get("auth") or {}
    system: dict[str, Any] = payload.get("system") or {}
    network: dict[str, Any] = payload.get("network") or {}
    persistence: dict[str, Any] = payload.get("persistence") or {}
    integrity: dict[str, Any] = payload.get("integrity") or {}
    hardening: dict[str, Any] = payload.get("hardening") or {}
    best_practices: dict[str, Any] = payload.get("best_practices") or {}
    web: dict[str, Any] = payload.get("web") or {}
    certificates: dict[str, Any] = payload.get("certificates") or {}
    databases: dict[str, Any] = payload.get("databases") or {}
    service_logs: dict[str, Any] = payload.get("service_logs") or {}
    shell: dict[str, Any] = payload.get("shell") or {}
    files: dict[str, Any] = payload.get("files") or {}
    scanners: dict[str, Any] = payload.get("scanners") or {}

    now = datetime.now().astimezone()
    findings: list[dict[str, Any]] = []

    # Normaliza metadatos antiguos: una cuenta bloqueada o deshabilitada no
    # tiene una contraseña activa que pueda estar caducada.
    for account in accounts:
        if account.get("password_state") != "set":
            account["password_expired"] = False

    def add(
        severity: str,
        code: str,
        title: str,
        detail: str,
        recommendation: str,
        subject: str = "",
        evidence: dict[str, Any] | None = None,
    ) -> None:
        findings.append(
            {
                "severity": severity,
                "code": code,
                "title": title,
                "detail": detail,
                "recommendation": recommendation,
                "subject": subject,
                "evidence": evidence or {},
            }
        )
        if subject:
            for account in accounts:
                if account["username"] == subject:
                    account["findings"].append(code)
                    break

    # ------------------------------------------------------------------
    # Cuentas y contraseñas
    # ------------------------------------------------------------------
    by_uid: dict[int, list[str]] = defaultdict(list)
    for account in accounts:
        by_uid[account["uid"]].append(account["username"])

    for uid, usernames in by_uid.items():
        if len(usernames) > 1:
            add(
                "alta",
                "uid_duplicado",
                f"UID {uid} compartido por varias cuentas",
                f"Las cuentas {', '.join(usernames)} comparten el UID {uid}.",
                "Asigna un UID único a cada cuenta; los UID duplicados "
                "dificultan la trazabilidad y pueden conceder privilegios "
                "no previstos.",
                subject=", ".join(usernames),
                evidence={"uid": uid, "accounts": usernames},
            )

    for account in accounts:
        username = account["username"]
        uid = account["uid"]

        if uid == 0 and username != "root":
            add(
                "crítica",
                "uid_cero",
                f"Cuenta con UID 0: {username}",
                f"{username} tiene UID 0, equivalente a root.",
                "Elimina o degrada la cuenta; solo root debe tener UID 0.",
                subject=username,
                evidence={"uid": uid, "shell": account["shell"]},
            )

        if account["password_state"] == "empty" and account["shell_valid"]:
            add(
                "crítica",
                "password_vacia",
                f"Contraseña vacía en {username}",
                f"{username} puede iniciar sesión con shell {account['shell']} "
                "y no tiene contraseña establecida.",
                "Bloquea la cuenta o establece una contraseña fuerte de inmediato.",
                subject=username,
            )

        age = account.get("password_age_days")
        if account["password_state"] == "set" and age is not None:
            if age > 730:
                add(
                    "alta",
                    "password_muy_antigua",
                    f"Contraseña sin cambiar en {username}",
                    f"La contraseña de {username} tiene {age} días.",
                    "Fuerza el cambio y revisa si la cuenta sigue siendo necesaria.",
                    subject=username,
                    evidence={"age_days": age},
                )
            elif age > 365:
                add(
                    "media",
                    "password_antigua",
                    f"Contraseña antigua en {username}",
                    f"La contraseña de {username} tiene {age} días.",
                    "Aplica una política de rotación o revisa la cuenta.",
                    subject=username,
                    evidence={"age_days": age},
                )

        if account["password_state"] == "set" and account["account_type"] in (
            "human",
            "root",
        ):
            max_days = account.get("password_max_days")
            if max_days is not None and (max_days == 0 or max_days >= 99999):
                add(
                    "media",
                    "password_sin_caducidad",
                    f"Contraseña sin caducidad en {username}",
                    f"{username} no tiene una antigüedad máxima de contraseña.",
                    "Configura PASS_MAX_DAYS en /etc/login.defs o con chage.",
                    subject=username,
                )

        if (
            account.get("password_expired")
            and account["password_state"] == "set"
            and account["account_type"] in ("human", "root")
        ):
            add(
                "alta",
                "password_caducada",
                f"Contraseña caducada en {username}",
                f"La contraseña de {username} está caducada.",
                "Renueva la contraseña o bloquea la cuenta si ya no se usa.",
                subject=username,
            )

        if (
            account["password_state"] == "set"
            and account.get("password_algo") in ("MD5", "desconocido")
        ):
            add(
                "alta",
                "hash_debil",
                f"Hash de contraseña débil en {username}",
                f"{username} usa {account.get('password_algo')}.",
                "Migra a yescrypt, SHA-512 o argon2.",
                subject=username,
            )

        if uid not in (0,) and uid < 1000 and account["shell_valid"]:
            add(
                "media",
                "cuenta_sistema_con_shell",
                f"Cuenta de sistema con shell en {username}",
                f"{username} (UID {uid}) tiene shell de inicio {account['shell']}.",
                "Usa nologin o /bin/false para cuentas de servicio.",
                subject=username,
            )

        last_login = parse_dt(account.get("last_login"))
        if account["account_type"] == "human" and last_login:
            if last_login < now - timedelta(days=90):
                account["stale"] = True
                severity = "alta" if account["sudo"] else "media"
                add(
                    severity,
                    "cuenta_obsoleta",
                    f"Cuenta sin actividad: {username}",
                    f"El último acceso de {username} fue el "
                    f"{last_login.date().isoformat()}.",
                    "Deshabilita la cuenta si ya no se utiliza.",
                    subject=username,
                    evidence={"last_login": account.get("last_login")},
                )

        if account.get("sudo_nopasswd"):
            add(
                "alta",
                "sudo_nopasswd",
                f"Sudo sin contraseña para {username}",
                f"{username} tiene una regla NOPASSWD en sudoers.",
                "Elimina NOPASSWD o limita los comandos permitidos.",
                subject=username,
                evidence={"rules": account.get("sudo_rules", [])[:5]},
            )

        if account.get("sudo") and uid != 0:
            add(
                "info",
                "sudo_miembro",
                f"{username} puede usar sudo",
                f"{username} pertenece al grupo privilegiado o tiene reglas sudo.",
                "Revisa periódicamente quién conserva privilegios administrativos.",
                subject=username,
                evidence={"groups": account.get("groups", [])},
            )

        home_mode = account.get("home_mode")
        if (
            account.get("home_exists")
            and home_mode
            and account["account_type"] in ("human", "root")
        ):
            try:
                mode = int(str(home_mode), 8)
            except ValueError:
                mode = 0
            if mode & 0o002:
                add(
                    "alta",
                    "home_permisos_mundo",
                    f"Home escribible por todos: {username}",
                    f"{account['home']} tiene permisos {home_mode}.",
                    "Ejecuta chmod 750 o 700 sobre el directorio personal.",
                    subject=username,
                    evidence={"path": account["home"], "mode": home_mode},
                )
            elif mode & 0o020:
                add(
                    "baja",
                    "home_permisos_grupo",
                    f"Home escribible por el grupo: {username}",
                    f"{account['home']} tiene permisos {home_mode}.",
                    "Revisa si el grupo necesita escritura; si no, chmod g-w.",
                    subject=username,
                    evidence={"path": account["home"], "mode": home_mode},
                )

        for field, label in (
            ("ssh_dir_mode", "~/.ssh"),
            ("ssh_keys_mode", "authorized_keys"),
        ):
            mode_text = account.get(field)
            if not mode_text:
                continue
            try:
                mode = int(str(mode_text), 8)
            except ValueError:
                continue
            if mode & 0o022:
                add(
                    "media",
                    "ssh_permisos",
                    f"Permisos SSH laxos en {username}",
                    f"{label} de {username} tiene permisos {mode_text}.",
                    "Aplica chmod 700 a ~/.ssh y chmod 600 a authorized_keys.",
                    subject=username,
                    evidence={"path": label, "mode": mode_text},
                )

        if account.get("ssh_keys_count"):
            unrestricted = sum(
                1 for key in account.get("ssh_keys", []) if not key.get("options")
            )
            if unrestricted:
                add(
                    "info",
                    "ssh_claves_sin_restricciones",
                    f"Claves SSH sin restricciones en {username}",
                    f"{username} tiene {unrestricted} clave(s) sin from= ni command=.",
                    "Valora restringir el origen o los comandos de cada clave.",
                    subject=username,
                    evidence={"count": unrestricted},
                )

        if account.get("shell") and not account.get("shell_exists") and account.get(
            "shell_valid"
        ):
            add(
                "baja",
                "shell_inexistente",
                f"Shell inexistente en {username}",
                f"El shell {account['shell']} no existe en el sistema.",
                "Corrige la entrada de /etc/passwd.",
                subject=username,
            )

        if uid == 0 and account.get("ssh_keys_count"):
            add(
                "info",
                "root_claves_ssh",
                "Root tiene claves SSH autorizadas",
                f"root tiene {account['ssh_keys_count']} clave(s) en authorized_keys.",
                "Revisa que las claves sean necesarias y estén restringidas.",
                subject=username,
            )

    # ------------------------------------------------------------------
    # Sudoers
    # ------------------------------------------------------------------
    for file_info in sudoers.get("files", []):
        if file_info.get("world_writable"):
            add(
                "crítica",
                "sudoers_mundo",
                "Sudoers escribible por todos",
                f"{file_info['path']} tiene permisos {file_info.get('mode')}.",
                "Corrige los permisos a 0440 y propiedad root:root.",
                evidence={"path": file_info["path"], "mode": file_info.get("mode")},
            )
        elif file_info.get("group_writable"):
            add(
                "alta",
                "sudoers_grupo",
                "Sudoers escribible por el grupo",
                f"{file_info['path']} tiene permisos {file_info.get('mode')}.",
                "Corrige los permisos a 0440 y propiedad root:root.",
                evidence={"path": file_info["path"], "mode": file_info.get("mode")},
            )

    # ------------------------------------------------------------------
    # SSH y autenticación
    # ------------------------------------------------------------------
    sshd = auth.get("sshd_config") or {}
    permit_root = str(sshd.get("permitrootlogin", "")).lower()
    if permit_root == "yes":
        add(
            "alta",
            "root_ssh",
            "SSH permite login directo de root",
            "PermitRootLogin está configurado como yes.",
            "Usa prohibit-password o no y accede con un usuario normal + sudo.",
        )
    elif permit_root in ("prohibit-password", "without-password"):
        add(
            "info",
            "root_ssh_claves",
            "SSH permite root solo con clave",
            "PermitRootLogin está en modo prohibit-password.",
            "Valora deshabilitar también el acceso directo de root.",
        )

    if str(sshd.get("passwordauthentication", "")).lower() == "yes":
        add(
            "media",
            "ssh_password_auth",
            "SSH permite autenticación por contraseña",
            "PasswordAuthentication está habilitado.",
            "Si usas claves, deshabilita la autenticación por contraseña.",
        )
    if str(sshd.get("permitemptypasswords", "")).lower() == "yes":
        add(
            "alta",
            "ssh_password_vacia",
            "SSH permite contraseñas vacías",
            "PermitEmptyPasswords está habilitado.",
            "Deshabilítalo de inmediato.",
        )

    failed_24h = sum(1 for entry in failed if _within(entry.get("login_at"), 24, now))
    failed_7d = sum(1 for entry in failed if _within(entry.get("login_at"), 168, now))
    failed_30d = sum(1 for entry in failed if _within(entry.get("login_at"), 720, now))

    if failed_24h >= 20:
        add(
            "alta",
            "picos_fallos",
            "Pico de intentos fallidos en 24 h",
            f"Se han registrado {failed_24h} intentos fallidos en las últimas 24 horas.",
            "Revisa el origen, valora fail2ban y bloquea las IPs reincidentes.",
            evidence={"failed_24h": failed_24h},
        )
    elif failed_24h >= 5:
        add(
            "media",
            "fallos_recientes",
            "Intentos fallidos recientes",
            f"Se han registrado {failed_24h} intentos fallidos en las últimas 24 horas.",
            "Vigila el patrón y revisa los usuarios afectados.",
            evidence={"failed_24h": failed_24h},
        )

    failed_users_30d = Counter(
        entry.get("username") or "desconocido"
        for entry in failed
        if _within(entry.get("login_at"), 720, now)
    )
    for username, count in failed_users_30d.most_common(20):
        if count >= 10:
            add(
                "alta",
                "fallos_usuario",
                f"Muchos fallos para {username}",
                f"{count} intentos fallidos en 30 días.",
                "Comprueba si la cuenta está siendo atacada y refuerza sus credenciales.",
                subject=username,
                evidence={"count": count},
            )
        elif count >= 5:
            add(
                "media",
                "fallos_usuario",
                f"Fallos repetidos para {username}",
                f"{count} intentos fallidos en 30 días.",
                "Vigila la cuenta y revisa sus credenciales.",
                subject=username,
                evidence={"count": count},
            )

    failed_ips_30d = {
        entry.get("ip")
        for entry in failed
        if entry.get("ip") and _within(entry.get("login_at"), 720, now)
    }
    if len(failed_ips_30d) >= 10:
        add(
            "media",
            "muchas_ips_fallidas",
            "Muchas IPs con intentos fallidos",
            f"{len(failed_ips_30d)} IPs distintas han fallado en 30 días.",
            "Valora bloquear rangos y revisar la exposición del servicio SSH.",
            evidence={"unique_ips": len(failed_ips_30d)},
        )

    # ------------------------------------------------------------------
    # Integridad: SUID/SGID, capabilities, ficheros y procesos
    # ------------------------------------------------------------------
    suid_items = integrity.get("suid_sgid") or []
    cap_items = integrity.get("capabilities") or []
    file_items = integrity.get("suspicious_files") or []
    process_items = integrity.get("processes") or []

    def _paths_preview(items: list[dict[str, Any]], limit: int = 6) -> str:
        return ", ".join(str(item.get("path")) for item in items[:limit])

    def _procs_preview(items: list[dict[str, Any]], limit: int = 6) -> str:
        return ", ".join(
            f"{item.get('name') or '?'} (PID {item.get('pid')})" for item in items[:limit]
        )

    suid_world = [item for item in suid_items if item.get("world_writable")]
    suid_odd = [
        item
        for item in suid_items
        if item.get("suspicious_path") and not item.get("world_writable")
    ]
    # Un SUID/SGID empaquetado en /opt (por ejemplo, chrome-sandbox) es normal;
    # solo es relevante si la ruta no estándar no pertenece a ningún paquete.
    suid_odd_risky = [item for item in suid_odd if not item.get("package")]
    if suid_world:
        add(
            "crítica",
            "suid_mundo_escribible",
            "Binarios SUID/SGID escribibles por todos",
            f"{len(suid_world)} binario(s) con bits especiales son escribibles por "
            f"todos: {_paths_preview(suid_world)}.",
            "Retira el bit SUID/SGID o corrige los permisos de inmediato.",
            evidence={
                "count": len(suid_world),
                "paths": [item.get("path") for item in suid_world[:50]],
            },
        )
    if suid_odd_risky:
        add(
            "alta",
            "suid_ruta_sospechosa",
            "Binarios SUID/SGID en rutas no estándar",
            f"{len(suid_odd_risky)} binario(s) con bits especiales están en home, "
            f"/tmp, /opt u otras rutas no estándar y no pertenecen a ningún "
            f"paquete: {_paths_preview(suid_odd_risky)}.",
            "Revisa su origen y retira el bit SUID/SGID si no es imprescindible.",
            evidence={
                "count": len(suid_odd_risky),
                "paths": [item.get("path") for item in suid_odd_risky[:50]],
            },
        )
    if integrity.get("package_tool"):
        suid_unowned = [
            item
            for item in suid_items
            if not item.get("package")
            and not item.get("suspicious_path")
            and not item.get("world_writable")
        ]
        if suid_unowned:
            add(
                "media",
                "suid_sin_paquete",
                "Binarios SUID/SGID sin paquete asociado",
                f"{len(suid_unowned)} binario(s) con bits especiales no pertenecen "
                f"a ningún paquete conocido: {_paths_preview(suid_unowned)}.",
                "Verifica su origen; si no los reconoces, retíralos o quita el "
                "bit SUID/SGID.",
                evidence={
                    "count": len(suid_unowned),
                    "paths": [item.get("path") for item in suid_unowned[:50]],
                },
            )

    dangerous_caps = [item for item in cap_items if item.get("dangerous")]
    if dangerous_caps:
        critical_caps = [
            item
            for item in dangerous_caps
            if set(item.get("dangerous") or []) & CAPABILITY_CRITICAL
        ]
        # Las capabilities críticas de binarios empaquetados en rutas del sistema
        # son habituales; solo elevan la severidad si el binario no está empaquetado
        # o vive en una ruta de usuario/temporal.
        risky_caps = [
            item
            for item in critical_caps
            if not item.get("package") or item.get("suspicious_path")
        ]
        add(
            "alta" if risky_caps else "media",
            "capacidad_peligrosa",
            "Capabilities sensibles en binarios",
            f"{len(dangerous_caps)} binario(s) tienen capabilities sensibles: "
            f"{_paths_preview(dangerous_caps)}.",
            "Comprueba que cada binario necesite esa capability y limita su uso.",
            evidence={
                "count": len(dangerous_caps),
                "paths": [item.get("path") for item in dangerous_caps[:50]],
                "critical": [item.get("path") for item in critical_caps[:50]],
                "risky": [item.get("path") for item in risky_caps[:50]],
            },
        )

    for category, label in SUSPICIOUS_CATEGORY_LABELS.items():
        group = [item for item in file_items if item.get("category") == category]
        if not group:
            continue
        severity = (
            "baja"
            if category in ("ejecutable_temporal", "nombre_sospechoso")
            else "media"
        )
        if category == "mundo_escribible":
            # Un fichero world-writable propiedad de root sí es grave; si es del
            # propio usuario, es un aviso menor.
            severity = (
                "alta"
                if any(item.get("owner") == "root" for item in group)
                else "baja"
            )
        add(
            severity,
            f"fichero_{category}",
            f"{label.capitalize()}",
            f"{len(group)} fichero(s): {_paths_preview(group)}.",
            "Revisa los ficheros y elimina los que no reconozcas. No se ha leído "
            "su contenido.",
            evidence={
                "count": len(group),
                "category": category,
                "paths": [item.get("path") for item in group[:50]],
            },
        )

    deleted_or_temp = [
        item
        for item in process_items
        if item.get("deleted_exe")
        or "ejecutable en ruta temporal" in (item.get("reasons") or [])
    ]
    if deleted_or_temp:
        add(
            "alta",
            "proceso_ruta_temporal",
            "Procesos ejecutados desde rutas temporales o borradas",
            f"{len(deleted_or_temp)} proceso(s): {_procs_preview(deleted_or_temp)}.",
            "Verifica el proceso y su ejecutable; si no lo reconoces, investígalo "
            "antes de terminarlo.",
            evidence={
                "count": len(deleted_or_temp),
                "processes": [
                    {
                        "pid": item.get("pid"),
                        "name": item.get("name"),
                        "exe": item.get("exe"),
                        "reasons": item.get("reasons"),
                    }
                    for item in deleted_or_temp[:50]
                ],
            },
        )

    root_nonstd = [
        item
        for item in process_items
        if "root desde ruta no estándar" in (item.get("reasons") or [])
    ]
    if root_nonstd:
        add(
            "media",
            "proceso_root_no_estandar",
            "Procesos de root desde rutas no estándar",
            f"{len(root_nonstd)} proceso(s) de root se ejecutan desde home, /opt "
            f"o /srv: {_procs_preview(root_nonstd)}.",
            "Comprueba que esos ejecutables sean legítimos y estén protegidos.",
            evidence={
                "count": len(root_nonstd),
                "processes": [
                    {
                        "pid": item.get("pid"),
                        "name": item.get("name"),
                        "exe": item.get("exe"),
                    }
                    for item in root_nonstd[:50]
                ],
            },
        )

    temp_cmd = [
        item
        for item in process_items
        if "comando en ruta temporal" in (item.get("reasons") or [])
        and item not in deleted_or_temp
    ]
    if temp_cmd:
        add(
            "media",
            "proceso_comando_temporal",
            "Procesos con comandos en rutas temporales",
            f"{len(temp_cmd)} proceso(s) ejecutan comandos desde /tmp o "
            f"/dev/shm: {_procs_preview(temp_cmd)}.",
            "Revisa la línea de comandos y el origen del script o binario.",
            evidence={
                "count": len(temp_cmd),
                "processes": [
                    {
                        "pid": item.get("pid"),
                        "name": item.get("name"),
                        "cmdline": item.get("cmdline"),
                    }
                    for item in temp_cmd[:50]
                ],
            },
        )

    # ------------------------------------------------------------------
    # Hardening: kernel, módulos MAC, firewall, paquetes y contenedores
    # ------------------------------------------------------------------
    kernel = hardening.get("kernel") or {}
    security = hardening.get("security") or {}
    firewall = hardening.get("firewall") or {}
    packages = hardening.get("packages") or {}
    containers = hardening.get("containers") or {}

    def _flag_kernel(
        value: Any,
        bad: set[int],
        severity: str,
        code: str,
        title: str,
        detail: str,
        recommendation: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        if value is None:
            return
        if _safe_int(value, -1) in bad:
            add(
                severity,
                code,
                title,
                detail,
                recommendation,
                evidence=evidence or {"value": value},
            )

    _flag_kernel(
        kernel.get("aslr"),
        {0},
        "alta",
        "kernel_aslr_desactivado",
        "ASLR desactivado",
        "La aleatorización del espacio de direcciones (ASLR) está desactivada, "
        "lo que facilita la explotación de vulnerabilidades de memoria.",
        "Activa ASLR con `sysctl kernel.randomize_va_space=2` y hazlo persistente.",
    )
    _flag_kernel(
        kernel.get("aslr"),
        {1},
        "media",
        "kernel_aslr_reducido",
        "ASLR en modo reducido",
        "ASLR está activo pero en modo parcial (1); solo se aleatoriza el "
        "segmento de pila.",
        "Configura `kernel.randomize_va_space=2` para aleatorizar también las "
        "bibliotecas y el heap.",
    )
    _flag_kernel(
        kernel.get("kptr_restrict"),
        {0},
        "baja",
        "kernel_kptr_expuesto",
        "Direcciones del kernel expuestas",
        "`kernel.kptr_restrict=0` permite a usuarios sin privilegios leer "
        "direcciones del kernel, útil para evadir KASLR.",
        "Configura `kernel.kptr_restrict=1` o `2` de forma persistente.",
    )
    _flag_kernel(
        kernel.get("dmesg_restrict"),
        {0},
        "baja",
        "kernel_dmesg_expuesto",
        "Registro del kernel legible por todos",
        "`kernel.dmesg_restrict=0` permite leer el anillo del kernel a usuarios "
        "sin privilegios y filtrar información del sistema.",
        "Configura `kernel.dmesg_restrict=1`.",
    )
    _flag_kernel(
        kernel.get("unprivileged_bpf_disabled"),
        {0},
        "media",
        "kernel_bpf_sin_privilegios",
        "BPF sin privilegios habilitado",
        "`kernel.unprivileged_bpf_disabled=0` permite cargar programas BPF a "
        "usuarios sin privilegios, una superficie de ataque conocida.",
        "Configura `kernel.unprivileged_bpf_disabled=1` (o `2` para bloquearlo "
        "de forma permanente).",
    )
    _flag_kernel(
        kernel.get("yama_ptrace_scope"),
        {0},
        "baja",
        "kernel_yama_ptrace_abierto",
        "Yama permite ptrace entre usuarios",
        "`kernel.yama.ptrace_scope=0` permite a cualquier proceso rastrear a "
        "otros del mismo usuario, facilitando la inyección de código.",
        "Configura `kernel.yama.ptrace_scope=1` o superior.",
    )
    tainted = _safe_int(kernel.get("tainted"))
    if tainted > 0:
        add(
            "baja",
            "kernel_tainted",
            "Kernel marcado como tainted",
            f"El kernel está tainted (valor {tainted}). Suele deberse a módulos "
            "propietarios, pero también a módulos fuera del árbol o fallos "
            "previos.",
            "Revisa `dmesg` para identificar el origen y evita módulos "
            "propietarios si no son imprescindibles.",
            evidence={"tainted": tainted},
        )

    lsm = security.get("lsm") or []
    apparmor = security.get("apparmor") or {}
    selinux = security.get("selinux") or {}
    apparmor_on = bool(apparmor.get("enabled"))
    selinux_mode = (selinux.get("mode") or "").lower()
    selinux_on = selinux_mode == "enforcing"

    if apparmor.get("available") and not apparmor_on:
        add(
            "baja",
            "apparmor_deshabilitado",
            "AppArmor disponible pero deshabilitado",
            "El sistema tiene AppArmor instalado pero no está aplicando "
            "perfiles, por lo que no restringe las acciones de los servicios.",
            "Habilita AppArmor (`systemctl enable --now apparmor`) y revisa los "
            "perfiles en modo complain.",
            evidence={"profiles": apparmor.get("profiles", 0)},
        )
    if selinux.get("available"):
        if selinux_mode == "permissive":
            add(
                "media",
                "selinux_permisivo",
                "SELinux en modo permisivo",
                "SELinux está activo pero solo registra violaciones; no bloquea "
                "las acciones no permitidas.",
                "Cambia SELinux a modo `enforcing` cuando los avisos estén "
                "resueltos.",
                evidence={"mode": selinux_mode},
            )
        elif selinux_mode in ("", "disabled") and not apparmor_on:
            add(
                "baja",
                "selinux_deshabilitado",
                "SELinux deshabilitado",
                "SELinux está instalado pero deshabilitado y no aplica políticas.",
                "Activa SELinux o usa AppArmor como alternativa de control de "
                "acceso obligatorio.",
                evidence={"mode": selinux_mode or "disabled"},
            )
    if (
        security
        and not apparmor_on
        and not selinux_on
        and not apparmor.get("available")
        and not selinux.get("available")
    ):
        add(
            "media",
            "sin_control_acceso_obligatorio",
            "Sin control de acceso obligatorio",
            "No se ha detectado AppArmor ni SELinux aplicando políticas. El "
            "sistema depende solo de permisos discrecionales.",
            "Instala y activa AppArmor o SELinux según la distribución.",
            evidence={"lsm": lsm},
        )

    if firewall and not firewall.get("active"):
        if firewall.get("available"):
            add(
                "media",
                "firewall_inactivo",
                "Firewall inactivo",
                "Se detectó un gestor de firewall pero ninguna regla activa "
                "filtra el tráfico entrante.",
                "Activa el firewall y limita los puertos expuestos.",
                evidence={"backends": firewall.get("backends") or {}},
            )
        else:
            add(
                "media",
                "firewall_ausente",
                "Sin firewall detectado",
                "No se ha encontrado nftables, iptables, ufw ni firewalld en el "
                "sistema.",
                "Instala y configura un firewall con política por defecto de "
                "denegación para el tráfico entrante.",
            )

    if packages.get("checked"):
        altered = _safe_int(packages.get("altered"))
        missing = _safe_int(packages.get("missing"))
        unreadable = _safe_int(packages.get("unreadable"))
        if altered > 0:
            mode = packages.get("mode") or "?"
            detail = (
                f"{altered} fichero(s) de paquetes presentan diferencias "
                f"(modo {mode})."
            )
            if missing:
                detail += f" {missing} están ausentes."
            if unreadable:
                detail += (
                    f" {unreadable} no se pudieron comprobar por falta de "
                    "permisos."
                )
            readable = [
                item
                for item in (packages.get("anomalies") or [])
                if not item.get("unreadable")
            ]
            add(
                "media" if missing else "baja",
                "paquetes_alterados",
                "Integridad de paquetes alterada",
                detail,
                "Reinstala los paquetes afectados (`pacman -S <paquete>`) y "
                "revisa los ficheros modificados. Las diferencias de fecha o "
                "permisos pueden ser legítimas.",
                evidence={
                    "mode": mode,
                    "altered": altered,
                    "missing": missing,
                    "unreadable": unreadable,
                    "limited": bool(packages.get("limited")),
                    "anomalies": [
                        {
                            "package": item.get("package"),
                            "path": item.get("path"),
                            "reasons": item.get("reasons"),
                            "missing": bool(item.get("missing")),
                        }
                        for item in readable[:50]
                    ],
                },
            )

    privileged_containers: list[dict[str, Any]] = []
    host_network_containers: list[dict[str, Any]] = []
    for tool_name in ("docker", "podman"):
        info = containers.get(tool_name) or {}
        for item in info.get("privileged") or []:
            entry = {
                "tool": tool_name,
                "name": item.get("name"),
                "reason": item.get("reason"),
            }
            if "network=host" in (item.get("reason") or "").lower():
                host_network_containers.append(entry)
            else:
                privileged_containers.append(entry)

    if privileged_containers:
        add(
            "alta",
            "contenedor_privilegiado",
            "Contenedores privilegiados o con socket Docker",
            f"{len(privileged_containers)} contenedor(es) se ejecutan con "
            "privilegios elevados o montan el socket de Docker: "
            + ", ".join(
                f"{item['name']} ({item['reason']})"
                for item in privileged_containers[:6]
            )
            + ".",
            "Evita `--privileged` y el montaje de docker.sock; usa capabilities "
            "concretas y usuarios sin privilegios.",
            evidence={"containers": privileged_containers[:50]},
        )
    if host_network_containers:
        add(
            "media",
            "contenedor_network_host",
            "Contenedores con red del host",
            f"{len(host_network_containers)} contenedor(es) usan "
            "`network=host`, por lo que comparten la pila de red y los puertos "
            "del sistema: "
            + ", ".join(
                str(item["name"]) for item in host_network_containers[:8]
            )
            + ".",
            "Usa redes dedicadas y publica solo los puertos necesarios.",
            evidence={"containers": host_network_containers[:50]},
        )

    # ------------------------------------------------------------------
    # Buenas prácticas de configuración
    # ------------------------------------------------------------------
    bp_checks = best_practices.get("checks") or []
    bp_files = best_practices.get("files") or []
    for item in bp_files:
        path = item.get("path")
        previous = file_baseline.get(path) if path else None
        current = item.get("sha256")
        item["previous_sha256"] = previous
        item["changed"] = bool(
            has_file_baseline and previous and current and previous != current
        )
        item["new_file"] = bool(
            has_file_baseline and path and current and not previous
        )
    bp_failures = [item for item in bp_checks if item.get("state") == "fallo"]
    if bp_failures:
        by_category: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in bp_failures:
            by_category[str(item.get("category") or "General")].append(item)
        worst = min(
            (
                SEVERITY_ORDER.get(str(item.get("severity") or "info"), 9)
                for item in bp_failures
            ),
            default=9,
        )
        severity = next(
            (
                name for name, order in SEVERITY_ORDER.items()
                if order == worst
            ),
            "media",
        )
        examples = [
            f"{item.get('path')}:{item.get('line') or '-'} "
            f"({item.get('current')})"
            for item in bp_failures[:12]
        ]
        add(
            severity,
            "bp_configuracion",
            "Configuración mejorable según buenas prácticas",
            f"{len(bp_failures)} comprobación(es) de configuración han fallado "
            f"en {len(by_category)} categoría(s): "
            + ", ".join(sorted(by_category))
            + ". Ejemplos: "
            + "; ".join(examples)
            + ".",
            "Revisa la sección Buenas prácticas, aplica los cambios sugeridos "
            "de forma controlada y vuelve a auditar. No apliques varias "
            "modificaciones críticas a la vez.",
            evidence={
                "checks": [
                    {
                        "id": item.get("id"),
                        "category": item.get("category"),
                        "path": item.get("path"),
                        "line": item.get("line"),
                        "severity": item.get("severity"),
                        "current": item.get("current"),
                        "recommended": item.get("recommended"),
                    }
                    for item in bp_failures[:50]
                ],
                "categories": sorted(by_category),
            },
        )

    # Plan de corrección priorizado: solo sugerencias, nunca se aplican solas.
    bp_actionable = [
        item for item in bp_checks
        if item.get("state") in ("fallo", "aviso")
    ]
    bp_actionable.sort(
        key=lambda item: (
            0 if item.get("state") == "fallo" else 1,
            SEVERITY_ORDER.get(str(item.get("severity") or "info"), 9),
            str(item.get("category") or ""),
            str(item.get("path") or ""),
            item.get("line") or 0,
        )
    )
    plan: list[dict[str, Any]] = []
    seen_steps: set[tuple[Any, ...]] = set()
    for item in bp_actionable:
        key = (
            item.get("id"), item.get("path"), item.get("line"),
            item.get("current"),
        )
        if key in seen_steps:
            continue
        seen_steps.add(key)
        severity_name = str(item.get("severity") or "info")
        is_failure = item.get("state") == "fallo"
        if is_failure and severity_name in ("crítica", "alta"):
            priority = "inmediata"
        elif is_failure or severity_name == "alta":
            priority = "alta"
        elif severity_name == "media":
            priority = "media"
        else:
            priority = "baja"
        plan.append({
            "order": len(plan) + 1,
            "priority": priority,
            "state": item.get("state"),
            "severity": severity_name,
            "category": item.get("category"),
            "id": item.get("id"),
            "path": item.get("path"),
            "line": item.get("line"),
            "current": item.get("current"),
            "recommended": item.get("recommended"),
            "why": item.get("why"),
            "action": item.get("fix"),
            "verification": "Vuelve a auditar y confirma que la comprobación "
            "pasa a correcta sin introducir nuevos avisos.",
        })
    best_practices["plan"] = plan

    # Cumplimiento orientativo por perfil CIS. L2 incluye los controles L1,
    # como en los benchmarks CIS. No es una certificación oficial: la
    # numeración exacta depende de la distribución y la versión del benchmark.
    cis_profiles: dict[str, dict[str, Any]] = {}
    has_cis = any(item.get("standard") == "CIS" for item in bp_checks)
    for profile in ("L1", "L2"):
        selected = [
            item for item in bp_checks
            if item.get("standard") == "CIS"
            and (
                item.get("profile") == profile
                or (profile == "L2" and item.get("profile") == "L1")
            )
        ]
        ok = sum(1 for item in selected if item.get("state") == "ok")
        fail = sum(1 for item in selected if item.get("state") == "fallo")
        warn = sum(1 for item in selected if item.get("state") == "aviso")
        no_eval = sum(
            1 for item in selected if item.get("state") == "no_evaluable"
        )
        no_app = sum(
            1 for item in selected if item.get("state") == "no_aplica"
        )
        evaluable = ok + fail + warn
        cis_profiles[profile] = {
            "total": len(selected),
            "evaluable": evaluable,
            "ok": ok,
            "fallo": fail,
            "aviso": warn,
            "no_evaluable": no_eval,
            "no_aplica": no_app,
            "score": round(ok * 100 / evaluable) if evaluable else 0,
        }
    if not has_cis:
        cis_profiles = {}

    # ------------------------------------------------------------------
    # Servicios web, certificados y bases de datos
    # ------------------------------------------------------------------
    web_servers = web.get("servers") or []
    web_configs = web.get("configs") or []
    web_roots = web.get("roots") or []
    web_sensitive = web.get("sensitive") or []
    web_files = web.get("files") or []

    web_ww_configs = [item for item in web_configs if item.get("world_writable")]
    if web_ww_configs:
        add(
            "alta",
            "web_config_escribible",
            "Configuración web escribible por todos",
            f"{len(web_ww_configs)} fichero(s) de configuración web son "
            "escribibles por cualquier usuario: "
            + ", ".join(item.get("path", "") for item in web_ww_configs[:8])
            + ".",
            "Restringe los permisos a root o al usuario del servicio "
            "(por ejemplo 0640) y revisa el contenido por si fue alterado.",
            evidence={"paths": [item.get("path") for item in web_ww_configs[:50]]},
        )

    web_ww_roots = [item for item in web_roots if item.get("world_writable")]
    if web_ww_roots:
        add(
            "media",
            "web_root_escribible",
            "Raíz web escribible por todos",
            f"{len(web_ww_roots)} directorio(s) de publicación web permiten "
            "escritura a cualquier usuario: "
            + ", ".join(item.get("path", "") for item in web_ww_roots[:8])
            + ".",
            "Retira el permiso de escritura global; usa un usuario de despliegue "
            "y permisos 0755 para directorios y 0644 para ficheros.",
            evidence={"paths": [item.get("path") for item in web_ww_roots[:50]]},
        )

    sensitive_labels = {
        "env": (
            "alta",
            "Fichero .env accesible desde la web",
            "Puede contener credenciales, claves de API y cadenas de conexión.",
            "Mueve el fichero fuera de la raíz web, deniega su acceso en el "
            "servidor y rota los secretos que hubiera expuesto.",
        ),
        "wp-config": (
            "alta",
            "wp-config.php accesible desde la web",
            "Puede exponer credenciales de la base de datos y sales de WordPress.",
            "Bloquea el acceso directo y comprueba que el servidor no sirve "
            "ficheros PHP como texto.",
        ),
        "git": (
            "alta",
            "Metadatos de Git accesibles desde la web",
            "El repositorio puede revelar código fuente, historial y secretos.",
            "Deniega el acceso a `.git` y publica solo los artefactos compilados.",
        ),
        "sql-dump": (
            "alta",
            "Volcado SQL accesible desde la web",
            "Puede contener datos personales o credenciales de la aplicación.",
            "Elimina el volcado de la raíz web, guárdalo cifrado y restringe "
            "su acceso.",
        ),
        "htpasswd": (
            "alta",
            "Fichero .htpasswd accesible desde la web",
            "Expone nombres de usuario y hashes de contraseña.",
            "Mueve el fichero fuera de la raíz web y restringe sus permisos.",
        ),
        "app-config": (
            "media",
            "Configuración de aplicación accesible desde la web",
            "Puede contener credenciales o parámetros internos.",
            "Mueve la configuración fuera de la raíz web y bloquea el acceso "
            "directo.",
        ),
        "phpinfo": (
            "baja",
            "Página phpinfo accesible",
            "Revela versión de PHP, rutas, módulos y configuración del servidor.",
            "Elimina phpinfo.php de producción.",
        ),
        "ds-store": (
            "info",
            "Fichero .DS_Store publicado",
            "Revela nombres de ficheros y estructura de directorios.",
            "Elimínalo del despliegue y añádelo a la lista de exclusiones.",
        ),
    }
    grouped_sensitive: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in web_sensitive:
        kind = item.get("kind") or "other"
        if kind in sensitive_labels:
            grouped_sensitive[kind].append(item)
    for kind, items in grouped_sensitive.items():
        severity, title, detail, recommendation = sensitive_labels[kind]
        paths = [item.get("path", "") for item in items]
        add(
            severity,
            f"web_expuesto_{kind.replace('-', '_')}",
            title,
            f"{len(items)} fichero(s) bajo la raíz web: "
            + ", ".join(paths[:8])
            + ".",
            recommendation,
            evidence={
                "count": len(items),
                "paths": paths[:50],
                "world_readable": sum(
                    1 for item in items if item.get("world_readable")
                ),
            },
        )

    web_ww_files = [item for item in web_files if item.get("world_writable")]
    if web_ww_files:
        add(
            "media",
            "web_htaccess_escribible",
            ".htaccess o robots.txt escribible por todos",
            f"{len(web_ww_files)} fichero(s) de control web son escribibles "
            "por cualquier usuario: "
            + ", ".join(item.get("path", "") for item in web_ww_files[:8])
            + ".",
            "Restringe los permisos a 0644 y propietario root o del usuario "
            "de despliegue.",
            evidence={"paths": [item.get("path") for item in web_ww_files[:50]]},
        )

    cert_items = certificates.get("certificates") or []
    key_items = certificates.get("keys") or []
    expired_certs = [
        item for item in cert_items
        if item.get("kind") == "certificate" and item.get("expired")
    ]
    expiring_certs = [
        item for item in cert_items
        if item.get("kind") == "certificate"
        and item.get("days_left") is not None
        and 0 <= item.get("days_left") <= 30
    ]
    self_signed_certs = [
        item for item in cert_items
        if item.get("kind") == "certificate" and item.get("self_signed")
    ]
    critical_keys = [
        item for item in key_items
        if item.get("kind") in ("private_key", "pkcs12")
        and (item.get("world_readable") or item.get("world_writable"))
    ]
    group_keys = [
        item for item in key_items
        if item.get("kind") in ("private_key", "pkcs12")
        and item.get("group_readable")
        and not item.get("world_readable")
        and not item.get("world_writable")
    ]

    if expired_certs:
        add(
            "alta",
            "certificado_caducado",
            "Certificados caducados",
            f"{len(expired_certs)} certificado(s) están caducados: "
            + ", ".join(item.get("path", "") for item in expired_certs[:8])
            + ".",
            "Renueva los certificados y automatiza la renovación. Un "
            "certificado caducado rompe TLS y puede forzar a los clientes a "
            "aceptar conexiones inseguras.",
            evidence={"paths": [item.get("path") for item in expired_certs[:50]]},
        )
    if expiring_certs:
        severity = "alta" if any(
            (item.get("days_left") or 99) <= 7 for item in expiring_certs
        ) else "media"
        add(
            severity,
            "certificado_por_caducar",
            "Certificados a punto de caducar",
            f"{len(expiring_certs)} certificado(s) caducan en los próximos "
            "30 días: "
            + ", ".join(
                f"{item.get('path')} ({item.get('days_left')} d)"
                for item in expiring_certs[:8]
            )
            + ".",
            "Renueva los certificados antes de la fecha límite y comprueba "
            "que la tarea de renovación automática funciona.",
            evidence={
                "certificates": [
                    {
                        "path": item.get("path"),
                        "days_left": item.get("days_left"),
                    }
                    for item in expiring_certs[:50]
                ]
            },
        )
    if critical_keys:
        add(
            "crítica",
            "clave_privada_expuesta",
            "Claves privadas legibles por otros usuarios",
            f"{len(critical_keys)} clave(s) privada(s) tienen permisos de "
            "lectura global o escritura global: "
            + ", ".join(item.get("path", "") for item in critical_keys[:8])
            + ".",
            "Restringe las claves a 0600 y al usuario propietario, retira "
            "copias innecesarias y rota las claves que hayan podido exponerse.",
            evidence={"paths": [item.get("path") for item in critical_keys[:50]]},
        )
    if group_keys:
        add(
            "media",
            "clave_privada_grupo",
            "Claves privadas legibles por el grupo",
            f"{len(group_keys)} clave(s) privada(s) son legibles por su grupo: "
            + ", ".join(item.get("path", "") for item in group_keys[:8])
            + ".",
            "Usa permisos 0600 salvo que el servicio necesite un grupo "
            "concreto; en ese caso limita la pertenencia al grupo.",
            evidence={"paths": [item.get("path") for item in group_keys[:50]]},
        )
    if self_signed_certs:
        add(
            "info",
            "certificado_autofirmado",
            "Certificados autofirmados",
            f"{len(self_signed_certs)} certificado(s) son autofirmados. "
            "Puede ser correcto en un entorno interno, pero no para servicios "
            "públicos.",
            "Usa una CA de confianza para servicios expuestos a Internet y "
            "documenta los certificados internos.",
            evidence={"paths": [item.get("path") for item in self_signed_certs[:50]]},
        )

    db_servers = databases.get("servers") or []
    db_external = databases.get("external") or []
    db_configs = databases.get("configs") or []
    db_data_dirs = databases.get("data_dirs") or []
    db_sqlite = databases.get("sqlite") or []

    if db_external:
        add(
            "alta",
            "base_datos_expuesta",
            "Base de datos escuchando fuera de loopback",
            f"{len(db_external)} servicio(s) de base de datos aceptan conexiones "
            "en interfaces no locales: "
            + ", ".join(
                f"{item.get('server')} {item.get('proto')}/{item.get('local')}:"
                f"{item.get('port')}"
                for item in db_external[:8]
            )
            + ".",
            "Escucha solo en 127.0.0.1 o usa un firewall y una red privada. "
            "Comprueba autenticación, usuarios y TLS antes de exponer la base "
            "de datos.",
            evidence={"listeners": db_external[:50]},
        )
    db_ww_configs = [item for item in db_configs if item.get("world_writable")]
    if db_ww_configs:
        add(
            "alta",
            "db_config_escribible",
            "Configuración de base de datos escribible por todos",
            f"{len(db_ww_configs)} fichero(s) de configuración de base de "
            "datos son escribibles por cualquier usuario: "
            + ", ".join(item.get("path", "") for item in db_ww_configs[:8])
            + ".",
            "Restringe los permisos a 0640 y al usuario del motor. Revisa el "
            "contenido por si se modificó.",
            evidence={"paths": [item.get("path") for item in db_ww_configs[:50]]},
        )
    db_ww_dirs = [item for item in db_data_dirs if item.get("world_writable")]
    if db_ww_dirs:
        add(
            "alta",
            "db_datos_escribible",
            "Directorios de datos de base de datos escribibles por todos",
            f"{len(db_ww_dirs)} directorio(s) de datos permiten escritura "
            "global: "
            + ", ".join(item.get("path", "") for item in db_ww_dirs[:8])
            + ".",
            "Restringe los directorios al usuario del motor con permisos 0700.",
            evidence={"paths": [item.get("path") for item in db_ww_dirs[:50]]},
        )
    sqlite_ww = [item for item in db_sqlite if item.get("world_writable")]
    sqlite_wr = [
        item for item in db_sqlite
        if item.get("world_readable") and not item.get("world_writable")
    ]
    sqlite_wr_sensitive = [
        item for item in sqlite_wr
        if str(item.get("path") or "").startswith(
            ("/home/", "/var/www/", "/srv/", "/opt/", "/usr/local/")
        )
    ]
    if sqlite_ww:
        add(
            "alta",
            "sqlite_escribible",
            "Bases de datos SQLite escribibles por todos",
            f"{len(sqlite_ww)} fichero(s) SQLite son escribibles por cualquier "
            "usuario: "
            + ", ".join(item.get("path", "") for item in sqlite_ww[:8])
            + ".",
            "Restringe los ficheros a 0600 o 0640 y al usuario de la "
            "aplicación.",
            evidence={"paths": [item.get("path") for item in sqlite_ww[:50]]},
        )

    # ------------------------------------------------------------------
    # Accesos a servicios y geolocalización
    # ------------------------------------------------------------------
    sl_clients = service_logs.get("clients") or []
    sl_countries = service_logs.get("countries") or []
    ssh_fail_clients = sorted(
        (
            item for item in sl_clients
            if item.get("service") == "ssh"
            and _safe_int(item.get("fail")) >= 10
        ),
        key=lambda item: _safe_int(item.get("fail")),
        reverse=True,
    )
    if ssh_fail_clients and not failed:
        top = ssh_fail_clients[0]
        count = _safe_int(top.get("fail"))
        where = top.get("country_name") or "origen desconocido"
        add(
            "alta" if count >= 50 else "media",
            "ssh_fuerza_bruta",
            "Intentos de fuerza bruta SSH",
            f"{count} intentos fallidos desde {top.get('ip')} ({where}) "
            f"según los logs de servicio. Hay "
            f"{len(ssh_fail_clients)} IP(s) con 10 o más fallos.",
            "Bloquea las IPs con más fallos, limita MaxAuthTries, usa solo "
            "claves SSH y considera fail2ban o un firewall con listas de "
            "bloqueo.",
            evidence={
                "clients": [
                    {
                        "ip": item.get("ip"),
                        "fail": item.get("fail"),
                        "ok": item.get("ok"),
                        "country": item.get("country_name"),
                        "country_code": item.get("country_code"),
                        "last_seen": item.get("last_seen"),
                    }
                    for item in ssh_fail_clients[:50]
                ]
            },
        )

    ftp_fail_clients = sorted(
        (
            item for item in sl_clients
            if item.get("service") == "ftp"
            and _safe_int(item.get("fail")) >= 10
        ),
        key=lambda item: _safe_int(item.get("fail")),
        reverse=True,
    )
    if ftp_fail_clients:
        top = ftp_fail_clients[0]
        add(
            "alta" if _safe_int(top.get("fail")) >= 50 else "media",
            "ftp_fuerza_bruta",
            "Intentos fallidos contra FTP",
            f"{_safe_int(top.get('fail'))} fallos desde {top.get('ip')} "
            f"({top.get('country_name') or 'origen desconocido'}). "
            f"{len(ftp_fail_clients)} IP(s) superan los 10 fallos.",
            "Desactiva FTP anónimo, usa FTPS/SFTP, limita los intentos y "
            "bloquea los orígenes repetidos.",
            evidence={
                "clients": [
                    {
                        "ip": item.get("ip"),
                        "fail": item.get("fail"),
                        "country": item.get("country_name"),
                        "last_seen": item.get("last_seen"),
                    }
                    for item in ftp_fail_clients[:50]
                ]
            },
        )

    http_scan_clients = [
        item for item in sl_clients
        if item.get("service") == "http"
        and _safe_int((item.get("status") or {}).get("4xx")) >= 200
        and _safe_int((item.get("status") or {}).get("4xx"))
        >= _safe_int(item.get("total")) * 0.8
    ]
    if http_scan_clients:
        http_scan_clients.sort(
            key=lambda item: _safe_int((item.get("status") or {}).get("4xx")),
            reverse=True,
        )
        top = http_scan_clients[0]
        add(
            "media",
            "http_escaneo",
            "Posible escaneo o enumeración HTTP",
            f"{_safe_int((top.get('status') or {}).get('4xx'))} respuestas 4xx "
            f"desde {top.get('ip')} "
            f"({top.get('country_name') or 'origen desconocido'}), la mayor "
            "parte de sus peticiones.",
            "Revisa las reglas del servidor web, limita peticiones por IP y "
            "bloquea los orígenes que enumeran rutas inexistentes.",
            evidence={
                "clients": [
                    {
                        "ip": item.get("ip"),
                        "status": item.get("status"),
                        "total": item.get("total"),
                        "country": item.get("country_name"),
                    }
                    for item in http_scan_clients[:50]
                ]
            },
        )

    ssh_external_ok = [
        item for item in sl_clients
        if item.get("service") == "ssh"
        and item.get("scope") == "public"
        and _safe_int(item.get("ok")) > 0
    ]
    if ssh_external_ok:
        countries = sorted(
            {
                str(item.get("country_name") or "Sin datos")
                for item in ssh_external_ok
            }
        )
        add(
            "info",
            "ssh_acceso_externo",
            "Accesos SSH correctos desde Internet",
            f"{len(ssh_external_ok)} IP(s) públicas han iniciado sesión por "
            f"SSH correctamente. Países de origen: {', '.join(countries[:10])}.",
            "Comprueba que esos accesos son esperados. Si no lo son, rota "
            "claves y contraseñas, revisa authorized_keys y restringe SSH a "
            "una VPN o a IPs conocidas.",
            evidence={
                "clients": [
                    {
                        "ip": item.get("ip"),
                        "ok": item.get("ok"),
                        "country": item.get("country_name"),
                        "last_seen": item.get("last_seen"),
                    }
                    for item in ssh_external_ok[:50]
                ],
                "countries": countries[:20],
            },
        )

    # ------------------------------------------------------------------
    # Historial de shell, entorno y autorun
    # ------------------------------------------------------------------
    shell_histories = shell.get("histories") or []
    shell_commands = shell.get("commands") or []
    shell_env_files = (shell.get("environment") or {}).get("files") or []
    shell_env_vars = (shell.get("environment") or {}).get("variables") or []
    shell_autorun = shell.get("autorun") or []

    for item in shell_commands:
        hits = int(baseline.get(command_key(item), 0) or 0)
        item["baseline_hits"] = hits
        item["is_new"] = hits == 0
        digest = hashlib.sha256(
            str(item.get("command") or "").encode("utf-8")
        ).hexdigest()
        item["command_sha256"] = digest
        item["reviewed"] = digest in reviewed_commands

    SHELL_REASON_META = {
        "descarga_ejecucion": (
            "baja", "Comandos que descargan y ejecutan código",
            "Se han visto comandos que descargan contenido y lo ejecutan "
            "directamente.",
        ),
        "reverse_shell": (
            "alta", "Posible reverse shell en el historial",
            "Hay comandos compatibles con una shell inversa o una conexión "
            "interactiva no habitual.",
        ),
        "shell_oculta": (
            "alta", "Ejecución ofuscada en el historial",
            "Hay comandos que decodifican o evalúan contenido antes de "
            "ejecutarlo.",
        ),
        "ejecucion_temporal": (
            "baja", "Ejecución desde rutas temporales",
            "Se ejecutan binarios desde /tmp, /var/tmp o /dev/shm.",
        ),
        "borrado_historial": (
            "media", "Intentos de borrar el historial",
            "Se han visto comandos para borrar o desactivar el historial de "
            "shell.",
        ),
        "persistencia": (
            "info", "Comandos de persistencia",
            "Hay comandos que crean tareas, servicios o arranques automáticos.",
        ),
        "claves_ssh": (
            "info", "Acceso a claves SSH desde el historial",
            "Se han visto comandos que leen, copian o generan claves SSH.",
        ),
        "mineria": (
            "alta", "Posible minero de criptomonedas",
            "Hay comandos o cadenas asociadas a minería de criptomonedas.",
        ),
        "exfiltracion": (
            "baja", "Posible exfiltración de datos",
            "Hay comandos que empaquetan datos y los envían por red.",
        ),
        "powershell": (
            "media", "Uso de PowerShell con opciones ocultas",
            "Hay invocaciones de PowerShell ofuscadas o con ventana oculta.",
        ),
    }
    commands_by_reason: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in shell_commands:
        # Los comandos marcados como revisados no generan hallazgos, pero
        # siguen visibles en la lista con su distintivo.
        if item.get("reviewed"):
            continue
        for reason in item.get("reasons") or [item.get("reason")]:
            if reason:
                commands_by_reason[reason].append(item)
    for reason, items in commands_by_reason.items():
        severity, title, detail = SHELL_REASON_META.get(
            reason,
            ("media", "Comando sospechoso en el historial", "Se han visto comandos sospechosos."),
        )
        add(
            severity,
            f"shell_{reason}",
            title,
            f"{len(items)} coincidencia(s). {detail}",
            "Revisa los comandos, el usuario y la fecha. Si no los reconoces, "
            "investiga el equipo y rota credenciales.",
            evidence={
                "count": len(items),
                "commands": [
                    {
                        "user": item.get("user"),
                        "shell": item.get("shell"),
                        "path": item.get("path"),
                        "line": item.get("line"),
                        "command": item.get("command"),
                    }
                    for item in items[:20]
                ],
            },
        )

    shell_owner_issues = [
        item
        for item in shell_histories
        if item.get("owner_mismatch") or item.get("world_writable")
    ]
    if shell_owner_issues:
        add(
            "media",
            "shell_historial_permisos",
            "Historiales de shell con permisos o propietario anómalos",
            f"{len(shell_owner_issues)} historial(es) pertenecen a otro usuario "
            f"o son escribibles por todos.",
            "Corrige el propietario y los permisos de los historiales.",
            evidence={
                "count": len(shell_owner_issues),
                "paths": [item.get("path") for item in shell_owner_issues[:20]],
            },
        )

    ENV_REASON_META = {
        "ld_preload": ("alta", "LD_PRELOAD/LD_AUDIT definido"),
        "ld_library_path": ("media", "LD_LIBRARY_PATH modificado"),
        "interprete_secundario": ("media", "Variable de arranque de intérprete"),
        "interprete_sospechoso": ("alta", "PROMPT_COMMAND/PS4 con comandos sospechosos"),
        "ifs_modificado": ("media", "IFS modificado"),
        "historial_desactivado": ("baja", "Historial de shell desactivado"),
        "historial_redirigido": ("baja", "Historial de shell redirigido"),
        "path_escribible": ("alta", "PATH con directorio escribible"),
        "proxy": ("baja", "Proxy configurado"),
        "secreto_en_entorno": ("media", "Secreto en variable de entorno"),
    }
    env_by_reason: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in shell_env_vars:
        for reason in item.get("reasons") or [item.get("reason")]:
            if reason:
                env_by_reason[reason].append(item)
    for reason, items in env_by_reason.items():
        severity, title = ENV_REASON_META.get(
            reason, ("media", "Variable de entorno sensible")
        )
        add(
            severity,
            f"env_{reason}",
            title,
            f"{len(items)} variable(s) o fichero(s) de entorno afectados.",
            "Revisa los ficheros de entorno y elimina lo que no reconozcas. Los "
            "valores sensibles se han ocultado.",
            evidence={
                "count": len(items),
                "variables": [
                    {
                        "name": item.get("name"),
                        "path": item.get("path"),
                        "scope": item.get("scope"),
                        "line": item.get("line"),
                    }
                    for item in items[:20]
                ],
            },
        )

    flagged_autorun = [
        item
        for item in shell_autorun
        if item.get("reasons") and item.get("enabled") is not False
    ]
    if flagged_autorun:
        add(
            "media",
            "autorun_sospechoso",
            "Entradas de autorun sospechosas",
            f"{len(flagged_autorun)} entrada(s) de autorun de usuario ejecutan "
            f"rutas temporales, comandos sospechosos o ficheros escribibles.",
            "Revisa cada entrada y desactiva las que no reconozcas.",
            evidence={
                "count": len(flagged_autorun),
                "items": [
                    {
                        "kind": item.get("kind"),
                        "path": item.get("path"),
                        "exec": item.get("exec"),
                        "reasons": item.get("reasons"),
                    }
                    for item in flagged_autorun[:20]
                ],
            },
        )

    # ------------------------------------------------------------------
    # Ficheros generales y EXIF
    # ------------------------------------------------------------------
    recent_files = files.get("recent") or []
    executable_files = files.get("executables") or []
    permission_files = files.get("permissions") or []
    rare_files = files.get("rare") or []
    large_files = files.get("large") or []
    exif_items = files.get("exif") or []

    # Correlación temporal entre comandos del historial y ficheros observados.
    file_candidates: dict[str, dict[str, Any]] = {}
    for group in (
        recent_files,
        executable_files,
        permission_files,
        rare_files,
        large_files,
    ):
        for item in group:
            path = str(item.get("path") or "")
            if path and path not in file_candidates:
                file_candidates[path] = item

    def _correlate_command(item: dict[str, Any]) -> list[dict[str, Any]]:
        command = str(item.get("command") or "")
        timestamp = parse_dt(item.get("timestamp"))
        tokens: list[str] = []
        for raw in SHELL_PATH_TOKEN_RE.findall(command):
            token = raw.rstrip(".,:;)]}\"'")
            if token.startswith("~/"):
                home = str(item.get("home") or "")
                if not home:
                    continue
                token = home.rstrip("/") + token[1:]
            if token:
                tokens.append(token)
        token_set = set(tokens)
        basenames = {
            os.path.basename(token) for token in tokens if os.path.basename(token)
        }
        related: list[dict[str, Any]] = []
        for path, meta in file_candidates.items():
            name = os.path.basename(path)
            if path in token_set:
                relation = "ruta_exacta"
            elif name in basenames:
                relation = "mismo_nombre"
            else:
                continue
            mtime = parse_dt(meta.get("mtime"))
            delta: float | None = None
            if timestamp and mtime:
                delta = (mtime - timestamp).total_seconds()
            if relation == "mismo_nombre":
                if timestamp is None or delta is None:
                    continue
                if abs(delta) > CORRELATION_WINDOW_SECONDS:
                    continue
            related.append(
                {
                    "path": path,
                    "mtime": meta.get("mtime"),
                    "mode": meta.get("mode"),
                    "owner": meta.get("owner"),
                    "size_human": meta.get("size_human"),
                    "category": meta.get("category"),
                    "relation": relation,
                    "delta_seconds": round(delta) if delta is not None else None,
                }
            )
            if len(related) >= 8:
                break
        item["related_files"] = related
        return related

    correlated_commands: list[dict[str, Any]] = []
    correlated_paths: set[str] = set()
    for item in shell_commands:
        related = _correlate_command(item)
        if not related:
            continue
        correlated_commands.append(item)
        correlated_paths.update(entry.get("path") for entry in related if entry.get("path"))

    if correlated_commands:
        high_value = {
            "descarga_ejecucion",
            "ejecucion_temporal",
            "exfiltracion",
            "shell_oculta",
            "reverse_shell",
            "mineria",
        }
        strong = any(
            set(item.get("reasons") or []) & high_value
            for item in correlated_commands
        )
        add(
            "media" if strong else "baja",
            "shell_ficheros_correlacionados",
            "Comandos del historial relacionados con ficheros",
            f"{len(correlated_commands)} comando(s) sospechosos coinciden en ruta o "
            f"nombre con {len(correlated_paths)} fichero(s) observados en una "
            f"ventana de {CORRELATION_WINDOW_SECONDS // 60} minutos.",
            "Revisa la pareja comando/fichero para confirmar si la ejecución y el "
            "fichero están relacionados. La coincidencia temporal no prueba "
            "causalidad.",
            evidence={
                "count": len(correlated_commands),
                "files": [
                    {
                        "command": item.get("command"),
                        "timestamp": item.get("timestamp"),
                        "user": item.get("user"),
                        "related": item.get("related_files"),
                    }
                    for item in correlated_commands[:20]
                ],
            },
        )

    recent_temp_exec = [
        item
        for item in executable_files
        if item.get("in_temp") and item.get("recent")
    ]
    if recent_temp_exec:
        add(
            "alta",
            "ficheros_ejecutable_temporal",
            "Ejecutables recientes en rutas temporales",
            f"{len(recent_temp_exec)} ejecutable(s) recientes en /tmp, /var/tmp "
            f"o /dev/shm: "
            + ", ".join(str(item.get("path")) for item in recent_temp_exec[:6])
            + ".",
            "Investiga su origen y elimínalos si no son necesarios.",
            evidence={
                "count": len(recent_temp_exec),
                "paths": [item.get("path") for item in recent_temp_exec[:50]],
            },
        )

    root_world = [
        item
        for item in permission_files
        if item.get("category") == "mundo_escribible"
        and item.get("owner") == "root"
    ]
    if root_world:
        add(
            "alta",
            "ficheros_mundo_escribible_root",
            "Ficheros de root escribibles por todos",
            f"{len(root_world)} fichero(s) de root son escribibles por todos: "
            + ", ".join(str(item.get("path")) for item in root_world[:6])
            + ".",
            "Retira el permiso de escritura para otros.",
            evidence={
                "count": len(root_world),
                "paths": [item.get("path") for item in root_world[:50]],
            },
        )

    unowned_files = [
        item for item in permission_files if item.get("category") == "sin_propietario"
    ]
    if unowned_files:
        add(
            "media",
            "ficheros_sin_propietario",
            "Ficheros sin propietario o grupo válido",
            f"{len(unowned_files)} fichero(s) no tienen usuario o grupo "
            f"asociado.",
            "Revisa si pertenecen a un paquete o a una cuenta eliminada.",
            evidence={
                "count": len(unowned_files),
                "paths": [item.get("path") for item in unowned_files[:50]],
            },
        )

    rare_high_reasons = ("doble_extension", "unicode_oculto", "guion_inicial")
    rare_high = [
        item
        for item in rare_files
        if set(item.get("reasons") or []) & set(rare_high_reasons)
    ]
    if rare_high:
        add(
            "alta",
            "ficheros_nombre_enganoso",
            "Nombres de fichero engañosos",
            f"{len(rare_high)} fichero(s) usan doble extensión, caracteres "
            f"ocultos o empiezan por guion.",
            "Inspecciona estos ficheros antes de abrirlos o ejecutarlos.",
            evidence={
                "count": len(rare_high),
                "items": [
                    {
                        "path": item.get("path"),
                        "reasons": item.get("reasons"),
                    }
                    for item in rare_high[:50]
                ],
            },
        )

    hidden_exec = [
        item for item in rare_files if "oculto_ejecutable" in (item.get("reasons") or [])
    ]
    if hidden_exec:
        add(
            "media",
            "ficheros_ocultos_ejecutables",
            "Ficheros ocultos ejecutables",
            f"{len(hidden_exec)} fichero(s) ocultos tienen permisos de "
            f"ejecución.",
            "Comprueba si son legítimos; los ocultos ejecutables son poco "
            "habituales.",
            evidence={
                "count": len(hidden_exec),
                "paths": [item.get("path") for item in hidden_exec[:50]],
            },
        )

    gps_exif = [item for item in exif_items if item.get("gps")]
    if gps_exif:
        add(
            "baja",
            "exif_gps",
            "Imágenes con geolocalización EXIF",
            f"{len(gps_exif)} imagen(es) recientes incluyen coordenadas GPS.",
            "Elimina los metadatos antes de compartir estas imágenes.",
            evidence={
                "count": len(gps_exif),
                "items": [
                    {
                        "path": item.get("path"),
                        "gps": item.get("gps"),
                        "datetime": item.get("datetime"),
                    }
                    for item in gps_exif[:30]
                ],
            },
        )

    # ------------------------------------------------------------------
    # Escáneres de seguridad (mejor esfuerzo)
    # ------------------------------------------------------------------
    scanner_tools = scanners.get("tools") or []
    scanner_installed = [item for item in scanner_tools if item.get("available")]
    scanner_with_hits = [
        item for item in scanner_tools if item.get("ran") and item.get("hits")
    ]
    if scanner_with_hits:
        add(
            "alta",
            "escaner_hallazgos",
            "Escáneres de seguridad con hallazgos",
            f"{len(scanner_with_hits)} escáner(es) reportaron avisos: "
            + ", ".join(str(item.get("name")) for item in scanner_with_hits[:6])
            + ".",
            "Revisa la salida de cada escáner en la vista Forense.",
            evidence={
                "count": len(scanner_with_hits),
                "tools": [
                    {
                        "name": item.get("name"),
                        "hits": item.get("hits"),
                        "status": item.get("status"),
                    }
                    for item in scanner_with_hits[:20]
                ],
            },
        )
    if not scanner_installed:
        add(
            "info",
            "escaner_no_instalado",
            "Sin escáneres de seguridad instalados",
            "No se detectó ningún escáner (rkhunter, chkrootkit, lynis, "
            "clamav, aide...).",
            "Instala al menos un escáner de integridad o rootkits si el equipo "
            "lo requiere.",
        )
    elif scanners.get("mode") == "detect":
        add(
            "info",
            "escaner_solo_deteccion",
            "Escáneres detectados sin análisis profundo",
            f"{len(scanner_installed)} escáner(es) disponibles; solo se leyó su "
            f"versión y estado ligero.",
            "Ejecuta la auditoría con LOKI_SCANNERS=full para análisis "
            "completos de solo lectura.",
        )

    # ------------------------------------------------------------------
    # Auditoría parcial
    # ------------------------------------------------------------------
    if payload.get("partial"):
        add(
            "info",
            "auditoria_parcial",
            "Auditoría parcial",
            "Faltan permisos para leer shadow o btmp. Los resultados de "
            "contraseñas y accesos pueden estar incompletos.",
            "Repite la auditoría con sudo para obtener el análisis completo.",
        )

    # ------------------------------------------------------------------
    # Forensia: deriva, cronología y correlación
    # ------------------------------------------------------------------
    forensic = payload.get("forensic") or {}
    forensic_baseline = build_forensic_baseline(payload, previous_payloads)
    forensic_timeline = build_forensic_timeline(payload)
    forensic_sessions = build_forensic_sessions(payload, previous_payloads)
    forensic["baseline"] = forensic_baseline
    forensic["timeline"] = forensic_timeline
    forensic["sessions"] = forensic_sessions

    if forensic_baseline.get("available"):
        counts = forensic_baseline.get("counts") or {}
        if counts.get("uid0_added"):
            add(
                "crítica",
                "forense_uid0_nuevo",
                "Nueva cuenta con UID 0",
                "Aparecen cuentas con UID 0 que no estaban en la auditoría "
                f"anterior: {', '.join(forensic_baseline['uid0_added'])}.",
                "Investiga el origen de esas cuentas y elimínalas o cambia su UID.",
                evidence={"accounts": forensic_baseline["uid0_added"]},
            )
        if counts.get("sudo_added") and (
            (payload.get("sudoers") or {}).get("readable")
            and (previous_payloads or [{}])[0].get("sudoers", {}).get("readable")
        ):
            add(
                "alta",
                "forense_sudo_nuevo",
                "Nuevos usuarios con sudo",
                "Cuentas que ahora tienen sudo y antes no: "
                f"{', '.join(forensic_baseline['sudo_added'])}.",
                "Confirma que la concesión de sudo sea intencionada y revisa "
                "las reglas de sudoers.",
                evidence={"accounts": forensic_baseline["sudo_added"]},
            )
        if counts.get("ssh_keys_added"):
            keys = forensic_baseline.get("ssh_keys_added") or []
            add(
                "alta",
                "forense_clave_ssh_nueva",
                "Nuevas claves autorizadas en SSH",
                f"{len(keys)} clave(s) nueva(s) en authorized_keys: "
                + ", ".join(
                    f"{item.get('username')} ({item.get('comment') or 'sin comentario'})"
                    for item in keys[:10]
                )
                + ".",
                "Verifica que cada clave sea tuya; retira las que no reconozcas.",
                evidence={"keys": keys[:50]},
            )
        if counts.get("suid_added"):
            items = forensic_baseline.get("suid_added") or []
            add(
                "alta",
                "forense_suid_nuevo",
                "Nuevos binarios SUID/SGID",
                f"{len(items)} binario(s) con SUID/SGID que antes no estaban: "
                + ", ".join(str(item.get("path")) for item in items[:10])
                + ".",
                "Revisa si el binario es legítimo y si necesita SUID/SGID.",
                evidence={"items": items[:50]},
            )
        if counts.get("suid_changed"):
            add(
                "alta",
                "forense_suid_cambiado",
                "Cambios de permisos en binarios SUID/SGID",
                f"{counts['suid_changed']} binario(s) cambiaron de modo o "
                "propietario respecto a la auditoría anterior.",
                "Compara con el paquete original y restaura los permisos.",
                evidence={"items": forensic_baseline.get("suid_changed") or []},
            )
        if counts.get("capabilities_added"):
            items = forensic_baseline.get("capabilities_added") or []
            dangerous = [
                item for item in items
                if set(item.get("capabilities") or []) & CAPABILITY_CRITICAL
            ]
            if dangerous:
                add(
                    "alta",
                    "forense_capability_nueva",
                    "Nuevas capabilities peligrosas",
                    f"{len(dangerous)} binario(s) ganaron capabilities "
                    "críticas: "
                    + ", ".join(str(item.get("path")) for item in dangerous[:10])
                    + ".",
                    "Confirma que la capability sea necesaria y retírala si no.",
                    evidence={"items": dangerous[:50]},
                )
        if counts.get("capabilities_changed"):
            add(
                "media",
                "forense_capability_cambiada",
                "Cambios en capabilities",
                f"{counts['capabilities_changed']} binario(s) cambiaron sus "
                "capabilities.",
                "Revisa el cambio y si el binario sigue necesitando privilegios.",
                evidence={
                    "items": forensic_baseline.get("capabilities_changed") or []
                },
            )
        if counts.get("modules_added"):
            add(
                "media",
                "forense_modulo_nuevo",
                "Nuevos módulos del kernel",
                "Módulos cargados que no estaban en la auditoría anterior: "
                + ", ".join(forensic_baseline["modules_added"][:10])
                + ".",
                "Verifica que los módulos sean legítimos y estén firmados.",
                evidence={"modules": forensic_baseline["modules_added"]},
            )
        if counts.get("cron_added"):
            add(
                "alta",
                "forense_cron_nuevo",
                "Nuevas tareas programadas",
                f"{counts['cron_added']} entrada(s) de cron nuevas.",
                "Revisa cada tarea y elimina las que no reconozcas.",
                evidence={"items": forensic_baseline.get("cron_added") or []},
            )
        if counts.get("persistence_added"):
            items = [
                item for item in forensic_baseline.get("persistence_added") or []
                if item.get("severity") in ("alta", "crítica")
            ]
            if items:
                add(
                    "alta",
                    "forense_persistencia_nueva",
                    "Nuevos puntos de persistencia",
                    f"{len(items)} entrada(s) de persistencia de riesgo: "
                    + ", ".join(
                        f"{item.get('path')} ({item.get('kind')})"
                        for item in items[:10]
                    )
                    + ".",
                    "Revisa si el cambio es legítimo; si no, elimínalo y "
                    "custodia la evidencia.",
                    evidence={"items": items[:50]},
                )
        if counts.get("web_added"):
            items = forensic_baseline.get("web_added") or []
            add(
                "alta",
                "forense_web_nuevo",
                "Nuevos ficheros sospechosos en la web",
                f"{len(items)} fichero(s) aparecieron en raíces web: "
                + ", ".join(str(item.get("path")) for item in items[:10])
                + ".",
                "Revisa el contenido y el origen de los ficheros; si es una "
                "webshell, aísla el equipo.",
                evidence={"items": items[:50]},
            )
        if counts.get("web_changed"):
            add(
                "alta",
                "forense_web_cambiado",
                "Cambios en ficheros web sospechosos",
                f"{counts['web_changed']} fichero(s) web cambiaron de hash.",
                "Compara con la versión conocida y revisa el contenido.",
                evidence={"items": forensic_baseline.get("web_changed") or []},
            )
        new_humans = [
            name for name in forensic_baseline.get("accounts_added") or []
            if (
                _forensic_account_map(payload).get(name, {}).get("account_type")
                == "human"
                and _forensic_account_map(payload).get(name, {}).get("shell_valid")
            )
        ]
        if new_humans:
            add(
                "media",
                "forense_cuenta_nueva",
                "Nuevas cuentas humanas",
                "Cuentas con shell válida que no estaban antes: "
                + ", ".join(new_humans[:10])
                + ".",
                "Confirma que las altas sean intencionadas.",
                evidence={"accounts": new_humans},
            )

    # Controles forenses que no dependen de la línea base.
    antitamper = (forensic.get("antitamper") or {}).get("checks") or []
    antitamper_titles = {
        "auditd_estado": (
            "Auditoría del sistema (auditd) inactiva",
            "Activa auditd y carga reglas para conservar trazabilidad.",
        ),
        "auditd_reglas": (
            "Sin reglas de auditoría cargadas",
            "Añade reglas en /etc/audit/rules.d y cárgalas con augenrules.",
        ),
        "journal_persistente": (
            "Journal sin persistencia",
            "Configura Storage=persistent en journald.conf.",
        ),
        "reloj_ntp": (
            "Reloj sin sincronización",
            "Activa NTP para que las marcas de tiempo sean fiables.",
        ),
        "secure_boot": (
            "Secure Boot deshabilitado",
            "Activa Secure Boot si el hardware lo permite.",
        ),
        "ima": (
            "IMA no disponible",
            "Valora IMA para medir la integridad de los ejecutables.",
        ),
        "lockdown": (
            "Kernel sin lockdown",
            "Valora el modo lockdown integrity si el equipo lo soporta.",
        ),
        "kernel_tainted": (
            "Kernel tainted",
            "Investiga el origen del taint (módulos fuera de árbol, fallos...).",
        ),
        "procesos_borrados": (
            "Procesos con ejecutable borrado",
            "Investiga los procesos: es un indicador habitual de malware.",
        ),
        "procesos_memfd": (
            "Procesos ejecutados desde memfd",
            "Revisa el proceso y su origen; memfd se usa para ejecución en memoria.",
        ),
        "ld_preload": (
            "ld.so.preload con entradas",
            "Revisa /etc/ld.so.preload: puede secuestrar bibliotecas.",
        ),
    }
    for check in antitamper:
        if check.get("state") != "aviso":
            continue
        if check.get("id") in ("listeners_publicos", "procesos_borrados"):
            # Ya existen hallazgos específicos para estos casos; se muestran
            # en el panel forense sin duplicar el riesgo.
            continue
        if check.get("severity") not in ("alta", "crítica", "media"):
            continue
        title, recommendation = antitamper_titles.get(
            str(check.get("id")),
            (
                f"Control forense: {check.get('id')}",
                "Revisa el control y su configuración.",
            ),
        )
        add(
            check.get("severity") or "media",
            f"forense_{check.get('id')}",
            title,
            check.get("detail") or "",
            recommendation,
            evidence={"check": check.get("id"), "detail": check.get("detail")},
        )

    persistence_items = (forensic.get("persistence") or {}).get("items") or []
    persistence_bad = [
        item for item in persistence_items
        if item.get("severity") in ("alta", "crítica")
    ]
    if persistence_bad:
        kinds = Counter(str(item.get("kind")) for item in persistence_bad)
        add(
            "crítica" if any(
                item.get("severity") == "crítica" for item in persistence_bad
            ) else "alta",
            "forense_persistencia",
            "Puntos de persistencia de riesgo",
            f"{len(persistence_bad)} entrada(s) en {len(kinds)} mecanismo(s): "
            + ", ".join(f"{name} ({count})" for name, count in kinds.items())
            + ".",
            "Revisa cada entrada, conserva la evidencia y elimina lo que no "
            "reconozcas.",
            evidence={"items": persistence_bad[:50]},
        )

    web_suspicious = [
        item for item in (forensic.get("web") or {}).get("items") or []
        if item.get("reasons")
    ]
    if web_suspicious:
        add(
            "alta" if any(
                len(item.get("reasons") or []) >= 2
                for item in web_suspicious
            ) else "media",
            "forense_webshell",
            "Posible webshell o fichero web sospechoso",
            f"{len(web_suspicious)} fichero(s) recientes con indicadores: "
            + ", ".join(str(item.get("path")) for item in web_suspicious[:10])
            + ".",
            "Revisa el contenido, el origen y los accesos a esos ficheros; si "
            "confirmas una webshell, aísla el servicio.",
            evidence={"items": web_suspicious[:50]},
        )

    forensic["summary"] = {
        "baseline_available": bool(forensic_baseline.get("available")),
        "baseline_changes": int(forensic_baseline.get("changes") or 0),
        "baseline_counts": forensic_baseline.get("counts") or {},
        "persistence": len(persistence_items),
        "persistence_critical": sum(
            1 for item in persistence_items if item.get("severity") == "crítica"
        ),
        "persistence_risk": len(persistence_bad),
        "antitamper": (forensic.get("antitamper") or {}).get("counts") or {},
        "web": (forensic.get("web") or {}).get("count") or 0,
        "web_suspicious": len(web_suspicious),
        "timeline": int(forensic_timeline.get("total") or 0),
        "sessions": int(forensic_sessions.get("count") or 0),
        "sessions_new": int(forensic_sessions.get("new") or 0),
        "sessions_with_commands": int(
            forensic_sessions.get("with_commands") or 0
        ),
        "packages_events": len(
            (forensic.get("packages") or {}).get("events") or []
        ),
    }
    payload["forensic"] = forensic

    for account in accounts:
        account["findings_count"] = len(set(account["findings"]))

    # ------------------------------------------------------------------
    # Resumen y estadísticas
    # ------------------------------------------------------------------
    total_accounts = len(accounts)
    account_types = Counter(account["account_type"] for account in accounts)
    shells = Counter(account["shell"] for account in accounts if account["shell"])
    privileged = [
        account
        for account in accounts
        if account["uid"] == 0 or account.get("sudo")
    ]

    password_buckets = {
        "Sin datos": 0,
        "0-30 d": 0,
        "31-90 d": 0,
        "91-180 d": 0,
        "181-365 d": 0,
        "366-730 d": 0,
        ">730 d": 0,
    }
    for account in accounts:
        age = account.get("password_age_days")
        if account.get("password_state") != "set" or age is None:
            password_buckets["Sin datos"] += 1
        elif age <= 30:
            password_buckets["0-30 d"] += 1
        elif age <= 90:
            password_buckets["31-90 d"] += 1
        elif age <= 180:
            password_buckets["91-180 d"] += 1
        elif age <= 365:
            password_buckets["181-365 d"] += 1
        elif age <= 730:
            password_buckets["366-730 d"] += 1
        else:
            password_buckets[">730 d"] += 1

    timeline_days = [now.date() - timedelta(days=offset) for offset in range(29, -1, -1)]
    timeline = {
        day.isoformat(): {"ok": 0, "fail": 0} for day in timeline_days
    }
    for entry in success:
        dt = parse_dt(entry.get("login_at"))
        if dt and dt.date().isoformat() in timeline:
            timeline[dt.date().isoformat()]["ok"] += 1
    for entry in failed:
        dt = parse_dt(entry.get("login_at"))
        if dt and dt.date().isoformat() in timeline:
            timeline[dt.date().isoformat()]["fail"] += 1

    heatmap_ok = [[0 for _ in range(24)] for _ in range(7)]
    heatmap_fail = [[0 for _ in range(24)] for _ in range(7)]
    for entry in success:
        dt = parse_dt(entry.get("login_at"))
        if dt and _within(entry.get("login_at"), 720, now):
            heatmap_ok[dt.weekday()][dt.hour] += 1
    for entry in failed:
        dt = parse_dt(entry.get("login_at"))
        if dt and _within(entry.get("login_at"), 720, now):
            heatmap_fail[dt.weekday()][dt.hour] += 1

    top_users = Counter(
        entry.get("username") or "desconocido"
        for entry in success
        if entry.get("username") not in ("reboot", "shutdown", "runlevel")
        and _within(entry.get("login_at"), 720, now)
    ).most_common(10)
    top_failed_users = failed_users_30d.most_common(10)
    top_failed_ips = Counter(
        entry.get("ip")
        for entry in failed
        if entry.get("ip") and _within(entry.get("login_at"), 720, now)
    ).most_common(10)

    unique_users_30d = {
        entry.get("username")
        for entry in success
        if entry.get("username")
        and entry.get("username") not in ("reboot", "shutdown", "runlevel")
        and _within(entry.get("login_at"), 720, now)
    }
    unique_ips_30d = {
        entry.get("ip")
        for entry in success
        if entry.get("ip") and _within(entry.get("login_at"), 720, now)
    }

    last_success = max(
        (
            dt
            for dt in (parse_dt(entry.get("login_at")) for entry in success)
            if dt is not None
        ),
        default=None,
    )
    last_failure = max(
        (
            dt
            for dt in (parse_dt(entry.get("login_at")) for entry in failed)
            if dt is not None
        ),
        default=None,
    )

    severity_counts = Counter(finding["severity"] for finding in findings)
    journal = auth.get("journal") or {}
    journal_events = journal.get("events") or []
    journal_ok = sum(1 for event in journal_events if event.get("kind") == "ok")
    journal_fail = sum(
        1 for event in journal_events if event.get("kind") in ("fail", "invalid")
    )
    fail2ban = auth.get("fail2ban") or {}

    summary = {
        "accounts": {
            "total": total_accounts,
            "root": account_types.get("root", 0),
            "human": account_types.get("human", 0),
            "system": account_types.get("system", 0),
            "service": account_types.get("service", 0),
            "privileged": len(privileged),
            "sudo": sum(1 for account in accounts if account.get("sudo")),
            "sudo_nopasswd": sum(
                1 for account in accounts if account.get("sudo_nopasswd")
            ),
            "locked": sum(1 for account in accounts if account.get("locked")),
            "empty_password": sum(
                1 for account in accounts if account["password_state"] == "empty"
            ),
            "password_expired": sum(
                1
                for account in accounts
                if account.get("password_expired")
                and account["password_state"] == "set"
                and account["account_type"] in ("human", "root")
            ),
            "password_old": sum(
                1
                for account in accounts
                if account.get("password_age_days") is not None
                and account["password_age_days"] > 365
                and account["password_state"] == "set"
                and account["account_type"] in ("human", "root")
            ),
            "no_password_aging": sum(
                1
                for account in accounts
                if account.get("password_max_days") is not None
                and (
                    account["password_max_days"] == 0
                    or account["password_max_days"] >= 99999
                )
                and account["password_state"] == "set"
                and account["account_type"] in ("human", "root")
            ),
            "stale": sum(1 for account in accounts if account.get("stale")),
            "with_ssh_keys": sum(
                1 for account in accounts if account.get("ssh_keys_count")
            ),
            "ssh_keys": sum(
                account.get("ssh_keys_count", 0) for account in accounts
            ),
            "unknown_password": sum(
                1
                for account in accounts
                if account["password_state"] == "unknown"
            ),
        },
        "logins": {
            "success_24h": sum(
                1 for entry in success if _within(entry.get("login_at"), 24, now)
            ),
            "success_7d": sum(
                1 for entry in success if _within(entry.get("login_at"), 168, now)
            ),
            "success_30d": sum(
                1 for entry in success if _within(entry.get("login_at"), 720, now)
            ),
            "failed_24h": failed_24h,
            "failed_7d": failed_7d,
            "failed_30d": failed_30d,
            "total_success": len(success),
            "total_failed": len(failed),
            "unique_users_30d": len(unique_users_30d),
            "unique_ips_30d": len(unique_ips_30d),
            "active_sessions": len(sessions),
            "last_success": last_success.isoformat(timespec="seconds")
            if last_success
            else None,
            "last_failure": last_failure.isoformat(timespec="seconds")
            if last_failure
            else None,
            "journal_ok": journal_ok,
            "journal_fail": journal_fail,
            "journal_available": bool(journal.get("available")),
            "fail2ban_bans": sum(
                item.get("count", 0) for item in fail2ban.get("bans", [])
            ),
        },
        "findings": {
            "total": len(findings),
            "critical": severity_counts.get("crítica", 0),
            "high": severity_counts.get("alta", 0),
            "medium": severity_counts.get("media", 0),
            "low": severity_counts.get("baja", 0),
            "info": severity_counts.get("info", 0),
        },
        "system": {
            "uptime_seconds": (payload.get("host") or {}).get("uptime_seconds"),
            "load": system.get("load"),
            "memory": system.get("memory"),
            "disk": system.get("disk"),
            "packages": system.get("packages"),
            "updates": system.get("updates"),
            "failed_services": system.get("failed_services", 0),
            "listeners": len(network.get("listeners") or []),
            "services": persistence.get("services_count", 0),
            "timers": persistence.get("timers_count", 0),
            "established": network.get("established", 0),
            "cron": len(persistence.get("cron") or []),
        },
        "integrity": {
            "deep_scan": bool(integrity.get("deep_scan")),
            "package_tool": integrity.get("package_tool"),
            "suid": sum(1 for item in suid_items if item.get("suid")),
            "sgid": sum(1 for item in suid_items if item.get("sgid")),
            "suid_suspicious": len(suid_world) + len(suid_odd_risky),
            "capabilities": len(cap_items),
            "capabilities_available": bool(integrity.get("capabilities_available")),
            "dangerous_capabilities": len(dangerous_caps),
            "suspicious_files": len(file_items),
            "processes": len(process_items),
            "suspicious_processes": sum(
                1 for item in process_items if item.get("suspicious")
            ),
            "connections": len(integrity.get("connections") or []),
            "truncated": any(
                bool(integrity.get(key))
                for key in (
                    "suid_sgid_truncated",
                    "capabilities_truncated",
                    "suspicious_files_truncated",
                    "processes_truncated",
                    "connections_truncated",
                )
            ),
        },
        "hardening": {
            "kernel_aslr": kernel.get("aslr"),
            "kernel_kptr_restrict": kernel.get("kptr_restrict"),
            "kernel_dmesg_restrict": kernel.get("dmesg_restrict"),
            "kernel_unprivileged_bpf_disabled": kernel.get(
                "unprivileged_bpf_disabled"
            ),
            "kernel_yama_ptrace_scope": kernel.get("yama_ptrace_scope"),
            "kernel_tainted": kernel.get("tainted"),
            "modules": kernel.get("modules_count", 0),
            "lsm": lsm,
            "apparmor_available": bool(apparmor.get("available")),
            "apparmor_enabled": apparmor_on,
            "apparmor_profiles": apparmor.get("profiles", 0),
            "apparmor_complain": apparmor.get("complain", 0),
            "selinux_available": bool(selinux.get("available")),
            "selinux_mode": selinux_mode or None,
            "firewall_available": bool(firewall.get("available")),
            "firewall_active": bool(firewall.get("active")),
            "firewall_backend": firewall.get("backend"),
            "package_tool": packages.get("tool"),
            "package_mode": packages.get("mode"),
            "package_checked": bool(packages.get("checked")),
            "package_limited": bool(packages.get("limited")),
            "packages": packages.get("packages", 0),
            "packages_altered": packages.get("packages_altered", 0),
            "package_altered": packages.get("altered", 0),
            "package_missing": packages.get("missing", 0),
            "package_unreadable": packages.get("unreadable", 0),
            "package_error": packages.get("error"),
            "docker_running": (containers.get("docker") or {}).get(
                "running", 0
            ),
            "docker_total": (containers.get("docker") or {}).get("total", 0),
            "podman_running": (containers.get("podman") or {}).get(
                "running", 0
            ),
            "podman_total": (containers.get("podman") or {}).get("total", 0),
            "privileged_containers": len(privileged_containers),
            "host_network_containers": len(host_network_containers),
            "usb_devices": len(
                (hardening.get("usb") or {}).get("devices") or []
            ),
        },
        "best_practices": {
            "checks": len(bp_checks),
            "fallo": sum(
                1 for item in bp_checks if item.get("state") == "fallo"
            ),
            "aviso": sum(
                1 for item in bp_checks if item.get("state") == "aviso"
            ),
            "ok": sum(
                1 for item in bp_checks if item.get("state") == "ok"
            ),
            "no_evaluable": sum(
                1 for item in bp_checks
                if item.get("state") == "no_evaluable"
            ),
            "no_aplica": sum(
                1 for item in bp_checks if item.get("state") == "no_aplica"
            ),
            "files": len(bp_files),
            "readable_files": sum(
                1 for item in bp_files if item.get("readable")
            ),
            "files_changed": sum(1 for item in bp_files if item.get("changed")),
            "files_new": sum(1 for item in bp_files if item.get("new_file")),
            "plan": len(plan),
            "plan_immediate": sum(
                1 for item in plan if item.get("priority") == "inmediata"
            ),
            "categories": dict(Counter(
                str(item.get("category") or "General") for item in bp_checks
            ).most_common()),
            "cis": cis_profiles,
            "cis_available": has_cis,
            "truncated": bool(best_practices.get("truncated")),
        },
        "forensic": forensic.get("summary") or {},
        "web": {
            "servers": len(web_servers),
            "active": sum(1 for item in web_servers if item.get("active")),
            "configs": len(web_configs),
            "world_writable_configs": len(web_ww_configs),
            "roots": len(web_roots),
            "world_writable_roots": len(web_ww_roots),
            "sensitive": len(web_sensitive),
            "sensitive_exposed": sum(
                len(items) for items in grouped_sensitive.values()
            ),
            "world_writable_files": len(web_ww_files),
            "truncated": bool(web.get("truncated")),
        },
        "certificates": {
            "total": len(cert_items),
            "expired": len(expired_certs),
            "expiring": len(expiring_certs),
            "self_signed": len(self_signed_certs),
            "keys": len(key_items),
            "private_keys": sum(
                1 for item in key_items
                if item.get("kind") in ("private_key", "pkcs12")
            ),
            "exposed_keys": len(critical_keys) + len(group_keys),
            "world_readable_keys": len(critical_keys),
            "group_readable_keys": len(group_keys),
            "openssl": bool(certificates.get("openssl")),
            "truncated": bool(certificates.get("truncated")),
        },
        "databases": {
            "servers": len(db_servers),
            "active": sum(1 for item in db_servers if item.get("active")),
            "external": len(db_external),
            "configs": len(db_configs),
            "world_writable_configs": len(db_ww_configs),
            "data_dirs": len(db_data_dirs),
            "world_writable_data_dirs": len(db_ww_dirs),
            "sqlite": len(db_sqlite),
            "sqlite_world_writable": len(sqlite_ww),
            "sqlite_world_readable": len(sqlite_wr),
            "sqlite_world_readable_sensitive": len(sqlite_wr_sensitive),
            "sqlite_version": databases.get("sqlite_version") or "",
            "truncated": bool(databases.get("truncated")),
        },
        "service_logs": {
            "available": bool(service_logs.get("available")),
            "clients": len(sl_clients),
            "public_clients": sum(
                1 for item in sl_clients if item.get("scope") == "public"
            ),
            "local_clients": sum(
                1 for item in sl_clients if item.get("scope") == "local"
            ),
            "countries": len(sl_countries),
            "ssh_ok": _safe_int((service_logs.get("services") or {}).get(
                "ssh", {}
            ).get("ok")),
            "ssh_fail": _safe_int((service_logs.get("services") or {}).get(
                "ssh", {}
            ).get("fail")),
            "ftp_ok": _safe_int((service_logs.get("services") or {}).get(
                "ftp", {}
            ).get("ok")),
            "ftp_fail": _safe_int((service_logs.get("services") or {}).get(
                "ftp", {}
            ).get("fail")),
            "http_ok": _safe_int((service_logs.get("services") or {}).get(
                "http", {}
            ).get("ok")),
            "http_fail": _safe_int((service_logs.get("services") or {}).get(
                "http", {}
            ).get("fail")),
            "http_total": _safe_int((service_logs.get("services") or {}).get(
                "http", {}
            ).get("total")),
            "top_countries": [
                {
                    "code": item.get("country_code"),
                    "name": item.get("country_name"),
                    "total": item.get("total"),
                    "ips": item.get("ips"),
                    "ip_list": item.get("ip_list") or [],
                    "services": sorted((item.get("services") or {}).keys()),
                }
                for item in sl_countries[:10]
            ],
            "sources": service_logs.get("sources") or {},
            "geo_source": (service_logs.get("geo") or {}).get("source"),
            "geo_updated": (service_logs.get("geo") or {}).get("updated"),
            "truncated": bool(service_logs.get("truncated")),
        },
        "shell": {
            "histories": len(shell_histories),
            "commands": len(shell_commands),
            "reasons": dict(Counter(
                reason
                for item in shell_commands
                for reason in (item.get("reasons") or [item.get("reason")])
                if reason
            ).most_common()),
            "env_files": len(shell_env_files),
            "env_variables": len(shell_env_vars),
            "autorun": len(shell_autorun),
            "autorun_flagged": len(flagged_autorun),
            "correlated_commands": len(correlated_commands),
            "correlated_files": len(correlated_paths),
            "new_commands": sum(
                1 for item in shell_commands if item.get("is_new")
            ),
            "recurrent_commands": sum(
                1 for item in shell_commands if (item.get("baseline_hits") or 0) > 0
            ),
            "reviewed_commands": sum(
                1 for item in shell_commands if item.get("reviewed")
            ),
            "unreviewed_commands": sum(
                1 for item in shell_commands if not item.get("reviewed")
            ),
            "truncated": bool(shell.get("truncated")),
        },
        "files": {
            "roots": len(files.get("roots") or []),
            "recent": len(recent_files),
            "executables": len(executable_files),
            "permissions": len(permission_files),
            "rare": len(rare_files),
            "large": len(large_files),
            "exif": len(exif_items),
            "exif_gps": len(gps_exif),
            "temp_executables": len(recent_temp_exec),
            "unowned": len(unowned_files),
            "truncated": bool(files.get("truncated")),
        },
        "scanners": {
            "mode": scanners.get("mode") or "off",
            "tools": len(scanner_tools),
            "installed": len(scanner_installed),
            "ran": sum(1 for item in scanner_tools if item.get("ran")),
            "hits": sum(int(item.get("hits") or 0) for item in scanner_tools),
            "available": bool(scanners.get("available")),
            "items": [
                {
                    "name": item.get("name"),
                    "kind": item.get("kind"),
                    "available": item.get("available"),
                    "status": item.get("status"),
                    "hits": item.get("hits"),
                }
                for item in scanner_tools
            ],
        },
        "charts": {
            "account_types": [
                {"name": "Humanas", "value": account_types.get("human", 0)},
                {"name": "Sistema", "value": account_types.get("system", 0)},
                {"name": "Servicio", "value": account_types.get("service", 0)},
                {"name": "Root", "value": account_types.get("root", 0)},
            ],
            "shells": [
                {"name": name, "value": value}
                for name, value in shells.most_common(8)
            ],
            "password_age": [
                {"name": name, "value": value}
                for name, value in password_buckets.items()
            ],
            "timeline": [
                {"date": day, **values} for day, values in timeline.items()
            ],
            "top_users": [
                {"name": name, "value": value} for name, value in top_users
            ],
            "top_failed_users": [
                {"name": name, "value": value} for name, value in top_failed_users
            ],
            "top_failed_ips": [
                {"name": name, "value": value} for name, value in top_failed_ips
            ],
            "integrity_files": [
                {
                    "name": SUSPICIOUS_CATEGORY_LABELS.get(category, category),
                    "value": sum(
                        1 for item in file_items if item.get("category") == category
                    ),
                }
                for category in SUSPICIOUS_CATEGORY_LABELS
            ],
            "hardening_checks": [
                {
                    "name": "ASLR",
                    "value": 1
                    if _safe_int(kernel.get("aslr"), 0) == 2
                    else 0,
                },
                {
                    "name": "kptr_restrict",
                    "value": 1
                    if _safe_int(kernel.get("kptr_restrict"), 0) >= 1
                    else 0,
                },
                {
                    "name": "dmesg_restrict",
                    "value": 1
                    if _safe_int(kernel.get("dmesg_restrict"), 0) == 1
                    else 0,
                },
                {
                    "name": "BPF",
                    "value": 1
                    if _safe_int(
                        kernel.get("unprivileged_bpf_disabled"), 0
                    )
                    >= 1
                    else 0,
                },
                {
                    "name": "Yama",
                    "value": 1
                    if _safe_int(kernel.get("yama_ptrace_scope"), 0) >= 1
                    else 0,
                },
                {
                    "name": "MAC",
                    "value": 1 if (apparmor_on or selinux_on) else 0,
                },
                {
                    "name": "Firewall",
                    "value": 1 if firewall.get("active") else 0,
                },
            ],
            "heatmap": {"ok": heatmap_ok, "fail": heatmap_fail},
            "severity": [
                {"name": "Crítica", "value": severity_counts.get("crítica", 0)},
                {"name": "Alta", "value": severity_counts.get("alta", 0)},
                {"name": "Media", "value": severity_counts.get("media", 0)},
                {"name": "Baja", "value": severity_counts.get("baja", 0)},
                {"name": "Info", "value": severity_counts.get("info", 0)},
            ],
        },
    }

    score = min(
        100,
        sum(SEVERITY_WEIGHT.get(finding["severity"], 0) for finding in findings),
    )
    if score >= 70:
        label = "crítico"
    elif score >= 45:
        label = "alto"
    elif score >= 20:
        label = "medio"
    else:
        label = "bajo"

    factors = []
    for finding in findings:
        points = SEVERITY_WEIGHT.get(finding["severity"], 0)
        if not points:
            continue
        factors.append(
            {
                "code": finding["code"],
                "title": finding["title"],
                "severity": finding["severity"],
                "points": points,
                "subject": finding["subject"],
            }
        )
    factors.sort(key=lambda item: item["points"], reverse=True)

    findings.sort(
        key=lambda finding: (
            SEVERITY_ORDER.get(finding["severity"], 9),
            finding["title"],
        )
    )

    payload["findings"] = findings
    payload["summary"] = summary
    payload["risk"] = {
        "score": score,
        "label": label,
        "factors": factors[:12],
        "total_findings": len(findings),
    }

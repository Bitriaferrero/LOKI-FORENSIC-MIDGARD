"""Exportaciones: informe HTML autocontenido y paquete CSV/ZIP."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import html
import io
import json
import os
import zipfile
from typing import Any

from . import config


def payload_sha256(payload: dict[str, Any]) -> str:
    """Huella estable del payload para verificar la integridad del informe."""
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _export_key() -> bytes:
    """Clave local para firmar exportaciones; nunca sale del equipo."""
    config.ensure_dirs()
    path = config.DATA_DIR / "export.key"
    try:
        key = path.read_bytes()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = os.urandom(32)
    try:
        path.write_bytes(key)
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def payload_hmac(payload: dict[str, Any]) -> str:
    """Firma HMAC-SHA256 del payload canónico con la clave local."""
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hmac.new(_export_key(), canonical, hashlib.sha256).hexdigest()


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _fmt(value: Any) -> str:
    if value is None or value == "":
        return "—"
    return _e(value)


def _baseline_label(item: dict[str, Any]) -> str:
    hits = int(item.get("baseline_hits") or 0)
    if hits <= 0:
        return "nuevo"
    return f"visto en {hits} auditoría(s)"


def _severity_class(value: str) -> str:
    return {
        "crítica": "crit",
        "alta": "high",
        "media": "med",
        "baja": "low",
        "info": "info",
    }.get(value, "info")


def _risk_class(value: str) -> str:
    return {
        "crítico": "crit",
        "alto": "high",
        "medio": "med",
        "bajo": "ok",
    }.get(value, "info")


def _flag_img(code: Any, emoji: Any = "") -> str:
    """Bandera embebida en el HTML autocontenido, con emoji de reserva."""
    value = str(code or "").upper()
    if value:
        path = config.WEB_DIR / "flags" / f"{value}.png"
        try:
            data = base64.b64encode(path.read_bytes()).decode("ascii")
            return (
                f'<img class="flag" src="data:image/png;base64,{data}" alt="">'
            )
        except OSError:
            pass
    return _e(emoji or "")


def _listener_text(items: Any) -> str:
    return " ".join(
        f"{item.get('proto')}/{item.get('local')}:{item.get('port')}"
        for item in (items or [])
    )


def html_report(payload: dict[str, Any]) -> str:
    host = payload.get("host") or {}
    summary = payload.get("summary") or {}
    risk = payload.get("risk") or {}
    accounts = payload.get("accounts") or []
    findings = payload.get("findings") or []
    success = (payload.get("logins") or {}).get("success") or []
    failed = (payload.get("logins") or {}).get("failed") or []
    acc = summary.get("accounts") or {}
    log = summary.get("logins") or {}
    sysinfo = summary.get("system") or {}
    integrity = payload.get("integrity") or {}
    integ = summary.get("integrity") or {}
    score = risk.get("score", 0)
    label = risk.get("label", "")
    fingerprint = payload_sha256(payload)
    signature = payload_hmac(payload)

    findings_rows = "".join(
        f"<tr><td><span class='sev {_severity_class(f.get('severity',''))}'>"
        f"{_e(f.get('severity'))}</span></td><td>{_e(f.get('title'))}</td>"
        f"<td>{_fmt(f.get('subject'))}</td><td>{_e(f.get('detail'))}</td>"
        f"<td>{_e(f.get('recommendation'))}</td></tr>"
        for f in findings
    )
    accounts_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(a.get('username'))}</td>"
        f"<td>{_e(a.get('uid'))}</td>"
        f"<td>{_e(a.get('account_type'))}</td>"
        f"<td class='mono'>{_fmt(a.get('shell'))}</td>"
        f"<td>{_fmt(a.get('password_state'))}</td>"
        f"<td>{_fmt(a.get('password_age_days'))}</td>"
        f"<td>{'sí' if a.get('sudo') else 'no'}</td>"
        f"<td>{_fmt(a.get('last_login'))}</td>"
        f"<td>{_fmt(a.get('findings_count'))}</td>"
        "</tr>"
        for a in accounts
    )
    success_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(e.get('username'))}</td>"
        f"<td>{_fmt(e.get('tty'))}</td>"
        f"<td class='mono'>{_fmt(e.get('host'))}</td>"
        f"<td>{_fmt(e.get('login_at'))}</td>"
        f"<td>{_fmt(e.get('duration'))}</td>"
        "</tr>"
        for e in success[-200:]
    )
    failed_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(e.get('username'))}</td>"
        f"<td>{_fmt(e.get('tty'))}</td>"
        f"<td class='mono'>{_fmt(e.get('host'))}</td>"
        f"<td>{_fmt(e.get('login_at'))}</td>"
        "</tr>"
        for e in failed[-200:]
    )

    forensic = payload.get("forensic") or {}
    forensic_summary = summary.get("forensic") or {}
    forensic_baseline = forensic.get("baseline") or {}
    forensic_timeline = forensic.get("timeline") or {}
    forensic_sessions = forensic.get("sessions") or {}
    forensic_persistence = forensic.get("persistence") or {}
    forensic_antitamper = forensic.get("antitamper") or {}
    forensic_web = forensic.get("web") or {}
    forensic_packages = forensic.get("packages") or {}
    baseline_rows = ""
    if forensic_baseline.get("available"):
        compared = forensic_baseline.get("compared_to") or {}
        baseline_rows = (
            "<tr><td colspan='2' class='small'>Comparado con la auditoría "
            f"{_e(compared.get('id'))} de {_e(compared.get('started_at'))}."
            "</td></tr>"
        )
        for key, value in (forensic_baseline.get("counts") or {}).items():
            baseline_rows += (
                f"<tr><td class='mono'>{_e(key)}</td>"
                f"<td>{_e(value)}</td></tr>"
            )
        for key in (
            "accounts_added", "accounts_changed", "uid0_added", "sudo_added",
            "ssh_keys_added", "suid_added", "suid_changed",
            "capabilities_added", "capabilities_changed", "modules_added",
            "cron_added", "persistence_added", "web_added", "web_changed",
        ):
            for item in forensic_baseline.get(key) or []:
                detail = (
                    json.dumps(item, ensure_ascii=False)
                    if isinstance(item, dict) else str(item)
                )
                baseline_rows += (
                    f"<tr><td class='mono'>{_e(key)}</td>"
                    f"<td class='mono small'>{_e(detail)}</td></tr>"
                )
    timeline_rows = "".join(
        "<tr>"
        f"<td class='mono small'>{_e(item.get('time'))}</td>"
        f"<td>{_e(item.get('source'))}</td>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono'>{_e(item.get('user'))}</td>"
        f"<td class='mono'>{_e(item.get('ip'))}</td>"
        f"<td><span class='sev {_severity_class(item.get('severity',''))}'>"
        f"{_e(item.get('severity'))}</span></td>"
        f"<td class='small'>{_e(item.get('detail'))}</td>"
        "</tr>"
        for item in (forensic_timeline.get("items") or [])[-300:]
    )
    session_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('ip'))}</td>"
        f"<td>{'sí' if item.get('new') else 'no'}</td>"
        f"<td>{_e(item.get('ok'))}</td>"
        f"<td>{_e(item.get('fail'))}</td>"
        f"<td>{_e(item.get('total'))}</td>"
        f"<td class='mono small'>{_e(item.get('first_seen'))}</td>"
        f"<td class='mono small'>{_e(item.get('last_seen'))}</td>"
        f"<td class='small'>{_e(', '.join(item.get('servicios') or []))}</td>"
        f"<td class='small'>{_e(', '.join(u.get('name') or '' for u in item.get('usuarios') or []))}</td>"
        f"<td>{_e(len(item.get('commands') or []))}</td>"
        f"<td>{_e(len(item.get('connections') or []))}</td>"
        "</tr>"
        for item in (forensic_sessions.get("items") or [])[:200]
    )
    persistence_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono small'>{_e(item.get('path'))}"
        f"{':' + _e(item.get('line')) if item.get('line') else ''}</td>"
        f"<td class='small'>{_e(item.get('detail'))}</td>"
        f"<td><span class='sev {_severity_class(item.get('severity',''))}'>"
        f"{_e(item.get('severity'))}</span></td>"
        "</tr>"
        for item in (forensic_persistence.get("items") or [])[:300]
    )
    antitamper_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('id'))}</td>"
        f"<td>{_e(item.get('state'))}</td>"
        f"<td><span class='sev {_severity_class(item.get('severity',''))}'>"
        f"{_e(item.get('severity'))}</span></td>"
        f"<td class='small'>{_e(item.get('detail'))}</td>"
        "</tr>"
        for item in (forensic_antitamper.get("checks") or [])
    )
    forensic_web_rows = "".join(
        "<tr>"
        f"<td class='mono small'>{_e(item.get('path'))}</td>"
        f"<td><span class='sev {_severity_class(item.get('severity',''))}'>"
        f"{_e(item.get('severity'))}</span></td>"
        f"<td class='mono small'>{_e(item.get('mtime'))}</td>"
        f"<td>{_e(item.get('size'))}</td>"
        f"<td class='small'>{_e(', '.join(item.get('reasons') or []))}</td>"
        "</tr>"
        for item in (forensic_web.get("items") or [])[:200]
    )
    forensic_package_rows = "".join(
        "<tr>"
        f"<td class='mono small'>{_e(item.get('time'))}</td>"
        f"<td>{_e(item.get('action'))}</td>"
        f"<td class='mono'>{_e(item.get('package'))}</td>"
        "</tr>"
        for item in (forensic_packages.get("events") or [])[:200]
    )

    suid_items = integrity.get("suid_sgid") or []
    cap_items = integrity.get("capabilities") or []
    file_items = integrity.get("suspicious_files") or []
    process_items = integrity.get("processes") or []
    connection_items = integrity.get("connections") or []

    hardening = payload.get("hardening") or {}
    hard = summary.get("hardening") or {}
    kernel = hardening.get("kernel") or {}
    security = hardening.get("security") or {}
    firewall = hardening.get("firewall") or {}
    packages = hardening.get("packages") or {}
    containers = hardening.get("containers") or {}
    usb = hardening.get("usb") or {}
    best_practices = payload.get("best_practices") or {}
    bp_summary = summary.get("best_practices") or {}
    bp_checks = best_practices.get("checks") or []
    bp_plan = best_practices.get("plan") or []
    module_items = kernel.get("modules") or []
    anomaly_items = [
        item for item in (packages.get("anomalies") or [])
        if not item.get("unreadable")
    ]
    unreadable_packages = sum(
        1 for item in (packages.get("anomalies") or [])
        if item.get("unreadable")
    )
    container_items: list[dict[str, Any]] = []
    for tool_name in ("docker", "podman"):
        info = containers.get(tool_name) or {}
        for item in info.get("containers") or []:
            container_items.append({**item, "tool": tool_name})
    usb_items = usb.get("devices") or []
    bp_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('state'))}</td>"
        f"<td>{_e(item.get('severity'))}</td>"
        f"<td>{_e(item.get('category'))}</td>"
        f"<td class='small'>{_e(item.get('profile') or '—')} · {_e(item.get('control') or '—')}</td>"
        f"<td class='mono small'>{_e(item.get('path'))}"
        f"{':' + _e(item.get('line')) if item.get('line') else ''}</td>"
        f"<td class='mono small'>{_e(item.get('current'))}</td>"
        f"<td class='mono small'>{_e(item.get('recommended'))}</td>"
        f"<td class='small'>{_e(item.get('why'))}</td>"
        f"<td class='small'>{_e(item.get('fix'))}</td>"
        "</tr>"
        for item in bp_checks[:400]
    )
    bp_plan_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('order'))}</td>"
        f"<td>{_e(item.get('priority'))}</td>"
        f"<td>{_e(item.get('severity'))}</td>"
        f"<td>{_e(item.get('category'))}</td>"
        f"<td class='mono small'>{_e(item.get('path'))}"
        f"{':' + _e(item.get('line')) if item.get('line') else ''}</td>"
        f"<td class='mono small'>{_e(item.get('current'))}</td>"
        f"<td class='mono small'>{_e(item.get('recommended'))}</td>"
        f"<td class='small'>{_e(item.get('action'))}</td>"
        "</tr>"
        for item in bp_plan[:200]
    )

    web = payload.get("web") or {}
    certificates = payload.get("certificates") or {}
    databases = payload.get("databases") or {}
    service_logs = payload.get("service_logs") or {}
    sl_summary = summary.get("service_logs") or {}
    web_summary = summary.get("web") or {}
    cert_summary = summary.get("certificates") or {}
    db_summary = summary.get("databases") or {}
    web_servers = web.get("servers") or []
    web_configs = web.get("configs") or []
    web_roots = web.get("roots") or []
    web_sensitive = web.get("sensitive") or []
    web_files = web.get("files") or []
    cert_items = certificates.get("certificates") or []
    key_items = certificates.get("keys") or []
    db_servers = databases.get("servers") or []
    db_configs = databases.get("configs") or []
    db_dirs = databases.get("data_dirs") or []
    sqlite_files = databases.get("sqlite") or []

    suid_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{_e(item.get('group'))}</td>"
        f"<td>{'sí' if item.get('suid') else 'no'}</td>"
        f"<td>{'sí' if item.get('sgid') else 'no'}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        f"<td class='mono'>{_fmt(item.get('mtime'))}</td>"
        f"<td>{_fmt(item.get('package'))}</td>"
        "</tr>"
        for item in suid_items[:400]
    )
    cap_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(', '.join(item.get('capabilities') or []))}</td>"
        f"<td class='mono'>{_e(', '.join(item.get('dangerous') or []))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{_fmt(item.get('package'))}</td>"
        "</tr>"
        for item in cap_items[:400]
    )
    file_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('category'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{_fmt(item.get('mtime'))}</td>"
        "</tr>"
        for item in file_items[:400]
    )
    ordered_processes = sorted(
        process_items, key=lambda item: (not item.get("suspicious"), item.get("pid") or 0)
    )
    process_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('pid'))}</td>"
        f"<td>{_e(item.get('user'))}</td>"
        f"<td>{_e(item.get('name'))}</td>"
        f"<td class='mono'>{_fmt(item.get('exe'))}</td>"
        f"<td>{_fmt(item.get('started_at'))}</td>"
        f"<td class='mono'>{_e(str(item.get('cmdline') or '')[:200])}</td>"
        "</tr>"
        for item in ordered_processes[:300]
    )
    connection_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('proto'))}</td>"
        f"<td class='mono'>{_e(item.get('local'))}:{_e(item.get('local_port'))}</td>"
        f"<td class='mono'>{_e(item.get('peer'))}:{_e(item.get('peer_port'))}</td>"
        f"<td>{_e(item.get('process'))}</td>"
        f"<td class='mono'>{_e(item.get('pid'))}</td>"
        f"<td>{_e(item.get('user'))}</td>"
        "</tr>"
        for item in connection_items[:300]
    )

    module_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td>{_e(item.get('size'))}</td>"
        f"<td>{_e(item.get('refcount'))}</td>"
        f"<td class='mono'>{_e(', '.join(item.get('dependencies') or []))}</td>"
        f"<td>{_e(item.get('state'))}</td>"
        "</tr>"
        for item in module_items[:400]
    )
    anomaly_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('package'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(', '.join(item.get('reasons') or []))}</td>"
        f"<td>{'sí' if item.get('missing') else 'no'}</td>"
        "</tr>"
        for item in anomaly_items[:500]
    )
    container_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('tool'))}</td>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td class='mono'>{_e(item.get('image'))}</td>"
        f"<td>{_e(item.get('status'))}</td>"
        f"<td class='mono'>{_e(item.get('ports'))}</td>"
        "</tr>"
        for item in container_items[:200]
    )
    usb_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('bus'))}</td>"
        f"<td>{_e(item.get('device'))}</td>"
        f"<td class='mono'>{_e(item.get('id'))}</td>"
        f"<td>{_e(item.get('description'))}</td>"
        "</tr>"
        for item in usb_items[:100]
    )

    web_server_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td class='mono'>{_e(item.get('version'))}</td>"
        f"<td>{'sí' if item.get('active') else 'no'}</td>"
        f"<td class='mono'>{_e(_listener_text(item.get('listeners')))}</td>"
        "</tr>"
        for item in web_servers
    )
    web_config_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{_e(item.get('group'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        "</tr>"
        for item in web_configs
    )
    web_root_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{'sí' if item.get('has_htaccess') else 'no'}</td>"
        f"<td>{'sí' if item.get('has_robots') else 'no'}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        "</tr>"
        for item in web_roots
    )
    web_sensitive_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('size'))}</td>"
        f"<td>{_fmt(item.get('mtime'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        f"<td>{'sí' if item.get('world_readable') else 'no'}</td>"
        "</tr>"
        for item in web_sensitive
    )
    web_control_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        "</tr>"
        for item in web_files
    )
    cert_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(item.get('subject'))}</td>"
        f"<td>{_e(item.get('issuer'))}</td>"
        f"<td>{_fmt(item.get('not_after'))}</td>"
        f"<td>{_e(item.get('days_left'))}</td>"
        f"<td>{'sí' if item.get('expired') else 'no'}</td>"
        f"<td>{'sí' if item.get('self_signed') else 'no'}</td>"
        "</tr>"
        for item in cert_items
    )
    key_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{'sí' if item.get('world_readable') else 'no'}</td>"
        f"<td>{'sí' if item.get('group_readable') else 'no'}</td>"
        f"<td>{_e('sí' if item.get('encrypted') is True else ('no' if item.get('encrypted') is False else '—'))}</td>"
        "</tr>"
        for item in key_items
    )
    db_server_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td class='mono'>{_e(item.get('version'))}</td>"
        f"<td>{'sí' if item.get('active') else 'no'}</td>"
        f"<td>{'sí' if item.get('exposed') else 'no'}</td>"
        "</tr>"
        for item in db_servers
    )
    db_config_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        "</tr>"
        for item in db_configs
    )
    db_dir_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        "</tr>"
        for item in db_dirs
    )
    sqlite_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(item.get('size'))}</td>"
        f"<td class='mono'>{_e(item.get('mode'))}</td>"
        f"<td>{_e(item.get('owner'))}</td>"
        f"<td>{_fmt(item.get('mtime'))}</td>"
        f"<td>{'sí' if item.get('world_writable') else 'no'}</td>"
        f"<td>{'sí' if item.get('world_readable') else 'no'}</td>"
        "</tr>"
        for item in sqlite_files
    )
    sl_countries = service_logs.get("countries") or []
    sl_clients = service_logs.get("clients") or []
    sl_country_rows = "".join(
        "<tr>"
        f"<td>{_flag_img(item.get('country_code'), item.get('country_flag'))} "
        f"{_e(item.get('country_name') or item.get('country_code'))}</td>"
        f"<td class='mono'>{_e(', '.join(item.get('ip_list') or []) or '—')}"
        f"<div class='muted'>{_e(item.get('ips'))} IPs</div></td>"
        f"<td>{_e(', '.join(sorted((item.get('services') or {}).keys())))}</td>"
        f"<td>{_e(item.get('ok'))}</td>"
        f"<td>{_e(item.get('fail'))}</td>"
        f"<td>{_e(item.get('total'))}</td>"
        "</tr>"
        for item in sl_countries[:200]
    )
    sl_client_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('service'))}</td>"
        f"<td class='mono'>{_e(item.get('ip'))}</td>"
        f"<td>{_flag_img(item.get('country_code'), item.get('country_flag'))} "
        f"{_e(item.get('country_name') or '—')}</td>"
        f"<td>{_e(item.get('ok'))}</td>"
        f"<td>{_e(item.get('fail'))}</td>"
        f"<td>{_e(item.get('total'))}</td>"
        f"<td>{_fmt(item.get('first_seen'))}</td>"
        f"<td>{_fmt(item.get('last_seen'))}</td>"
        f"<td class='mono'>{_e(' · '.join(f'{k} {v}' for k, v in (item.get('status') or {}).items() if v))}</td>"
        "</tr>"
        for item in sl_clients[:300]
    )

    shell = payload.get("shell") or {}
    files = payload.get("files") or {}
    scanners = payload.get("scanners") or {}
    shell_summary = summary.get("shell") or {}
    files_summary = summary.get("files") or {}
    scanners_summary = summary.get("scanners") or {}
    env_info = shell.get("environment") or {}
    shell_history = shell.get("histories") or []
    shell_commands = shell.get("commands") or []
    env_variables = env_info.get("variables") or []
    autorun_items = shell.get("autorun") or []
    recent_files = files.get("recent") or []
    executable_files = files.get("executables") or []
    permission_files = files.get("permissions") or []
    rare_files = files.get("rare") or []
    large_files = files.get("large") or []
    exif_items = files.get("exif") or []
    scanner_tools = scanners.get("tools") or []

    shell_history_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('user'))}</td>"
        f"<td>{_e(item.get('shell'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(item.get('lines'))}</td>"
        f"<td>{_e(item.get('suspicious_count'))}</td>"
        f"<td>{_fmt(item.get('first_timestamp'))}</td>"
        f"<td>{_fmt(item.get('last_timestamp'))}</td>"
        f"<td>{_fmt(item.get('mtime'))}</td>"
        "</tr>"
        for item in shell_history[:100]
    )
    shell_command_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('user'))}</td>"
        f"<td>{_fmt(item.get('timestamp'))}</td>"
        f"<td>{_e(_baseline_label(item))}</td>"
        f"<td>{'revisado' if item.get('reviewed') else 'pendiente'}</td>"
        f"<td>{_e(item.get('reason'))}</td>"
        f"<td class='mono'>{_e(item.get('command'))}</td>"
        f"<td class='mono small'>{_e(', '.join(str(entry.get('path')) for entry in (item.get('related_files') or []))) or '—'}</td>"
        "</tr>"
        for item in shell_commands[:200]
    )
    environment_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td class='mono'>{_e(item.get('value'))}</td>"
        f"<td>{_e(item.get('reason'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        "</tr>"
        for item in env_variables[:200]
    )
    autorun_rows = "".join(
        "<tr>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td class='mono'>{_e(item.get('exec') or item.get('name'))}</td>"
        f"<td>{'sí' if item.get('enabled') else 'no'}</td>"
        f"<td>{_e(', '.join(item.get('reasons') or []))}</td>"
        "</tr>"
        for item in autorun_items[:200]
    )

    def _file_html_rows(items: list[dict[str, Any]]) -> str:
        return "".join(
            "<tr>"
            f"<td class='mono'>{_e(item.get('path'))}</td>"
            f"<td>{_e(item.get('mode'))}</td>"
            f"<td>{_e(item.get('owner'))}</td>"
            f"<td>{_e(item.get('size_human'))}</td>"
            f"<td>{_fmt(item.get('mtime'))}</td>"
            f"<td>{_e(item.get('category'))}</td>"
            "</tr>"
            for item in items[:150]
        )

    rare_file_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(item.get('size_human'))}</td>"
        f"<td>{_e(', '.join(item.get('reasons') or []))}</td>"
        "</tr>"
        for item in rare_files[:150]
    )
    exif_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('path'))}</td>"
        f"<td>{_e(item.get('make'))} {_e(item.get('model'))}</td>"
        f"<td>{_fmt(item.get('datetime'))}</td>"
        f"<td class='mono'>{_e(item.get('gps') or '')}</td>"
        "</tr>"
        for item in exif_items[:120]
    )
    scanner_rows = "".join(
        "<tr>"
        f"<td class='mono'>{_e(item.get('name'))}</td>"
        f"<td>{_e(item.get('kind'))}</td>"
        f"<td>{'sí' if item.get('available') else 'no'}</td>"
        f"<td>{_e(item.get('status'))}</td>"
        f"<td>{_e(item.get('hits'))}</td>"
        "</tr>"
        for item in scanner_tools
    )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="lokiforensic-payload-sha256" content="{_e(fingerprint)}">
<meta name="lokiforensic-payload-hmac" content="{_e(signature)}">
<title>LOKI_FORENSIC · {_e(host.get('hostname'))}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: #0a0a0a; color: #eeeeee;
    font: 13px/1.5 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
  .wrap {{ max-width: 1200px; margin: 0 auto; padding: 32px 24px 64px; }}
  header {{ border-bottom: 1px solid #2e2e2e; padding-bottom: 18px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 20px; letter-spacing: .12em; }}
  h1 span {{ color: #fab283; }}
  .sub {{ color: #8a8a8a; margin-top: 4px; }}
  h2 {{ font-size: 13px; letter-spacing: .12em; text-transform: uppercase;
    color: #8a8a8a; margin: 28px 0 10px; }}
  h3 {{ font-size: 12px; letter-spacing: .08em; text-transform: uppercase;
    color: #8a8a8a; margin: 20px 0 8px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 10px; }}
  .kpi {{ background: #141414; border: 1px solid #2e2e2e; border-radius: 10px; padding: 12px; }}
  .kpi .l {{ color: #8a8a8a; font-size: 10px; text-transform: uppercase; letter-spacing: .08em; }}
  .kpi .v {{ font-size: 22px; font-weight: 700; margin-top: 2px; }}
  .crit {{ color: #e06c75; }} .high {{ color: #f5a742; }} .med {{ color: #e5c07b; }}
  .low {{ color: #56b6c2; }} .info {{ color: #5c9cf5; }} .ok {{ color: #7fd88f; }}
  .risk {{ display: flex; align-items: center; gap: 16px; background: #141414;
    border: 1px solid #2e2e2e; border-radius: 10px; padding: 16px; margin-bottom: 12px; }}
  .risk .score {{ font-size: 40px; font-weight: 800; line-height: 1; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th {{ text-align: left; color: #8a8a8a; font-size: 10px; text-transform: uppercase;
    letter-spacing: .07em; padding: 8px; border-bottom: 1px solid #2e2e2e; }}
  td {{ padding: 7px 8px; border-bottom: 1px solid #222; vertical-align: top; }}
  tr:hover td {{ background: #171717; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .flag {{ width: 16px; height: 11px; object-fit: cover; vertical-align: -1px;
    border-radius: 2px; border: 1px solid #444; background: #0f0f0f; }}
  .sev {{ display: inline-block; padding: 1px 7px; border: 1px solid currentColor;
    border-radius: 999px; font-size: 10px; text-transform: uppercase; letter-spacing: .06em; }}
  .note {{ color: #8a8a8a; font-size: 11px; margin-top: 8px; }}
  footer {{ margin-top: 36px; border-top: 1px solid #2e2e2e; padding-top: 12px;
    color: #8a8a8a; font-size: 11px; }}
  @media print {{ body {{ background: #fff; color: #111; }} .kpi, .risk {{ border-color: #ccc; background: #f7f7f7; }}
    th {{ color: #555; }} td {{ border-color: #ddd; }} .note, .sub, footer {{ color: #555; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1><span>▚</span> LOKI_FORENSIC</h1>
    <div class="sub">{_e(host.get('hostname'))} · {_e(host.get('os_name'))} · kernel {_e(host.get('kernel'))}</div>
    <div class="sub">Auditoría {_e(payload.get('started_at'))} · modo {_e(payload.get('mode'))} · {_e(payload.get('collector'))}</div>
  </header>

  <div class="risk">
    <div class="score {_risk_class(label)}">{_e(score)}<span style="font-size:14px">/100</span></div>
    <div>
      <strong>Riesgo {_e(label)}</strong>
      <div class="sub">{_e((summary.get('findings') or {}).get('total', 0))} hallazgos ·
        {_e((summary.get('findings') or {}).get('critical', 0))} críticos ·
        {_e((summary.get('findings') or {}).get('high', 0))} altos</div>
    </div>
  </div>

  <h2>Resumen</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Cuentas</div><div class="v">{_e(acc.get('total'))}</div></div>
    <div class="kpi"><div class="l">Humanas</div><div class="v">{_e(acc.get('human'))}</div></div>
    <div class="kpi"><div class="l">Privilegiadas</div><div class="v">{_e(acc.get('privileged'))}</div></div>
    <div class="kpi"><div class="l">Sudo NOPASSWD</div><div class="v">{_e(acc.get('sudo_nopasswd'))}</div></div>
    <div class="kpi"><div class="l">Sin contraseña</div><div class="v">{_e(acc.get('empty_password'))}</div></div>
    <div class="kpi"><div class="l">Obsoletas</div><div class="v">{_e(acc.get('stale'))}</div></div>
    <div class="kpi"><div class="l">Fallos 24 h</div><div class="v">{_e(log.get('failed_24h'))}</div></div>
    <div class="kpi"><div class="l">Sesiones</div><div class="v">{_e(log.get('active_sessions'))}</div></div>
  </div>

  <h2>Hallazgos</h2>
  <table>
    <thead><tr><th>Severidad</th><th>Título</th><th>Sujeto</th><th>Detalle</th><th>Recomendación</th></tr></thead>
    <tbody>{findings_rows or '<tr><td colspan="5">Sin hallazgos.</td></tr>'}</tbody>
  </table>

  <h2>Forense local</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Cambios vs. anterior</div><div class="v">{_e(forensic_summary.get('baseline_changes'))}</div></div>
    <div class="kpi"><div class="l">Persistencia</div><div class="v">{_e(forensic_summary.get('persistence'))}</div></div>
    <div class="kpi"><div class="l">Persistencia de riesgo</div><div class="v">{_e(forensic_summary.get('persistence_risk'))}</div></div>
    <div class="kpi"><div class="l">Avisos anti-tamper</div><div class="v">{_e((forensic_summary.get('antitamper') or {}).get('aviso', 0))}</div></div>
    <div class="kpi"><div class="l">Web sospechosa</div><div class="v">{_e(forensic_summary.get('web_suspicious'))}</div></div>
    <div class="kpi"><div class="l">Eventos de cronología</div><div class="v">{_e(forensic_summary.get('timeline'))}</div></div>
    <div class="kpi"><div class="l">Sesiones</div><div class="v">{_e(forensic_summary.get('sessions'))}</div></div>
    <div class="kpi"><div class="l">Sesiones nuevas</div><div class="v">{_e(forensic_summary.get('sessions_new'))}</div></div>
  </div>
  <p class="note">La línea base compara esta auditoría con la anterior del mismo equipo.
    {'Sin auditoría anterior para comparar.' if not forensic_baseline.get('available') else 'Deriva calculada sobre la auditoría anterior.'}
    Los eventos de cronología se limitan a los 300 más recientes en el informe; el CSV contiene el resto.</p>

  <h3>Deriva respecto a la auditoría anterior</h3>
  <table>
    <thead><tr><th>Cambio</th><th>Detalle</th></tr></thead>
    <tbody>{baseline_rows or '<tr><td colspan="2">Sin datos de comparación.</td></tr>'}</tbody>
  </table>

  <h3>Cronología unificada (últimos 300)</h3>
  <table>
    <thead><tr><th>Hora</th><th>Fuente</th><th>Tipo</th><th>Usuario</th><th>IP</th><th>Severidad</th><th>Detalle</th></tr></thead>
    <tbody>{timeline_rows or '<tr><td colspan="7">Sin eventos.</td></tr>'}</tbody>
  </table>

  <h3>Sesiones correlacionadas</h3>
  <table>
    <thead><tr><th>IP</th><th>Nueva</th><th>OK</th><th>Fallos</th><th>Total</th><th>Primera</th><th>Última</th><th>Servicios</th><th>Usuarios</th><th>Comandos</th><th>Conexiones</th></tr></thead>
    <tbody>{session_rows or '<tr><td colspan="11">Sin sesiones.</td></tr>'}</tbody>
  </table>

  <h3>Puntos de persistencia</h3>
  <table>
    <thead><tr><th>Tipo</th><th>Ruta</th><th>Detalle</th><th>Severidad</th></tr></thead>
    <tbody>{persistence_rows or '<tr><td colspan="4">Sin entradas.</td></tr>'}</tbody>
  </table>

  <h3>Controles anti-tamper</h3>
  <table>
    <thead><tr><th>Control</th><th>Estado</th><th>Severidad</th><th>Detalle</th></tr></thead>
    <tbody>{antitamper_rows or '<tr><td colspan="4">Sin controles.</td></tr>'}</tbody>
  </table>

  <h3>Ficheros web sospechosos</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Severidad</th><th>Modificado</th><th>Tamaño</th><th>Motivos</th></tr></thead>
    <tbody>{forensic_web_rows or '<tr><td colspan="5">Sin ficheros sospechosos.</td></tr>'}</tbody>
  </table>

  <h3>Actividad reciente de paquetes</h3>
  <table>
    <thead><tr><th>Hora</th><th>Acción</th><th>Paquete</th></tr></thead>
    <tbody>{forensic_package_rows or '<tr><td colspan="3">Sin eventos.</td></tr>'}</tbody>
  </table>

  <h2>Cuentas</h2>
  <table>
    <thead><tr><th>Usuario</th><th>UID</th><th>Tipo</th><th>Shell</th><th>Contraseña</th><th>Edad</th><th>Sudo</th><th>Último acceso</th><th>Hallazgos</th></tr></thead>
    <tbody>{accounts_rows}</tbody>
  </table>

  <h2>Accesos correctos (últimos 200)</h2>
  <table>
    <thead><tr><th>Usuario</th><th>TTY</th><th>Origen</th><th>Entrada</th><th>Duración</th></tr></thead>
    <tbody>{success_rows or '<tr><td colspan="5">Sin registros.</td></tr>'}</tbody>
  </table>

  <h2>Intentos fallidos (últimos 200)</h2>
  <table>
    <thead><tr><th>Usuario</th><th>TTY</th><th>Origen</th><th>Fecha</th></tr></thead>
    <tbody>{failed_rows or '<tr><td colspan="4">Sin registros.</td></tr>'}</tbody>
  </table>

  <h2>Estado del equipo</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Paquetes</div><div class="v">{_e(sysinfo.get('packages'))}</div></div>
    <div class="kpi"><div class="l">Actualizaciones</div><div class="v">{_e(sysinfo.get('updates'))}</div></div>
    <div class="kpi"><div class="l">Servicios activos</div><div class="v">{_e(sysinfo.get('services'))}</div></div>
    <div class="kpi"><div class="l">Puertos a la escucha</div><div class="v">{_e(sysinfo.get('listeners'))}</div></div>
    <div class="kpi"><div class="l">Disco usado</div><div class="v">{_e((sysinfo.get('disk') or {}).get('percent'))}%</div></div>
    <div class="kpi"><div class="l">Servicios fallidos</div><div class="v">{_e(sysinfo.get('failed_services'))}</div></div>
  </div>

  <h2>Integridad</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">SUID</div><div class="v">{_e(integ.get('suid'))}</div></div>
    <div class="kpi"><div class="l">SGID</div><div class="v">{_e(integ.get('sgid'))}</div></div>
    <div class="kpi"><div class="l">SUID/SGID sospechosos</div><div class="v">{_e(integ.get('suid_suspicious'))}</div></div>
    <div class="kpi"><div class="l">Capabilities</div><div class="v">{_e(integ.get('capabilities'))}</div></div>
    <div class="kpi"><div class="l">Capabilities sensibles</div><div class="v">{_e(integ.get('dangerous_capabilities'))}</div></div>
    <div class="kpi"><div class="l">Ficheros sospechosos</div><div class="v">{_e(integ.get('suspicious_files'))}</div></div>
    <div class="kpi"><div class="l">Procesos</div><div class="v">{_e(integ.get('processes'))}</div></div>
    <div class="kpi"><div class="l">Procesos sospechosos</div><div class="v">{_e(integ.get('suspicious_processes'))}</div></div>
    <div class="kpi"><div class="l">Conexiones establecidas</div><div class="v">{_e(integ.get('connections'))}</div></div>
  </div>
  <p class="note">Escaneo profundo: {'sí' if integ.get('deep_scan') else 'no'} · gestor de paquetes: {_e(integ.get('package_tool') or 'ninguno')}.
    {'Se truncaron algunos listados por volumen.' if integ.get('truncated') else ''}</p>

  <h3>Binarios SUID/SGID</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Grupo</th><th>SUID</th><th>SGID</th><th>World-writable</th><th>Fecha</th><th>Paquete</th></tr></thead>
    <tbody>{suid_rows or '<tr><td colspan="9">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Capabilities</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Capabilities</th><th>Sensibles</th><th>Propietario</th><th>Paquete</th></tr></thead>
    <tbody>{cap_rows or '<tr><td colspan="5">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Ficheros sospechosos</h3>
  <table>
    <thead><tr><th>Categoría</th><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Fecha</th></tr></thead>
    <tbody>{file_rows or '<tr><td colspan="5">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Procesos (sospechosos primero, últimos 300)</h3>
  <table>
    <thead><tr><th>PID</th><th>Usuario</th><th>Nombre</th><th>Ejecutable</th><th>Inicio</th><th>Comando</th></tr></thead>
    <tbody>{process_rows or '<tr><td colspan="6">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Conexiones establecidas (últimas 300)</h3>
  <table>
    <thead><tr><th>Proto</th><th>Local</th><th>Remoto</th><th>Proceso</th><th>PID</th><th>Usuario</th></tr></thead>
    <tbody>{connection_rows or '<tr><td colspan="6">Sin datos.</td></tr>'}</tbody>
  </table>

  <h2>Servicios web, certificados y bases de datos</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Servidores web</div><div class="v">{_e(web_summary.get('servers'))}</div></div>
    <div class="kpi"><div class="l">Web activos</div><div class="v">{_e(web_summary.get('active'))}</div></div>
    <div class="kpi"><div class="l">Configs web escribibles</div><div class="v">{_e(web_summary.get('world_writable_configs'))}</div></div>
    <div class="kpi"><div class="l">Ficheros web expuestos</div><div class="v">{_e(web_summary.get('sensitive_exposed'))}</div></div>
    <div class="kpi"><div class="l">Certificados</div><div class="v">{_e(cert_summary.get('total'))}</div></div>
    <div class="kpi"><div class="l">Caducados</div><div class="v">{_e(cert_summary.get('expired'))}</div></div>
    <div class="kpi"><div class="l">Por caducar</div><div class="v">{_e(cert_summary.get('expiring'))}</div></div>
    <div class="kpi"><div class="l">Claves expuestas</div><div class="v">{_e(cert_summary.get('exposed_keys'))}</div></div>
    <div class="kpi"><div class="l">Bases de datos</div><div class="v">{_e(db_summary.get('servers'))}</div></div>
    <div class="kpi"><div class="l">BD expuestas</div><div class="v">{_e(db_summary.get('external'))}</div></div>
    <div class="kpi"><div class="l">SQLite</div><div class="v">{_e(db_summary.get('sqlite'))}</div></div>
    <div class="kpi"><div class="l">SQLite escribibles</div><div class="v">{_e(db_summary.get('sqlite_world_writable'))}</div></div>
  </div>
  <p class="note">Solo metadatos: no se incluyen secretos, contenidos de configuración, claves privadas ni filas de bases de datos.
    {'Se truncaron algunos listados por volumen.' if (web.get('truncated') or certificates.get('truncated') or databases.get('truncated')) else ''}</p>

  <h3>Servidores web</h3>
  <table>
    <thead><tr><th>Servicio</th><th>Versión</th><th>Activo</th><th>Escuchas</th></tr></thead>
    <tbody>{web_server_rows or '<tr><td colspan="4">Sin servidores web detectados.</td></tr>'}</tbody>
  </table>

  <h3>Configuración web</h3>
  <table>
    <thead><tr><th>Fichero</th><th>Permisos</th><th>Propietario</th><th>Grupo</th><th>World-writable</th></tr></thead>
    <tbody>{web_config_rows or '<tr><td colspan="5">Sin configuración detectada.</td></tr>'}</tbody>
  </table>

  <h3>Raíces web</h3>
  <table>
    <thead><tr><th>Directorio</th><th>Permisos</th><th>.htaccess</th><th>robots.txt</th><th>World-writable</th></tr></thead>
    <tbody>{web_root_rows or '<tr><td colspan="5">Sin raíces web detectadas.</td></tr>'}</tbody>
  </table>

  <h3>Ficheros sensibles bajo la web</h3>
  <table>
    <thead><tr><th>Tipo</th><th>Fichero</th><th>Permisos</th><th>Tamaño</th><th>Fecha</th><th>World-writable</th><th>World-readable</th></tr></thead>
    <tbody>{web_sensitive_rows or '<tr><td colspan="7">Sin ficheros sensibles.</td></tr>'}</tbody>
  </table>

  <h3>.htaccess y robots.txt</h3>
  <table>
    <thead><tr><th>Tipo</th><th>Fichero</th><th>Permisos</th><th>World-writable</th></tr></thead>
    <tbody>{web_control_rows or '<tr><td colspan="4">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Certificados</h3>
  <table>
    <thead><tr><th>Fichero</th><th>Sujeto</th><th>Emisor</th><th>Caduca</th><th>Días</th><th>Caducado</th><th>Autofirmado</th></tr></thead>
    <tbody>{cert_rows or '<tr><td colspan="7">Sin certificados.</td></tr>'}</tbody>
  </table>

  <h3>Claves privadas y PKCS#12</h3>
  <table>
    <thead><tr><th>Tipo</th><th>Fichero</th><th>Permisos</th><th>Propietario</th><th>World-readable</th><th>Grupo</th><th>Cifrada</th></tr></thead>
    <tbody>{key_rows or '<tr><td colspan="7">Sin claves detectadas.</td></tr>'}</tbody>
  </table>

  <h3>Servidores de bases de datos</h3>
  <table>
    <thead><tr><th>Motor</th><th>Versión</th><th>Activo</th><th>Expuesto</th></tr></thead>
    <tbody>{db_server_rows or '<tr><td colspan="4">Sin bases de datos detectadas.</td></tr>'}</tbody>
  </table>

  <h3>Configuración de bases de datos</h3>
  <table>
    <thead><tr><th>Fichero</th><th>Permisos</th><th>Propietario</th><th>World-writable</th></tr></thead>
    <tbody>{db_config_rows or '<tr><td colspan="4">Sin configuración detectada.</td></tr>'}</tbody>
  </table>

  <h3>Directorios de datos</h3>
  <table>
    <thead><tr><th>Directorio</th><th>Permisos</th><th>Propietario</th><th>World-writable</th></tr></thead>
    <tbody>{db_dir_rows or '<tr><td colspan="4">Sin directorios detectados.</td></tr>'}</tbody>
  </table>

  <h3>Ficheros SQLite</h3>
  <table>
    <thead><tr><th>Fichero</th><th>Tamaño</th><th>Permisos</th><th>Propietario</th><th>Fecha</th><th>World-writable</th><th>World-readable</th></tr></thead>
    <tbody>{sqlite_rows or '<tr><td colspan="7">Sin ficheros SQLite.</td></tr>'}</tbody>
  </table>

  <h2>Accesos a servicios y geolocalización</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">SSH correctos</div><div class="v">{_e(sl_summary.get('ssh_ok'))}</div></div>
    <div class="kpi"><div class="l">SSH fallidos</div><div class="v">{_e(sl_summary.get('ssh_fail'))}</div></div>
    <div class="kpi"><div class="l">FTP correctos</div><div class="v">{_e(sl_summary.get('ftp_ok'))}</div></div>
    <div class="kpi"><div class="l">FTP fallidos</div><div class="v">{_e(sl_summary.get('ftp_fail'))}</div></div>
    <div class="kpi"><div class="l">Peticiones HTTP</div><div class="v">{_e(sl_summary.get('http_total'))}</div></div>
    <div class="kpi"><div class="l">HTTP con error</div><div class="v">{_e(sl_summary.get('http_fail'))}</div></div>
    <div class="kpi"><div class="l">IPs públicas</div><div class="v">{_e(sl_summary.get('public_clients'))}</div></div>
    <div class="kpi"><div class="l">Países</div><div class="v">{_e(sl_summary.get('countries'))}</div></div>
  </div>
  <p class="note">Geolocalización <b>offline</b> con {_e(sl_summary.get('geo_source') or 'DB-IP Lite')}.
    Las IPs privadas se marcan como red local y no se envían a ningún servicio externo.
    Solo se guardan recuentos por IP; nunca las líneas completas de los logs ni las rutas solicitadas.
    {'Se truncaron algunos listados por volumen.' if service_logs.get('truncated') else ''}</p>

  <h3>Países de origen</h3>
  <table>
    <thead><tr><th>País</th><th>IPs / direcciones</th><th>Servicios</th><th>Correctos</th><th>Fallidos</th><th>Total</th></tr></thead>
    <tbody>{sl_country_rows or '<tr><td colspan="6">Sin datos geográficos.</td></tr>'}</tbody>
  </table>

  <h3>Clientes por IP (máximo 300)</h3>
  <table>
    <thead><tr><th>Servicio</th><th>IP</th><th>País</th><th>Correctos</th><th>Fallidos</th><th>Total</th><th>Primera vez</th><th>Última vez</th><th>Estados HTTP</th></tr></thead>
    <tbody>{sl_client_rows or '<tr><td colspan="9">Sin accesos de servicio registrados.</td></tr>'}</tbody>
  </table>

  <h2>Historiales, entorno y autorun</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Historiales</div><div class="v">{_e(shell_summary.get('histories'))}</div></div>
    <div class="kpi"><div class="l">Comandos sospechosos</div><div class="v">{_e(shell_summary.get('commands'))}</div></div>
    <div class="kpi"><div class="l">Variables de entorno</div><div class="v">{_e(shell_summary.get('env_variables'))}</div></div>
    <div class="kpi"><div class="l">Autorun de usuario</div><div class="v">{_e(shell_summary.get('autorun'))}</div></div>
    <div class="kpi"><div class="l">Comandos correlacionados</div><div class="v">{_e(shell_summary.get('correlated_commands'))}</div></div>
    <div class="kpi"><div class="l">Comandos nuevos</div><div class="v">{_e(shell_summary.get('new_commands'))}</div></div>
    <div class="kpi"><div class="l">Comandos recurrentes</div><div class="v">{_e(shell_summary.get('recurrent_commands'))}</div></div>
  </div>
  <p class="note">Solo se muestran comandos que coinciden con patrones de riesgo, truncados y con secretos ocultos.
    Nunca se incluye el historial completo ni valores sensibles. La correlación con ficheros usa ruta exacta o
    nombre con una ventana temporal de {_e(15)} minutos; es un indicio, no una prueba. «Visto antes» compara con
    auditorías anteriores del mismo equipo y ayuda a priorizar los comandos nuevos; no se oculta nada.</p>

  <h3>Historiales de shell</h3>
  <table>
    <thead><tr><th>Usuario</th><th>Shell</th><th>Ruta</th><th>Líneas</th><th>Sospechosos</th><th>Primer comando</th><th>Último comando</th><th>Modificado</th></tr></thead>
    <tbody>{shell_history_rows or '<tr><td colspan="8">Sin historiales legibles.</td></tr>'}</tbody>
  </table>

  <h3>Comandos sospechosos (máximo 200)</h3>
  <table>
    <thead><tr><th>Usuario</th><th>Fecha</th><th>Visto antes</th><th>Revisión</th><th>Motivo</th><th>Comando redactado</th><th>Ficheros relacionados</th></tr></thead>
    <tbody>{shell_command_rows or '<tr><td colspan="7">Sin comandos sospechosos.</td></tr>'}</tbody>
  </table>

  <h3>Variables de entorno sensibles</h3>
  <table>
    <thead><tr><th>Variable</th><th>Valor</th><th>Motivo</th><th>Fichero</th></tr></thead>
    <tbody>{environment_rows or '<tr><td colspan="4">Sin variables sensibles.</td></tr>'}</tbody>
  </table>

  <h3>Autorun de usuario</h3>
  <table>
    <thead><tr><th>Tipo</th><th>Fichero</th><th>Ejecución</th><th>Activo</th><th>Motivos</th></tr></thead>
    <tbody>{autorun_rows or '<tr><td colspan="5">Sin entradas de autorun.</td></tr>'}</tbody>
  </table>

  <h2>Ficheros, permisos y EXIF</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Recientes</div><div class="v">{_e(files_summary.get('recent'))}</div></div>
    <div class="kpi"><div class="l">Ejecutables</div><div class="v">{_e(files_summary.get('executables'))}</div></div>
    <div class="kpi"><div class="l">Permisos</div><div class="v">{_e(files_summary.get('permissions'))}</div></div>
    <div class="kpi"><div class="l">Rarezas</div><div class="v">{_e(files_summary.get('rare'))}</div></div>
    <div class="kpi"><div class="l">Grandes</div><div class="v">{_e(files_summary.get('large'))}</div></div>
    <div class="kpi"><div class="l">Con GPS</div><div class="v">{_e(files_summary.get('exif_gps'))}</div></div>
  </div>
  <p class="note">Metadatos únicamente: nunca se lee ni se exporta el contenido de los ficheros.
    {'Se truncaron algunos listados por volumen.' if files.get('truncated') else ''}</p>

  <h3>Ficheros recientes (14 días, máximo 150)</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Tamaño</th><th>Fecha</th><th>Categoría</th></tr></thead>
    <tbody>{_file_html_rows(recent_files) or '<tr><td colspan="6">Sin ficheros recientes.</td></tr>'}</tbody>
  </table>

  <h3>Ejecutables (máximo 150)</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Tamaño</th><th>Fecha</th><th>Categoría</th></tr></thead>
    <tbody>{_file_html_rows(executable_files) or '<tr><td colspan="6">Sin ejecutables.</td></tr>'}</tbody>
  </table>

  <h3>Permisos especiales (máximo 150)</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Tamaño</th><th>Fecha</th><th>Categoría</th></tr></thead>
    <tbody>{_file_html_rows(permission_files) or '<tr><td colspan="6">Sin permisos anómalos.</td></tr>'}</tbody>
  </table>

  <h3>Nombres y propiedades raras</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Tamaño</th><th>Motivos</th></tr></thead>
    <tbody>{rare_file_rows or '<tr><td colspan="3">Sin rarezas.</td></tr>'}</tbody>
  </table>

  <h3>Ficheros grandes (máximo 150)</h3>
  <table>
    <thead><tr><th>Ruta</th><th>Permisos</th><th>Propietario</th><th>Tamaño</th><th>Fecha</th><th>Categoría</th></tr></thead>
    <tbody>{_file_html_rows(large_files) or '<tr><td colspan="6">Sin ficheros grandes.</td></tr>'}</tbody>
  </table>

  <h3>Metadatos EXIF</h3>
  <table>
    <thead><tr><th>Fichero</th><th>Cámara</th><th>Fecha</th><th>GPS</th></tr></thead>
    <tbody>{exif_rows or '<tr><td colspan="4">Sin metadatos EXIF.</td></tr>'}</tbody>
  </table>

  <h2>Escáneres de seguridad (mejor esfuerzo)</h2>
  <p class="note">Modo: {_e(scanners_summary.get('mode'))} ·
    instalados: {_e(scanners_summary.get('installed'))} ·
    ejecutados: {_e(scanners_summary.get('ran'))} ·
    avisos: {_e(scanners_summary.get('hits'))}.
    Los análisis profundos son de solo lectura y solo se ejecutan con <code>LOKI_SCANNERS=full</code>.</p>
  <table>
    <thead><tr><th>Herramienta</th><th>Tipo</th><th>Instalada</th><th>Estado</th><th>Avisos</th></tr></thead>
    <tbody>{scanner_rows or '<tr><td colspan="5">Sin escáneres detectados.</td></tr>'}</tbody>
  </table>

  <h2>Hardening</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">ASLR</div><div class="v">{_e(hard.get('kernel_aslr'))}</div></div>
    <div class="kpi"><div class="l">kptr_restrict</div><div class="v">{_e(hard.get('kernel_kptr_restrict'))}</div></div>
    <div class="kpi"><div class="l">dmesg_restrict</div><div class="v">{_e(hard.get('kernel_dmesg_restrict'))}</div></div>
    <div class="kpi"><div class="l">BPF sin privilegios</div><div class="v">{_e(hard.get('kernel_unprivileged_bpf_disabled'))}</div></div>
    <div class="kpi"><div class="l">Yama ptrace</div><div class="v">{_e(hard.get('kernel_yama_ptrace_scope'))}</div></div>
    <div class="kpi"><div class="l">Módulos</div><div class="v">{_e(hard.get('modules'))}</div></div>
    <div class="kpi"><div class="l">AppArmor</div><div class="v">{'sí' if hard.get('apparmor_enabled') else 'no'}</div></div>
    <div class="kpi"><div class="l">SELinux</div><div class="v">{_e(hard.get('selinux_mode') or 'no')}</div></div>
    <div class="kpi"><div class="l">Firewall</div><div class="v">{('sí · ' + _e(hard.get('firewall_backend'))) if hard.get('firewall_active') else 'no'}</div></div>
    <div class="kpi"><div class="l">Paquetes alterados</div><div class="v">{_e(hard.get('package_altered'))}</div></div>
    <div class="kpi"><div class="l">Contenedores activos</div><div class="v">{_e((hard.get('docker_running') or 0) + (hard.get('podman_running') or 0))}</div></div>
    <div class="kpi"><div class="l">Contenedores privilegiados</div><div class="v">{_e(hard.get('privileged_containers'))}</div></div>
    <div class="kpi"><div class="l">Red del host</div><div class="v">{_e(hard.get('host_network_containers'))}</div></div>
    <div class="kpi"><div class="l">Dispositivos USB</div><div class="v">{_e(hard.get('usb_devices'))}</div></div>
  </div>
  <p class="note">LSM: {_e(', '.join(hard.get('lsm') or []) or 'no detectado')} ·
    verificación de paquetes: {_e(hard.get('package_mode') or 'no')} ({_e(hard.get('package_tool') or 'sin gestor')}) ·
    ilegibles: {_e(unreadable_packages)}{' · limitada' if hard.get('package_limited') else ''}.
    {'Se truncaron algunos listados por volumen.' if kernel.get('modules_truncated') else ''}</p>

  <h3>Módulos del kernel</h3>
  <table>
    <thead><tr><th>Módulo</th><th>Tamaño</th><th>Referencias</th><th>Dependencias</th><th>Estado</th></tr></thead>
    <tbody>{module_rows or '<tr><td colspan="5">Sin datos.</td></tr>'}</tbody>
  </table>

  <h3>Anomalías de integridad de paquetes</h3>
  <table>
    <thead><tr><th>Paquete</th><th>Ruta</th><th>Motivos</th><th>Ausente</th></tr></thead>
    <tbody>{anomaly_rows or '<tr><td colspan="4">Sin anomalías legibles.</td></tr>'}</tbody>
  </table>

  <h3>Contenedores</h3>
  <table>
    <thead><tr><th>Motor</th><th>Nombre</th><th>Imagen</th><th>Estado</th><th>Puertos</th></tr></thead>
    <tbody>{container_rows or '<tr><td colspan="5">Sin contenedores.</td></tr>'}</tbody>
  </table>

  <h3>Dispositivos USB</h3>
  <table>
    <thead><tr><th>Bus</th><th>Dispositivo</th><th>ID</th><th>Descripción</th></tr></thead>
    <tbody>{usb_rows or '<tr><td colspan="4">Sin datos.</td></tr>'}</tbody>
  </table>

  <h2>Buenas prácticas de configuración</h2>
  <div class="kpis">
    <div class="kpi"><div class="l">Comprobaciones</div><div class="v">{_e(bp_summary.get('checks') or len(bp_checks))}</div></div>
    <div class="kpi"><div class="l">Fallos</div><div class="v">{_e(bp_summary.get('fallo') or 0)}</div></div>
    <div class="kpi"><div class="l">Avisos</div><div class="v">{_e(bp_summary.get('aviso') or 0)}</div></div>
    <div class="kpi"><div class="l">Correctas</div><div class="v">{_e(bp_summary.get('ok') or 0)}</div></div>
    <div class="kpi"><div class="l">No evaluables</div><div class="v">{_e(bp_summary.get('no_evaluable') or 0)}</div></div>
    <div class="kpi"><div class="l">Ficheros</div><div class="v">{_e(bp_summary.get('readable_files') or 0)}/{_e(bp_summary.get('files') or 0)}</div></div>
    <div class="kpi"><div class="l">Config cambiada</div><div class="v">{_e(bp_summary.get('files_changed') or 0)}</div></div>
    <div class="kpi"><div class="l">CIS L1</div><div class="v">{_e(((bp_summary.get('cis') or {}).get('L1') or {}).get('score') or 0)}%</div></div>
    <div class="kpi"><div class="l">CIS L2</div><div class="v">{_e(((bp_summary.get('cis') or {}).get('L2') or {}).get('score') or 0)}%</div></div>
  </div>
  <p class="note">Perfiles CIS orientativos: L2 incluye L1. La numeración exacta
    depende de la distribución y la versión del benchmark; no es una
    certificación oficial.</p>
  <p class="note">Solo se guardan metadatos y las líneas que generan una comprobación.
    Las recomendaciones son sugerencias: no se aplican solas y no se incluye el
    contenido completo de los ficheros. Los valores sensibles deben revisarse
    siempre en el equipo original.</p>
  <h3>Plan de corrección priorizado</h3>
  <p class="note">Orden sugerido por impacto y severidad. Cada paso es una
    recomendación: no se aplica automáticamente. Verifica siempre la
    configuración efectiva del servicio antes de cambiar nada.</p>
  <table>
    <thead><tr><th>#</th><th>Prioridad</th><th>Severidad</th><th>Categoría</th><th>Fichero:línea</th><th>Actual</th><th>Recomendado</th><th>Acción</th></tr></thead>
    <tbody>{bp_plan_rows or '<tr><td colspan="8">Sin acciones pendientes.</td></tr>'}</tbody>
  </table>

  <h3>Todas las comprobaciones</h3>
  <table>
    <thead><tr><th>Estado</th><th>Severidad</th><th>Categoría</th><th>CIS</th><th>Fichero:línea</th><th>Actual</th><th>Recomendado</th><th>Por qué</th><th>Cómo corregir</th></tr></thead>
    <tbody>{bp_rows or '<tr><td colspan="9">Sin comprobaciones de configuración.</td></tr>'}</tbody>
  </table>

  <p class="note">Auditoría parcial: {'sí' if payload.get('partial') else 'no'}. Los hashes de contraseñas nunca se incluyen en este informe. Los ficheros se describen solo por metadatos; nunca se incluye su contenido.</p>
  <footer>Generado por LOKI_FORENSIC · {_e(payload.get('finished_at'))} · datos de {_e(host.get('fqdn'))}<br>
    Huella SHA-256 del payload: <span class="mono">{_e(fingerprint)}</span>
    · Firma HMAC local: <span class="mono">{_e(signature)}</span></footer>
</div>
</body>
</html>"""


def csv_zip(payload: dict[str, Any]) -> bytes:
    host = payload.get("host") or {}
    summary = payload.get("summary") or {}
    accounts = payload.get("accounts") or []
    findings = payload.get("findings") or []
    logins = payload.get("logins") or {}
    sudoers = payload.get("sudoers") or {}
    persistence = payload.get("persistence") or {}
    network = payload.get("network") or {}
    integrity = payload.get("integrity") or {}
    hardening = payload.get("hardening") or {}
    web = payload.get("web") or {}
    certificates = payload.get("certificates") or {}
    databases = payload.get("databases") or {}
    service_logs = payload.get("service_logs") or {}
    forensic = payload.get("forensic") or {}

    def make_csv(headers: list[str], rows: list[list[Any]]) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(headers)
        for row in rows:
            writer.writerow(["" if value is None else value for value in row])
        return buffer.getvalue()

    account_rows = [
        [
            a.get("username"),
            a.get("uid"),
            a.get("gid"),
            a.get("account_type"),
            a.get("shell"),
            a.get("home"),
            a.get("password_state"),
            a.get("password_algo"),
            a.get("password_age_days"),
            a.get("password_max_days"),
            a.get("password_expired"),
            a.get("locked"),
            a.get("sudo"),
            a.get("sudo_nopasswd"),
            a.get("ssh_keys_count"),
            a.get("last_login"),
            a.get("last_login_ip"),
            a.get("login_count"),
            a.get("stale"),
            a.get("findings_count"),
            " ".join(a.get("groups") or []),
        ]
        for a in accounts
    ]
    finding_rows = [
        [
            f.get("severity"),
            f.get("code"),
            f.get("title"),
            f.get("subject"),
            f.get("detail"),
            f.get("recommendation"),
            json.dumps(f.get("evidence") or {}, ensure_ascii=False),
        ]
        for f in findings
    ]
    login_rows = [
        [
            "ok",
            e.get("username"),
            e.get("host"),
            e.get("tty"),
            e.get("login_at"),
            e.get("logout_at"),
            e.get("duration"),
            e.get("status"),
        ]
        for e in (logins.get("success") or [])
    ] + [
        [
            "fail",
            e.get("username"),
            e.get("host"),
            e.get("tty"),
            e.get("login_at"),
            e.get("logout_at"),
            e.get("duration"),
            e.get("status"),
        ]
        for e in (logins.get("failed") or [])
    ]
    sudoers_rows = [
        [
            f.get("path"),
            f.get("mode"),
            f.get("owner"),
            f.get("group"),
            f.get("readable"),
            f.get("world_writable"),
            f.get("group_writable"),
        ]
        for f in (sudoers.get("files") or [])
    ]
    cron_rows = [
        [c.get("source"), c.get("user"), c.get("schedule"), c.get("command")]
        for c in (persistence.get("cron") or [])
    ]
    listener_rows = [
        [l.get("proto"), l.get("local"), l.get("port"), l.get("process")]
        for l in (network.get("listeners") or [])
    ]
    web_server_rows = [
        [
            item.get("name"),
            item.get("binary"),
            item.get("version"),
            item.get("active"),
            " ".join(
                f"{l.get('proto')}/{l.get('local')}:{l.get('port')}"
                for l in (item.get("listeners") or [])
            ),
        ]
        for item in (web.get("servers") or [])
    ]
    web_config_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_writable"),
            item.get("group_writable"),
            item.get("mtime"),
        ]
        for item in (web.get("configs") or [])
    ]
    web_root_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_writable"),
            item.get("has_htaccess"),
            item.get("has_robots"),
        ]
        for item in (web.get("roots") or [])
    ]
    web_file_rows = [
        [
            item.get("kind"),
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("size"),
            item.get("mtime"),
            item.get("world_writable"),
            item.get("world_readable"),
            item.get("web_root"),
        ]
        for item in (web.get("sensitive") or [])
    ]
    web_control_rows = [
        [
            item.get("kind"),
            item.get("path"),
            item.get("mode"),
            item.get("world_writable"),
            item.get("world_readable"),
        ]
        for item in (web.get("files") or [])
    ]
    certificate_rows = [
        [
            item.get("path"),
            item.get("subject"),
            item.get("issuer"),
            item.get("not_before"),
            item.get("not_after"),
            item.get("days_left"),
            item.get("expired"),
            item.get("self_signed"),
            item.get("fingerprint_sha256"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_readable"),
            " ".join(item.get("san") or []),
        ]
        for item in (certificates.get("certificates") or [])
    ]
    certificate_key_rows = [
        [
            item.get("kind"),
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_readable"),
            item.get("group_readable"),
            item.get("world_writable"),
            item.get("encrypted"),
        ]
        for item in (certificates.get("keys") or [])
    ]
    database_server_rows = [
        [
            item.get("name"),
            item.get("binary"),
            item.get("version"),
            item.get("active"),
            item.get("exposed"),
            " ".join(
                f"{l.get('proto')}/{l.get('local')}:{l.get('port')}"
                for l in (item.get("listeners") or [])
            ),
        ]
        for item in (databases.get("servers") or [])
    ]
    database_config_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_writable"),
            item.get("mtime"),
        ]
        for item in (databases.get("configs") or [])
    ]
    database_dir_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("world_writable"),
        ]
        for item in (databases.get("data_dirs") or [])
    ]
    sqlite_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("size"),
            item.get("mtime"),
            item.get("world_writable"),
            item.get("world_readable"),
        ]
        for item in (databases.get("sqlite") or [])
    ]
    service_client_rows = [
        [
            item.get("service"),
            item.get("ip"),
            item.get("scope"),
            item.get("country_code"),
            item.get("country_name"),
            item.get("country_flag"),
            item.get("ok"),
            item.get("fail"),
            item.get("total"),
            item.get("first_seen"),
            item.get("last_seen"),
            (item.get("status") or {}).get("1xx"),
            (item.get("status") or {}).get("2xx"),
            (item.get("status") or {}).get("3xx"),
            (item.get("status") or {}).get("4xx"),
            (item.get("status") or {}).get("5xx"),
            ", ".join(
                f"{entry.get('name')} ({entry.get('count')})"
                for entry in (item.get("users") or [])
            ),
            ", ".join(item.get("sources") or []),
        ]
        for item in (service_logs.get("clients") or [])
    ]
    shell = payload.get("shell") or {}
    files = payload.get("files") or {}
    scanners = payload.get("scanners") or {}
    shell_history_rows = [
        [
            item.get("user"), item.get("shell"), item.get("path"),
            item.get("mode"), item.get("owner"), item.get("group"),
            item.get("size"), item.get("mtime"), item.get("lines"),
            item.get("suspicious_count"), item.get("first_timestamp"),
            item.get("last_timestamp"), item.get("world_readable"),
            item.get("world_writable"), item.get("owner_mismatch"),
        ]
        for item in (shell.get("histories") or [])
    ]
    shell_command_rows = [
        [
            item.get("user"), item.get("shell"), item.get("path"),
            item.get("line"), item.get("timestamp"), item.get("reason"),
            ", ".join(item.get("reasons") or []), item.get("command"),
            " | ".join(
                str(entry.get("path"))
                for entry in (item.get("related_files") or [])
            ),
            item.get("baseline_hits", 0), item.get("is_new", True),
            item.get("command_sha256"), bool(item.get("reviewed")),
        ]
        for item in (shell.get("commands") or [])
    ]
    correlation_rows = [
        [
            item.get("user"), item.get("timestamp"), item.get("command"),
            entry.get("path"), entry.get("mtime"), entry.get("relation"),
            entry.get("delta_seconds"), entry.get("owner"),
            entry.get("category"),
        ]
        for item in (shell.get("commands") or [])
        for entry in (item.get("related_files") or [])
    ]
    environment_rows = [
        [
            item.get("name"), item.get("value"), item.get("reason"),
            ", ".join(item.get("reasons") or []), item.get("path"),
            item.get("scope"), item.get("line"),
        ]
        for item in ((shell.get("environment") or {}).get("variables") or [])
    ]
    autorun_rows = [
        [
            item.get("kind"), item.get("path"), item.get("name"),
            item.get("exec"), item.get("enabled"), item.get("mode"),
            item.get("owner"), item.get("world_writable"),
            ", ".join(item.get("reasons") or []),
        ]
        for item in (shell.get("autorun") or [])
    ]
    file_common = [
        "path", "category", "mode", "owner", "group", "size", "size_human",
        "mtime", "world_writable", "in_temp", "recent", "under_home",
    ]

    def _file_rows(items: Any) -> list[list[Any]]:
        return [[item.get(key) for key in file_common] for item in (items or [])]

    rare_file_rows = [
        [
            item.get("path"), item.get("name"), item.get("size"),
            item.get("size_human"), item.get("mtime"), item.get("owner"),
            item.get("group"), item.get("mode"),
            ", ".join(item.get("reasons") or []),
        ]
        for item in (files.get("rare") or [])
    ]
    exif_rows = [
        [
            item.get("path"), item.get("make"), item.get("model"),
            item.get("software"), item.get("datetime"),
            (item.get("gps") or {}).get("lat"),
            (item.get("gps") or {}).get("lon"),
            item.get("gps_altitude"),
        ]
        for item in (files.get("exif") or [])
    ]
    scanner_rows = [
        [
            item.get("name"), item.get("kind"), item.get("available"),
            item.get("path"), item.get("version"), item.get("status"),
            item.get("ran"), item.get("hits"), item.get("summary"),
        ]
        for item in (scanners.get("tools") or [])
    ]
    service_country_rows = [
        [
            item.get("country_code"),
            item.get("country_name"),
            item.get("country_flag"),
            item.get("lat"),
            item.get("lon"),
            item.get("ips"),
            ", ".join(item.get("ip_list") or []),
            item.get("ok"),
            item.get("fail"),
            item.get("total"),
            ", ".join(sorted((item.get("services") or {}).keys())),
        ]
        for item in (service_logs.get("countries") or [])
    ]
    suid_rows = [
        [
            item.get("path"),
            item.get("mode"),
            item.get("suid"),
            item.get("sgid"),
            item.get("owner"),
            item.get("group"),
            item.get("size"),
            item.get("mtime"),
            item.get("world_writable"),
            item.get("suspicious_path"),
            item.get("package"),
        ]
        for item in (integrity.get("suid_sgid") or [])
    ]
    capability_rows = [
        [
            item.get("path"),
            ", ".join(item.get("capabilities") or []),
            ", ".join(item.get("dangerous") or []),
            item.get("owner"),
            item.get("group"),
            item.get("mode"),
            item.get("package"),
        ]
        for item in (integrity.get("capabilities") or [])
    ]
    suspicious_rows = [
        [
            item.get("category"),
            item.get("path"),
            item.get("mode"),
            item.get("owner"),
            item.get("group"),
            item.get("size"),
            item.get("mtime"),
            item.get("world_writable"),
        ]
        for item in (integrity.get("suspicious_files") or [])
    ]
    process_rows = [
        [
            item.get("pid"),
            item.get("ppid"),
            item.get("user"),
            item.get("uid"),
            item.get("name"),
            item.get("exe"),
            item.get("cmdline"),
            item.get("state"),
            item.get("started_at"),
            item.get("deleted_exe"),
            item.get("suspicious"),
            ", ".join(item.get("reasons") or []),
        ]
        for item in (integrity.get("processes") or [])
    ]
    connection_rows = [
        [
            item.get("proto"),
            item.get("state"),
            item.get("local"),
            item.get("local_port"),
            item.get("peer"),
            item.get("peer_port"),
            item.get("process"),
            item.get("pid"),
            item.get("user"),
        ]
        for item in (integrity.get("connections") or [])
    ]

    hardening_kernel = hardening.get("kernel") or {}
    hardening_security = hardening.get("security") or {}
    hardening_firewall = hardening.get("firewall") or {}
    hardening_packages = hardening.get("packages") or {}
    hardening_containers = hardening.get("containers") or {}
    hardening_usb = hardening.get("usb") or {}
    best_practices = payload.get("best_practices") or {}
    bp_check_rows = [
        [
            item.get("id"), item.get("category"), item.get("path"),
            item.get("line"), item.get("state"), item.get("severity"),
            item.get("current"), item.get("recommended"), item.get("why"),
            item.get("fix"), item.get("standard"), item.get("control"),
            item.get("profile"), item.get("reference"),
        ]
        for item in (best_practices.get("checks") or [])
    ]
    cis_summary = (
        (payload.get("summary") or {}).get("best_practices") or {}
    ).get("cis") or {}
    cis_summary_rows = [
        [
            profile, data.get("total"), data.get("evaluable"),
            data.get("ok"), data.get("fallo"), data.get("aviso"),
            data.get("no_evaluable"), data.get("no_aplica"),
            data.get("score"),
        ]
        for profile, data in cis_summary.items()
    ]
    bp_file_rows = [
        [
            item.get("path"), item.get("mode"), item.get("owner"),
            item.get("group"), item.get("size"), item.get("mtime"),
            item.get("readable"), item.get("world_writable"),
            item.get("group_writable"), item.get("sha256"),
            item.get("previous_sha256"), item.get("changed"),
            item.get("new_file"),
        ]
        for item in (best_practices.get("files") or [])
    ]
    bp_plan = best_practices.get("plan") or []
    bp_plan_rows = [
        [
            item.get("order"), item.get("priority"), item.get("state"),
            item.get("severity"), item.get("category"), item.get("path"),
            item.get("line"), item.get("current"), item.get("recommended"),
            item.get("action"), item.get("verification"),
        ]
        for item in bp_plan
    ]

    kernel_setting_rows = [
        ["aslr", hardening_kernel.get("aslr")],
        ["kptr_restrict", hardening_kernel.get("kptr_restrict")],
        ["dmesg_restrict", hardening_kernel.get("dmesg_restrict")],
        [
            "unprivileged_bpf_disabled",
            hardening_kernel.get("unprivileged_bpf_disabled"),
        ],
        ["yama_ptrace_scope", hardening_kernel.get("yama_ptrace_scope")],
        ["tainted", hardening_kernel.get("tainted")],
        ["modules", hardening_kernel.get("modules_count")],
        [
            "lsm",
            ", ".join(hardening_security.get("lsm") or []),
        ],
        [
            "apparmor_enabled",
            (hardening_security.get("apparmor") or {}).get("enabled"),
        ],
        [
            "apparmor_profiles",
            (hardening_security.get("apparmor") or {}).get("profiles"),
        ],
        [
            "selinux_mode",
            (hardening_security.get("selinux") or {}).get("mode"),
        ],
        ["firewall_active", hardening_firewall.get("active")],
        ["firewall_backend", hardening_firewall.get("backend")],
        ["package_tool", hardening_packages.get("tool")],
        ["package_mode", hardening_packages.get("mode")],
        ["package_checked", hardening_packages.get("checked")],
        ["package_limited", hardening_packages.get("limited")],
        ["package_altered", hardening_packages.get("altered")],
        ["package_missing", hardening_packages.get("missing")],
        ["package_unreadable", hardening_packages.get("unreadable")],
    ]
    module_rows = [
        [
            item.get("name"),
            item.get("size"),
            item.get("refcount"),
            ", ".join(item.get("dependencies") or []),
            item.get("state"),
        ]
        for item in (hardening_kernel.get("modules") or [])
    ]
    package_rows = [
        [
            item.get("package"),
            item.get("path"),
            ", ".join(item.get("reasons") or []),
            item.get("missing"),
            item.get("unreadable"),
        ]
        for item in (hardening_packages.get("anomalies") or [])
    ]
    container_rows = [
        [
            tool_name,
            item.get("id"),
            item.get("name"),
            item.get("image"),
            item.get("status"),
            item.get("ports"),
            item.get("running"),
        ]
        for tool_name in ("docker", "podman")
        for item in (
            (hardening_containers.get(tool_name) or {}).get("containers") or []
        )
    ]
    privileged_rows = [
        [
            tool_name,
            item.get("name"),
            item.get("reason"),
        ]
        for tool_name in ("docker", "podman")
        for item in (
            (hardening_containers.get(tool_name) or {}).get("privileged") or []
        )
    ]
    usb_rows = [
        [
            item.get("bus"),
            item.get("device"),
            item.get("id"),
            item.get("description"),
        ]
        for item in (hardening_usb.get("devices") or [])
    ]

    forensic_baseline = forensic.get("baseline") or {}
    forensic_timeline_rows = [
        [
            item.get("time"), item.get("source"), item.get("kind"),
            item.get("user"), item.get("ip"), item.get("severity"),
            item.get("detail"),
        ]
        for item in (forensic.get("timeline") or {}).get("items") or []
    ]
    forensic_baseline_rows: list[list[Any]] = []
    for key, value in (forensic_baseline.get("counts") or {}).items():
        forensic_baseline_rows.append([key, value])
    for key in (
        "accounts_added", "accounts_changed", "uid0_added", "sudo_added",
        "ssh_keys_added", "suid_added", "suid_changed",
        "capabilities_added", "capabilities_changed", "modules_added",
        "cron_added", "persistence_added", "web_added", "web_changed",
        "listeners_added", "services_added",
    ):
        for item in forensic_baseline.get(key) or []:
            if isinstance(item, dict):
                detail = json.dumps(item, ensure_ascii=False)
            else:
                detail = str(item)
            forensic_baseline_rows.append([key, detail])
    forensic_session_rows = [
        [
            item.get("ip"), item.get("scope"), item.get("new"),
            item.get("ok"), item.get("fail"), item.get("total"),
            item.get("first_seen"), item.get("last_seen"),
            ", ".join(item.get("servicios") or []),
            ", ".join(
                f"{user.get('name')} ({user.get('count')})"
                for user in item.get("usuarios") or []
            ),
            len(item.get("commands") or []),
            len(item.get("connections") or []),
        ]
        for item in (forensic.get("sessions") or {}).get("items") or []
    ]
    forensic_persistence_rows = [
        [
            item.get("kind"), item.get("path"), item.get("line"),
            item.get("detail"), item.get("severity"), item.get("source"),
        ]
        for item in (forensic.get("persistence") or {}).get("items") or []
    ]
    forensic_antitamper_rows = [
        [
            item.get("id"), item.get("state"), item.get("severity"),
            item.get("detail"),
        ]
        for item in (forensic.get("antitamper") or {}).get("checks") or []
    ]
    forensic_web_rows = [
        [
            item.get("path"), item.get("severity"), item.get("mtime"),
            item.get("size"), item.get("sha256"),
            ", ".join(item.get("reasons") or []),
        ]
        for item in (forensic.get("web") or {}).get("items") or []
    ]
    forensic_package_rows = [
        [item.get("time"), item.get("action"), item.get("package")]
        for item in (forensic.get("packages") or {}).get("events") or []
    ]

    summary_rows: list[list[Any]] = []

    def flatten(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                flatten(f"{prefix}.{key}" if prefix else key, child)
        elif isinstance(value, list):
            summary_rows.append([prefix, json.dumps(value, ensure_ascii=False)])
        else:
            summary_rows.append([prefix, value])

    flatten("", summary)

    files = {
        "accounts.csv": make_csv(
            [
                "username", "uid", "gid", "type", "shell", "home",
                "password_state", "password_algo", "password_age_days",
                "password_max_days", "password_expired", "locked", "sudo",
                "sudo_nopasswd", "ssh_keys", "last_login", "last_login_ip",
                "login_count", "stale", "findings", "groups",
            ],
            account_rows,
        ),
        "findings.csv": make_csv(
            [
                "severity", "code", "title", "subject", "detail",
                "recommendation", "evidence",
            ],
            finding_rows,
        ),
        "logins.csv": make_csv(
            [
                "kind", "username", "host", "tty", "login_at", "logout_at",
                "duration", "status",
            ],
            login_rows,
        ),
        "sudoers.csv": make_csv(
            [
                "path", "mode", "owner", "group", "readable",
                "world_writable", "group_writable",
            ],
            sudoers_rows,
        ),
        "cron.csv": make_csv(
            ["source", "user", "schedule", "command"], cron_rows
        ),
        "listeners.csv": make_csv(
            ["proto", "local", "port", "process"], listener_rows
        ),
        "web_servers.csv": make_csv(
            ["name", "binary", "version", "active", "listeners"],
            web_server_rows,
        ),
        "web_configs.csv": make_csv(
            [
                "path", "mode", "owner", "group", "world_writable",
                "group_writable", "mtime",
            ],
            web_config_rows,
        ),
        "web_roots.csv": make_csv(
            [
                "path", "mode", "owner", "group", "world_writable",
                "has_htaccess", "has_robots",
            ],
            web_root_rows,
        ),
        "web_files.csv": make_csv(
            [
                "kind", "path", "mode", "owner", "group", "size", "mtime",
                "world_writable", "world_readable", "web_root",
            ],
            web_file_rows,
        ),
        "web_control.csv": make_csv(
            ["kind", "path", "mode", "world_writable", "world_readable"],
            web_control_rows,
        ),
        "certificates.csv": make_csv(
            [
                "path", "subject", "issuer", "not_before", "not_after",
                "days_left", "expired", "self_signed", "fingerprint_sha256",
                "mode", "owner", "group", "world_readable", "san",
            ],
            certificate_rows,
        ),
        "private_keys.csv": make_csv(
            [
                "kind", "path", "mode", "owner", "group", "world_readable",
                "group_readable", "world_writable", "encrypted",
            ],
            certificate_key_rows,
        ),
        "databases.csv": make_csv(
            [
                "name", "binary", "version", "active", "exposed", "listeners",
            ],
            database_server_rows,
        ),
        "database_configs.csv": make_csv(
            [
                "path", "mode", "owner", "group", "world_writable", "mtime",
            ],
            database_config_rows,
        ),
        "database_dirs.csv": make_csv(
            ["path", "mode", "owner", "group", "world_writable"],
            database_dir_rows,
        ),
        "sqlite_files.csv": make_csv(
            [
                "path", "mode", "owner", "group", "size", "mtime",
                "world_writable", "world_readable",
            ],
            sqlite_rows,
        ),
        "service_logs.csv": make_csv(
            [
                "service", "ip", "scope", "country_code", "country_name",
                "country_flag", "ok", "fail", "total", "first_seen",
                "last_seen", "status_1xx", "status_2xx", "status_3xx",
                "status_4xx", "status_5xx", "users", "sources",
            ],
            service_client_rows,
        ),
        "service_countries.csv": make_csv(
            [
                "country_code", "country_name", "country_flag", "lat", "lon",
                "ips", "ip_list", "ok", "fail", "total", "services",
            ],
            service_country_rows,
        ),
        "shell_history.csv": make_csv(
            [
                "user", "shell", "path", "mode", "owner", "group", "size",
                "mtime", "lines", "suspicious_count", "first_timestamp",
                "last_timestamp", "world_readable", "world_writable",
                "owner_mismatch",
            ],
            shell_history_rows,
        ),
        "shell_commands.csv": make_csv(
            [
                "user", "shell", "path", "line", "timestamp", "reason",
                "reasons", "command", "related_files", "baseline_hits",
                "is_new", "command_sha256", "reviewed",
            ],
            shell_command_rows,
        ),
        "shell_file_correlation.csv": make_csv(
            [
                "user", "timestamp", "command", "path", "mtime", "relation",
                "delta_seconds", "owner", "category",
            ],
            correlation_rows,
        ),
        "environment.csv": make_csv(
            ["name", "value", "reason", "reasons", "path", "scope", "line"],
            environment_rows,
        ),
        "autorun.csv": make_csv(
            [
                "kind", "path", "name", "exec", "enabled", "mode", "owner",
                "world_writable", "reasons",
            ],
            autorun_rows,
        ),
        "recent_files.csv": make_csv(file_common, _file_rows(files.get("recent"))),
        "executables.csv": make_csv(
            file_common, _file_rows(files.get("executables"))
        ),
        "file_permissions.csv": make_csv(
            file_common, _file_rows(files.get("permissions"))
        ),
        "rare_files.csv": make_csv(
            [
                "path", "name", "size", "size_human", "mtime", "owner",
                "group", "mode", "reasons",
            ],
            rare_file_rows,
        ),
        "large_files.csv": make_csv(file_common, _file_rows(files.get("large"))),
        "exif.csv": make_csv(
            [
                "path", "make", "model", "software", "datetime", "gps_lat",
                "gps_lon", "gps_altitude",
            ],
            exif_rows,
        ),
        "scanners.csv": make_csv(
            [
                "name", "kind", "available", "path", "version", "status",
                "ran", "hits", "summary",
            ],
            scanner_rows,
        ),
        "suid_sgid.csv": make_csv(
            [
                "path", "mode", "suid", "sgid", "owner", "group", "size",
                "mtime", "world_writable", "suspicious_path", "package",
            ],
            suid_rows,
        ),
        "capabilities.csv": make_csv(
            [
                "path", "capabilities", "dangerous", "owner", "group", "mode",
                "package",
            ],
            capability_rows,
        ),
        "suspicious_files.csv": make_csv(
            [
                "category", "path", "mode", "owner", "group", "size", "mtime",
                "world_writable",
            ],
            suspicious_rows,
        ),
        "processes.csv": make_csv(
            [
                "pid", "ppid", "user", "uid", "name", "exe", "cmdline", "state",
                "started_at", "deleted_exe", "suspicious", "reasons",
            ],
            process_rows,
        ),
        "connections.csv": make_csv(
            [
                "proto", "state", "local", "local_port", "peer", "peer_port",
                "process", "pid", "user",
            ],
            connection_rows,
        ),
        "hardening.csv": make_csv(
            ["setting", "value"], kernel_setting_rows
        ),
        "kernel_modules.csv": make_csv(
            ["name", "size", "refcount", "dependencies", "state"],
            module_rows,
        ),
        "package_anomalies.csv": make_csv(
            ["package", "path", "reasons", "missing", "unreadable"],
            package_rows,
        ),
        "containers.csv": make_csv(
            ["tool", "id", "name", "image", "status", "ports", "running"],
            container_rows,
        ),
        "container_privileges.csv": make_csv(
            ["tool", "name", "reason"], privileged_rows
        ),
        "usb.csv": make_csv(
            ["bus", "device", "id", "description"], usb_rows
        ),
        "best_practices.csv": make_csv(
            [
                "id", "category", "path", "line", "state", "severity",
                "current", "recommended", "why", "fix", "standard",
                "control", "profile", "reference",
            ],
            bp_check_rows,
        ),
        "cis_summary.csv": make_csv(
            [
                "profile", "total", "evaluable", "ok", "fallo", "aviso",
                "no_evaluable", "no_aplica", "score",
            ],
            cis_summary_rows,
        ),
        "best_practices_files.csv": make_csv(
            [
                "path", "mode", "owner", "group", "size", "mtime",
                "readable", "world_writable", "group_writable", "sha256",
                "previous_sha256", "changed", "new_file",
            ],
            bp_file_rows,
        ),
        "best_practices_plan.csv": make_csv(
            [
                "order", "priority", "state", "severity", "category", "path",
                "line", "current", "recommended", "action", "verification",
            ],
            bp_plan_rows,
        ),
        "forensic_timeline.csv": make_csv(
            ["time", "source", "kind", "user", "ip", "severity", "detail"],
            forensic_timeline_rows,
        ),
        "forensic_baseline.csv": make_csv(
            ["cambio", "detalle"], forensic_baseline_rows
        ),
        "forensic_sessions.csv": make_csv(
            [
                "ip", "scope", "nueva", "ok", "fallos", "total", "primera",
                "ultima", "servicios", "usuarios", "comandos", "conexiones",
            ],
            forensic_session_rows,
        ),
        "forensic_persistence.csv": make_csv(
            ["tipo", "ruta", "linea", "detalle", "severidad", "origen"],
            forensic_persistence_rows,
        ),
        "forensic_antitamper.csv": make_csv(
            ["control", "estado", "severidad", "detalle"],
            forensic_antitamper_rows,
        ),
        "forensic_web.csv": make_csv(
            ["ruta", "severidad", "mtime", "tamano", "sha256", "motivos"],
            forensic_web_rows,
        ),
        "forensic_packages.csv": make_csv(
            ["hora", "accion", "paquete"], forensic_package_rows
        ),
        "summary.csv": make_csv(["key", "value"], summary_rows),
    }

    host_json = json.dumps(
        {
            "host": host,
            "audit": {
                "id": payload.get("id"),
                "started_at": payload.get("started_at"),
                "finished_at": payload.get("finished_at"),
                "mode": payload.get("mode"),
                "partial": payload.get("partial"),
                "collector": payload.get("collector"),
            },
            "risk": payload.get("risk"),
            "payload_sha256": payload_sha256(payload),
        },
        ensure_ascii=False,
        indent=2,
    )
    manifest = {
        "format": "lokiforensic-csv-zip",
        "version": 1,
        "payload_sha256": payload_sha256(payload),
        "payload_hmac": payload_hmac(payload),
        "files": {
            name: hashlib.sha256(content.encode("utf-8")).hexdigest()
            for name, content in files.items()
        },
    }
    manifest["files"]["host.json"] = hashlib.sha256(
        host_json.encode("utf-8")
    ).hexdigest()
    files["manifest.json"] = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    )

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.writestr("host.json", host_json)
    return buffer.getvalue()

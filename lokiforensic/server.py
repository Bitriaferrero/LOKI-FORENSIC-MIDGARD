"""Servidor HTTP local (127.0.0.1) con API JSON y frontend estático."""

from __future__ import annotations

import errno
import json
import mimetypes
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import analysis, collector, config, db, geoip, reports, ssh

JOBS: dict[str, dict[str, Any]] = {}
JOBS_LOCK = threading.Lock()
MAX_BODY = 64 * 1024


def _job_update(job_id: str, **fields: Any) -> dict[str, Any] | None:
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if job is None:
            return None
        job.update(fields)
        job["updated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
        return dict(job)


def _log_job_error(mode: str, target: str, message: str) -> None:
    """Registra errores sin credenciales para poder diagnosticarlos después."""
    try:
        config.ensure_dirs()
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        with (config.DATA_DIR / "lokiforensic-errors.log").open(
            "a", encoding="utf-8"
        ) as handle:
            handle.write(f"{stamp} [{mode}{target}] {message}\n")
    except OSError:
        pass


def _job_new() -> str:
    job_id = uuid.uuid4().hex
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    with JOBS_LOCK:
        JOBS[job_id] = {
            "id": job_id,
            "status": "queued",
            "progress": 0,
            "message": "En cola",
            "audit_id": None,
            "error": None,
            "mode": "local",
            "remote": None,
            "started_at": now,
            "updated_at": now,
        }
        # Conserva solo los últimos 30 trabajos.
        if len(JOBS) > 30:
            for old in sorted(JOBS, key=lambda key: JOBS[key]["started_at"])[:-30]:
                JOBS.pop(old, None)
    return job_id


def _sudo_nopasswd() -> bool:
    if os.geteuid() == 0:
        return True
    if not shutil.which("sudo"):
        return False
    try:
        proc = subprocess.run(
            ["sudo", "-n", "true"],
            capture_output=True,
            timeout=5,
        )
        return proc.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _reanalyze_host(host: str) -> int:
    """Recalcula las auditorías de un equipo tras cambiar la allowlist.

    Se hace de la más antigua a la más reciente para que las líneas base y
    los hallazgos por host queden coherentes.
    """
    audits = db.list_audits(host=host, limit=config.RETENTION)
    reviewed = db.allowlist_keys(host)
    count = 0
    for meta in reversed(audits):
        payload = db.get_audit(meta["id"])
        if not payload:
            continue
        previous = db.list_payloads(
            host=host,
            before=payload.get("started_at"),
            limit=config.RETENTION,
            exclude_id=payload.get("id"),
        )
        analysis.analyze(
            payload,
            baseline=analysis.build_baseline(previous),
            file_baseline=analysis.build_file_baseline(previous),
            reviewed_commands=reviewed,
            previous_payloads=previous,
        )
        db.save_audit(payload)
        count += 1
    return count


def _collect_with_sudo(
    job_id: str, password: str | None
) -> dict[str, Any]:
    config.ensure_dirs()
    output = config.TMP_DIR / f"collect-{job_id}.json"
    python = sys.executable or shutil.which("python3") or "python3"
    base_cmd = [
        "sudo",
        "-S",
        "-p",
        "",
        "env",
        f"PYTHONPATH={config.BASE_DIR}",
        python,
        "-m",
        "lokiforensic",
        "collect",
        "--output",
        str(output),
    ]
    if not password:
        base_cmd[1] = "-n"
        base_cmd.pop(2)
        base_cmd.pop(2)

    try:
        proc = subprocess.run(
            base_cmd,
            input=(password + "\n") if password else None,
            text=True,
            capture_output=True,
            timeout=config.COLLECTOR_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            "La auditoría con sudo superó el tiempo máximo."
        ) from exc

    if proc.returncode != 0:
        raise RuntimeError(
            "No se pudo completar la auditoría con sudo. Comprueba la "
            "contraseña, que sudo esté disponible y que el usuario pueda "
            "ejecutar python3."
        )
    if not output.exists():
        raise RuntimeError("El colector con sudo no generó ningún resultado.")

    try:
        payload = json.loads(output.read_text(encoding="utf-8"))
    finally:
        output.unlink(missing_ok=True)
    payload["mode"] = "local"
    payload["sudo"] = True
    return payload


def _run_job(
    job_id: str,
    sudo_password: str | None,
    mode: str = "local",
    ssh_options: dict[str, Any] | None = None,
) -> None:
    try:
        _job_update(
            job_id,
            status="running",
            progress=3,
            message="Preparando la auditoría",
        )

        def progress(percent: int, message: str) -> None:
            _job_update(job_id, progress=max(3, min(97, percent)), message=message)

        if mode == "ssh":
            options = ssh_options or {}
            payload = ssh.collect_remote(
                user=str(options.get("user") or ""),
                host=str(options.get("host") or ""),
                port=options.get("port") or 22,
                password=options.get("password"),
                sudo_password=options.get("sudo_password"),
                sudo_requested=bool(options.get("sudo", True)),
                progress=progress,
            )
            _job_update(job_id, progress=95, message="Guardando auditoría remota")
        elif os.geteuid() == 0:
            payload = collector.collect(progress=progress, mode="local")
        elif sudo_password or _sudo_nopasswd():
            _job_update(
                job_id,
                progress=8,
                message="Recolectando con privilegios (sudo)",
            )
            payload = _collect_with_sudo(job_id, sudo_password)
            _job_update(job_id, progress=88, message="Guardando auditoría")
        else:
            _job_update(
                job_id,
                progress=8,
                message="Recolectando sin sudo (auditoría parcial)",
            )
            payload = collector.collect(progress=progress, mode="local")

        geoip.enrich(payload)
        _job_update(
            job_id,
            progress=96,
            message="Correlacionando con auditorías anteriores",
        )
        host = db.payload_host(payload)
        previous = db.list_payloads(
            host=host,
            before=payload.get("started_at"),
            limit=config.RETENTION,
            exclude_id=payload.get("id"),
        )
        analysis.analyze(
            payload,
            baseline=analysis.build_baseline(previous),
            file_baseline=analysis.build_file_baseline(previous),
            reviewed_commands=db.allowlist_keys(host),
        )

        audit_id = db.save_audit(payload)
        _job_update(
            job_id,
            status="done",
            progress=100,
            message="Auditoría completada",
            audit_id=audit_id,
        )
    except Exception as exc:  # noqa: BLE001 - se informa al frontend
        target = ""
        if mode == "ssh" and ssh_options:
            target = (
                f" {ssh_options.get('user', '')}@"
                f"{ssh_options.get('host', '')}:{ssh_options.get('port', '')}"
            )
        _log_job_error(mode, target, str(exc))
        _job_update(
            job_id,
            status="error",
            progress=100,
            message="Error en la auditoría",
            error=str(exc),
        )
    finally:
        # No conservar credenciales en memoria más de lo necesario.
        sudo_password = None  # noqa: F841
        ssh_options = None  # noqa: F841


def _start_job(
    sudo_password: str | None,
    mode: str = "local",
    ssh_options: dict[str, Any] | None = None,
) -> str:
    job_id = _job_new()
    if mode == "ssh" and ssh_options:
        _job_update(
            job_id,
            mode="ssh",
            remote={
                "user": ssh_options.get("user"),
                "host": ssh_options.get("host"),
                "port": ssh_options.get("port"),
            },
        )
    thread = threading.Thread(
        target=_run_job,
        args=(job_id, sudo_password, mode, ssh_options),
        daemon=True,
        name=f"lokiforensic-audit-{job_id[:8]}",
    )
    thread.start()
    return job_id


def _diff(from_payload: dict[str, Any], to_payload: dict[str, Any]) -> dict[str, Any]:
    def account_map(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
        return {
            account["username"]: account
            for account in (payload.get("accounts") or [])
        }

    def finding_keys(payload: dict[str, Any]) -> set[tuple[str, str, str]]:
        return {
            (
                finding.get("code", ""),
                finding.get("severity", ""),
                finding.get("subject", ""),
            )
            for finding in (payload.get("findings") or [])
        }

    def failed_ips(payload: dict[str, Any]) -> set[str]:
        return {
            entry.get("ip", "")
            for entry in ((payload.get("logins") or {}).get("failed") or [])
            if entry.get("ip")
        }

    before_accounts = account_map(from_payload)
    after_accounts = account_map(to_payload)
    before_findings = finding_keys(from_payload)
    after_findings = finding_keys(to_payload)

    return {
        "from": {
            "id": from_payload.get("id"),
            "started_at": from_payload.get("started_at"),
            "risk": from_payload.get("risk"),
        },
        "to": {
            "id": to_payload.get("id"),
            "started_at": to_payload.get("started_at"),
            "risk": to_payload.get("risk"),
        },
        "accounts_added": sorted(set(after_accounts) - set(before_accounts)),
        "accounts_removed": sorted(set(before_accounts) - set(after_accounts)),
        "findings_added": [
            {"code": code, "severity": severity, "subject": subject}
            for code, severity, subject in sorted(after_findings - before_findings)
        ],
        "findings_removed": [
            {"code": code, "severity": severity, "subject": subject}
            for code, severity, subject in sorted(before_findings - after_findings)
        ],
        "failed_ips_added": sorted(failed_ips(to_payload) - failed_ips(from_payload)),
        "failed_ips_removed": sorted(
            failed_ips(from_payload) - failed_ips(to_payload)
        ),
    }


def _compare_hosts(
    from_payload: dict[str, Any], to_payload: dict[str, Any]
) -> dict[str, Any]:
    """Compara la última auditoría de dos equipos distintos."""
    base = _diff(from_payload, to_payload)

    def meta(payload: dict[str, Any]) -> dict[str, Any]:
        host = payload.get("host") or {}
        remote = payload.get("remote") or {}
        summary = payload.get("summary") or {}
        return {
            "host": remote.get("host") or host.get("hostname") or "local",
            "hostname": host.get("hostname") or "local",
            "remote": remote or None,
            "mode": payload.get("mode") or "local",
            "started_at": payload.get("started_at"),
            "partial": bool(payload.get("partial")),
            "risk": payload.get("risk") or {"score": 0, "label": ""},
            "os": host.get("os_name") or "",
            "kernel": host.get("kernel") or "",
            "accounts_total": int(
                (summary.get("accounts") or {}).get("total") or 0
            ),
            "findings_total": len(payload.get("findings") or []),
        }

    def listeners(payload: dict[str, Any]) -> set[str]:
        return {
            f"{item.get('proto', '')}/{item.get('local', '')}:{item.get('port', '')}"
            for item in ((payload.get("network") or {}).get("listeners") or [])
            if item.get("port")
        }

    def privileged(payload: dict[str, Any]) -> set[str]:
        return {
            account.get("username", "")
            for account in (payload.get("accounts") or [])
            if account.get("uid") == 0 or account.get("sudo")
        }

    before_listeners = listeners(from_payload)
    after_listeners = listeners(to_payload)
    before_privileged = privileged(from_payload)
    after_privileged = privileged(to_payload)

    base["from"] = meta(from_payload)
    base["to"] = meta(to_payload)
    base["risk_delta"] = int(
        (base["to"]["risk"].get("score") or 0)
        - (base["from"]["risk"].get("score") or 0)
    )
    base["listeners_added"] = sorted(after_listeners - before_listeners)
    base["listeners_removed"] = sorted(before_listeners - after_listeners)
    base["privileged_added"] = sorted(after_privileged - before_privileged)
    base["privileged_removed"] = sorted(before_privileged - after_privileged)
    return base


def _validate_case(body: dict[str, Any]) -> dict[str, Any] | None:
    """Valida y normaliza los datos de caso y cadena de custodia."""
    text_fields = {
        "case_id": 64,
        "title": 160,
        "analyst": 120,
        "organization": 120,
        "description": 2000,
        "incident_at": 40,
    }
    case: dict[str, Any] = {}
    for name, limit in text_fields.items():
        value = body.get(name, "")
        if value is None:
            value = ""
        if not isinstance(value, str):
            return None
        case[name] = value.strip()[:limit]
    evidence = body.get("evidence", "")
    if evidence is None:
        evidence = ""
    if not isinstance(evidence, str):
        return None
    case["evidence"] = evidence.strip()[:2000]
    hold = body.get("legal_hold", False)
    if not isinstance(hold, bool):
        return None
    case["legal_hold"] = hold
    case["updated_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    return case


def _search(query: str, limit: int = 200) -> dict[str, Any]:
    """Búsqueda global de solo lectura sobre las auditorías almacenadas."""
    needle = query.strip().lower()
    if not needle:
        return {"query": "", "total": 0, "results": [], "hosts": []}
    results: list[dict[str, Any]] = []
    hosts: set[str] = set()
    truncated = False

    def add(
        meta: dict[str, Any],
        category: str,
        label: str,
        snippet: Any,
        severity: str = "info",
    ) -> None:
        nonlocal truncated
        if len(results) >= limit:
            truncated = True
            return
        text = str(snippet or "").strip()
        if len(text) > 300:
            text = text[:297] + "..."
        host = meta.get("hostname") or "local"
        hosts.add(host)
        results.append(
            {
                "audit_id": meta.get("id"),
                "host": meta.get("host") or host,
                "hostname": host,
                "started_at": meta.get("started_at"),
                "category": category,
                "label": label,
                "snippet": text,
                "severity": severity,
            }
        )

    for meta in db.list_audits(limit=50):
        if len(results) >= limit:
            truncated = True
            break
        payload = db.get_audit(meta["id"])
        if not payload:
            continue

        def hit(*values: Any) -> bool:
            return any(needle in str(value or "").lower() for value in values)

        for finding in payload.get("findings") or []:
            if hit(
                finding.get("title"),
                finding.get("detail"),
                finding.get("subject"),
                finding.get("code"),
            ):
                add(
                    meta,
                    "Hallazgo",
                    str(finding.get("title") or ""),
                    finding.get("detail") or finding.get("subject") or "",
                    str(finding.get("severity") or "info"),
                )
        for account in payload.get("accounts") or []:
            if hit(
                account.get("username"),
                account.get("home"),
                account.get("shell"),
                account.get("gecos"),
            ):
                add(
                    meta,
                    "Cuenta",
                    str(account.get("username") or ""),
                    f"uid={account.get('uid')} home={account.get('home')} "
                    f"shell={account.get('shell')}",
                    "media" if account.get("uid") == 0 else "info",
                )
        for entry in (payload.get("logins") or {}).get("success") or []:
            if hit(entry.get("username"), entry.get("host"), entry.get("raw")):
                add(
                    meta,
                    "Acceso",
                    str(entry.get("username") or ""),
                    f"{entry.get('login_at')} {entry.get('raw') or ''}",
                )
        for item in ((payload.get("persistence") or {}).get("cron") or []):
            if hit(item.get("command"), item.get("source"), item.get("user")):
                add(
                    meta,
                    "Persistencia",
                    str(item.get("source") or "cron"),
                    str(item.get("command") or ""),
                    "media",
                )
        forensic = payload.get("forensic") or {}
        for item in (forensic.get("persistence") or {}).get("items") or []:
            if hit(item.get("path"), item.get("detail"), item.get("kind")):
                add(
                    meta,
                    "Persistencia",
                    str(item.get("kind") or "entrada"),
                    f"{item.get('path')}: {item.get('detail')}",
                    str(item.get("severity") or "info"),
                )
        for item in (forensic.get("web") or {}).get("items") or []:
            if hit(
                item.get("path"),
                " ".join(item.get("reasons") or []),
            ):
                add(
                    meta,
                    "Web",
                    str(item.get("path") or ""),
                    ", ".join(item.get("reasons") or []),
                    str(item.get("severity") or "info"),
                )
        for item in ((payload.get("best_practices") or {}).get("files") or []):
            if hit(item.get("path")):
                add(
                    meta,
                    "Configuración",
                    str(item.get("path") or ""),
                    f"sha256={str(item.get('sha256') or '')[:16]} "
                    f"cambiado={bool(item.get('changed'))}",
                    "media" if item.get("changed") else "info",
                )
        for client in ((payload.get("service_logs") or {}).get("clients") or []):
            if hit(client.get("ip"), client.get("scope")):
                add(
                    meta,
                    "Sesión",
                    str(client.get("ip") or ""),
                    f"{client.get('service')} ok={client.get('ok')} "
                    f"fallos={client.get('fail')}",
                )
        for connection in ((payload.get("integrity") or {}).get("connections") or []):
            if hit(connection.get("peer"), connection.get("process")):
                add(
                    meta,
                    "Conexión",
                    str(connection.get("peer") or ""),
                    f"puerto={connection.get('peer_port')} "
                    f"proceso={connection.get('process')}",
                )

    return {
        "query": query.strip(),
        "total": len(results),
        "truncated": truncated,
        "results": results,
        "hosts": sorted(hosts),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "LokiForensic/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        # Silencia el ruido de cada petición; los errores se siguen viendo.
        if args and str(args[1]).startswith(("4", "5")):
            sys.stderr.write(f"[lokiforensic] {self.address_string()} {fmt % args}\n")

    def _common_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; img-src 'self' data:; connect-src 'self'",
        )

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._common_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        filename: str | None = None,
        cache: str = "no-store",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self._common_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        if filename:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{filename}"'
            )
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("Cuerpo de la petición demasiado grande")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON inválido") from exc
        if not isinstance(value, dict):
            raise ValueError("Se esperaba un objeto JSON")
        return value

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        allowed = {
            f"http://127.0.0.1:{config.PORT}",
            f"http://localhost:{config.PORT}",
        }
        return origin in allowed

    def _guard_write(self) -> bool:
        if not self._same_origin():
            self._send_json(403, {"error": "Origen no permitido"})
            return False
        if self.headers.get("X-LokiForensic") != "1":
            self._send_json(403, {"error": "Cabecera X-LokiForensic requerida"})
            return False
        return True

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._common_headers()
        self.send_header("Allow", "GET, POST, DELETE, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "version": config.VERSION,
                    "host": config.HOST,
                    "port": config.PORT,
                    "retention": config.RETENTION,
                    "audits": db.count(),
                },
            )
            return

        if path == "/api/overview":
            hosts = db.list_hosts()
            limit = max(200, config.RETENTION * max(1, len(hosts)))
            audits = db.list_audits(limit=limit)
            last = audits[0] if audits else None
            self._send_json(
                200,
                {
                    "retention": config.RETENTION,
                    "audits": audits,
                    "hosts": hosts,
                    "last": last,
                    "count": db.count(),
                    "server": {
                        "version": config.VERSION,
                        "host": config.HOST,
                        "port": config.PORT,
                        "root": os.geteuid() == 0,
                        "sudo_nopasswd": _sudo_nopasswd(),
                    },
                },
            )
            return

        if path == "/api/audits":
            self._send_json(200, {"audits": db.list_audits(limit=200)})
            return

        if path == "/api/allowlist":
            host = (query.get("host") or [""])[0].strip()
            if not host:
                self._send_json(400, {"error": "Falta host"})
                return
            self._send_json(
                200, {"host": host, "entries": db.list_allowlist(host)}
            )
            return

        if path == "/api/search":
            term = (query.get("q") or [""])[0]
            if len(term) > 200:
                self._send_json(400, {"error": "Consulta demasiado larga"})
                return
            self._send_json(200, _search(term))
            return

        if path.startswith("/api/jobs/"):
            job_id = path.rsplit("/", 1)[-1]
            with JOBS_LOCK:
                job = dict(JOBS.get(job_id) or {})
            if not job:
                self._send_json(404, {"error": "Trabajo no encontrado"})
                return
            self._send_json(200, job)
            return

        if path.startswith("/api/audits/"):
            rest = path[len("/api/audits/") :]
            if rest.endswith("/export.json"):
                audit_id = rest[: -len("/export.json")]
                payload = db.get_audit(audit_id)
                if not payload:
                    self._send_json(404, {"error": "Auditoría no encontrada"})
                    return
                host = (payload.get("host") or {}).get("hostname") or "local"
                stamp = (payload.get("started_at") or "")[:19].replace(":", "")
                body = json.dumps(payload, ensure_ascii=False, indent=2).encode()
                self._send_bytes(
                    200,
                    body,
                    "application/json; charset=utf-8",
                    f"lokiforensic-{host}-{stamp}.json",
                    headers={
                        "X-LokiForensic-SHA256": reports.payload_sha256(payload),
                        "X-LokiForensic-HMAC": reports.payload_hmac(payload),
                    },
                )
                return

            if rest.endswith("/export.csv"):
                audit_id = rest[: -len("/export.csv")]
                payload = db.get_audit(audit_id)
                if not payload:
                    self._send_json(404, {"error": "Auditoría no encontrada"})
                    return
                host = (payload.get("host") or {}).get("hostname") or "local"
                stamp = (payload.get("started_at") or "")[:19].replace(":", "")
                self._send_bytes(
                    200,
                    reports.csv_zip(payload),
                    "application/zip",
                    f"lokiforensic-{host}-{stamp}.zip",
                )
                return

            if rest.endswith("/export.html"):
                audit_id = rest[: -len("/export.html")]
                payload = db.get_audit(audit_id)
                if not payload:
                    self._send_json(404, {"error": "Auditoría no encontrada"})
                    return
                host = (payload.get("host") or {}).get("hostname") or "local"
                stamp = (payload.get("started_at") or "")[:19].replace(":", "")
                body = reports.html_report(payload).encode("utf-8")
                self._send_bytes(
                    200,
                    body,
                    "text/html; charset=utf-8",
                    f"lokiforensic-{host}-{stamp}.html",
                )
                return

            payload = db.get_audit(rest)
            if not payload:
                self._send_json(404, {"error": "Auditoría no encontrada"})
                return
            self._send_json(200, payload)
            return

        if path == "/api/hosts/compare":
            from_host = (query.get("from") or [""])[0]
            to_host = (query.get("to") or [""])[0]
            if not from_host or not to_host:
                self._send_json(400, {"error": "Faltan from y to"})
                return
            if from_host == to_host:
                self._send_json(
                    400, {"error": "Selecciona dos equipos distintos"}
                )
                return
            from_meta = db.list_audits(host=from_host, limit=1)
            to_meta = db.list_audits(host=to_host, limit=1)
            if not from_meta or not to_meta:
                self._send_json(404, {"error": "Equipo no encontrado"})
                return
            from_payload = db.get_audit(from_meta[0]["id"])
            to_payload = db.get_audit(to_meta[0]["id"])
            if not from_payload or not to_payload:
                self._send_json(404, {"error": "Auditoría no encontrada"})
                return
            self._send_json(200, _compare_hosts(from_payload, to_payload))
            return

        if path == "/api/diff":
            from_id = (query.get("from") or [""])[0]
            to_id = (query.get("to") or [""])[0]
            if not from_id or not to_id:
                self._send_json(400, {"error": "Faltan from y to"})
                return
            from_payload = db.get_audit(from_id)
            to_payload = db.get_audit(to_id)
            if not from_payload or not to_payload:
                self._send_json(404, {"error": "Auditoría no encontrada"})
                return
            self._send_json(200, _diff(from_payload, to_payload))
            return

        self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/audits":
            if not self._guard_write():
                return
            try:
                body = self._read_json()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            mode = str(body.get("mode") or "local").lower()
            if mode not in ("local", "ssh"):
                self._send_json(400, {"error": "Modo de auditoría no válido"})
                return
            if mode == "ssh":
                raw = body.get("ssh")
                if not isinstance(raw, dict):
                    self._send_json(400, {"error": "Faltan los datos SSH"})
                    return
                user = raw.get("user")
                host = raw.get("host")
                port = raw.get("port", 22)
                password = raw.get("password")
                sudo_password = raw.get("sudo_password")
                sudo_requested = bool(raw.get("sudo", True))
                for value in (user, host, password, sudo_password):
                    if value is not None and not isinstance(value, str):
                        self._send_json(
                            400, {"error": "Datos SSH no válidos"}
                        )
                        return
                    if isinstance(value, str) and len(value) > 4096:
                        self._send_json(
                            400, {"error": "Datos SSH demasiado largos"}
                        )
                        return
                try:
                    user, host, port = ssh.validate_target(
                        user or "", host or "", port
                    )
                except ssh.SSHError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                if sudo_password == "":
                    sudo_password = password
                job_id = _start_job(
                    None,
                    mode="ssh",
                    ssh_options={
                        "user": user,
                        "host": host,
                        "port": port,
                        "password": password or "",
                        "sudo_password": sudo_password or "",
                        "sudo": sudo_requested,
                    },
                )
                self._send_json(202, {"job_id": job_id})
                return

            password = body.get("sudo_password")
            if password is not None and not isinstance(password, str):
                self._send_json(400, {"error": "Contraseña no válida"})
                return
            if password == "":
                password = None
            job_id = _start_job(password)
            self._send_json(202, {"job_id": job_id})
            return
        if path == "/api/allowlist":
            if not self._guard_write():
                return
            try:
                body = self._read_json()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            host = str(body.get("host") or "").strip()
            digest = str(body.get("command_sha256") or "").strip().lower()
            reason = body.get("reason")
            note = body.get("note")
            if not host or len(host) > 255:
                self._send_json(400, {"error": "Host no válido"})
                return
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                self._send_json(400, {"error": "Hash no válido"})
                return
            if reason is not None and not isinstance(reason, str):
                self._send_json(400, {"error": "Motivo no válido"})
                return
            if note is not None and not isinstance(note, str):
                self._send_json(400, {"error": "Nota no válida"})
                return
            db.add_allowlist(
                host,
                digest,
                (reason or "")[:120] or None,
                (note or "")[:500] or None,
            )
            updated = _reanalyze_host(host)
            self._send_json(200, {"ok": True, "reanalyzed": updated})
            return
        if path.startswith("/api/audits/") and path.endswith("/case"):
            if not self._guard_write():
                return
            audit_id = path[len("/api/audits/") : -len("/case")]
            if not audit_id or not db.get_audit_meta(audit_id):
                self._send_json(404, {"error": "Auditoría no encontrada"})
                return
            try:
                body = self._read_json()
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            case = _validate_case(body)
            if case is None:
                self._send_json(400, {"error": "Datos de caso no válidos"})
                return
            if not db.update_case(audit_id, case):
                self._send_json(404, {"error": "Auditoría no encontrada"})
                return
            self._send_json(
                200,
                {
                    "ok": True,
                    "case": case,
                    "legal_hold": bool(case.get("legal_hold")),
                },
            )
            return
        self._send_json(404, {"error": "Ruta no encontrada"})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/api/audits":
            if not self._guard_write():
                return
            audit_id = (query.get("id") or [""])[0]
            force = (query.get("force") or [""])[0].lower() in (
                "1",
                "true",
                "yes",
            )
            if audit_id:
                meta = db.get_audit_meta(audit_id)
                if meta and meta.get("legal_hold") and not force:
                    self._send_json(
                        409,
                        {
                            "error": "Auditoría retenida por custodia; "
                            "usa force=1 para borrar"
                        },
                    )
                    return
                deleted = 1 if db.delete_audit(audit_id, force=force) else 0
            else:
                deleted = db.delete_all(include_holds=force)
            self._send_json(200, {"deleted": deleted})
            return
        if path == "/api/allowlist":
            if not self._guard_write():
                return
            host = (query.get("host") or [""])[0].strip()
            digest = (query.get("hash") or [""])[0].strip().lower()
            if not host or len(host) > 255:
                self._send_json(400, {"error": "Host no válido"})
                return
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                self._send_json(400, {"error": "Hash no válido"})
                return
            removed = db.remove_allowlist(host, digest)
            updated = _reanalyze_host(host)
            self._send_json(
                200, {"removed": removed, "reanalyzed": updated}
            )
            return
        self._send_json(404, {"error": "Ruta no encontrada"})

    def _serve_static(self, path: str) -> None:
        if path in ("", "/"):
            path = "/index.html"
        if path == "/favicon.ico":
            path = "/favicon.svg"

        target = (config.WEB_DIR / path.lstrip("/")).resolve()
        try:
            target.relative_to(config.WEB_DIR.resolve())
        except ValueError:
            self._send_json(403, {"error": "Ruta no permitida"})
            return
        if not target.is_file():
            self._send_json(404, {"error": "No encontrado"})
            return

        content_type, _ = mimetypes.guess_type(str(target))
        content_type = content_type or "application/octet-stream"
        if content_type.startswith("text/") or content_type in (
            "application/javascript",
            "application/json",
            "image/svg+xml",
        ):
            content_type += "; charset=utf-8"
        body = target.read_bytes()
        self._send_bytes(200, body, content_type, cache="no-cache")


def _health_ok(host: str, port: int) -> bool:
    """Comprueba si ya hay una instancia de LokiForensic escuchando en ese puerto."""
    target = "127.0.0.1" if host in ("", "0.0.0.0", "::") else host
    try:
        with urllib.request.urlopen(
            f"http://{target}:{port}/api/health", timeout=2
        ) as response:
            data = json.loads(response.read().decode("utf-8"))
        return bool(data.get("ok")) and bool(data.get("version"))
    except Exception:  # noqa: BLE001 - cualquier fallo significa "no es nuestra instancia"
        return False


def _pid_path() -> Path:
    return config.DATA_DIR / "lokiforensic.pid"


def _write_pid() -> None:
    try:
        _pid_path().write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        pass


def _remove_pid() -> None:
    try:
        path = _pid_path()
        if path.exists() and path.read_text(encoding="utf-8").strip() == str(os.getpid()):
            path.unlink()
    except OSError:
        pass


def serve(host: str | None = None, port: int | None = None, open_browser: bool = False) -> int:
    config.ensure_dirs()
    db.init_db()
    host = host or config.HOST
    port = port or config.PORT
    config.HOST = host
    config.PORT = port
    url = f"http://{host}:{port}/"

    try:
        server = ThreadingHTTPServer((host, port), Handler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            if _health_ok(host, port):
                print(f"LOKI_FORENSIC ya está en marcha en {url}")
                print("No hace falta arrancarlo otra vez; usa ./run.sh stop para detenerlo.")
                if open_browser:
                    webbrowser.open(url)
                return 0
            print(f"[!] El puerto {port} está ocupado por otro proceso distinto.")
            print(f"    Prueba con otro puerto: LOKI_PORT={port + 1} ./run.sh serve")
            return 1
        if exc.errno == errno.EACCES:
            print(f"[!] Sin permisos para usar el puerto {port}.")
            return 1
        print(f"[!] No se pudo abrir {host}:{port}: {exc}")
        return 1

    server.daemon_threads = True
    _write_pid()
    print(f"LOKI_FORENSIC · {url}")
    print(f"Datos: {config.DB_PATH}")
    print(f"Retención: {config.RETENTION} auditorías por host")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nCerrando…")
    finally:
        server.server_close()
        _remove_pid()
    return 0

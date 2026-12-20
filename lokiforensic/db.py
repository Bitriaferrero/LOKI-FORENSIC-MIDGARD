"""Persistencia SQLite de auditorías (retención configurable)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from typing import Any

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    id             TEXT PRIMARY KEY,
    host           TEXT NOT NULL,
    hostname       TEXT,
    os             TEXT,
    kernel         TEXT,
    mode           TEXT,
    remote_json    TEXT,
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    partial        INTEGER NOT NULL DEFAULT 0,
    risk_score     INTEGER NOT NULL DEFAULT 0,
    risk_label     TEXT,
    accounts_total INTEGER NOT NULL DEFAULT 0,
    findings_total INTEGER NOT NULL DEFAULT 0,
    summary_json   TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    case_json      TEXT,
    legal_hold     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audits_host_started
    ON audits(host, started_at DESC);
CREATE TABLE IF NOT EXISTS command_allowlist (
    host           TEXT NOT NULL,
    command_sha256 TEXT NOT NULL,
    reason         TEXT,
    note           TEXT,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (host, command_sha256)
);
CREATE INDEX IF NOT EXISTS idx_allowlist_host
    ON command_allowlist(host);
"""


def connect() -> sqlite3.Connection:
    config.ensure_dirs()
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Añade columnas nuevas a bases de datos ya existentes."""
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(audits)").fetchall()
    }
    if "remote_json" not in columns:
        conn.execute("ALTER TABLE audits ADD COLUMN remote_json TEXT")
    if "case_json" not in columns:
        conn.execute("ALTER TABLE audits ADD COLUMN case_json TEXT")
    if "legal_hold" not in columns:
        conn.execute(
            "ALTER TABLE audits ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0"
        )


def _row_meta(row: sqlite3.Row) -> dict[str, Any]:
    remote = None
    if "remote_json" in row.keys() and row["remote_json"]:
        try:
            remote = json.loads(row["remote_json"])
        except json.JSONDecodeError:
            remote = None
    case = None
    if "case_json" in row.keys() and row["case_json"]:
        try:
            case = json.loads(row["case_json"])
        except json.JSONDecodeError:
            case = None
    return {
        "id": row["id"],
        "host": row["host"],
        "hostname": row["hostname"],
        "remote": remote,
        "os": row["os"],
        "kernel": row["kernel"],
        "mode": row["mode"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "partial": bool(row["partial"]),
        "risk_score": row["risk_score"],
        "risk_label": row["risk_label"],
        "accounts_total": row["accounts_total"],
        "findings_total": row["findings_total"],
        "case": case or {},
        "legal_hold": bool(row["legal_hold"]) if "legal_hold" in row.keys() else False,
        "summary": json.loads(row["summary_json"] or "{}"),
    }


def payload_host(payload: dict[str, Any]) -> str:
    """Clave de retención: la IP/host remoto o el hostname local."""
    remote = payload.get("remote")
    if isinstance(remote, dict) and remote.get("host"):
        return str(remote["host"])
    return str((payload.get("host") or {}).get("hostname") or "local")


def save_audit(payload: dict[str, Any]) -> str:
    config.ensure_dirs()
    audit_id = payload["id"]
    hostname = (payload.get("host") or {}).get("hostname") or "local"
    remote = payload.get("remote")
    if not isinstance(remote, dict):
        remote = None
    # Para equipos remotos la clave de retención es la IP/host de conexión;
    # así dos máquinas con el mismo hostname no se mezclan.
    host = payload_host(payload)
    os_name = (payload.get("host") or {}).get("os_name") or ""
    kernel = (payload.get("host") or {}).get("kernel") or ""
    summary = payload.get("summary") or {}
    risk = payload.get("risk") or {}
    accounts_total = int((summary.get("accounts") or {}).get("total") or 0)
    findings_total = len(payload.get("findings") or [])
    remote_json = json.dumps(remote, ensure_ascii=False) if remote else None
    case = payload.get("case") or {}
    case_json = json.dumps(case, ensure_ascii=False) if case else None
    legal_hold = 1 if case.get("legal_hold") else 0

    with connect() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO audits
            (id, host, hostname, os, kernel, mode, remote_json, started_at,
             finished_at, partial, risk_score, risk_label, accounts_total,
             findings_total, summary_json, payload_json, case_json, legal_hold)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                host,
                hostname,
                os_name,
                kernel,
                payload.get("mode") or "local",
                remote_json,
                payload.get("started_at") or "",
                payload.get("finished_at") or "",
                1 if payload.get("partial") else 0,
                int(risk.get("score") or 0),
                risk.get("label") or "",
                accounts_total,
                findings_total,
                json.dumps(summary, ensure_ascii=False),
                json.dumps(payload, ensure_ascii=False),
                case_json,
                legal_hold,
            ),
        )
        _prune(conn, host)
    return audit_id


def _prune(conn: sqlite3.Connection, host: str) -> None:
    rows = conn.execute(
        "SELECT id, legal_hold FROM audits WHERE host = ? "
        "ORDER BY started_at DESC",
        (host,),
    ).fetchall()
    # Las auditorías retenidas por custodia no se eliminan por retención.
    kept = 0
    for row in rows:
        if row["legal_hold"]:
            continue
        kept += 1
        if kept > config.RETENTION:
            conn.execute("DELETE FROM audits WHERE id = ?", (row["id"],))


def list_audits(host: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    query = "SELECT * FROM audits"
    params: list[Any] = []
    if host:
        query += " WHERE host = ?"
        params.append(host)
    query += " ORDER BY started_at DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_meta(row) for row in rows]


def get_audit(audit_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT payload_json FROM audits WHERE id = ?", (audit_id,)
        ).fetchone()
    if not row:
        return None
    return json.loads(row["payload_json"])


def list_payloads(
    host: str,
    before: str | None = None,
    limit: int = 10,
    exclude_id: str | None = None,
) -> list[dict[str, Any]]:
    """Payloads anteriores de un host, del más reciente al más antiguo.

    ``before`` limita a auditorías empezadas antes de esa marca temporal, para
    comparar cada auditoría solo con lo que ya existía cuando se ejecutó.
    """
    query = "SELECT id, payload_json FROM audits WHERE host = ?"
    params: list[Any] = [host]
    if before:
        query += " AND started_at < ?"
        params.append(before)
    if exclude_id:
        query += " AND id != ?"
        params.append(exclude_id)
    query += " ORDER BY started_at DESC LIMIT ?"
    params.append(limit)
    with connect() as conn:
        rows = conn.execute(query, params).fetchall()
    payloads: list[dict[str, Any]] = []
    for row in rows:
        try:
            payloads.append(json.loads(row["payload_json"]))
        except (TypeError, ValueError):
            continue
    return payloads


def get_audit_meta(audit_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
    return _row_meta(row) if row else None


def delete_audit(audit_id: str, force: bool = False) -> bool:
    with connect() as conn:
        row = conn.execute(
            "SELECT legal_hold FROM audits WHERE id = ?", (audit_id,)
        ).fetchone()
        if not row:
            return False
        if row["legal_hold"] and not force:
            return False
        cur = conn.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
    return cur.rowcount > 0


def delete_all(include_holds: bool = False) -> int:
    with connect() as conn:
        if include_holds:
            cur = conn.execute("DELETE FROM audits")
        else:
            cur = conn.execute("DELETE FROM audits WHERE legal_hold = 0")
    return cur.rowcount


def update_case(audit_id: str, case: dict[str, Any]) -> bool:
    payload = get_audit(audit_id)
    if not payload:
        return False
    payload["case"] = case
    save_audit(payload)
    return True


def prune_all() -> None:
    with connect() as conn:
        hosts = [
            row["host"]
            for row in conn.execute("SELECT DISTINCT host FROM audits").fetchall()
        ]
        for host in hosts:
            _prune(conn, host)


def allowlist_keys(host: str) -> set[str]:
    """Hashes de comandos marcados como revisados para un equipo.

    Solo se guarda el SHA-256 del comando redactado; nunca el texto.
    """
    with connect() as conn:
        rows = conn.execute(
            "SELECT command_sha256 FROM command_allowlist WHERE host = ?",
            (host,),
        ).fetchall()
    return {str(row["command_sha256"]) for row in rows}


def list_allowlist(host: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT host, command_sha256, reason, note, created_at "
            "FROM command_allowlist WHERE host = ? ORDER BY created_at DESC",
            (host,),
        ).fetchall()
    return [dict(row) for row in rows]


def add_allowlist(
    host: str,
    command_sha256: str,
    reason: str | None = None,
    note: str | None = None,
) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO command_allowlist "
            "(host, command_sha256, reason, note, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (
                host,
                command_sha256,
                reason,
                note,
                datetime.now().astimezone().isoformat(timespec="seconds"),
            ),
        )


def remove_allowlist(host: str, command_sha256: str) -> int:
    with connect() as conn:
        cur = conn.execute(
            "DELETE FROM command_allowlist "
            "WHERE host = ? AND command_sha256 = ?",
            (host, command_sha256),
        )
    return cur.rowcount


def count() -> int:
    with connect() as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM audits").fetchone()
    return int(row["n"] if row else 0)


def last_audit(host: str | None = None) -> dict[str, Any] | None:
    audits = list_audits(host=host, limit=1)
    return audits[0] if audits else None


def list_hosts() -> list[dict[str, Any]]:
    """Un registro por equipo (local o remoto) con su última auditoría."""
    query = """
    SELECT a.host, a.hostname, a.remote_json, a.id AS last_id,
           a.started_at, a.risk_score, a.risk_label, a.mode, a.partial,
           a.accounts_total, a.findings_total
    FROM audits a
    JOIN (
        SELECT host, MAX(started_at) AS max_started
        FROM audits GROUP BY host
    ) latest
      ON a.host = latest.host AND a.started_at = latest.max_started
    ORDER BY a.started_at DESC
    """
    with connect() as conn:
        rows = conn.execute(query).fetchall()
    hosts: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if row["host"] in seen:
            continue
        seen.add(row["host"])
        remote = None
        if row["remote_json"]:
            try:
                remote = json.loads(row["remote_json"])
            except json.JSONDecodeError:
                remote = None
        hosts.append(
            {
                "host": row["host"],
                "hostname": row["hostname"],
                "remote": remote,
                "last_audit_id": row["last_id"],
                "started_at": row["started_at"],
                "risk_score": row["risk_score"],
                "risk_label": row["risk_label"],
                "mode": row["mode"],
                "partial": bool(row["partial"]),
                "accounts_total": row["accounts_total"],
                "findings_total": row["findings_total"],
            }
        )
    return hosts

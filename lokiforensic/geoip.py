"""Geolocalización offline de direcciones IP.

Usa una base local ``data/geoip.db`` construida por ``tools/update_geoip.py``
a partir de DB-IP Lite. La aplicación nunca envía IPs a Internet: las consultas
se resuelven contra SQLite y los nombres/centroides salen de
``lokiforensic/data/countries.json``.

Las direcciones privadas, loopback, link-local, CGNAT y reservadas se marcan
como ``local`` y no se geolocalizan.
"""

from __future__ import annotations

import ipaddress
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from . import config

GEOIP_PATH = config.DATA_DIR / "geoip.db"
COUNTRIES_PATH = Path(__file__).resolve().parent / "data" / "countries.json"

_lock = threading.RLock()
_connection: sqlite3.Connection | None = None
_countries: dict[str, dict[str, Any]] | None = None
_meta: dict[str, str] | None = None
_cache: dict[str, dict[str, Any]] = {}


def available() -> bool:
    """Indica si la base GeoIP está instalada."""
    return GEOIP_PATH.is_file()


def _load_countries() -> dict[str, dict[str, Any]]:
    global _countries
    with _lock:
        if _countries is not None:
            return _countries
        try:
            data = json.loads(COUNTRIES_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        _countries = data if isinstance(data, dict) else {}
        return _countries


def _load_meta() -> dict[str, str]:
    global _meta
    with _lock:
        if _meta is not None:
            return _meta
        _meta = {}
        connection = _connect()
        if connection is not None:
            try:
                for key, value in connection.execute("SELECT key, value FROM meta"):
                    _meta[str(key)] = str(value)
            except sqlite3.Error:
                pass
        return _meta


def _connect() -> sqlite3.Connection | None:
    global _connection
    with _lock:
        if _connection is not None:
            return _connection
        if not GEOIP_PATH.is_file():
            return None
        try:
            connection = sqlite3.connect(
                f"file:{GEOIP_PATH}?mode=ro",
                uri=True,
                timeout=5,
                check_same_thread=False,
            )
            connection.execute("PRAGMA query_only=ON")
            _connection = connection
        except sqlite3.Error:
            return None
        return _connection


def _country(code: str) -> dict[str, Any]:
    if not code:
        return {}
    entry = _load_countries().get(code.upper()) or {}
    return {
        "country_code": code.upper(),
        "country_name": entry.get("name") or code.upper(),
        "country_flag": entry.get("flag") or "",
        "lat": entry.get("lat"),
        "lon": entry.get("lon"),
    }


def _query_v4(value: int) -> str:
    connection = _connect()
    if connection is None:
        return ""
    with _lock:
        try:
            row = connection.execute(
                "SELECT country FROM v4 WHERE start <= ? ORDER BY start DESC LIMIT 1",
                (value,),
            ).fetchone()
        except sqlite3.Error:
            return ""
    return str(row[0]) if row else ""


def _query_v6(value: str) -> str:
    connection = _connect()
    if connection is None:
        return ""
    with _lock:
        try:
            row = connection.execute(
                "SELECT country FROM v6 WHERE start <= ? ORDER BY start DESC LIMIT 1",
                (value,),
            ).fetchone()
        except sqlite3.Error:
            return ""
    return str(row[0]) if row else ""


def lookup(ip: Any) -> dict[str, Any]:
    """Devuelve metadatos geográficos de una IP, sin lanzar excepciones."""
    text = str(ip or "").strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        # IPv4 con puerto: 1.2.3.4:22
        text = text.rsplit(":", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return {
            "ip": text,
            "scope": "unknown",
            "country_code": "",
            "country_name": "Desconocido",
            "country_flag": "",
            "lat": None,
            "lon": None,
        }

    key = str(address)
    with _lock:
        cached = _cache.get(key)
        if cached is not None:
            return dict(cached)

    if not address.is_global:
        result = {
            "ip": key,
            "scope": "local",
            "country_code": "",
            "country_name": "Red local",
            "country_flag": "",
            "lat": None,
            "lon": None,
        }
    else:
        if isinstance(address, ipaddress.IPv4Address):
            code = _query_v4(int(address))
        else:
            code = _query_v6(format(int(address), "032x"))
        result = {"ip": key, "scope": "public"}
        result.update(_country(code))
        if not result.get("country_code"):
            result.update(
                {
                    "country_name": "Sin datos",
                    "country_flag": "",
                    "lat": None,
                    "lon": None,
                }
            )

    with _lock:
        _cache[key] = dict(result)
    return result


def metadata() -> dict[str, Any]:
    """Información de la base para mostrar en la interfaz."""
    meta = _load_meta()
    return {
        "available": available(),
        "source": meta.get("source") or "DB-IP Lite",
        "updated": meta.get("updated"),
        "v4_ranges": int(meta.get("v4_ranges") or 0),
        "v6_ranges": int(meta.get("v6_ranges") or 0),
        "countries": len(_load_countries()),
    }


def _service_country(
    country: dict[str, Any],
    service: str,
    client: dict[str, Any],
) -> None:
    services = country.setdefault("services", {})
    bucket = services.setdefault(
        service,
        {"ok": 0, "fail": 0, "total": 0, "ips": 0, "_ips": set()},
    )
    bucket["ok"] += int(client.get("ok") or 0)
    bucket["fail"] += int(client.get("fail") or 0)
    bucket["total"] += int(client.get("total") or 0)
    address = str(client.get("ip") or "")
    known = bucket.setdefault("_ips", set())
    if address and address not in known:
        known.add(address)
        bucket["ips"] += 1


def enrich(payload: dict[str, Any]) -> bool:
    """Añade país y coordenadas a los clientes de ``service_logs``.

    Devuelve ``True`` si ha modificado el payload. Es idempotente: si los
    clientes ya tienen país, no vuelve a consultar ni a reconstruir el mapa.
    """
    logs = payload.get("service_logs")
    if not isinstance(logs, dict):
        return False
    clients = logs.get("clients")
    if not isinstance(clients, list) or not clients:
        logs["countries"] = []
        logs["local_ips"] = []
        logs["geo"] = metadata()
        return False
    if not available():
        # En un equipo remoto la base no se envía: el servidor local enriquece
        # el payload al recibirlo.
        logs["countries"] = []
        logs["local_ips"] = []
        logs["geo"] = metadata()
        return False

    countries: dict[str, dict[str, Any]] = {}
    local_ips: set[str] = set()
    for client in clients:
        # Se vuelve a consultar siempre: la caché en memoria lo hace barato y
        # así una actualización de la base GeoIP se refleja al reanalizar.
        client.update(lookup(client.get("ip")))
        service = str(client.get("service") or "otro")
        if client.get("scope") != "public":
            if client.get("ip"):
                local_ips.add(str(client["ip"]))
            continue
        code = str(client.get("country_code") or "")
        if not code:
            continue
        country = countries.get(code)
        if country is None:
            country = {
                "country_code": code,
                "country_name": client.get("country_name") or code,
                "country_flag": client.get("country_flag") or "",
                "lat": client.get("lat"),
                "lon": client.get("lon"),
                "ok": 0,
                "fail": 0,
                "total": 0,
                "ips": 0,
                "ip_list": [],
                "services": {},
                "_ips": set(),
            }
            countries[code] = country
        country["ok"] += int(client.get("ok") or 0)
        country["fail"] += int(client.get("fail") or 0)
        country["total"] += int(client.get("total") or 0)
        address = str(client.get("ip") or "")
        known = country["_ips"]
        if address and address not in known:
            known.add(address)
            country["ips"] += 1
            if len(country["ip_list"]) < 20:
                country["ip_list"].append(address)
        _service_country(country, service, client)

    for country in countries.values():
        country.pop("_ips", None)
        for bucket in (country.get("services") or {}).values():
            if isinstance(bucket, dict):
                bucket.pop("_ips", None)

    logs["countries"] = sorted(
        countries.values(),
        key=lambda item: (item.get("total", 0), item.get("ips", 0)),
        reverse=True,
    )
    logs["local_ips"] = sorted(local_ips)
    logs["geo"] = metadata()
    services = logs.get("services")
    if isinstance(services, dict):
        for name, bucket in services.items():
            if isinstance(bucket, dict):
                bucket["public_clients"] = sum(
                    1 for client in clients
                    if client.get("service") == name
                    and client.get("scope") == "public"
                )
    return True

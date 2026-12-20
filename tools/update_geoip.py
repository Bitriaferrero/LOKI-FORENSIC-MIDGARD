#!/usr/bin/env python3
"""Genera data/geoip.db a partir de DB-IP Lite (país) y web/world.json.

Uso:
  python3 tools/update_geoip.py            # descarga y reconstruye
  python3 tools/update_geoip.py --offline  # solo reconstruye desde el CSV local

La base es offline: la aplicación nunca envía direcciones IP a Internet.
DB-IP Lite se distribuye bajo CC BY 4.0; conserva la atribución en el README.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import sqlite3
import sys
import urllib.request
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
WEB = ROOT / "web"
CSV_PATH = DATA / "dbip-country-lite.csv.gz"
DB_PATH = DATA / "geoip.db"
COUNTRIES_PATH = ROOT / "lokiforensic" / "data" / "countries.json"
WORLD_PATH = WEB / "world.json"

COUNTRIES_URL = "https://raw.githubusercontent.com/mledoze/countries/master/countries.json"
WORLD_URL = (
    "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/"
    "geojson/ne_110m_admin_0_countries.geojson"
)


def download(url: str, target: Path, timeout: int = 120) -> None:
    print(f"[*] Descargando {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "LOKI_FORENSIC/geoip"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        target.write_bytes(response.read())
    print(f"    {target} ({target.stat().st_size} bytes)")


def dbip_url() -> str:
    now = datetime.now()
    return f"https://download.db-ip.com/free/dbip-country-lite-{now:%Y-%m}.csv.gz"


def build_geoip(csv_path: Path, db_path: Path) -> None:
    if not csv_path.exists():
        raise SystemExit(f"No existe {csv_path}. Ejecuta sin --offline para descargarlo.")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    connection = sqlite3.connect(db_path)
    connection.executescript(
        """
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        CREATE TABLE v4 (start INTEGER NOT NULL, end INTEGER NOT NULL, country TEXT NOT NULL);
        CREATE TABLE v6 (start TEXT NOT NULL, end TEXT NOT NULL, country TEXT NOT NULL);
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """
    )
    v4_rows: list[tuple[int, int, str]] = []
    v6_rows: list[tuple[str, str, str]] = []
    with gzip.open(csv_path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.strip().split(",")
            if len(parts) != 3:
                continue
            start, end, country = parts
            if not country or country == "-":
                continue
            try:
                if ":" in start:
                    v6_rows.append(
                        (
                            format(int(IPv6Address(start)), "032x"),
                            format(int(IPv6Address(end)), "032x"),
                            country,
                        )
                    )
                else:
                    v4_rows.append(
                        (int(IPv4Address(start)), int(IPv4Address(end)), country)
                    )
            except ValueError:
                continue
    connection.executemany("INSERT INTO v4 VALUES (?, ?, ?)", v4_rows)
    connection.executemany("INSERT INTO v6 VALUES (?, ?, ?)", v6_rows)
    connection.execute("CREATE INDEX idx_v4_start ON v4(start)")
    connection.execute("CREATE INDEX idx_v6_start ON v6(start)")
    connection.executemany(
        "INSERT INTO meta(key, value) VALUES (?, ?)",
        [
            ("source", "DB-IP Lite (CC BY 4.0)"),
            ("updated", datetime.now().astimezone().isoformat(timespec="seconds")),
            ("v4_ranges", str(len(v4_rows))),
            ("v6_ranges", str(len(v6_rows))),
        ],
    )
    connection.commit()
    connection.execute("VACUUM")
    connection.close()
    print(f"[*] GeoIP: {db_path} ({db_path.stat().st_size} bytes, "
          f"{len(v4_rows)} rangos IPv4, {len(v6_rows)} IPv6)")


def build_countries(source: Path, target: Path) -> None:
    data = json.loads(source.read_text(encoding="utf-8"))
    countries: dict[str, dict[str, object]] = {}
    for item in data:
        code = str(item.get("cca2") or "").upper()
        if len(code) != 2:
            continue
        name = (
            (item.get("translations") or {}).get("spa", {}).get("common")
            or (item.get("name") or {}).get("common")
            or code
        )
        latlng = item.get("latlng") or [0, 0]
        try:
            lat, lon = float(latlng[0]), float(latlng[1])
        except (TypeError, ValueError, IndexError):
            lat, lon = 0.0, 0.0
        countries[code] = {
            "code": code,
            "code3": str(item.get("cca3") or "").upper(),
            "name": name,
            "flag": item.get("flag") or "",
            "lat": round(lat, 3),
            "lon": round(lon, 3),
        }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(countries, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"[*] Países: {target} ({len(countries)} códigos)")


def _project(lon: float, lat: float) -> tuple[float, float]:
    return ((lon + 180.0) / 360.0 * 1000.0, (90.0 - lat) / 180.0 * 500.0)


def _ring_path(ring: list[list[float]]) -> str:
    if len(ring) < 3:
        return ""
    chunks: list[str] = []
    current: list[str] = []
    previous_lon: float | None = None
    for point in ring:
        try:
            lon, lat = float(point[0]), float(point[1])
        except (TypeError, ValueError, IndexError):
            continue
        x, y = _project(lon, lat)
        if previous_lon is not None and abs(lon - previous_lon) > 180:
            if len(current) >= 2:
                chunks.append("M" + "L".join(current) + "Z")
            current = []
        current.append(f"{x:.1f},{y:.1f}")
        previous_lon = lon
    if len(current) >= 2:
        chunks.append("M" + "L".join(current) + "Z")
    return "".join(chunks)


def _geometry_path(geometry: dict) -> str:
    kind = geometry.get("type")
    coordinates = geometry.get("coordinates") or []
    paths: list[str] = []
    if kind == "Polygon":
        for ring in coordinates:
            paths.append(_ring_path(ring))
    elif kind == "MultiPolygon":
        for polygon in coordinates:
            for ring in polygon:
                paths.append(_ring_path(ring))
    return "".join(path for path in paths if path)


# Natural Earth deja algunos territorios sin ISO_A2. Se resuelven por nombre.
NAME_CODES = {
    "N. Cyprus": "CY",
    "Somaliland": "SO",
    "Kosovo": "XK",
}


def _country_code(properties: dict) -> str:
    name = str(properties.get("NAME") or properties.get("ADMIN") or "").strip()
    if name in NAME_CODES:
        return NAME_CODES[name]
    for key in ("ISO_A2_EH", "ISO_A2", "iso_a2", "WB_A2"):
        code = str(properties.get(key) or "").upper()
        if len(code) == 2 and code not in ("-9", "--"):
            return code
    return ""


def build_world(source: Path, target: Path) -> None:
    data = json.loads(source.read_text(encoding="utf-8"))
    countries = []
    for feature in data.get("features") or []:
        properties = feature.get("properties") or {}
        code = _country_code(properties)
        path = _geometry_path(feature.get("geometry") or {})
        if not path or not code:
            continue
        countries.append(
            {
                "code": code,
                "name": properties.get("NAME") or properties.get("ADMIN") or code,
                "d": path,
            }
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"viewBox": "0 0 1000 500", "countries": countries}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    print(f"[*] Mapa: {target} ({len(countries)} países, {target.stat().st_size} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Actualiza la base GeoIP offline y el mapa mundial")
    parser.add_argument("--offline", action="store_true", help="no descarga; usa el CSV local")
    parser.add_argument("--skip-world", action="store_true", help="no regenera web/world.json")
    args = parser.parse_args()

    DATA.mkdir(parents=True, exist_ok=True)
    if not args.offline:
        download(dbip_url(), CSV_PATH)
    build_geoip(CSV_PATH, DB_PATH)

    if not args.skip_world:
        if not COUNTRIES_PATH.exists():
            download(COUNTRIES_URL, DATA / "countries-source.json")
            build_countries(DATA / "countries-source.json", COUNTRIES_PATH)
        if not WORLD_PATH.exists():
            download(WORLD_URL, DATA / "world-source.geojson")
            build_world(DATA / "world-source.geojson", WORLD_PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())

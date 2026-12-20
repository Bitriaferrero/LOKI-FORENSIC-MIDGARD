#!/usr/bin/env python3
"""Copia las banderas PNG locales a web/flags/<ISO2>.png para el mapa.

Origen por defecto: ``~/Forensic_GET/banderas-flat/Flags PNG``.
Se puede cambiar con la variable ``LOKI_FLAGS_SRC``.

No se descarga nada: usa las banderas que ya existen en el equipo. El mapa y
las tablas cargan ``/flags/FR.png``, ``/flags/DE.png``, etc.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "web" / "flags"
SOURCE = Path(
    os.environ.get(
        "LOKI_FLAGS_SRC",
        str(Path.home() / "Forensic_GET" / "banderas-flat" / "Flags PNG"),
    )
)

# Nombres de fichero de la colección local -> código ISO 3166-1 alpha-2.
CODES = {
    "Afghanistan": "AF", "Albania": "AL", "Algeria": "DZ", "Andorra": "AD",
    "Antigua-and-Barbuda": "AG", "Argentina": "AR", "Armenia": "AM",
    "Australia": "AU", "Austria": "AT", "Azerbaijan": "AZ", "Bahamas": "BS",
    "Bahrain": "BH", "Bangladesh": "BD", "Barbados": "BB", "Belarus": "BY",
    "Belgium": "BE", "Belize": "BZ", "Benin": "BJ", "Bhutan": "BT",
    "Bolivia": "BO", "Bosnia-and-Herzegovina": "BA", "Botswana": "BW",
    "Brazil": "BR", "Brunei": "BN", "Bulgaria": "BG", "Burkina-Faso": "BF",
    "Burundi": "BI", "Cambodia": "KH", "Cameroon": "CM", "Canada": "CA",
    "Cape-Verde": "CV", "Central-African-Republic": "CF", "Chad": "TD",
    "Chile": "CL", "China": "CN", "Colombia": "CO", "Comoros": "KM",
    "Congo-(Democratic)": "CD", "Congo-(Republic)": "CG",
    "Costa-Rica": "CR", "Cote-d'Ivoire": "CI", "Croatia": "HR", "Cuba": "CU",
    "Cyprus": "CY", "Czech-Republic": "CZ", "Denmark": "DK", "Djibouti": "DJ",
    "Dominican-Republic": "DO", "Dominica": "DM", "East-Timor": "TL",
    "Ecuador": "EC", "Egypt": "EG", "El-Salvador": "SV",
    "Equatorial-Guinea": "GQ", "Eritrea": "ER", "Estonia": "EE",
    "Ethiopia": "ET", "Fiji": "FJ", "Finland": "FI", "France": "FR",
    "Gabon": "GA", "Gambia": "GM", "Georgia": "GE", "Germany": "DE",
    "Ghana": "GH", "Grecee": "GR", "Grenada": "GD", "Guatemala": "GT",
    "Guinea-Bissau": "GW", "Guinea": "GN", "Guyana": "GY", "Haiti": "HT",
    "Honduras": "HN", "Hungary": "HU", "Iceland": "IS", "India": "IN",
    "Indonesia": "ID", "Iran": "IR", "Iraq": "IQ", "Ireland": "IE",
    "Israel": "IL", "Italy": "IT", "Jamaica": "JM", "Japan": "JP",
    "Jordan": "JO", "Kazakhstan": "KZ", "Kenya": "KE", "Kiribati": "KI",
    "Korea,-North": "KP", "Korea,-South": "KR", "Kosovo": "XK",
    "Kuwait": "KW", "Kyrgyzstan": "KG", "Laos": "LA", "Latvia": "LV",
    "Lebanon": "LB", "Lesotho": "LS", "Liberia": "LR", "Libya": "LY",
    "Liechtenstein": "LI", "Lithuania": "LT", "Luxembourg": "LU",
    "Macedonia": "MK", "Madagascar": "MG", "Malawi": "MW", "Malaysia": "MY",
    "Maldives": "MV", "Mali": "ML", "Malta": "MT", "Marshall-Islands": "MH",
    "Mauritania": "MR", "Mauritius": "MU", "Mexico": "MX",
    "Micronesia-(Federated)": "FM", "Moldova": "MD", "Monaco": "MC",
    "Mongolia": "MN", "Montenegro": "ME", "Morocco": "MA",
    "Mozambique": "MZ", "Myanmar": "MM", "Namibia": "NA", "Nauru": "NR",
    "Nepal": "NP", "Netherlands": "NL", "New-Zealand": "NZ",
    "Nicaragua": "NI", "Nigeria": "NG", "Niger": "NE", "Norway": "NO",
    "Oman": "OM", "Pakistan": "PK", "Palau": "PW", "Panama": "PA",
    "Papua-New-Guinea": "PG", "Paraguay": "PY", "Peru": "PE",
    "Philippines": "PH", "Poland": "PL", "Portugal": "PT", "Qatar": "QA",
    "Romania": "RO", "Russia": "RU", "Rwanda": "RW",
    "Saint-Kitts-and-Nevis": "KN", "Saint-Lucia": "LC",
    "Saint-Vincent-and-the-Grenadines": "VC", "Samoa": "WS",
    "San-Marino": "SM", "Sao-Tome-and-Principe": "ST",
    "Saudi-Arabia": "SA", "Senegal": "SN", "Serbia": "RS",
    "Seychelles": "SC", "Sierra-Leone": "SL", "Singapore": "SG",
    "Slovakia": "SK", "Slovenia": "SI", "Solomon-Islands": "SB",
    "Somalia": "SO", "South-Africa": "ZA", "South-Sudan": "SS",
    "Spain": "ES", "Sri-Lanka": "LK", "Sudan": "SD", "Suriname": "SR",
    "Swaziland": "SZ", "Sweden": "SE", "Switzerland": "CH", "Syria": "SY",
    "Taiwan": "TW", "Tajikistan": "TJ", "Tanzania": "TZ", "Thailand": "TH",
    "Togo": "TG", "Tonga": "TO", "Trinidad-and-Tobago": "TT",
    "Tunisia": "TN", "Turkey": "TR", "Turkmenistan": "TM", "Tuvalu": "TV",
    "Uganda": "UG", "Ukraine": "UA", "United-Arab-Emirates": "AE",
    "United-Kingdom": "GB", "United-States-of-America": "US",
    "Uruguay": "UY", "Uzbekistan": "UZ", "Vanuatu": "VU",
    "Vatican-City": "VA", "Venezuela": "VE", "Vietnam": "VN",
    "Yemen": "YE", "Zambia": "ZM", "Zimbabwe": "ZW",
}


def main() -> int:
    if not SOURCE.is_dir():
        print(f"[!] No existe la carpeta de banderas: {SOURCE}", file=sys.stderr)
        print(
            "    Define LOKI_FLAGS_SRC o copia las banderas a esa ruta.",
            file=sys.stderr,
        )
        return 1

    TARGET.mkdir(parents=True, exist_ok=True)
    copied = 0
    missing: list[str] = []
    unknown: list[str] = []
    for source in sorted(SOURCE.glob("*.png")):
        code = CODES.get(source.stem)
        if not code:
            unknown.append(source.name)
            continue
        destination = TARGET / f"{code}.png"
        shutil.copyfile(source, destination)
        copied += 1

    for name, code in CODES.items():
        if not (SOURCE / f"{name}.png").is_file():
            missing.append(f"{name} ({code})")

    codes = sorted(path.stem for path in TARGET.glob("*.png") if path.stem)
    (TARGET / "index.json").write_text(
        json.dumps(codes, ensure_ascii=False),
        encoding="utf-8",
    )

    print(f"[*] Banderas copiadas: {copied} -> {TARGET}")
    if missing:
        print(f"[!] Faltan {len(missing)} banderas en el origen:")
        for item in missing[:20]:
            print(f"    - {item}")
    if unknown:
        print(f"[!] Ficheros sin código ISO ({len(unknown)}): {', '.join(unknown[:20])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

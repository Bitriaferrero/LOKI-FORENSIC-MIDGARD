"""Configuración central de LOKI_FORENSIC."""

from __future__ import annotations

import os
from pathlib import Path

VERSION = "0.1.0"

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("LOKI_DATA", str(BASE_DIR / "data")))
AUDITS_DIR = DATA_DIR / "audits"
TMP_DIR = DATA_DIR / "tmp"
DB_PATH = Path(os.environ.get("LOKI_DB", str(DATA_DIR / "lokiforensic.db")))
WEB_DIR = BASE_DIR / "web"

HOST = os.environ.get("LOKI_HOST", "127.0.0.1").strip() or "127.0.0.1"
PORT = int(os.environ.get("LOKI_PORT", "8790"))
RETENTION = int(os.environ.get("LOKI_RETENTION", "10"))
MAX_JOURNAL_DAYS = 30
COLLECTOR_TIMEOUT = int(os.environ.get("LOKI_COLLECTOR_TIMEOUT", "180"))

# Transporte SSH remoto (usa el cliente ssh del sistema, sin dependencias).
SSH_BINARY = os.environ.get("LOKI_SSH_BIN", "ssh").strip() or "ssh"
SSH_KNOWN_HOSTS = Path(
    os.environ.get("LOKI_SSH_KNOWN_HOSTS", str(DATA_DIR / "ssh_known_hosts"))
)
SSH_CONNECT_TIMEOUT = int(os.environ.get("LOKI_SSH_CONNECT_TIMEOUT", "15"))
SSH_STRICT_HOST_KEY = os.environ.get("LOKI_SSH_STRICT", "0").strip().lower() in (
    "1",
    "yes",
    "true",
)



def ensure_dirs() -> None:
    for path in (DATA_DIR, AUDITS_DIR, TMP_DIR):
        path.mkdir(parents=True, exist_ok=True)

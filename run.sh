#!/usr/bin/env bash
# LOKI_FORENSIC — arranque y tareas habituales.
set -euo pipefail

cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
HOST="${LOKI_HOST:-127.0.0.1}"
PORT="${LOKI_PORT:-8790}"

usage() {
  cat <<'EOF'
LOKI_FORENSIC — auditoría local de cuentas y estado del equipo

  ./run.sh init              crea la base de datos y los directorios
  ./run.sh serve             panel en http://127.0.0.1:8790
  ./run.sh serve --open      panel y abre el navegador
  ./run.sh stop              detiene el panel si está en marcha
  ./run.sh restart           reinicia el panel
  ./run.sh status            muestra si el panel responde
  ./run.sh audit             auditoría completa (pide sudo si hace falta)
  ./run.sh audit-partial     auditoría sin privilegios (parcial)
  ./run.sh doctor            comprueba dependencias, permisos y puerto
  ./run.sh prune             aplica la retención de 10 auditorías
  ./run.sh reanalyze         recalcula hallazgos y riesgo del historial
  ./run.sh geoip             actualiza la base GeoIP offline y el mapa
  ./run.sh clear             borra todas las auditorías (pide confirmación)
  ./run.sh help              esta ayuda

Variables: LOKI_HOST, LOKI_PORT, LOKI_DATA, LOKI_RETENTION
EOF
}

need_python() {
  if ! command -v "$PYTHON" >/dev/null 2>&1; then
    echo "[!] No se encuentra $PYTHON" >&2
    exit 1
  fi
}

need_python

case "${1:-help}" in
  init)
    "$PYTHON" -m lokiforensic init
    ;;

  serve)
    shift || true
    exec "$PYTHON" -m lokiforensic serve --host "$HOST" --port "$PORT" "$@"
    ;;

  stop)
    pidfile="data/lokiforensic.pid"
    if [ -f "$pidfile" ]; then
      pid="$(cat "$pidfile" 2>/dev/null || true)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        for _ in $(seq 1 30); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
          kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pidfile"
        echo "Panel detenido (PID $pid)."
      else
        rm -f "$pidfile"
        echo "No había ninguna instancia activa (PID obsoleto eliminado)."
      fi
    else
      echo "No hay ninguna instancia registrada de LOKI_FORENSIC."
      echo "Si crees que sigue en marcha, comprueba: ss -ltnp | grep $PORT"
    fi
    ;;

  restart)
    shift || true
    "$0" stop
    exec "$PYTHON" -m lokiforensic serve --host "$HOST" --port "$PORT" "$@"
    ;;

  status)
    "$PYTHON" - "$HOST" "$PORT" <<'PY'
import json
import sys
import urllib.request

host, port = sys.argv[1], sys.argv[2]
url = f"http://{host}:{port}/"
try:
    with urllib.request.urlopen(url + "api/health", timeout=3) as response:
        data = json.loads(response.read().decode("utf-8"))
except Exception as exc:  # noqa: BLE001
    print(f"[--] El panel no responde en {url} ({exc})")
    raise SystemExit(1)

print(f"[OK] Panel en marcha en {url}")
print(f"     versión {data.get('version')} · {data.get('audits', 0)} auditorías · retención {data.get('retention')}")
PY
    ;;

  audit)
    if [ "$(id -u)" -eq 0 ]; then
      "$PYTHON" -m lokiforensic audit
    elif command -v sudo >/dev/null 2>&1; then
      tmp="$(mktemp)"
      trap 'rm -f "$tmp"' EXIT
      echo "[*] Se pedirá la contraseña de sudo para una auditoría completa…"
      sudo env PYTHONPATH="$PWD" "$PYTHON" -m lokiforensic collect --output "$tmp"
      "$PYTHON" -m lokiforensic import "$tmp"
    else
      echo "[!] sudo no está disponible; se hará una auditoría parcial." >&2
      "$PYTHON" -m lokiforensic audit
    fi
    ;;

  audit-partial)
    "$PYTHON" -m lokiforensic audit
    ;;

  doctor)
    "$PYTHON" -m lokiforensic doctor
    ;;

  prune)
    "$PYTHON" -m lokiforensic prune
    ;;

  reanalyze)
    "$PYTHON" -m lokiforensic reanalyze
    ;;

  geoip)
    shift || true
    "$PYTHON" tools/update_geoip.py "$@"
    ;;

  clear)
    read -r -p "¿Borrar TODAS las auditorías guardadas? [s/N] " answer
    if [[ "$answer" =~ ^[sSyY]$ ]]; then
      "$PYTHON" -m lokiforensic clear
    else
      echo "Cancelado."
    fi
    ;;

  help|-h|--help)
    usage
    ;;

  *)
    echo "Comando desconocido: $1" >&2
    echo >&2
    usage >&2
    exit 1
    ;;
esac

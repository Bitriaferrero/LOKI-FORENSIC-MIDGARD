"""CLI de LOKI_FORENSIC."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sys
from pathlib import Path

from . import analysis, collector, config, db, geoip, server


def _analyze_with_baseline(payload: dict) -> None:
    """Enriquece, compara con auditorías anteriores del host y analiza."""
    geoip.enrich(payload)
    previous = db.list_payloads(
        host=db.payload_host(payload),
        before=payload.get("started_at"),
        limit=config.RETENTION,
        exclude_id=payload.get("id"),
    )
    analysis.analyze(
        payload,
        baseline=analysis.build_baseline(previous),
        file_baseline=analysis.build_file_baseline(previous),
        reviewed_commands=db.allowlist_keys(db.payload_host(payload)),
        previous_payloads=previous,
    )


def cmd_init(_args: argparse.Namespace) -> int:
    config.ensure_dirs()
    db.init_db()
    print(f"Base de datos: {config.DB_PATH}")
    print(f"Directorio de datos: {config.DATA_DIR}")
    print(f"Retención: {config.RETENTION} auditorías por host")
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    def progress(percent: int, message: str) -> None:
        sys.stderr.write(f"\r[{percent:3d}%] {message:<55}")
        sys.stderr.flush()

    payload = collector.collect(progress=progress, mode=getattr(args, "mode", "local"))
    sys.stderr.write("\n")
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"JSON escrito en {output}")
    else:
        json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    path = Path(args.file)
    payload = json.loads(path.read_text(encoding="utf-8"))
    _analyze_with_baseline(payload)
    audit_id = db.save_audit(payload)
    risk = payload.get("risk") or {}
    print(f"Auditoría importada: {audit_id}")
    print(f"Riesgo: {risk.get('score', 0)}/100 ({risk.get('label', '')})")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    def progress(percent: int, message: str) -> None:
        sys.stderr.write(f"\r[{percent:3d}%] {message:<55}")
        sys.stderr.flush()

    payload = collector.collect(progress=progress, mode=getattr(args, "mode", "local"))
    sys.stderr.write("\n")
    _analyze_with_baseline(payload)
    audit_id = db.save_audit(payload)
    summary = payload.get("summary") or {}
    risk = payload.get("risk") or {}
    accounts = summary.get("accounts") or {}
    print(f"Auditoría guardada: {audit_id}")
    print(
        f"Cuentas: {accounts.get('total', 0)} · "
        f"humanas: {accounts.get('human', 0)} · "
        f"privilegiadas: {accounts.get('privileged', 0)}"
    )
    print(f"Hallazgos: {len(payload.get('findings') or [])}")
    print(f"Riesgo: {risk.get('score', 0)}/100 ({risk.get('label', '')})")
    if payload.get("partial"):
        print("Aviso: auditoría parcial (sin acceso a shadow/btmp).")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    return server.serve(host=args.host, port=args.port, open_browser=args.open)


def cmd_clear(_args: argparse.Namespace) -> int:
    deleted = db.delete_all()
    print(f"Auditorías eliminadas: {deleted}")
    return 0


def cmd_prune(_args: argparse.Namespace) -> int:
    db.prune_all()
    print(f"Retención aplicada: {config.RETENTION} por host")
    return 0


def cmd_reanalyze(_args: argparse.Namespace) -> int:
    audits = db.list_audits(limit=1000)
    updated = 0
    for meta in audits:
        payload = db.get_audit(meta["id"])
        if not payload:
            continue
        _analyze_with_baseline(payload)
        db.save_audit(payload)
        updated += 1
    print(f"Auditorías recalculadas: {updated}")
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    print("LOKI_FORENSIC · diagnóstico")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Proyecto: {config.BASE_DIR}")
    print(f"Datos: {config.DATA_DIR}")
    print(f"Retención: {config.RETENTION}")
    print()

    checks: list[tuple[str, bool, str]] = []
    checks.append(("python3 >= 3.10", sys.version_info >= (3, 10), sys.version.split()[0]))
    for command in ("last", "who", "ss", "ip", "journalctl", "systemctl"):
        path = shutil.which(command)
        checks.append((command, bool(path), path or "no encontrado"))
    checks.append(("sudo", bool(shutil.which("sudo")), shutil.which("sudo") or "no encontrado"))
    checks.append(("root", os.geteuid() == 0, f"euid={os.geteuid()}"))

    for path in ("/etc/passwd", "/etc/group", "/etc/shadow", "/var/log/wtmp",
                 "/var/log/btmp", "/var/log/lastlog"):
        target = Path(path)
        readable = False
        try:
            with target.open("rb"):
                readable = True
        except (OSError, PermissionError):
            readable = False
        checks.append((path, target.exists(), "legible" if readable else "sin permisos"))

    for name, ok, detail in checks:
        mark = "OK " if ok else "!! "
        print(f"[{mark}] {name:<20} {detail}")

    print()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((config.HOST, config.PORT))
        print(f"[OK ] puerto {config.PORT} libre en {config.HOST}")
    except OSError as exc:
        print(f"[!!] puerto {config.PORT} no disponible: {exc}")
    finally:
        sock.close()

    print()
    print("Nota: para auditoría completa ejecuta `sudo ./run.sh audit` o usa el")
    print("botón de auditoría con contraseña sudo en el panel.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokiforensic",
        description="LOKI_FORENSIC · auditoría local de cuentas y estado",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="crea la base de datos y directorios")
    init.set_defaults(func=cmd_init)

    collect = sub.add_parser("collect", help="recolecta y emite JSON")
    collect.add_argument("--output", "-o", help="fichero JSON de salida")
    collect.add_argument(
        "--mode",
        default="local",
        choices=["local", "ssh"],
        help="origen de la auditoría (local o ssh)",
    )
    collect.set_defaults(func=cmd_collect)

    import_cmd = sub.add_parser("import", help="importa un JSON de auditoría")
    import_cmd.add_argument("file")
    import_cmd.set_defaults(func=cmd_import)

    audit = sub.add_parser("audit", help="recolecta y guarda en la base de datos")
    audit.set_defaults(func=cmd_audit)

    serve = sub.add_parser("serve", help="arranca el panel web")
    serve.add_argument("--host", default=config.HOST)
    serve.add_argument("--port", type=int, default=config.PORT)
    serve.add_argument("--open", action="store_true", help="abre el navegador")
    serve.set_defaults(func=cmd_serve)

    clear = sub.add_parser("clear", help="borra todas las auditorías")
    clear.set_defaults(func=cmd_clear)

    prune = sub.add_parser("prune", help="aplica la retención configurada")
    prune.set_defaults(func=cmd_prune)

    reanalyze = sub.add_parser(
        "reanalyze", help="recalcula hallazgos y riesgo de las auditorías guardadas"
    )
    reanalyze.set_defaults(func=cmd_reanalyze)

    doctor = sub.add_parser("doctor", help="comprueba dependencias y permisos")
    doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config.ensure_dirs()
    db.init_db()
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())

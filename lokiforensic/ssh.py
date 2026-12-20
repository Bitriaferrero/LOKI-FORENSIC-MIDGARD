"""Transporte SSH para auditorías remotas.

Usa el cliente `ssh` del sistema (sin dependencias externas). El colector se
envía en un tar.gz por stdin, se ejecuta en un directorio temporal remoto y se
elimina al terminar. Las contraseñas viven solo en memoria y en el entorno del
proceso `ssh`; el script askpass no contiene ningún secreto.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import re
import select
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import config

Progress = Callable[[int, str], None]

_HOST_RE = re.compile(r"^[A-Za-z0-9._:%-]+$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class SSHError(RuntimeError):
    """Error de conexión, autenticación o ejecución remota."""


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _note(progress: Progress | None, percent: int, message: str) -> None:
    if progress:
        try:
            progress(percent, message)
        except Exception:  # noqa: BLE001 - el progreso no debe romper la auditoría
            pass


def validate_target(user: str, host: str, port: int | str) -> tuple[str, str, int]:
    """Valida usuario, host y puerto para evitar inyección de opciones/Shell."""
    user = str(user or "").strip()
    host = str(host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not user or user.startswith("-") or not _USER_RE.match(user):
        raise SSHError(
            "Usuario SSH no válido. Usa solo letras, números, punto, guion y "
            "guion bajo."
        )
    if not host or host.startswith("-") or not _HOST_RE.match(host):
        raise SSHError(
            "Host o IP no válido. Usa una IP o un nombre DNS sin espacios ni "
            "caracteres de Shell."
        )
    try:
        port_number = int(port)
    except (TypeError, ValueError) as exc:
        raise SSHError("Puerto SSH no válido.") from exc
    if not 1 <= port_number <= 65535:
        raise SSHError("El puerto SSH debe estar entre 1 y 65535.")
    return user, host, port_number


def _package_archive() -> bytes:
    root = config.BASE_DIR / "lokiforensic"
    if not root.is_dir():
        raise SSHError("No se encontró el paquete lokiforensic para enviar al equipo remoto.")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted(root.glob("*.py")):
            archive.add(str(path), arcname=f"lokiforensic/{path.name}")
    return buffer.getvalue()


@contextlib.contextmanager
def _askpass_env(password: str):
    """Crea un askpass temporal sin secreto y expone la contraseña por entorno."""
    directory = tempfile.mkdtemp(prefix="lokiforensic-ssh-")
    script = Path(directory) / "askpass.sh"
    try:
        script.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$LOKI_SSH_PASSWORD"\n',
            encoding="utf-8",
        )
        script.chmod(0o700)
        env = os.environ.copy()
        env["SSH_ASKPASS"] = str(script)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["LOKI_SSH_PASSWORD"] = password
        env.setdefault("DISPLAY", ":0")
        yield env
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _run(
    args: list[str],
    *,
    password: str,
    input_bytes: bytes | None = None,
    timeout: int,
) -> subprocess.CompletedProcess[bytes]:
    if password:
        context = _askpass_env(password)
    else:
        context = contextlib.nullcontext(os.environ.copy())
    try:
        with context as env:
            return subprocess.run(
                args,
                input=input_bytes,
                capture_output=True,
                timeout=timeout,
                env=env,
            )
    except subprocess.TimeoutExpired as exc:
        raise SSHError("La operación SSH superó el tiempo máximo.") from exc
    except FileNotFoundError as exc:
        raise SSHError(
            f"No se encontró el cliente SSH (`{config.SSH_BINARY}`). Instala "
            "OpenSSH o define LOKI_SSH_BIN."
        ) from exc


def _ssh_command(
    user: str, host: str, port: int, password: str, tty: bool = False
) -> list[str]:
    try:
        config.SSH_KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    strict = "yes" if config.SSH_STRICT_HOST_KEY else "accept-new"
    options = [
        "-tt" if tty else "-T",
        "-o",
        "LogLevel=ERROR",
        "-o",
        f"StrictHostKeyChecking={strict}",
        "-o",
        f"UserKnownHostsFile={config.SSH_KNOWN_HOSTS}",
        "-o",
        f"ConnectTimeout={config.SSH_CONNECT_TIMEOUT}",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=4",
        "-o",
        "NumberOfPasswordPrompts=1",
    ]
    if password:
        options += [
            "-o",
            "BatchMode=no",
            "-o",
            "PreferredAuthentications=password,keyboard-interactive",
        ]
    else:
        options += ["-o", "BatchMode=yes"]
    return [config.SSH_BINARY, *options, "-p", str(port), f"{user}@{host}"]


def _tail(data: bytes, limit: int = 700) -> str:
    text = data.decode("utf-8", "replace").strip()
    if len(text) > limit:
        text = "…" + text[-limit:]
    return text


def _remote_script(script: str) -> str:
    """Ejecuta un script POSIX aunque el shell de login sea fish/csh.

    El servidor SSH entrega el comando al shell del usuario. Para no depender
    de su sintaxis, se codifica el script en base64 y se ejecuta con `sh -c`
    mediante sustitución de comandos. Así se conserva además la entrada
    estándar (necesaria para el tar y para `sudo -S`).
    """
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return f"""sh -c 'eval "$(printf %s {encoded} | base64 -d)"'"""


def _exec(
    ssh_command: list[str],
    password: str,
    remote_command: str,
    *,
    input_bytes: bytes | None = None,
    timeout: int,
    what: str,
) -> subprocess.CompletedProcess[bytes]:
    proc = _run(
        ssh_command + [remote_command],
        password=password,
        input_bytes=input_bytes,
        timeout=timeout,
    )
    if proc.returncode != 0:
        detail = _tail(proc.stderr) or _tail(proc.stdout)
        if proc.returncode == 255:
            raise SSHError(
                "No se pudo conectar por SSH. Comprueba la IP, el usuario, la "
                "contraseña y que sshd esté activo en el equipo remoto."
                + (f" Detalle: {detail}" if detail else "")
            )
        raise SSHError(
            f"Falló el {what} en el equipo remoto."
            + (f" Detalle: {detail}" if detail else "")
        )
    return proc


SUDO_READY = b"__LOKI_SUDO_READY__"


def _run_pty(
    args: list[str],
    *,
    password: str,
    input_bytes: bytes | None,
    timeout: int,
    marker: bytes = SUDO_READY,
) -> subprocess.CompletedProcess[bytes]:
    """Ejecuta SSH con PTY y entrega la contraseña tras desactivar el eco.

    Algunos `sudo` exigen una terminal (`requiretty`). En ese caso se abre un
    PTY, el script remoto desactiva el eco, imprime un marcador y solo entonces
    se envía la contraseña. Así `sudo -S` la recibe sin que quede reflejada en
    la salida.
    """
    if password:
        context = _askpass_env(password)
    else:
        context = contextlib.nullcontext(os.environ.copy())
    with context as env:
        try:
            proc = subprocess.Popen(
                args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )
        except FileNotFoundError as exc:
            raise SSHError(
                f"No se encontró el cliente SSH (`{config.SSH_BINARY}`). Instala "
                "OpenSSH o define LOKI_SSH_BIN."
            ) from exc

        output = bytearray()
        deadline = time.time() + timeout
        try:
            found = False
            while time.time() < deadline:
                wait = min(0.5, max(0.1, deadline - time.time()))
                ready, _, _ = select.select([proc.stdout], [], [], wait)
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk
                if marker in output:
                    found = True
                    break

            if found and input_bytes:
                try:
                    proc.stdin.write(input_bytes)
                    proc.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass
            try:
                proc.stdin.close()
            except OSError:
                pass

            while time.time() < deadline:
                wait = min(0.5, max(0.1, deadline - time.time()))
                ready, _, _ = select.select([proc.stdout], [], [], wait)
                if not ready:
                    if proc.poll() is not None:
                        break
                    continue
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk

            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                raise SSHError("La operación SSH con PTY superó el tiempo máximo.")
            return subprocess.CompletedProcess(
                args, proc.returncode, bytes(output), b""
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass


def _sudo_kind(detail: str) -> str:
    low = detail.lower()
    if (
        "must have a tty" in low
        or "terminal is required" in low
        or "a terminal is required" in low
        or "a tty is required" in low
        or "no tty" in low
        or "no tty present" in low
        or "se requiere una terminal" in low
    ):
        return "tty"
    if (
        "incorrect password" in low
        or "sorry, try again" in low
        or "authentication failure" in low
        or "no password was provided" in low
        or "a password is required" in low
        or "contraseña incorrecta" in low
        or "se requiere una contraseña" in low
    ):
        return "auth"
    if (
        "not in the sudoers" in low
        or "not allowed to execute" in low
        or "is not allowed" in low
        or "no está en el archivo sudoers" in low
        or "no puede ejecutar" in low
    ):
        return "forbidden"
    return "other"


def _sudo_failure(kind: str, detail: str) -> str:
    if kind == "auth":
        return (
            "La contraseña sudo remota no es correcta. Debe ser la del usuario "
            "SSH en ese equipo (la misma que usas con `sudo su`)."
        )
    if kind == "forbidden":
        return (
            "El usuario remoto no puede ejecutar el colector con sudo. Revisa "
            "/etc/sudoers o desmarca «sudo remoto» para una auditoría parcial."
        )
    return (
        "No se pudo validar sudo en el equipo remoto."
        + (f" Detalle: {detail}" if detail else "")
    )


def _sudo_probe(
    ssh_command: list[str],
    password: str,
    sudo_password: str,
    remote_dir: str,
    *,
    timeout: int,
) -> str:
    """Comprueba si sudo funciona sin contraseña, con contraseña o con PTY."""
    quoted = shlex.quote(remote_dir)
    no_pass = _run(
        ssh_command
        + [_remote_script(f"export LC_ALL=C; cd {quoted} && sudo -n -p '' id -u")],
        password=password,
        timeout=timeout,
    )
    if no_pass.returncode == 255:
        detail = _tail(no_pass.stderr) or _tail(no_pass.stdout)
        raise SSHError(
            "No se pudo conectar por SSH. Comprueba la IP, el usuario, la "
            "contraseña y que sshd esté activo en el equipo remoto."
            + (f" Detalle: {detail}" if detail else "")
        )
    if no_pass.returncode == 0 and no_pass.stdout.strip().endswith(b"0"):
        return "nopasswd"

    with_pass = _run(
        ssh_command
        + [_remote_script(f"export LC_ALL=C; cd {quoted} && sudo -S -p '' id -u")],
        password=password,
        input_bytes=(sudo_password + "\n").encode("utf-8"),
        timeout=timeout,
    )
    if with_pass.returncode == 255:
        detail = _tail(with_pass.stderr) or _tail(with_pass.stdout)
        raise SSHError(
            "No se pudo conectar por SSH. Comprueba la IP, el usuario, la "
            "contraseña y que sshd esté activo en el equipo remoto."
            + (f" Detalle: {detail}" if detail else "")
        )
    if with_pass.returncode == 0 and with_pass.stdout.strip().endswith(b"0"):
        return "password"

    detail = _tail(with_pass.stderr) or _tail(with_pass.stdout)
    kind = _sudo_kind(detail)
    if kind == "tty":
        return "pty"
    raise SSHError(_sudo_failure(kind, detail))


def _sudo_probe_pty(
    ssh_command: list[str],
    password: str,
    sudo_password: str,
    remote_dir: str,
    *,
    timeout: int,
) -> None:
    quoted = shlex.quote(remote_dir)
    script = (
        f"export LC_ALL=C; cd {quoted} || exit 1; "
        "stty -echo 2>/dev/null || exit 90; "
        "printf '__LOKI_SUDO_READY__\\n'; "
        "sudo -S -p '' id -u; "
        "rc=$?; stty echo 2>/dev/null; exit $rc"
    )
    proc = _run_pty(
        ssh_command + [_remote_script(script)],
        password=password,
        input_bytes=(sudo_password + "\n").encode("utf-8"),
        timeout=timeout,
    )
    after = proc.stdout.split(SUDO_READY, 1)[-1]
    if proc.returncode == 0 and b"0" in after:
        return
    detail = _tail(proc.stdout)
    if sudo_password:
        detail = detail.replace(sudo_password, "***")
    raise SSHError(_sudo_failure(_sudo_kind(detail), detail))


def _exec_pty(
    ssh_command: list[str],
    password: str,
    remote_command: str,
    *,
    input_bytes: bytes | None = None,
    timeout: int,
    what: str,
) -> subprocess.CompletedProcess[bytes]:
    proc = _run_pty(
        ssh_command + [remote_command],
        password=password,
        input_bytes=input_bytes,
        timeout=timeout,
    )
    if proc.returncode != 0:
        detail = _tail(proc.stdout)
        if input_bytes:
            secret = input_bytes.decode("utf-8", "replace")
            if secret.endswith("\n"):
                secret = secret[:-1]
            if secret:
                detail = detail.replace(secret, "***")
        if proc.returncode == 255:
            raise SSHError(
                "No se pudo conectar por SSH. Comprueba la IP, el usuario, la "
                "contraseña y que sshd esté activo en el equipo remoto."
                + (f" Detalle: {detail}" if detail else "")
            )
        raise SSHError(
            f"Falló el {what} en el equipo remoto."
            + (f" Detalle: {detail}" if detail else "")
        )
    return proc


def _parse_metadata(output: bytes) -> dict[str, str]:
    metadata: dict[str, str] = {}
    for line in output.decode("utf-8", "replace").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep:
            metadata[key] = value
    return metadata


def collect_remote(
    user: str,
    host: str,
    port: int | str,
    password: str | None,
    sudo_password: str | None = None,
    sudo_requested: bool = True,
    progress: Progress | None = None,
) -> dict[str, Any]:
    """Ejecuta el colector en un equipo remoto y devuelve su payload."""
    user, host, port = validate_target(user, host, port)
    password = password or ""
    sudo_password = password if sudo_password is None else str(sudo_password)

    ssh_command = _ssh_command(user, host, port, password)
    remote_dir: str | None = None
    archive = _package_archive()

    try:
        _note(progress, 4, f"Conectando por SSH con {user}@{host}:{port}")
        upload_command = (
            'DIR=$(mktemp -d) || exit 11; '
            'tar -xzf - -C "$DIR" || { rm -rf "$DIR"; exit 12; }; '
            "printf 'DIR=%s\\n' \"$DIR\"; "
            "printf 'UID=%s\\n' \"$(id -u)\"; "
            "if command -v sudo >/dev/null 2>&1; then echo SUDO=yes; "
            "else echo SUDO=no; fi"
        )
        uploaded = _exec(
            ssh_command,
            password,
            _remote_script(upload_command),
            input_bytes=archive,
            timeout=config.SSH_CONNECT_TIMEOUT + 60,
            what="envío del colector",
        )
        metadata = _parse_metadata(uploaded.stdout)
        remote_dir = metadata.get("DIR", "").strip()
        if not remote_dir:
            raise SSHError("El equipo remoto no creó el directorio temporal.")
        try:
            remote_uid = int(metadata.get("UID", "1000"))
        except ValueError:
            remote_uid = 1000
        has_sudo = metadata.get("SUDO") == "yes"

        use_sudo = bool(sudo_requested and remote_uid != 0)
        if use_sudo and not has_sudo:
            raise SSHError(
                "El usuario remoto no tiene sudo disponible. Desmarca «usar "
                "sudo remoto» para lanzar una auditoría parcial."
            )
        if use_sudo and not sudo_password:
            raise SSHError(
                "Indica la contraseña de sudo remota o desmarca «usar sudo "
                "remoto»."
            )

        sudo_mode = "none"
        if use_sudo:
            _note(progress, 14, "Comprobando sudo remoto")
            sudo_mode = _sudo_probe(
                ssh_command,
                password,
                sudo_password,
                remote_dir,
                timeout=config.SSH_CONNECT_TIMEOUT + 30,
            )
            if sudo_mode == "pty":
                _note(progress, 18, "Sudo remoto exige terminal; usando PTY")
                _sudo_probe_pty(
                    _ssh_command(user, host, port, password, tty=True),
                    password,
                    sudo_password,
                    remote_dir,
                    timeout=config.SSH_CONNECT_TIMEOUT + 30,
                )
            _note(
                progress,
                22,
                "Colector enviado; ejecutando auditoría remota con sudo"
                + (" (sin contraseña)" if sudo_mode == "nopasswd" else ""),
            )
        else:
            _note(
                progress,
                22,
                "Colector enviado; ejecutando auditoría remota sin sudo",
            )

        quoted_dir = shlex.quote(remote_dir)
        if sudo_mode == "pty":
            remote_command = (
                f"export LC_ALL=C; cd {quoted_dir} || exit 1; "
                "stty -echo 2>/dev/null || exit 90; "
                "printf '__LOKI_SUDO_READY__\\n'; "
                f"sudo -S -p '' env PYTHONPATH={quoted_dir} "
                "python3 -m lokiforensic collect --mode ssh; "
                "rc=$?; stty echo 2>/dev/null; exit $rc"
            )
            result = _exec_pty(
                _ssh_command(user, host, port, password, tty=True),
                password,
                _remote_script(remote_command),
                input_bytes=(sudo_password + "\n").encode("utf-8"),
                timeout=config.COLLECTOR_TIMEOUT + 60,
                what="colector remoto",
            )
            raw = result.stdout.decode("utf-8", "replace")
            if "__LOKI_SUDO_READY__" in raw:
                raw = raw.split("__LOKI_SUDO_READY__", 1)[1]
        else:
            if sudo_mode == "nopasswd":
                remote_command = (
                    f"export LC_ALL=C; cd {quoted_dir} && sudo -n -p '' env "
                    f"PYTHONPATH={quoted_dir} python3 -m lokiforensic collect --mode ssh"
                )
                stdin = None
            elif sudo_mode == "password":
                remote_command = (
                    f"export LC_ALL=C; cd {quoted_dir} && sudo -S -p '' env "
                    f"PYTHONPATH={quoted_dir} python3 -m lokiforensic collect --mode ssh"
                )
                stdin = (sudo_password + "\n").encode("utf-8")
            else:
                remote_command = (
                    f"cd {quoted_dir} && "
                    f"PYTHONPATH={quoted_dir} python3 -m lokiforensic collect --mode ssh"
                )
                stdin = None
            result = _exec(
                ssh_command,
                password,
                _remote_script(remote_command),
                input_bytes=stdin,
                timeout=config.COLLECTOR_TIMEOUT + 60,
                what="colector remoto",
            )
            raw = result.stdout.decode("utf-8", "replace")

        start = raw.find("{")
        end = raw.rfind("}")
        if start < 0 or end <= start:
            detail = _tail(result.stderr) or raw.strip()[:300]
            raise SSHError(
                "El colector remoto no devolvió JSON válido."
                + (f" Detalle: {detail}" if detail else "")
            )
        try:
            payload = json.loads(raw[start : end + 1])
        except json.JSONDecodeError as exc:
            raise SSHError(
                "No se pudo interpretar el JSON devuelto por el equipo remoto."
            ) from exc
        if not isinstance(payload, dict) or not payload.get("host"):
            raise SSHError("El equipo remoto devolvió una auditoría incompleta.")

        payload["mode"] = "ssh"
        payload["sudo"] = use_sudo
        payload["remote"] = {
            "user": user,
            "host": host,
            "port": port,
            "sudo": use_sudo,
            "hostname": (payload.get("host") or {}).get("hostname"),
            "fqdn": (payload.get("host") or {}).get("fqdn"),
            "connected_at": _now(),
        }
        _note(progress, 92, "Auditoría remota recibida; analizando resultados")
        return payload
    finally:
        if remote_dir:
            with contextlib.suppress(Exception):
                _run(
                    ssh_command + [_remote_script(f"rm -rf {shlex.quote(remote_dir)}")],
                    password=password,
                    timeout=15,
                )

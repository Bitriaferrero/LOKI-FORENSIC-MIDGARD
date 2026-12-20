"""Colector local de cuentas, autenticación y estado del equipo.

Diseñado para funcionar sin privilegios (auditoría parcial) o con sudo/root
(auditoría completa). Nunca exporta hashes de contraseñas: solo metadatos.
"""

from __future__ import annotations

import base64
import glob
import grp
import gzip
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from . import config, geoip

NOW = lambda: datetime.now().astimezone()
LOGIN_SHELLS_BAD = {
    "/usr/bin/git-shell",
    "/usr/bin/nologin",
    "/sbin/nologin",
    "/usr/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/sync",
    "/sbin/shutdown",
    "/sbin/halt",
    "/usr/sbin/shutdown",
    "/usr/sbin/halt",
}
SUDO_GROUPS = {"sudo", "wheel", "admin"}
SEVERITY_ORDER = {"crítica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}
SUSPICIOUS_PATH_PREFIXES = ("/home/", "/tmp/", "/var/tmp/", "/dev/shm/", "/opt/", "/srv/")
DANGEROUS_CAPABILITIES = {
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_sys_module",
    "cap_dac_read_search",
    "cap_dac_override",
    "cap_chown",
    "cap_fowner",
    "cap_bpf",
    "cap_perfmon",
    "cap_net_admin",
    "cap_net_raw",
}
MAX_INTEGRITY_ITEMS = 2000
MAX_PROCESSES = 1500
MAX_CONNECTIONS = 800

# Límites de las secciones forenses generales.
MAX_HISTORY_FILES = 40
MAX_HISTORY_BYTES = 2 * 1024 * 1024
MAX_HISTORY_LINES = 120000
MAX_HISTORY_MATCHES = 400
MAX_ENV_FILES = 100
MAX_AUTORUN_FILES = 600
MAX_FILES_RECENT = 800
MAX_FILES_EXEC = 800
MAX_FILES_PERM = 700
MAX_FILES_RARE = 400
MAX_FILES_LARGE = 250
MAX_EXIF_FILES = 120
MAX_SCANNER_OUTPUT = 4000
MAX_SHELL_COMMAND = 320

SHELL_HISTORY_NAMES = {
    ".bash_history": "bash",
    ".zsh_history": "zsh",
    ".sh_history": "sh",
    ".history": "sh",
    ".local/share/fish/fish_history": "fish",
    ".python_history": "python",
}
SKIP_HISTORY_NAMES = {
    ".mysql_history",
    ".psql_history",
    ".sqlite_history",
    ".node_repl_history",
    ".lesshst",
    ".viminfo",
}

# Patrones de alto valor forense. Se aplican a historiales y ficheros de
# arranque; nunca se ejecuta ninguna línea.
SHELL_SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "descarga_ejecucion",
        re.compile(
            r"(?i)\b(curl|wget|fetch)\b[^|;\n]*(\||>)\s*(sudo\s+)?"
            r"(ba|z|k)?sh\b"
        ),
    ),
    (
        "descarga_ejecucion",
        re.compile(
            r"(?i)\b(curl|wget|fetch)\b[^|;\n]*\|\s*"
            r"(python|python3|perl|ruby|php|node)\b"
        ),
    ),
    (
        "reverse_shell",
        re.compile(
            r"(?i)(/dev/tcp/|/dev/udp/|\bnc\s+[^;\n]*\s-e\s+|"
            r"\bncat\s+[^;\n]*\s-e\s+|\bsocat\s+[^;\n]*exec:|"
            r"\b(ba|z)?sh\s+-i\s+>&|\bmkfifo\b[^;\n]*\bnc\b)"
        ),
    ),
    (
        "shell_oculta",
        re.compile(
            r"(?i)(base64\s+(-d|--decode)[^|;\n]*\|\s*(ba|z)?sh|"
            r"xxd\s+-r[^|;\n]*\|\s*(ba|z)?sh|"
            r"eval\s*\([^)]*(base64|fromCharCode|atob))"
        ),
    ),
    (
        "ejecucion_temporal",
        re.compile(
            r"(?i)(chmod\s+\+x\s+[^;\n]*(/tmp/|/var/tmp/|/dev/shm/)|"
            r"(/tmp/|/var/tmp/|/dev/shm/)[^\s;|&]*\s+(&|;|$))"
        ),
    ),
    (
        "borrado_historial",
        re.compile(
            r"(?i)(history\s+-c|unset\s+HISTFILE|export\s+HISTSIZE=0|"
            r"rm\s+[^;\n]*(\.bash_history|\.zsh_history|fish_history))"
        ),
    ),
    (
        "persistencia",
        re.compile(
            r"(?i)(crontab\s+-|systemctl\s+(--user\s+)?enable|"
            r"at\s+now|schtasks|/etc/cron|rc\.local|"
            r"\.config/autostart|systemd/user)"
        ),
    ),
    (
        "claves_ssh",
        re.compile(
            r"(?i)(cat\s+[^;\n]*(id_rsa|id_ed25519|id_ecdsa)|"
            r"ssh-keygen|authorized_keys|ssh-copy-id|"
            r"cat\s+[^;\n]*\.ssh/)"
        ),
    ),
    (
        "mineria",
        re.compile(
            r"(?i)(xmrig|stratum\+tcp|minerd|cpuminer|nicehash|"
            r"monero|randomx)"
        ),
    ),
    (
        "exfiltracion",
        re.compile(
            r"(?i)(tar\s+[^;\n]*\|\s*(curl|nc|ssh)|"
            r"base64\s+[^;\n]*\|\s*(curl|nc)|"
            r"scp\s+[^;\n]*@|rsync\s+[^;\n]*@)"
        ),
    ),
    (
        "powershell",
        re.compile(
            r"(?i)(powershell|pwsh)[^;\n]*"
            r"(-enc|-encodedcommand|-nop|-noprofile|-w\s+hidden|"
            r"downloadstring|invoke-expression|iex)"
        ),
    ),
)

SECRET_NAME_RE = re.compile(
    r"(?i)(pass(word|wd)?|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|credential|auth|bearer|cookie|session|"
    r"client[_-]?secret|refresh[_-]?token)"
)
SECRET_FLAG_RE = re.compile(
    r"(?i)((?:--?(?:password|passwd|pass|token|secret|api[_-]?key|"
    r"apikey|access[_-]?key|authorization|client[_-]?secret)"
    r"(?:=|\s+)))(\S+)"
)
SECRET_KEYVALUE_RE = re.compile(
    r"(?i)((?:password|passwd|pass|token|secret|api[_-]?key|"
    r"apikey|access[_-]?key|authorization|bearer|cookie|session)"
    r"\s*[=:]\s*)(\S+)"
)
SSHPASS_RE = re.compile(r"(?i)(sshpass\s+-p\s*)(\S+)")
CURL_USER_RE = re.compile(
    r"(?i)((?:curl|wget)\b[^;|&\n]*?(?:-u|--user)\s+)(\S+)"
)
TOKEN_VALUE_RE = re.compile(
    r"(?i)\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
URL_USERINFO_RE = re.compile(
    r"(?i)([a-z][a-z0-9+.-]*://)([^/@\s:]+)(?::[^@/\s]*)?@"
)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

PRUNE_DIR_NAMES = {
    ".cache",
    "node_modules",
    ".git",
    "Steam",
    "steamapps",
    ".local/share/Trash",
    "Trash",
    "venv",
    ".venv",
    "__pycache__",
    "snap",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    "chrome-profile",
    "target",
    "build",
    "dist",
}

RARE_DOUBLE_EXTENSIONS = (
    ".jpg.exe", ".jpeg.exe", ".png.exe", ".gif.exe", ".pdf.exe",
    ".txt.exe", ".doc.exe", ".docx.exe", ".xls.exe", ".xlsx.exe",
    ".zip.exe", ".rar.exe", ".7z.exe", ".mp3.exe", ".mp4.exe",
    ".jpg.sh", ".jpeg.sh", ".png.sh", ".pdf.sh", ".txt.sh",
    ".doc.sh", ".xls.sh", ".zip.sh", ".jpg.js", ".png.js",
    ".pdf.js", ".txt.js", ".doc.js", ".xls.js", ".zip.js",
    ".jpg.scr", ".png.scr", ".pdf.scr", ".txt.scr",
    ".jpg.bat", ".png.bat", ".pdf.bat", ".txt.bat",
    ".jpg.cmd", ".png.cmd", ".pdf.cmd", ".txt.cmd",
)
RARE_BIDI_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
}
SHM_NOISE_RE = re.compile(
    r"/(?:u\d+-)?(?:Shm_[0-9a-f]+|ValveIPCSharedObj-[^/]+|\.org\.chromium\.[^/]+)$"
)


def _shm_noise(path: str) -> bool:
    """Descarta segmentos de memoria compartida que no son ejecutables reales."""
    return bool(SHM_NOISE_RE.search(path)) or path.endswith((".shm", ".shm.tmp"))


def iso_now() -> str:
    return NOW().isoformat(timespec="seconds")


def ts_to_iso(value: float | int | None) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(float(value)).astimezone().isoformat(
            timespec="seconds"
        )
    except (OverflowError, OSError, ValueError):
        return None


def run(
    cmd: list[str], timeout: int = 20, input_text: str | None = None
) -> tuple[int, str, str]:
    env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"comando no encontrado: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"tiempo de espera agotado: {' '.join(cmd)}"
    except Exception as exc:  # noqa: BLE001 - el colector nunca debe caerse
        return 1, "", str(exc)


def read_privileged_text(path: str | Path) -> tuple[str | None, str]:
    target = Path(path)
    try:
        return target.read_text(errors="replace"), "directo"
    except FileNotFoundError:
        return None, "no existe"
    except PermissionError:
        pass
    except OSError as exc:
        return None, str(exc)

    rc, out, err = run(["sudo", "-n", "cat", str(target)], timeout=6)
    if rc == 0:
        return out, "sudo -n"
    return None, "sin permisos"


def read_privileged_bytes(path: str | Path) -> tuple[bytes | None, str]:
    target = Path(path)
    try:
        return target.read_bytes(), "directo"
    except FileNotFoundError:
        return None, "no existe"
    except PermissionError:
        pass
    except OSError as exc:
        return None, str(exc)

    try:
        proc = subprocess.run(
            ["sudo", "-n", "cat", str(target)],
            capture_output=True,
            timeout=6,
        )
        if proc.returncode == 0:
            return proc.stdout, "sudo -n"
    except Exception:  # noqa: BLE001
        pass
    return None, "sin permisos"


def _add_error(errors: list[dict[str, str]], section: str, message: str) -> None:
    errors.append({"section": section, "message": message})


def collect_host() -> dict[str, Any]:
    osr: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                osr[key.strip()] = value.strip().strip('"')
    except OSError:
        pass

    boot_ts = None
    try:
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                boot_ts = int(line.split()[1])
                break
    except OSError:
        pass

    uptime = None
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError):
        pass

    try:
        current_user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        current_user = str(os.geteuid())

    return {
        "hostname": socket.gethostname(),
        "fqdn": socket.getfqdn(),
        "os_name": osr.get("PRETTY_NAME") or platform.platform(),
        "os_id": osr.get("ID", ""),
        "os_like": osr.get("ID_LIKE", ""),
        "os_version": osr.get("VERSION_ID", ""),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "boot_time": ts_to_iso(boot_ts),
        "uptime_seconds": uptime,
        "python": platform.python_version(),
        "euid": os.geteuid(),
        "is_root": os.geteuid() == 0,
        "user": current_user,
    }


def collect_accounts(
    errors: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    passwd_entries: dict[str, dict[str, Any]] = {}
    try:
        for line in Path("/etc/passwd").read_text(errors="replace").splitlines():
            fields = line.split(":")
            if len(fields) < 7:
                continue
            try:
                uid, gid = int(fields[2]), int(fields[3])
            except ValueError:
                continue
            passwd_entries[fields[0]] = {
                "username": fields[0],
                "uid": uid,
                "gid": gid,
                "gecos": fields[4],
                "home": fields[5],
                "shell": fields[6],
            }
    except OSError as exc:
        _add_error(errors, "accounts", f"No se pudo leer /etc/passwd: {exc}")

    groups: list[dict[str, Any]] = []
    gid_to_name: dict[int, str] = {}
    user_groups: dict[str, list[str]] = {}
    try:
        for line in Path("/etc/group").read_text(errors="replace").splitlines():
            fields = line.split(":")
            if len(fields) < 4:
                continue
            try:
                gid = int(fields[2])
            except ValueError:
                continue
            members = [m for m in fields[3].split(",") if m]
            gid_to_name[gid] = fields[0]
            groups.append({"name": fields[0], "gid": gid, "members": members})
            for member in members:
                user_groups.setdefault(member, []).append(fields[0])
    except OSError as exc:
        _add_error(errors, "groups", f"No se pudo leer /etc/group: {exc}")

    accounts: list[dict[str, Any]] = []
    for username, entry in passwd_entries.items():
        shell = entry["shell"]
        shell_valid = shell not in LOGIN_SHELLS_BAD and bool(shell)
        uid = entry["uid"]
        if uid == 0:
            account_type = "root"
        elif uid >= 1000 and uid < 65534 and shell_valid:
            account_type = "human"
        elif uid >= 1000 and uid < 65534:
            account_type = "service"
        else:
            account_type = "system"

        home = entry["home"]
        home_exists = bool(home) and Path(home).is_dir()
        home_mode = None
        home_owner = None
        if home_exists:
            try:
                st = Path(home).stat()
                home_mode = oct(stat.S_IMODE(st.st_mode))
                home_owner = st.st_uid
            except OSError:
                pass

        primary_group = gid_to_name.get(entry["gid"], str(entry["gid"]))
        groups_for_user = sorted(set(user_groups.get(username, []) + [primary_group]))
        accounts.append(
            {
                **entry,
                "primary_group": primary_group,
                "groups": groups_for_user,
                "account_type": account_type,
                "shell_valid": shell_valid,
                "shell_exists": bool(shell) and Path(shell).exists(),
                "home_exists": home_exists,
                "home_mode": home_mode,
                "home_owner": home_owner,
                "password_state": "unknown",
                "password_algo": None,
                "password_last_change": None,
                "password_age_days": None,
                "password_min_days": None,
                "password_max_days": None,
                "password_warn_days": None,
                "password_inactive_days": None,
                "password_expire_date": None,
                "password_expired": False,
                "locked": False,
                "sudo": uid == 0,
                "sudo_nopasswd": False,
                "sudo_rules": [],
                "ssh_keys": [],
                "ssh_keys_count": 0,
                "ssh_dir_mode": None,
                "ssh_keys_mode": None,
                "ssh_keys_owner": None,
                "last_login": None,
                "last_login_ip": None,
                "last_login_tty": None,
                "login_count": 0,
                "stale": False,
                "findings": [],
                "findings_count": 0,
            }
        )

    accounts.sort(key=lambda a: (a["uid"], a["username"]))
    return accounts, groups


def _password_algorithm(password_hash: str) -> str:
    if not password_hash:
        return "vacía"
    if password_hash.startswith("$y$"):
        return "yescrypt"
    if password_hash.startswith("$6$"):
        return "SHA-512"
    if password_hash.startswith("$5$"):
        return "SHA-256"
    if password_hash.startswith("$2"):
        return "bcrypt"
    if password_hash.startswith("$1$"):
        return "MD5"
    if password_hash.startswith("$argon2"):
        return "argon2"
    if password_hash.startswith("!") or password_hash.startswith("*"):
        return "bloqueada"
    return "desconocido"


def collect_shadow(
    accounts: list[dict[str, Any]], errors: list[dict[str, str]]
) -> dict[str, Any]:
    text, source = read_privileged_text("/etc/shadow")
    if text is None:
        _add_error(
            errors,
            "shadow",
            "Sin acceso a /etc/shadow. Ejecuta la auditoría con sudo para completar "
            "el análisis de contraseñas.",
        )
        for account in accounts:
            account["password_state"] = "unknown"
        return {"readable": False, "source": source, "entries": 0}

    by_name = {account["username"]: account for account in accounts}
    today = date.today()
    count = 0
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) < 9:
            continue
        username = fields[0]
        account = by_name.get(username)
        if not account:
            continue
        password_hash = fields[1]
        if password_hash == "":
            state = "empty"
        elif password_hash.startswith("!"):
            state = "locked"
        elif password_hash.startswith("*"):
            state = "disabled"
        else:
            state = "set"

        def _int(value: str, default: int = -1) -> int:
            try:
                return int(value)
            except (TypeError, ValueError):
                return default

        last_change = _int(fields[2])
        min_days = _int(fields[3])
        max_days = _int(fields[4])
        warn_days = _int(fields[5])
        inactive_days = _int(fields[6])
        expire_days = _int(fields[7])

        last_change_date = None
        age_days = None
        if last_change > 0:
            try:
                last_change_date = date(1970, 1, 1) + timedelta(days=last_change)
                age_days = (today - last_change_date).days
            except (OverflowError, ValueError):
                pass

        expire_date = None
        if expire_days > 0:
            try:
                expire_date = date(1970, 1, 1) + timedelta(days=expire_days)
            except (OverflowError, ValueError):
                pass

        expired = False
        # La caducidad solo tiene sentido si la cuenta tiene contraseña activa;
        # las cuentas bloqueadas/deshabilitadas usan centinelas en shadow.
        if state == "set":
            if max_days > 0 and max_days < 99999 and age_days is not None:
                expired = age_days > max_days
            if expire_date and expire_date < today:
                expired = True

        account.update(
            {
                "password_state": state,
                "password_algo": _password_algorithm(password_hash),
                "password_last_change": (
                    last_change_date.isoformat() if last_change_date else None
                ),
                "password_age_days": age_days,
                "password_min_days": min_days,
                "password_max_days": max_days,
                "password_warn_days": warn_days,
                "password_inactive_days": inactive_days,
                "password_expire_date": (
                    expire_date.isoformat() if expire_date else None
                ),
                "password_expired": expired,
                "locked": state in ("locked", "disabled"),
            }
        )
        count += 1

    return {"readable": True, "source": source, "entries": count}


def _join_continuations(text: str) -> list[str]:
    lines: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        lines.append(buffer + line)
        buffer = ""
    if buffer:
        lines.append(buffer)
    return lines


def collect_sudoers(
    accounts: list[dict[str, Any]],
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    file_info: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    readable = False

    for path in files:
        info: dict[str, Any] = {"path": path, "readable": False}
        try:
            st = os.stat(path)
            info["mode"] = oct(stat.S_IMODE(st.st_mode))
            info["owner"] = st.st_uid
            info["group"] = st.st_gid
            info["world_writable"] = bool(st.st_mode & 0o002)
            info["group_writable"] = bool(st.st_mode & 0o020)
        except OSError as exc:
            info["error"] = str(exc)

        text, source = read_privileged_text(path)
        info["source"] = source
        if text is None:
            info["error"] = "sin permisos de lectura"
            file_info.append(info)
            continue

        readable = True
        info["readable"] = True
        file_info.append(info)

        for line in _join_continuations(text):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.lower().startswith(("defaults", "user_alias", "runas_alias",
                                            "host_alias", "cmnd_alias")):
                continue
            rules.append(
                {
                    "file": path,
                    "nopasswd": "NOPASSWD" in stripped.upper(),
                    "raw": stripped[:500],
                }
            )

    for account in accounts:
        username = account["username"]
        matching = []
        nopasswd = False
        for rule in rules:
            raw = rule["raw"]
            if (
                re.search(rf"(^|[,=\s]){re.escape(username)}(\s|,|$)", raw)
                or any(
                    re.search(rf"%{re.escape(group)}(\s|,|$)", raw)
                    for group in account["groups"]
                )
                or raw.startswith("ALL ")
            ):
                matching.append(rule["raw"])
                if rule["nopasswd"]:
                    nopasswd = True
        if matching:
            account["sudo"] = True
            account["sudo_rules"] = matching[:20]
            account["sudo_nopasswd"] = nopasswd
        elif set(account["groups"]) & SUDO_GROUPS:
            account["sudo"] = True

    for account in accounts:
        if account["uid"] == 0:
            account["sudo"] = True

    return {
        "readable": readable,
        "files": file_info,
        "rules": rules,
        "sudo_groups": sorted(SUDO_GROUPS),
    }


def collect_ssh_keys(
    accounts: list[dict[str, Any]], errors: list[dict[str, str]]
) -> None:
    for account in accounts:
        if account["uid"] != 0 and account["account_type"] != "human":
            continue
        home = Path(account["home"]) if account["home"] else None
        if not home or not home.is_dir():
            continue
        ssh_dir = home / ".ssh"
        authorized = ssh_dir / "authorized_keys"
        if not authorized.exists():
            continue

        try:
            dir_stat = ssh_dir.stat()
            account["ssh_dir_mode"] = oct(stat.S_IMODE(dir_stat.st_mode))
        except OSError:
            pass

        try:
            key_stat = authorized.stat()
            account["ssh_keys_mode"] = oct(stat.S_IMODE(key_stat.st_mode))
            account["ssh_keys_owner"] = key_stat.st_uid
        except OSError:
            pass

        text, source = read_privileged_text(authorized)
        if text is None:
            _add_error(
                errors,
                "ssh",
                f"No se pudo leer {authorized} ({source}).",
            )
            continue

        keys: list[dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            type_index = next(
                (
                    index
                    for index, token in enumerate(parts)
                    if token.startswith(("ssh-", "ecdsa-", "sk-"))
                ),
                None,
            )
            if type_index is None or type_index + 1 >= len(parts):
                continue
            key_type = parts[type_index]
            key_data = parts[type_index + 1]
            comment = " ".join(parts[type_index + 2 :])[:160]
            options = " ".join(parts[:type_index])[:300]
            fingerprint = None
            try:
                blob = base64.b64decode(key_data)
                digest = hashlib.sha256(blob).digest()
                fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
            except Exception:  # noqa: BLE001
                pass
            keys.append(
                {
                    "type": key_type,
                    "comment": comment,
                    "options": options,
                    "fingerprint": fingerprint,
                }
            )
            if len(keys) >= 50:
                break

        account["ssh_keys"] = keys
        account["ssh_keys_count"] = len(keys)


def _parse_last_date(value: str) -> str | None:
    value = " ".join(value.split())
    for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M %Y"):
        try:
            return datetime.strptime(value, fmt).astimezone().isoformat(
                timespec="seconds"
            )
        except ValueError:
            continue
    return None


DATE_RE = re.compile(
    r"((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"\d{1,2}\s+\d{2}:\d{2}(?::\d{2})?\s+\d{4})"
)


def parse_last_output(text: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(("wtmp begins", "btmp begins", "lastlog begins")):
            continue
        match = DATE_RE.search(line)
        if not match:
            continue
        prefix = line[: match.start()].strip()
        suffix = line[match.end() :].strip()
        tokens = prefix.split()
        if not tokens:
            continue
        username = tokens[0]
        rest = tokens[1:]
        tty = rest[0] if rest else ""
        host = " ".join(rest[1:]) if len(rest) > 1 else ""
        if username == "reboot":
            tty = "system boot"
            host = " ".join(rest[1:]) if len(rest) > 1 else ""

        login_at = _parse_last_date(match.group(1))
        logout_at = None
        duration = None
        status = "logout"
        if "still logged in" in suffix or "still running" in suffix:
            status = "active"
        elif "- down" in suffix:
            status = "down"
        elif "- crash" in suffix:
            status = "crash"
        else:
            logout_match = DATE_RE.search(suffix)
            if logout_match:
                logout_at = _parse_last_date(logout_match.group(1))
        duration_match = re.search(r"\(([^)]+)\)\s*$", suffix)
        if duration_match:
            duration = duration_match.group(1)

        entries.append(
            {
                "username": username,
                "tty": tty,
                "host": host,
                "login_at": login_at,
                "logout_at": logout_at,
                "duration": duration,
                "status": status,
                "raw": stripped[:500],
            }
        )
    return entries


def parse_utmp_bytes(
    data: bytes, *, failed: bool = False
) -> list[dict[str, Any]] | None:
    """Parsea /var/log/wtmp o /var/log/btmp sin depender del comando `last`.

    El formato utmp de Linux es fijo (384 bytes en x86_64, con tv_sec de
    32 bits) para que los ficheros sean compartidos entre 32 y 64 bits.
    Devuelve None si el tamaño no encaja con ese formato.
    """
    record = struct.Struct("<h2xi32s4s32s256s2hi2i4i20x")
    if not data or len(data) % record.size != 0:
        return None

    entries: list[dict[str, Any]] = []
    pending: dict[tuple[str, str], dict[str, Any]] = {}
    for offset in range(0, len(data), record.size):
        (
            ut_type,
            _pid,
            line,
            _ut_id,
            user,
            host,
            _e_term,
            _e_exit,
            _session,
            tv_sec,
            _tv_usec,
            *_addr,
        ) = record.unpack_from(data, offset)
        username = user.split(b"\0", 1)[0].decode(errors="replace")
        tty = line.split(b"\0", 1)[0].decode(errors="replace")
        remote_host = host.split(b"\0", 1)[0].decode(errors="replace")
        login_at = ts_to_iso(tv_sec) if tv_sec else None

        if failed:
            if ut_type == 7 and username and login_at:
                entries.append(
                    {
                        "username": username,
                        "tty": tty,
                        "host": remote_host,
                        "login_at": login_at,
                        "logout_at": None,
                        "duration": None,
                        "status": "failed",
                        "raw": f"{username} {tty} {remote_host} {login_at}".strip(),
                    }
                )
            continue

        if ut_type == 7 and username and login_at:
            entry = {
                "username": username,
                "tty": tty,
                "host": remote_host,
                "login_at": login_at,
                "logout_at": None,
                "duration": None,
                "status": "active",
                "raw": f"{username} {tty} {remote_host} {login_at}".strip(),
                "_epoch": int(tv_sec),
            }
            entries.append(entry)
            pending[(username, tty)] = entry
        elif ut_type == 8:
            entry = pending.pop((username, tty), None)
            if entry is not None and login_at:
                entry["logout_at"] = login_at
                entry["status"] = "logout"
                seconds = max(0, int(tv_sec) - entry.get("_epoch", int(tv_sec)))
                entry["duration"] = f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}"
        elif ut_type == 2 and login_at:
            entries.append(
                {
                    "username": "reboot",
                    "tty": "system boot",
                    "host": "",
                    "login_at": login_at,
                    "logout_at": None,
                    "duration": None,
                    "status": "boot",
                    "raw": f"reboot system boot {login_at}",
                }
            )

    for entry in entries:
        entry.pop("_epoch", None)
    return entries


def collect_lastlog(errors: list[dict[str, str]]) -> tuple[dict[str, Any], str]:
    data, source = read_privileged_bytes("/var/log/lastlog")
    if not data:
        return {}, source
    # En Linux el registro de lastlog usa un time_t de 32 bits (292 bytes)
    # incluso en sistemas de 64 bits, para mantener el formato compartido.
    record = struct.Struct("<I32s256s")
    if len(data) % record.size != 0:
        alt = struct.Struct("<q32s256s")
        if len(data) % alt.size == 0:
            record = alt
        else:
            _add_error(
                errors,
                "lastlog",
                f"/var/log/lastlog tiene un tamaño inesperado ({len(data)} bytes).",
            )
            return {}, source
    size = record.size
    result: dict[str, Any] = {}
    for uid in range(len(data) // size):
        timestamp, line, host = record.unpack_from(data, uid * size)
        if timestamp <= 0:
            continue
        result[str(uid)] = {
            "time": ts_to_iso(timestamp),
            "tty": line.split(b"\0", 1)[0].decode(errors="replace"),
            "host": host.split(b"\0", 1)[0].decode(errors="replace"),
        }
    return result, source


def collect_logins(
    accounts: list[dict[str, Any]], errors: list[dict[str, str]]
) -> dict[str, Any]:
    sources: dict[str, str] = {}

    rc, out, err = run(["last", "-F", "-w"], timeout=20)
    if rc == 0:
        success = parse_last_output(out)
        sources["wtmp"] = "last -F -w"
    else:
        data, source = read_privileged_bytes("/var/log/wtmp")
        parsed = parse_utmp_bytes(data or b"", failed=False) if data else None
        if parsed is not None:
            success = parsed
            sources["wtmp"] = f"{source} (binario)"
        elif source == "no existe":
            success = []
            sources["wtmp"] = source
        else:
            success = []
            _add_error(errors, "wtmp", err.strip() or "No se pudo leer /var/log/wtmp")
            sources["wtmp"] = "error"

    rc, out, err = run(["last", "-F", "-w", "-f", "/var/log/btmp"], timeout=20)
    combined = f"{out}\n{err}"
    if (
        rc == 0
        and "Permission denied" not in combined
        and "cannot open" not in combined
    ):
        failed = parse_last_output(out)
        sources["btmp"] = "last -F -w -f btmp"
    else:
        data, source = read_privileged_bytes("/var/log/btmp")
        parsed = parse_utmp_bytes(data or b"", failed=True) if data else None
        if parsed is not None:
            failed = parsed
            sources["btmp"] = f"{source} (binario)"
        elif source == "sin permisos":
            failed = []
            sources["btmp"] = "sin permisos"
            _add_error(
                errors,
                "btmp",
                "Sin acceso a /var/log/btmp; los intentos fallidos pueden faltar.",
            )
        else:
            failed = []
            sources["btmp"] = source

    lastlog, lastlog_source = collect_lastlog(errors)
    sources["lastlog"] = lastlog_source

    rc, out, err = run(["who", "-u"], timeout=10)
    sessions: list[dict[str, Any]] = []
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sessions.append(
                    {
                        "username": parts[0],
                        "tty": parts[1],
                        "since": " ".join(parts[2:4]) if len(parts) >= 4 else "",
                        "raw": line.strip()[:300],
                    }
                )
        sources["who"] = "who -u"
    else:
        _add_error(errors, "sessions", "No se pudo ejecutar who -u.")
        sources["who"] = "error"

    by_name = {account["username"]: account for account in accounts}
    for account in accounts:
        entry = lastlog.get(str(account["uid"]))
        if entry and entry.get("time"):
            account["last_login"] = entry["time"]
            account["last_login_tty"] = entry.get("tty") or None
            account["last_login_ip"] = entry.get("host") or None

    for entry in success:
        username = entry["username"]
        if username in ("reboot", "shutdown", "runlevel"):
            continue
        account = by_name.get(username)
        if not account:
            continue
        account["login_count"] += 1
        previous = account.get("last_login")
        current = entry.get("login_at")
        if current and (not previous or current > previous):
            account["last_login"] = current
            account["last_login_ip"] = entry.get("host") or account.get(
                "last_login_ip"
            )
            account["last_login_tty"] = entry.get("tty") or account.get(
                "last_login_tty"
            )

    return {
        "success": success,
        "failed": failed,
        "sessions": sessions,
        "sources": sources,
    }


def collect_journal(errors: list[dict[str, str]]) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    source = "journalctl"
    out = ""
    for match in (
        ["_COMM=sshd"],
        ["SYSLOG_IDENTIFIER=sshd"],
        ["_COMM=sshd-session"],
    ):
        rc, candidate, err = run(
            ["journalctl", "-q", "--since=-30d", "-o", "short-iso", *match],
            timeout=25,
        )
        if rc == 0 and candidate.strip():
            out = candidate
            break
    if not out:
        return {"available": False, "events": [], "source": source}

    accepted = re.compile(r"Accepted \S+ for (\S+) from (\S+)")
    failed = re.compile(r"Failed \S+ for (?:invalid user )?(\S+) from (\S+)")
    invalid = re.compile(r"Invalid user (\S+) from (\S+)")

    for line in out.splitlines()[:8000]:
        match = re.match(r"(\d{4}-\d\d-\d\dT\S+)\s+\S+\s+\S+:\s+(.*)", line)
        if not match:
            continue
        timestamp, message = match.group(1), match.group(2)
        kind = None
        username = ""
        ip = ""
        accepted_match = accepted.search(message)
        failed_match = failed.search(message)
        invalid_match = invalid.search(message)
        if accepted_match:
            kind = "ok"
            username, ip = accepted_match.group(1), accepted_match.group(2)
        elif failed_match:
            kind = "fail"
            username, ip = failed_match.group(1), failed_match.group(2)
        elif invalid_match:
            kind = "invalid"
            username, ip = invalid_match.group(1), invalid_match.group(2)
        if not kind:
            continue
        events.append(
            {
                "time": timestamp,
                "kind": kind,
                "username": username,
                "ip": ip,
                "raw": message[:300],
            }
        )
    return {"available": True, "events": events, "source": source}


# ---------------------------------------------------------------------------
# Logs de servicio (SSH, FTP y HTTP) y geolocalización
# ---------------------------------------------------------------------------

LOG_WINDOW_DAYS = 30
LOG_MAX_FILES = 80
LOG_MAX_BYTES = 4 * 1024 * 1024
LOG_MAX_LINES = 20000
LOG_MAX_LINE = 2000
LOG_MAX_CLIENTS = 5000

SSH_LOG_PATTERNS = (
    "/var/log/auth.log*",
    "/var/log/secure*",
    "/var/log/sshd.log*",
)
FTP_LOG_PATTERNS = (
    "/var/log/vsftpd.log*",
    "/var/log/xferlog*",
    "/var/log/proftpd/*.log*",
    "/var/log/proftpd/*",
    "/var/log/pure-ftpd*",
    "/var/log/pureftp*",
)
FTP_SYSLOG_PATTERNS = (
    "/var/log/messages*",
    "/var/log/syslog*",
)
HTTP_LOG_PATTERNS = (
    "/var/log/apache2/access.log*",
    "/var/log/apache2/other_vhosts_access.log*",
    "/var/log/httpd/access_log*",
    "/var/log/nginx/access.log*",
    "/var/log/nginx/*access*.log*",
    "/var/log/caddy/access*.log*",
    "/var/log/caddy/*.log*",
)

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
ISO_TS_RE = re.compile(
    r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)"
)
SYSLOG_TS_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+"
)
HTTP_TS_RE = re.compile(r"\[([^\]]+)\]")
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic) "
    r"for (\S+) from (\S+)"
)
SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam|gssapi-with-mic) "
    r"for (?:invalid user )?(\S+) from (\S+)"
)
SSH_INVALID_RE = re.compile(r"Invalid user (\S+) from (\S+)")
SSH_MAXAUTH_RE = re.compile(
    r"maximum authentication attempts exceeded for (?:invalid user )?(\S+) "
    r"from (\S+)"
)
SSH_PAM_RE = re.compile(
    r"pam_unix\(sshd:auth\): authentication failure;.*?rhost=(\S+)\s+user=(\S+)"
)
VSFTPD_RE = re.compile(
    r"\[([^\]]*)\]\s+(OK|FAIL)\s+(?:LOGIN|AUTH):\s+Client\s+\"([^\"]+)\""
)
PROFTPD_RE = re.compile(
    r"^(\S+)\s+\S+\s+(\S+)\s+\[[^\]]+\]\s+\"[^\"]*\"\s+(\d{3})"
)
PUREFTPD_RE = re.compile(r"\(([^@)]*)@([^)]+)\)")
HTTP_ACCESS_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"[^"]*"\s+(\d{3})\s+'
)


def _normalize_ip(value: Any) -> str:
    text = str(value or "").strip().strip('"').strip("'").rstrip(",;")
    if not text:
        return ""
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.rsplit(":", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return ""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _log_timestamp(line: str) -> str | None:
    match = ISO_TS_RE.match(line)
    if match:
        text = match.group(1)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        if re.search(r"[+-]\d{4}$", text):
            text = text[:-2] + ":" + text[-2:]
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            return None
        if moment.tzinfo is None:
            moment = moment.astimezone()
        return moment.isoformat(timespec="seconds")

    match = SYSLOG_TS_RE.match(line)
    if match:
        now = datetime.now().astimezone()
        month = MONTHS.get(match.group(1))
        if not month:
            return None
        try:
            moment = datetime(
                now.year, month, int(match.group(2)),
                *[int(part) for part in match.group(3).split(":")],
                tzinfo=now.tzinfo,
            )
        except ValueError:
            return None
        if moment > now + timedelta(days=2):
            try:
                moment = moment.replace(year=now.year - 1)
            except ValueError:
                pass
        return moment.isoformat(timespec="seconds")
    return None


def _http_timestamp(line: str) -> str | None:
    match = HTTP_TS_RE.search(line)
    if not match:
        return None
    try:
        moment = datetime.strptime(match.group(1), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return moment.astimezone().isoformat(timespec="seconds")


def _xferlog_timestamp(line: str) -> str | None:
    parts = line.split()
    if len(parts) < 5 or parts[1] not in MONTHS:
        return None
    try:
        moment = datetime.strptime(
            f"{parts[1]} {parts[2]} {parts[3]} {parts[4]}",
            "%b %d %H:%M:%S %Y",
        ).astimezone()
    except ValueError:
        return None
    return moment.isoformat(timespec="seconds")


def _caddy_timestamp(value: Any) -> str | None:
    try:
        stamp = float(value)
    except (TypeError, ValueError):
        return None
    if stamp > 1e12:
        stamp /= 1000.0
    try:
        return datetime.fromtimestamp(stamp).astimezone().isoformat(
            timespec="seconds"
        )
    except (OverflowError, OSError, ValueError):
        return None


def _log_files(patterns: tuple[str, ...]) -> list[Path]:
    seen: set[str] = set()
    files: list[Path] = []
    for pattern in patterns:
        for raw in glob.glob(pattern):
            path = Path(raw)
            try:
                if not path.is_file():
                    continue
            except OSError:
                continue
            key = str(path)
            if key in seen:
                continue
            seen.add(key)
            files.append(path)
    try:
        files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    except OSError:
        pass
    return files[:LOG_MAX_FILES]


def _read_log_text(path: Path, limit: int) -> str:
    if path.suffix == ".gz" or path.name.endswith(".gz"):
        try:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
                return handle.read(limit)
        except PermissionError:
            rc, out, _ = run(
                [
                    "sudo", "-n", "sh", "-c",
                    'zcat -- "$1" | tail -c "$2"', "sh",
                    str(path), str(limit),
                ],
                timeout=15,
            )
            return out if rc == 0 else ""
        except OSError:
            return ""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            if size > limit:
                handle.seek(size - limit)
            return handle.read().decode("utf-8", "replace")
    except PermissionError:
        rc, out, _ = run(
            ["sudo", "-n", "tail", "-c", str(limit), "--", str(path)],
            timeout=15,
        )
        return out if rc == 0 else ""
    except OSError:
        return ""


def _scan_logs(
    patterns: tuple[str, ...],
    handler: Callable[[str, str], None],
) -> dict[str, Any]:
    files = _log_files(patterns)
    sources: list[str] = []
    count = 0
    truncated = False
    unreadable = 0
    for path in files:
        text = _read_log_text(path, LOG_MAX_BYTES)
        if not text:
            unreadable += 1
            continue
        sources.append(path.name)
        for line in text.splitlines():
            count += 1
            if count > LOG_MAX_LINES:
                truncated = True
                break
            if line.strip():
                handler(path.name, line[:LOG_MAX_LINE])
        if truncated:
            break
    return {
        "sources": sources,
        "files": len(files),
        "unreadable": unreadable,
        "lines": count,
        "truncated": truncated,
    }


def _new_client(service: str, ip: str) -> dict[str, Any]:
    return {
        "service": service,
        "ip": ip,
        "ok": 0,
        "fail": 0,
        "total": 0,
        "first_seen": None,
        "last_seen": None,
        "status": {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
        "users": [],
        "_users": {},
        "_sources": set(),
    }


def _service_event(
    clients: dict[tuple[str, str], dict[str, Any]],
    service: str,
    ip: Any,
    kind: str,
    when: str | None,
    username: str = "",
    status: int | None = None,
    source: str = "",
) -> None:
    normalized = _normalize_ip(ip)
    if not normalized:
        return
    key = (service, normalized)
    client = clients.get(key)
    if client is None:
        client = _new_client(service, normalized)
        clients[key] = client
    if kind == "ok":
        client["ok"] += 1
    elif kind == "fail":
        client["fail"] += 1
    client["total"] += 1
    if status is not None:
        bucket = f"{status // 100}xx"
        if bucket in client["status"]:
            client["status"][bucket] += 1
    if when:
        if not client["first_seen"] or when < client["first_seen"]:
            client["first_seen"] = when
        if not client["last_seen"] or when > client["last_seen"]:
            client["last_seen"] = when
    if username:
        users = client["_users"]
        users[username] = users.get(username, 0) + 1
    if source:
        client["_sources"].add(source)


def _handle_ssh(
    clients: dict[tuple[str, str], dict[str, Any]], source: str, line: str
) -> None:
    low = line.lower()
    if "sshd" not in low and "pam_unix(sshd" not in low:
        return
    when = _log_timestamp(line)
    match = SSH_ACCEPTED_RE.search(line)
    if match:
        _service_event(
            clients, "ssh", match.group(2), "ok", when, match.group(1),
            source=source,
        )
        return
    match = SSH_FAILED_RE.search(line)
    if match:
        _service_event(
            clients, "ssh", match.group(2), "fail", when, match.group(1),
            source=source,
        )
        return
    match = SSH_MAXAUTH_RE.search(line)
    if match:
        _service_event(
            clients, "ssh", match.group(2), "fail", when, match.group(1),
            source=source,
        )
        return
    match = SSH_INVALID_RE.search(line)
    if match:
        _service_event(
            clients, "ssh", match.group(2), "fail", when, match.group(1),
            source=source,
        )
        return
    match = SSH_PAM_RE.search(line)
    if match:
        _service_event(
            clients, "ssh", match.group(1), "fail", when, match.group(2),
            source=source,
        )


def _handle_ftp(
    clients: dict[tuple[str, str], dict[str, Any]], source: str, line: str
) -> None:
    low = line.lower()
    hint = source.lower()
    if not any(token in low for token in ("ftp", "xferlog", "proftpd", "vsftpd", "pure-ftpd")) \
            and "ftp" not in hint:
        return
    when = _log_timestamp(line)

    match = VSFTPD_RE.search(line)
    if match:
        username = match.group(1)
        if username.isdigit():
            username = ""
        _service_event(
            clients, "ftp", match.group(3),
            "ok" if match.group(2) == "OK" else "fail",
            when, username, source=source,
        )
        return

    match = PROFTPD_RE.match(line)
    if match:
        status = int(match.group(3))
        if status in (230, 232):
            kind = "ok"
        elif status in (530, 531, 550, 553):
            kind = "fail"
        else:
            return
        _service_event(
            clients, "ftp", match.group(1), kind, when, match.group(2),
            source=source,
        )
        return

    match = PUREFTPD_RE.search(line)
    if match:
        if "logged in" in low:
            kind = "ok"
        elif "authentication failed" in low or "[error]" in low:
            kind = "fail"
        else:
            return
        _service_event(
            clients, "ftp", match.group(2), kind, when, match.group(1),
            source=source,
        )
        return

    parts = line.split()
    if len(parts) >= 18 and _normalize_ip(parts[6]):
        _service_event(
            clients, "ftp", parts[6], "ok", _xferlog_timestamp(line),
            parts[13] if parts[13] != "-" else "", source=source,
        )


def _handle_http(
    clients: dict[tuple[str, str], dict[str, Any]], source: str, line: str
) -> None:
    stripped = line.lstrip()
    if stripped.startswith("{") and '"remote_ip"' in stripped:
        try:
            item = json.loads(stripped)
        except (ValueError, TypeError):
            return
        request = item.get("request") if isinstance(item, dict) else None
        request = request if isinstance(request, dict) else {}
        ip = request.get("remote_ip") or request.get("client_ip")
        status = item.get("status") if isinstance(item, dict) else None
        try:
            code = int(status)
        except (TypeError, ValueError):
            code = None
        when = _caddy_timestamp(item.get("ts")) if isinstance(item, dict) else None
        if ip and code is not None:
            _service_event(
                clients, "http", ip, "ok" if code < 400 else "fail",
                when, status=code, source=source,
            )
        return

    match = HTTP_ACCESS_RE.match(line)
    if not match:
        return
    code = int(match.group(3))
    _service_event(
        clients, "http", match.group(1), "ok" if code < 400 else "fail",
        _http_timestamp(line), status=code, source=source,
    )


def _finalize_clients(
    clients: dict[tuple[str, str], dict[str, Any]],
) -> tuple[list[dict[str, Any]], bool]:
    items: list[dict[str, Any]] = []
    for client in clients.values():
        users = client.pop("_users", {})
        sources = client.pop("_sources", set())
        client["users"] = [
            {"name": name, "count": count}
            for name, count in sorted(
                users.items(), key=lambda pair: pair[1], reverse=True
            )[:5]
        ]
        client["sources"] = sorted(sources)
        items.append(client)
    items.sort(
        key=lambda item: (item.get("total", 0), item.get("fail", 0)),
        reverse=True,
    )
    truncated = len(items) > LOG_MAX_CLIENTS
    return items[:LOG_MAX_CLIENTS], truncated


def _service_summary(
    items: list[dict[str, Any]],
    sources: dict[str, list[str]],
) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for service in ("ssh", "ftp", "http"):
        subset = [item for item in items if item["service"] == service]
        firsts = [item["first_seen"] for item in subset if item.get("first_seen")]
        lasts = [item["last_seen"] for item in subset if item.get("last_seen")]
        summary[service] = {
            "ok": sum(int(item.get("ok") or 0) for item in subset),
            "fail": sum(int(item.get("fail") or 0) for item in subset),
            "total": sum(int(item.get("total") or 0) for item in subset),
            "clients": len(subset),
            "public_clients": sum(
                1 for item in subset if item.get("scope") == "public"
            ),
            "first_seen": min(firsts) if firsts else None,
            "last_seen": max(lasts) if lasts else None,
            "sources": sorted(set(sources.get(service) or [])),
        }
    return summary


def collect_service_logs(
    logins: dict[str, Any],
    journal: dict[str, Any],
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    """Agrega accesos SSH/FTP/HTTP por IP, sin guardar líneas ni rutas."""
    clients: dict[tuple[str, str], dict[str, Any]] = {}
    sources: dict[str, list[str]] = {"ssh": [], "ftp": [], "http": []}
    notes: list[str] = []
    truncated = False

    ssh_result = _scan_logs(
        SSH_LOG_PATTERNS,
        lambda source, line: _handle_ssh(clients, source, line),
    )
    sources["ssh"].extend(ssh_result["sources"])
    truncated = truncated or ssh_result["truncated"]
    if ssh_result["unreadable"]:
        notes.append(
            f"{ssh_result['unreadable']} fichero(s) de log SSH no se pudieron leer."
        )

    if not any(item["service"] == "ssh" for item in clients.values()):
        events = journal.get("events") or []
        for event in events[:LOG_MAX_LINES]:
            kind = "ok" if event.get("kind") == "ok" else "fail"
            _service_event(
                clients, "ssh", event.get("ip"), kind, event.get("time"),
                str(event.get("username") or ""), source="journal:sshd",
            )
        if events:
            sources["ssh"].append("journal:sshd")
        else:
            for entry in (logins.get("failed") or [])[:LOG_MAX_LINES]:
                _service_event(
                    clients, "ssh", entry.get("host"), "fail",
                    entry.get("login_at"), str(entry.get("username") or ""),
                    source="btmp",
                )
            for entry in (logins.get("success") or [])[:LOG_MAX_LINES]:
                _service_event(
                    clients, "ssh", entry.get("host"), "ok",
                    entry.get("login_at"), str(entry.get("username") or ""),
                    source="wtmp",
                )
            if logins.get("failed") or logins.get("success"):
                sources["ssh"].append("btmp/wtmp")

    ftp_result = _scan_logs(
        FTP_LOG_PATTERNS,
        lambda source, line: _handle_ftp(clients, source, line),
    )
    sources["ftp"].extend(ftp_result["sources"])
    truncated = truncated or ftp_result["truncated"]
    if ftp_result["unreadable"]:
        notes.append(
            f"{ftp_result['unreadable']} fichero(s) de log FTP no se pudieron leer."
        )

    if not any(item["service"] == "ftp" for item in clients.values()):
        syslog_result = _scan_logs(
            FTP_SYSLOG_PATTERNS,
            lambda source, line: _handle_ftp(clients, source, line),
        )
        sources["ftp"].extend(syslog_result["sources"])
        truncated = truncated or syslog_result["truncated"]

    if not any(item["service"] == "ftp" for item in clients.values()):
        rc, out, _ = run(
            [
                "journalctl", "-q", "--since=-30d", "-o", "short-iso",
                "-t", "vsftpd", "-t", "proftpd", "-t", "pure-ftpd",
            ],
            timeout=25,
        )
        if rc == 0 and out.strip():
            for line in out.splitlines()[:LOG_MAX_LINES]:
                _handle_ftp(clients, "journal:ftp", line)
            sources["ftp"].append("journal:ftp")

    http_result = _scan_logs(
        HTTP_LOG_PATTERNS,
        lambda source, line: _handle_http(clients, source, line),
    )
    sources["http"].extend(http_result["sources"])
    truncated = truncated or http_result["truncated"]
    if http_result["unreadable"]:
        notes.append(
            f"{http_result['unreadable']} fichero(s) de log HTTP no se pudieron leer."
        )

    items, capped = _finalize_clients(clients)
    truncated = truncated or capped
    summary = _service_summary(items, sources)
    for service, label in (
        ("ssh", "SSH"), ("ftp", "FTP"), ("http", "HTTP"),
    ):
        if summary[service]["total"] == 0:
            notes.append(f"No se encontraron accesos {label} en los logs revisados.")
    if truncated:
        notes.append(
            "Se truncaron los logs o la lista de IPs por volumen; "
            "los recuentos pueden ser parciales."
        )

    return {
        "available": any(summary[name]["total"] for name in summary),
        "generated_at": iso_now(),
        "window_days": LOG_WINDOW_DAYS,
        "sources": {name: sorted(set(values)) for name, values in sources.items()},
        "services": summary,
        "clients": items,
        "countries": [],
        "local_ips": [],
        "geo": {},
        "notes": notes,
        "truncated": truncated,
    }


def collect_sshd_config(errors: list[dict[str, str]]) -> dict[str, Any]:
    files = ["/etc/ssh/sshd_config"] + sorted(
        glob.glob("/etc/ssh/sshd_config.d/*.conf")
    )
    values: dict[str, str] = {}
    for path in files:
        text, _ = read_privileged_text(path)
        if not text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key = parts[0].lower()
            if key in ("permitrootlogin", "passwordauthentication",
                       "pubkeyauthentication", "permitemptypasswords",
                       "x11forwarding", "allowusers", "allowgroups",
                       "maxauthtries", "logingracetime"):
                values.setdefault(key, parts[1].strip())
    return values


def collect_fail2ban(errors: list[dict[str, str]]) -> dict[str, Any]:
    text, source = read_privileged_text("/var/log/fail2ban.log")
    if not text:
        return {"available": False, "bans": [], "source": source}
    bans: dict[str, int] = {}
    for line in text.splitlines():
        if " Ban " in line:
            ip = line.strip().split()[-1]
            bans[ip] = bans.get(ip, 0) + 1
    return {
        "available": True,
        "bans": sorted(
            ({"ip": ip, "count": count} for ip, count in bans.items()),
            key=lambda item: item["count"],
            reverse=True,
        )[:50],
        "source": source,
    }


def collect_persistence(errors: list[dict[str, str]]) -> dict[str, Any]:
    cron: list[dict[str, Any]] = []
    cron_files = ["/etc/crontab"] + sorted(glob.glob("/etc/cron.d/*"))
    cron_files += sorted(glob.glob("/var/spool/cron/*"))
    cron_files += sorted(glob.glob("/var/spool/cron/crontabs/*"))

    seen: set[str] = set()
    for path in cron_files:
        if path in seen or not Path(path).is_file():
            continue
        seen.add(path)
        text, _ = read_privileged_text(path)
        if not text:
            continue
        system_style = path == "/etc/crontab" or path.startswith("/etc/cron.d/")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", stripped):
                continue
            fields = stripped.split()
            if len(fields) < 6:
                continue
            if system_style:
                if len(fields) < 7:
                    continue
                cron.append(
                    {
                        "source": path,
                        "user": fields[5],
                        "schedule": " ".join(fields[:5]),
                        "command": " ".join(fields[6:])[:400],
                    }
                )
            else:
                cron.append(
                    {
                        "source": path,
                        "user": Path(path).name,
                        "schedule": " ".join(fields[:5]),
                        "command": " ".join(fields[5:])[:400],
                    }
                )

    timers: list[dict[str, Any]] = []
    rc, out, _ = run(
        ["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"],
        timeout=15,
    )
    if rc == 0:
        for line in out.splitlines():
            stripped = line.strip()
            if stripped:
                timers.append({"raw": stripped[:400]})

    services: list[str] = []
    rc, out, _ = run(
        [
            "systemctl",
            "list-units",
            "--type=service",
            "--state=running",
            "--no-pager",
            "--no-legend",
            "--plain",
        ],
        timeout=15,
    )
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if parts:
                services.append(parts[0])

    return {
        "cron": cron,
        "timers": timers,
        "timers_count": len(timers),
        "services": sorted(services),
        "services_count": len(services),
    }


def collect_network(errors: list[dict[str, str]]) -> dict[str, Any]:
    listeners: list[dict[str, Any]] = []
    rc, out, err = run(["ss", "-tulpnH"], timeout=15)
    if rc != 0:
        rc, out, err = run(["ss", "-tulpn"], timeout=15)
        if rc == 0:
            out = "\n".join(out.splitlines()[1:])
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            protocol = parts[0]
            local = parts[4]
            process = parts[6] if len(parts) > 6 else ""
            address, _, port = local.rpartition(":")
            listeners.append(
                {
                    "proto": protocol,
                    "local": address or local,
                    "port": port,
                    "process": process[:200],
                }
            )
    else:
        _add_error(errors, "network", "No se pudo ejecutar ss.")

    interfaces: list[dict[str, Any]] = []
    rc, out, _ = run(["ip", "-brief", "addr"], timeout=10)
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                interfaces.append(
                    {
                        "name": parts[0],
                        "state": parts[1],
                        "addresses": parts[2:],
                    }
                )

    routes: list[str] = []
    rc, out, _ = run(["ip", "route"], timeout=10)
    if rc == 0:
        routes = [line.strip() for line in out.splitlines() if line.strip()][:100]

    established = 0
    rc, out, _ = run(["ss", "-tun", "state", "established"], timeout=10)
    if rc == 0:
        established = max(0, len([l for l in out.splitlines() if l.strip()]) - 1)

    return {
        "listeners": listeners,
        "interfaces": interfaces,
        "routes": routes,
        "established": established,
    }


def _package_tool() -> str | None:
    for tool in ("pacman", "dpkg", "rpm"):
        if shutil.which(tool):
            return tool
    return None


_PACKAGE_CACHE: dict[str, str | None] = {}


def _package_owner(path: str) -> str | None:
    """Devuelve el paquete que posee un fichero, si se puede saber."""
    if path in _PACKAGE_CACHE:
        return _PACKAGE_CACHE[path]
    tool = _package_tool()
    result: str | None = None
    if tool == "pacman":
        rc, out, _ = run(["pacman", "-Qo", path], timeout=6)
        if rc == 0 and out.strip():
            result = out.strip().splitlines()[0][:300]
    elif tool == "dpkg":
        rc, out, _ = run(["dpkg", "-S", path], timeout=6)
        if rc == 0 and out.strip():
            result = out.strip().splitlines()[0][:300]
    elif tool == "rpm":
        rc, out, _ = run(["rpm", "-qf", path], timeout=6)
        if rc == 0 and out.strip():
            result = out.strip().splitlines()[0][:300]
    _PACKAGE_CACHE[path] = result
    return result


def _mode_bits(mode: str) -> int:
    try:
        return int(str(mode), 8)
    except (TypeError, ValueError):
        return 0


def _find_entries(
    paths: list[str],
    tests: list[str],
    limit: int,
    options: list[str] | None = None,
    timeout: int = 45,
    entry_type: str = "f",
) -> tuple[list[dict[str, Any]], bool]:
    """Ejecuta find y normaliza los metadatos. No lee contenido de ficheros."""
    existing = [p for p in dict.fromkeys(paths) if Path(p).is_dir()]
    if not existing:
        return [], False
    cmd = [
        "find",
        *existing,
        "-xdev",
        *(options or []),
        "-type",
        entry_type,
        *tests,
        "-printf",
        "%p\t%m\t%u\t%g\t%s\t%T@\n",
    ]
    rc, out, _ = run(cmd, timeout=timeout)
    if rc not in (0, 1):
        return [], False

    entries: list[dict[str, Any]] = []
    truncated = False
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        if len(entries) >= limit:
            truncated = True
            break
        path, mode, owner, group, size, mtime = parts[:6]
        try:
            size_int = int(size)
        except ValueError:
            size_int = None
        try:
            mtime_iso = ts_to_iso(float(mtime))
        except ValueError:
            mtime_iso = None
        entries.append(
            {
                "path": path,
                "mode": mode,
                "owner": owner,
                "group": group,
                "size": size_int,
                "mtime": mtime_iso,
            }
        )
    return entries, truncated


def collect_suid_sgid(
    errors: list[dict[str, str]], deep: bool = False
) -> dict[str, Any]:
    paths = [
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/opt",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
    ]
    if deep:
        paths += ["/home", "/srv", "/var/lib"]

    entries, truncated = _find_entries(
        paths,
        ["(", "-perm", "-4000", "-o", "-perm", "-2000", ")"],
        MAX_INTEGRITY_ITEMS,
        timeout=60,
    )
    if not entries and not truncated:
        _add_error(errors, "integrity", "No se pudo buscar binarios SUID/SGID.")

    items: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        bits = _mode_bits(entry["mode"])
        entry["suid"] = bool(bits & 0o4000)
        entry["sgid"] = bool(bits & 0o2000)
        entry["world_writable"] = bool(bits & 0o002)
        entry["suspicious_path"] = any(
            entry["path"].startswith(prefix) for prefix in SUSPICIOUS_PATH_PREFIXES
        )
        # Consultar el paquete es caro: acota el número de consultas.
        entry["package"] = _package_owner(entry["path"]) if index < 400 else None
        items.append(entry)

    return {
        "items": items,
        "truncated": truncated,
        "deep_scan": deep,
        "package_tool": _package_tool(),
    }


def collect_capabilities(
    errors: list[dict[str, str]], deep: bool = False
) -> dict[str, Any]:
    if not shutil.which("getcap"):
        return {"available": False, "items": [], "truncated": False}

    paths = [
        "/usr/bin",
        "/usr/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/opt",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
    ]
    if deep:
        paths += ["/home", "/srv"]
    existing = [p for p in dict.fromkeys(paths) if Path(p).is_dir()]
    if not existing:
        return {"available": True, "items": [], "truncated": False}

    rc, out, _ = run(["getcap", "-r", *existing], timeout=60)
    if rc not in (0, 1) and not out:
        _add_error(errors, "integrity", "No se pudieron leer las capabilities.")

    items: list[dict[str, Any]] = []
    truncated = False
    for line in out.splitlines():
        line = line.strip()
        if not line or " " not in line:
            continue
        if len(items) >= MAX_INTEGRITY_ITEMS:
            truncated = True
            break
        path, _, caps = line.partition(" ")
        caps = caps.strip()
        if not caps:
            continue
        names: list[str] = []
        for token in caps.split():
            for part in token.split("=")[0].split(","):
                part = part.strip().lower()
                if part.startswith("cap_") and part not in names:
                    names.append(part)
        dangerous = sorted(set(names) & DANGEROUS_CAPABILITIES)
        owner = group = mode = None
        try:
            info = os.stat(path)
            owner = pwd.getpwuid(info.st_uid).pw_name
            group = grp.getgrgid(info.st_gid).gr_name
            mode = format(stat.S_IMODE(info.st_mode), "o")
        except (OSError, KeyError):
            pass
        items.append(
            {
                "path": path,
                "capabilities": names,
                "dangerous": dangerous,
                "owner": owner,
                "group": group,
                "mode": mode,
                "suspicious_path": any(
                    path.startswith(prefix) for prefix in SUSPICIOUS_PATH_PREFIXES
                ),
                "package": _package_owner(path) if len(items) < 200 else None,
            }
        )
    return {"available": True, "items": items, "truncated": truncated}


def collect_suspicious_files(
    errors: list[dict[str, str]],
    accounts: list[dict[str, Any]] | None = None,
    deep: bool = False,
) -> dict[str, Any]:
    home_paths: list[str] = []
    for account in accounts or []:
        if account.get("account_type") not in ("human", "root"):
            continue
        home = account.get("home") or ""
        if not home.startswith("/") or home in ("/", "/nonexistent"):
            continue
        if Path(home).is_dir() and home not in home_paths:
            home_paths.append(home)
    home_paths = home_paths[:20]

    temp_paths = ["/tmp", "/var/tmp", "/dev/shm"]
    categories = [
        ("ejecutable_temporal", temp_paths, ["-perm", "-u+x"], 500, None),
        (
            "oculto_ejecutable",
            temp_paths,
            ["-name", ".*", "-perm", "-u+x"],
            300,
            ["-maxdepth", "4"],
        ),
        (
            "oculto_ejecutable",
            home_paths,
            ["-name", ".*", "-perm", "-u+x"],
            300,
            ["-maxdepth", "2"],
        ),
        (
            "mundo_escribible",
            temp_paths + home_paths,
            ["-perm", "-0002"],
            500,
            ["-maxdepth", "4"],
        ),
        (
            "nombre_sospechoso",
            temp_paths,
            ["(", "-name", "-*", "-o", "-name", "* *", ")"],
            200,
            ["-maxdepth", "2"],
        ),
    ]
    if deep:
        categories.append(
            (
                "ejecutable_temporal",
                ["/srv"],
                ["-perm", "-u+x"],
                300,
                ["-maxdepth", "6"],
            )
        )

    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    truncated = False
    for category, paths, tests, limit, options in categories:
        opts = list(options or [])
        if deep and "-maxdepth" in opts:
            opts[opts.index("-maxdepth") + 1] = "8"
        entries, was_truncated = _find_entries(paths, tests, limit, opts)
        truncated = truncated or was_truncated
        for entry in entries:
            key = (category, entry["path"])
            if key in seen:
                continue
            seen.add(key)
            entry["category"] = category
            entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
            items.append(entry)
            if len(items) >= MAX_INTEGRITY_ITEMS:
                truncated = True
                break
        if len(items) >= MAX_INTEGRITY_ITEMS:
            break

    return {"items": items, "truncated": truncated}


def _uid_name(uid: int | None) -> str:
    if uid is None:
        return ""
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _pid_uid(pid: int | None) -> int | None:
    if not pid:
        return None
    try:
        for line in Path(f"/proc/{pid}/status").read_text(errors="replace").splitlines():
            if line.startswith("Uid:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def collect_processes(errors: list[dict[str, str]]) -> dict[str, Any]:
    boot_time: int | None = None
    try:
        for line in Path("/proc/stat").read_text(errors="replace").splitlines():
            if line.startswith("btime "):
                boot_time = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        pass

    try:
        clock_ticks = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError):
        clock_ticks = 100

    items: list[dict[str, Any]] = []
    truncated = False
    try:
        pids = sorted(int(name) for name in os.listdir("/proc") if name.isdigit())
    except OSError:
        _add_error(errors, "integrity", "No se pudo leer /proc.")
        return {"items": [], "truncated": False}

    for pid in pids:
        if len(items) >= MAX_PROCESSES:
            truncated = True
            break
        base = Path("/proc") / str(pid)
        try:
            status = (base / "status").read_text(errors="replace")
        except OSError:
            continue

        info: dict[str, str] = {}
        for line in status.splitlines():
            key, _, value = line.partition(":")
            if key in ("Name", "State", "PPid", "Uid", "Gid", "Threads"):
                info[key] = value.strip()

        uid: int | None = None
        if info.get("Uid"):
            try:
                uid = int(info["Uid"].split()[0])
            except (ValueError, IndexError):
                uid = None
        try:
            ppid = int(info.get("PPid") or 0)
        except ValueError:
            ppid = 0

        try:
            raw = (base / "cmdline").read_bytes()
            cmdline = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            cmdline = ""
        comm = info.get("Name") or ""
        if not cmdline:
            cmdline = f"[{comm}]"
        cmdline = cmdline[:600]

        exe: str | None = None
        deleted = False
        try:
            exe = os.readlink(base / "exe")
        except OSError:
            exe = None
        if exe and exe.endswith(" (deleted)"):
            deleted = True
            exe = exe[: -len(" (deleted)")]

        started_at = None
        try:
            stat_raw = (base / "stat").read_text(errors="replace")
            close = stat_raw.rfind(")")
            fields = stat_raw[close + 2 :].split()
            start_ticks = int(fields[19])
            if boot_time is not None:
                started_at = ts_to_iso(boot_time + start_ticks / clock_ticks)
        except (OSError, ValueError, IndexError):
            pass

        temp_prefixes = ("/tmp/", "/var/tmp/", "/dev/shm/")
        tokens = cmdline.split()
        argv0 = tokens[0] if tokens else ""
        interpreter = os.path.basename(argv0) in (
            "python",
            "python3",
            "bash",
            "sh",
            "zsh",
            "fish",
            "perl",
            "ruby",
            "node",
            "php",
        )

        reasons: list[str] = []
        if deleted:
            reasons.append("ejecutable borrado")
        if exe and exe.startswith(temp_prefixes):
            reasons.append("ejecutable en ruta temporal")
        if uid == 0 and exe and exe.startswith(("/home/", "/opt/", "/srv/")):
            reasons.append("root desde ruta no estándar")
        if argv0.startswith(temp_prefixes) or (
            interpreter
            and len(tokens) > 1
            and tokens[1].startswith(temp_prefixes)
        ):
            reasons.append("comando en ruta temporal")

        items.append(
            {
                "pid": pid,
                "ppid": ppid,
                "user": _uid_name(uid),
                "uid": uid,
                "name": comm,
                "cmdline": cmdline,
                "exe": exe,
                "state": info.get("State") or "",
                "started_at": started_at,
                "deleted_exe": deleted,
                "suspicious": bool(reasons),
                "reasons": reasons,
            }
        )

    return {"items": items, "truncated": truncated}


def _split_hostport(value: str) -> tuple[str, str]:
    host, _, port = value.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, port


def collect_connections(errors: list[dict[str, str]]) -> dict[str, Any]:
    rc, out, _ = run(["ss", "-tunapH", "state", "established"], timeout=20)
    if rc != 0:
        _add_error(errors, "integrity", "No se pudieron leer las conexiones establecidas.")
        return {"items": [], "truncated": False}

    items: list[dict[str, Any]] = []
    truncated = False
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        if len(items) >= MAX_CONNECTIONS:
            truncated = True
            break
        proto, state, recvq, sendq, local, peer = parts[:6]
        process_text = " ".join(parts[6:]) if len(parts) > 6 else ""
        process = ""
        pid: int | None = None
        match = re.search(r'users:\(\("([^"]+)",pid=(\d+)', process_text)
        if match:
            process = match.group(1)
            pid = int(match.group(2))
        local_host, local_port = _split_hostport(local)
        peer_host, peer_port = _split_hostport(peer)
        uid = _pid_uid(pid)
        items.append(
            {
                "proto": proto,
                "state": state,
                "local": local_host,
                "local_port": local_port,
                "peer": peer_host,
                "peer_port": peer_port,
                "process": process,
                "pid": pid,
                "user": _uid_name(uid),
            }
        )
    return {"items": items, "truncated": truncated}


def collect_integrity(
    errors: list[dict[str, str]], accounts: list[dict[str, Any]]
) -> dict[str, Any]:
    deep = os.environ.get("LOKI_DEEP_SCAN", "").lower() in ("1", "true", "yes")
    suid = collect_suid_sgid(errors, deep)
    capabilities = collect_capabilities(errors, deep)
    suspicious = collect_suspicious_files(errors, accounts, deep)
    processes = collect_processes(errors)
    connections = collect_connections(errors)

    return {
        "deep_scan": deep,
        "package_tool": suid.get("package_tool"),
        "suid_sgid": suid["items"],
        "suid_sgid_truncated": suid["truncated"],
        "capabilities_available": capabilities["available"],
        "capabilities": capabilities["items"],
        "capabilities_truncated": capabilities["truncated"],
        "suspicious_files": suspicious["items"],
        "suspicious_files_truncated": suspicious["truncated"],
        "processes": processes["items"],
        "processes_truncated": processes["truncated"],
        "connections": connections["items"],
        "connections_truncated": connections["truncated"],
    }


def _read_sysctl(path: str) -> int | None:
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None


def _systemctl_active(unit: str) -> bool | None:
    if not shutil.which("systemctl"):
        return None
    rc, _, _ = run(["systemctl", "is-active", unit], timeout=6)
    if rc == 0:
        return True
    if rc in (1, 3, 4):
        return False
    return None


def collect_kernel_hardening(errors: list[dict[str, str]]) -> dict[str, Any]:
    modules: list[dict[str, Any]] = []
    truncated = False
    try:
        text = Path("/proc/modules").read_text(errors="replace")
    except OSError:
        text = ""
        _add_error(errors, "hardening", "No se pudo leer /proc/modules.")

    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        if len(modules) >= 400:
            truncated = True
            break
        try:
            size = int(parts[1])
        except ValueError:
            size = None
        try:
            refcount = int(parts[2])
        except ValueError:
            refcount = None
        modules.append(
            {
                "name": parts[0],
                "size": size,
                "refcount": refcount,
                "dependencies": [] if parts[3] == "-" else parts[3].split(","),
                "state": parts[4],
            }
        )

    return {
        "aslr": _read_sysctl("/proc/sys/kernel/randomize_va_space"),
        "kptr_restrict": _read_sysctl("/proc/sys/kernel/kptr_restrict"),
        "dmesg_restrict": _read_sysctl("/proc/sys/kernel/dmesg_restrict"),
        "unprivileged_bpf_disabled": _read_sysctl(
            "/proc/sys/kernel/unprivileged_bpf_disabled"
        ),
        "yama_ptrace_scope": _read_sysctl("/proc/sys/kernel/yama/ptrace_scope"),
        "tainted": _read_sysctl("/proc/sys/kernel/tainted"),
        "modules": modules,
        "modules_count": len(modules),
        "modules_truncated": truncated,
    }


def collect_security_modules(errors: list[dict[str, str]]) -> dict[str, Any]:
    lsm: list[str] = []
    try:
        lsm = [
            item.strip()
            for item in Path("/sys/kernel/security/lsm").read_text().split(",")
            if item.strip()
        ]
    except OSError:
        pass

    apparmor_available = Path("/sys/module/apparmor").exists() or bool(
        shutil.which("aa-status")
    )
    apparmor_enabled = False
    try:
        apparmor_enabled = (
            Path("/sys/module/apparmor/parameters/enabled").read_text().strip().upper()
            == "Y"
        )
    except OSError:
        pass

    profiles = 0
    enforce = 0
    complain = 0
    if apparmor_enabled:
        try:
            lines = Path("/sys/kernel/security/apparmor/profiles").read_text(
                errors="replace"
            ).splitlines()
            profiles = sum(1 for line in lines if line.strip())
            enforce = sum(1 for line in lines if "(enforce)" in line)
            complain = sum(1 for line in lines if "(complain)" in line)
        except OSError:
            pass

    selinux_available = Path("/sys/fs/selinux").exists() or bool(
        shutil.which("getenforce")
    )
    selinux_mode: str | None = None
    try:
        enforce_value = Path("/sys/fs/selinux/enforce").read_text().strip()
        selinux_mode = "enforcing" if enforce_value == "1" else "permissive"
    except OSError:
        pass
    if selinux_mode is None:
        try:
            for line in Path("/etc/selinux/config").read_text(
                errors="replace"
            ).splitlines():
                if line.strip().startswith("SELINUX="):
                    value = line.split("=", 1)[1].strip().lower()
                    if value in ("enforcing", "permissive", "disabled"):
                        selinux_mode = value
                    break
        except OSError:
            pass

    return {
        "lsm": lsm,
        "apparmor": {
            "available": apparmor_available,
            "enabled": apparmor_enabled,
            "profiles": profiles,
            "enforce": enforce,
            "complain": complain,
        },
        "selinux": {
            "available": selinux_available,
            "mode": selinux_mode,
            "enabled": selinux_mode in ("enforcing", "permissive"),
        },
    }


def _count_nft_lines(text: str) -> int:
    return sum(
        1
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def collect_firewall(errors: list[dict[str, str]]) -> dict[str, Any]:
    backends: dict[str, dict[str, Any]] = {}
    active: list[str] = []

    nft = {
        "available": bool(shutil.which("nft")),
        "active": False,
        "rules": 0,
        "source": None,
    }
    if nft["available"]:
        rc, out, _ = run(["nft", "list", "ruleset"], timeout=15)
        if rc == 0:
            nft["rules"] = _count_nft_lines(out)
            nft["active"] = nft["rules"] > 0
            nft["source"] = "nft list ruleset"
        if _systemctl_active("nftables"):
            nft["active"] = True
            nft["source"] = nft["source"] or "systemd"
    backends["nftables"] = nft
    if nft["active"]:
        active.append("nftables")

    ipt = {
        "available": bool(shutil.which("iptables")),
        "active": False,
        "rules": 0,
        "source": None,
    }
    if ipt["available"]:
        rc, out, _ = run(["iptables", "-S"], timeout=15)
        if rc == 0:
            rules = [
                line
                for line in out.splitlines()
                if line.strip()
                and not line.startswith("-P ")
                and not line.startswith("-N ")
            ]
            ipt["rules"] = len(rules)
            ipt["active"] = bool(rules)
            ipt["source"] = "iptables -S"
    backends["iptables"] = ipt
    if ipt["active"]:
        active.append("iptables")

    ufw = {
        "available": bool(shutil.which("ufw")),
        "active": False,
        "source": None,
    }
    if ufw["available"]:
        if _systemctl_active("ufw"):
            ufw["active"] = True
            ufw["source"] = "systemd"
        rc, out, _ = run(["ufw", "status"], timeout=10)
        if rc == 0 and "Status: active" in out:
            ufw["active"] = True
            ufw["source"] = "ufw status"
    backends["ufw"] = ufw
    if ufw["active"]:
        active.append("ufw")

    firewalld = {
        "available": bool(shutil.which("firewall-cmd")),
        "active": False,
        "source": None,
    }
    if firewalld["available"]:
        if _systemctl_active("firewalld"):
            firewalld["active"] = True
            firewalld["source"] = "systemd"
        rc, out, _ = run(["firewall-cmd", "--state"], timeout=10)
        if rc == 0 and out.strip() == "running":
            firewalld["active"] = True
            firewalld["source"] = "firewall-cmd"
    backends["firewalld"] = firewalld
    if firewalld["active"]:
        active.append("firewalld")

    return {
        "available": any(item["available"] for item in backends.values()),
        "active": bool(active),
        "active_backends": active,
        "backend": active[0] if active else None,
        "backends": backends,
    }


def _parse_pacman_output(text: str) -> dict[str, Any]:
    summaries: dict[str, dict[str, Any]] = {}
    grouped: dict[tuple[str, str], set[str]] = {}

    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("warning: "):
            body = line[len("warning: ") :]
            package, sep, rest = body.partition(": ")
            if not sep:
                continue
            path, _, reason = rest.rpartition(" (")
            if reason.endswith(")"):
                reason = reason[:-1]
            else:
                path, reason = rest, "altered"
            grouped.setdefault((package.strip(), path.strip()), set()).add(
                reason.strip() or "altered"
            )
        else:
            package, sep, rest = line.partition(": ")
            if not sep:
                continue
            match = re.search(
                r"(\d+)\s+total files,\s+(\d+)\s+(altered|missing) files", rest
            )
            if match:
                summaries[package.strip()] = {
                    "total": int(match.group(1)),
                    "altered": int(match.group(2)),
                    "kind": match.group(3),
                }

    anomalies: list[dict[str, Any]] = []
    for (package, path), reasons in grouped.items():
        reason_list = sorted(reasons)
        lowered = " ".join(reason_list).lower()
        unreadable = (
            "permission denied" in lowered
            or "failed to calculate" in lowered
            or "no se pudo calcular" in lowered
        )
        missing = (
            not unreadable
            and ("missing" in lowered or "no such file" in lowered)
        )
        anomalies.append(
            {
                "package": package,
                "path": path,
                "reasons": reason_list,
                "missing": missing,
                "unreadable": unreadable,
            }
        )

    readable_anomalies = [item for item in anomalies if not item["unreadable"]]
    packages_altered = {
        item["package"] for item in readable_anomalies if item["package"]
    }

    return {
        "packages": len(summaries),
        "packages_altered": len(packages_altered),
        "altered": len(readable_anomalies),
        "missing": sum(1 for item in readable_anomalies if item["missing"]),
        "unreadable": len(anomalies) - len(readable_anomalies),
        "anomalies": anomalies,
    }


def _parse_dpkg_output(text: str) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        if parts[0] == "missing":
            path, reason = parts[1].strip(), "missing"
        else:
            rest = parts[1].strip()
            if rest.startswith(("c ", "d ")):
                rest = rest[2:].strip()
            path, reason = rest, parts[0]
        anomalies.append(
            {
                "package": "",
                "path": path,
                "reasons": [reason],
                "missing": reason == "missing",
            }
        )
    return {
        "packages": 0,
        "packages_altered": len({item["path"] for item in anomalies}),
        "altered": len(anomalies),
        "missing": sum(1 for item in anomalies if item["missing"]),
        "anomalies": anomalies,
    }


def _parse_rpm_output(text: str) -> dict[str, Any]:
    anomalies: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        path = parts[-1]
        reason = "missing" if parts[0].startswith("missing") else parts[0]
        anomalies.append(
            {
                "package": "",
                "path": path,
                "reasons": [reason],
                "missing": reason == "missing",
            }
        )
    return {
        "packages": 0,
        "packages_altered": len({item["path"] for item in anomalies}),
        "altered": len(anomalies),
        "missing": sum(1 for item in anomalies if item["missing"]),
        "anomalies": anomalies,
    }


def collect_package_integrity(errors: list[dict[str, str]]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "tool": None,
        "mode": None,
        "checked": False,
        "limited": False,
        "packages": 0,
        "packages_altered": 0,
        "altered": 0,
        "missing": 0,
        "unreadable": 0,
        "anomalies": [],
        "truncated": False,
        "error": None,
    }

    explicit = os.environ.get("LOKI_PACKAGE_CHECK", "").strip().lower()
    if explicit in ("0", "off", "no", "false"):
        result["mode"] = "off"
        return result
    if explicit in ("fast", "qk"):
        mode = "fast"
    elif explicit in ("full", "qkk"):
        mode = "full"
    else:
        mode = "full"

    is_root = os.geteuid() == 0
    if mode == "full" and not is_root and explicit not in ("full", "qkk"):
        mode = "fast"
        result["limited"] = True
    result["mode"] = mode

    if shutil.which("pacman"):
        result["tool"] = "pacman"
        args = ["pacman", "-Qkk"] if mode == "full" else ["pacman", "-Qk"]
        rc, out, err = run(args, timeout=90 if mode == "full" else 30)
        if rc not in (0, 1):
            result["error"] = (err or out).strip()[:300] or "pacman falló"
            _add_error(
                errors,
                "hardening",
                f"No se pudo verificar la integridad de paquetes: {result['error']}",
            )
            return result
        parsed = _parse_pacman_output(out + "\n" + err)
    elif shutil.which("dpkg"):
        result["tool"] = "dpkg"
        rc, out, err = run(["dpkg", "--verify"], timeout=90)
        if rc not in (0, 1):
            result["error"] = (err or out).strip()[:300] or "dpkg falló"
            return result
        parsed = _parse_dpkg_output(out + "\n" + err)
    elif shutil.which("rpm"):
        result["tool"] = "rpm"
        rc, out, err = run(["rpm", "-Va"], timeout=90)
        if rc not in (0, 1):
            result["error"] = (err or out).strip()[:300] or "rpm falló"
            return result
        parsed = _parse_rpm_output(out + "\n" + err)
    else:
        result["error"] = "sin gestor de paquetes compatible"
        return result

    result.update(parsed)
    result["checked"] = True
    if result.get("unreadable"):
        result["limited"] = True
    anomalies = result.get("anomalies") or []
    if len(anomalies) > 500:
        result["anomalies"] = anomalies[:500]
        result["truncated"] = True
    return result


def _container_tool(tool: str) -> dict[str, Any]:
    info: dict[str, Any] = {
        "available": False,
        "running": 0,
        "total": 0,
        "containers": [],
        "privileged": [],
        "images": 0,
        "volumes": 0,
        "error": None,
    }
    if not shutil.which(tool):
        return info
    info["available"] = True

    rc, out, err = run(
        [
            tool,
            "ps",
            "-a",
            "--no-trunc",
            "--format",
            "{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}",
        ],
        timeout=20,
    )
    if rc != 0:
        info["error"] = (err or out).strip()[:300] or f"{tool} ps falló"
        return info

    containers: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 5:
            continue
        container_id, name, image, status, ports = parts[:5]
        containers.append(
            {
                "id": container_id[:12],
                "name": name,
                "image": image,
                "status": status,
                "ports": ports,
                "running": status.lower().startswith("up"),
            }
        )
        if len(containers) >= 200:
            break
    info["containers"] = containers
    info["total"] = len(containers)
    info["running"] = sum(1 for item in containers if item["running"])

    running_ids = [item["id"] for item in containers if item["running"]][:100]
    if running_ids:
        rc, out, _ = run(
            [
                tool,
                "inspect",
                "--format",
                "{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|"
                "{{range .Mounts}}{{.Source}}:{{.Destination}},{{end}}",
                *running_ids,
            ],
            timeout=30,
        )
        if rc == 0:
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) < 4:
                    continue
                name = parts[0].lstrip("/")
                privileged = parts[1].strip().lower() == "true"
                network = parts[2].strip()
                mounts = parts[3]
                if privileged:
                    info["privileged"].append(
                        {"name": name, "reason": "contenedor privilegiado"}
                    )
                if "/var/run/docker.sock" in mounts or "/run/docker.sock" in mounts:
                    info["privileged"].append(
                        {"name": name, "reason": "docker.sock montado"}
                    )
                if network == "host":
                    info["privileged"].append(
                        {"name": name, "reason": "network=host"}
                    )

    rc, out, _ = run([tool, "images", "-q"], timeout=20)
    if rc == 0:
        info["images"] = sum(1 for line in out.splitlines() if line.strip())
    rc, out, _ = run([tool, "volume", "ls", "-q"], timeout=20)
    if rc == 0:
        info["volumes"] = sum(1 for line in out.splitlines() if line.strip())
    return info


def collect_containers(errors: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "docker": _container_tool("docker"),
        "podman": _container_tool("podman"),
    }


def collect_usb(errors: list[dict[str, str]]) -> dict[str, Any]:
    if not shutil.which("lsusb"):
        return {"available": False, "devices": []}
    rc, out, _ = run(["lsusb"], timeout=10)
    if rc != 0:
        _add_error(errors, "hardening", "No se pudo ejecutar lsusb.")
        return {"available": True, "devices": []}

    devices: list[dict[str, Any]] = []
    for line in out.splitlines():
        match = re.match(
            r"Bus (\d+) Device (\d+): ID ([0-9a-fA-F]{4}:[0-9a-fA-F]{4})\s*(.*)",
            line,
        )
        if not match:
            continue
        devices.append(
            {
                "bus": match.group(1),
                "device": match.group(2),
                "id": match.group(3),
                "description": match.group(4).strip(),
            }
        )
        if len(devices) >= 100:
            break
    return {"available": True, "devices": devices}


BP_TEXT_LIMIT = 131072
BP_MAX_FILES = 300
BP_WEAK_TLS_RE = re.compile(
    r"(?i)(?:^|[\s,])(ssl(v2|v3)?|tlsv1(?:\.0)?|tlsv1\.1)(?:$|[\s,])"
)
BP_WEAK_WEB_CIPHER_RE = re.compile(
    r"(?i)(?:^|[:,_-])(rc4|3des|des|null|export|md5|adh|aecdh|anon)(?:$|[:,_-])"
)
BP_WEAK_SSH_CIPHERS = {
    "3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc",
    "cast128-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
}
BP_WEAK_SSH_MACS = {
    "hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com",
}
BP_WEAK_SSH_KEX = {
    "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
}

# Mapeo orientativo a CIS Benchmark. La numeración exacta cambia según la
# distribución y la versión del benchmark, así que se usan secciones estables
# y perfiles L1/L2 en lugar de IDs de control que puedan quedar obsoletos.
# L2 incluye los controles de L1 (comportamiento habitual de CIS).
BP_CIS_MAP: dict[str, tuple[str, str, str, str]] = {
    "ssh_config_lectura": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_permit_root_login": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_password_authentication": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_permit_empty_passwords": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_x11_forwarding": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_max_auth_tries": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_login_grace_time": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_use_pam": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_weak_ciphers": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_weak_macs": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_weak_kexalgorithms": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_ignore_rhosts": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_hostbased_auth": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_permit_user_env": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_gateway_ports": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_allow_tcp_forwarding": ("CIS", "SSH Server", "L2", "CIS Benchmark · SSH Server Configuration"),
    "ssh_allow_agent_forwarding": ("CIS", "SSH Server", "L2", "CIS Benchmark · SSH Server Configuration"),
    "ssh_permit_tunnel": ("CIS", "SSH Server", "L2", "CIS Benchmark · SSH Server Configuration"),
    "ssh_log_level": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_client_alive_interval": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_client_alive_count": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "ssh_banner": ("CIS", "SSH Server", "L1", "CIS Benchmark · SSH Server Configuration"),
    "sudoers_lectura": ("CIS", "Sudo", "L1", "CIS Benchmark · Sudo"),
    "sudoers_nopasswd": ("CIS", "Sudo", "L1", "CIS Benchmark · Sudo"),
    "login_pass_max_days": ("CIS", "Password Policy", "L1", "CIS Benchmark · Password Policy"),
    "login_pass_min_days": ("CIS", "Password Policy", "L1", "CIS Benchmark · Password Policy"),
    "login_pass_warn_age": ("CIS", "Password Policy", "L1", "CIS Benchmark · Password Policy"),
    "login_encrypt_method": ("CIS", "Password Policy", "L1", "CIS Benchmark · Password Policy"),
    "login_umask": ("CIS", "Password Policy", "L1", "CIS Benchmark · Default Umask"),
    "docker_json_invalido": ("CIS", "Docker", "L2", "CIS Docker Benchmark · Configuration"),
    "docker_icc": ("CIS", "Docker", "L2", "CIS Docker Benchmark · Inter-container communication"),
    "docker_no_new_privileges": ("CIS", "Docker", "L2", "CIS Docker Benchmark · Privileges"),
    "docker_api_expuesta": ("CIS", "Docker", "L1", "CIS Docker Benchmark · API exposure"),
    "web_tls_protocolos": ("CIS", "Web Server", "L1", "CIS Benchmark · Web Server TLS"),
    "web_tls_cifrados": ("CIS", "Web Server", "L1", "CIS Benchmark · Web Server TLS"),
    "web_server_tokens": ("CIS", "Web Server", "L1", "CIS Benchmark · Web Server Information"),
    "web_autoindex": ("CIS", "Web Server", "L2", "CIS Benchmark · Web Server Directory Listing"),
    "php_display_errors": ("CIS", "PHP", "L1", "CIS Benchmark · PHP Configuration"),
    "php_expose": ("CIS", "PHP", "L1", "CIS Benchmark · PHP Configuration"),
    "php_url_include": ("CIS", "PHP", "L1", "CIS Benchmark · PHP Configuration"),
    "php_cookie_secure": ("CIS", "PHP", "L1", "CIS Benchmark · PHP Session Security"),
    "php_cookie_httponly": ("CIS", "PHP", "L1", "CIS Benchmark · PHP Session Security"),
    "redis_protected_mode": ("CIS", "Redis", "L1", "CIS Benchmark · Redis Configuration"),
    "redis_bind_externo": ("CIS", "Redis", "L1", "CIS Benchmark · Redis Configuration"),
    "redis_sin_password": ("CIS", "Redis", "L1", "CIS Benchmark · Redis Authentication"),
    "mysql_bind_externo": ("CIS", "MySQL", "L2", "CIS Benchmark · MySQL Network"),
    "mysql_local_infile": ("CIS", "MySQL", "L2", "CIS Benchmark · MySQL Local Infile"),
    "postgres_escucha_externa": ("CIS", "PostgreSQL", "L2", "CIS Benchmark · PostgreSQL Network"),
    "postgres_trust": ("CIS", "PostgreSQL", "L1", "CIS Benchmark · PostgreSQL Authentication"),
    "mongo_bind_externo": ("CIS", "MongoDB", "L2", "CIS Benchmark · MongoDB Network"),
    "mongo_sin_auth": ("CIS", "MongoDB", "L1", "CIS Benchmark · MongoDB Authentication"),
    "systemd_unidad_escribible": ("CIS", "Systemd", "L1", "CIS Benchmark · Service File Permissions"),
    "systemd_no_new_privileges": ("CIS", "Systemd", "L2", "CIS Benchmark · Service Hardening"),
    "pam_pwquality_minlen": ("CIS", "PAM Password Quality", "L1", "CIS Benchmark · Password Quality"),
    "pam_pwquality_minclass": ("CIS", "PAM Password Quality", "L1", "CIS Benchmark · Password Quality"),
    "pam_faillock_deny": ("CIS", "PAM Lockout", "L1", "CIS Benchmark · Account Lockout"),
    "pam_faillock_unlock_time": ("CIS", "PAM Lockout", "L1", "CIS Benchmark · Account Lockout"),
    "auditd_max_log_file": ("CIS", "Auditd", "L1", "CIS Benchmark · Audit Log Size"),
    "auditd_space_left": ("CIS", "Auditd", "L1", "CIS Benchmark · Audit Log Action"),
    "auditd_admin_space": ("CIS", "Auditd", "L1", "CIS Benchmark · Audit Log Action"),
    "auditd_rules": ("CIS", "Auditd", "L1", "CIS Benchmark · Audit Rules"),
    "sysctl_rp_filter": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_syncookies": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_accept_redirects": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_send_redirects": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_accept_source_route": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_ipv6_redirects": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
    "sysctl_protected_hardlinks": ("CIS", "Kernel Protection", "L1", "CIS Benchmark · Kernel Parameters"),
    "sysctl_protected_symlinks": ("CIS", "Kernel Protection", "L1", "CIS Benchmark · Kernel Parameters"),
    "pam_config_lectura": ("CIS", "PAM", "L1", "CIS Benchmark · PAM Configuration"),
    "auditd_config_lectura": ("CIS", "Auditd", "L1", "CIS Benchmark · Audit Configuration"),
    "sysctl_config_lectura": ("CIS", "Network Kernel", "L1", "CIS Benchmark · Network Parameters"),
}


def _bp_cis(check_id: str, category: str) -> tuple[str, str, str, str]:
    if check_id in BP_CIS_MAP:
        return BP_CIS_MAP[check_id]
    if check_id.startswith("perm_"):
        return (
            "CIS", "File Permissions", "L1",
            "CIS Benchmark · File Permissions",
        )
    return ("CIS", category, "L1", "")


def _bp_check(
    category: str,
    check_id: str,
    path: str,
    line: int | None,
    state: str,
    severity: str,
    current: str,
    recommended: str,
    why: str,
    fix: str,
    reference: str = "",
) -> dict[str, Any]:
    standard, control, profile, default_reference = _bp_cis(check_id, category)
    return {
        "id": check_id,
        "category": category,
        "path": path,
        "line": line,
        "state": state,
        "severity": severity,
        "current": current,
        "recommended": recommended,
        "why": why,
        "fix": fix,
        "standard": standard,
        "control": control,
        "profile": profile,
        "reference": reference or default_reference,
    }


def _bp_lines(text: str) -> list[tuple[int, str]]:
    return [
        (number, line.strip())
        for number, line in enumerate(text.splitlines(), 1)
        if line.strip() and not line.lstrip().startswith(("#", ";"))
    ]


def _bp_read(
    path: str,
    files: list[dict[str, Any]],
    seen: set[str],
    limit: int = BP_TEXT_LIMIT,
) -> str | None:
    if path in seen or len(files) >= BP_MAX_FILES:
        return None
    seen.add(path)
    meta = _file_meta(path)
    if not meta:
        return None
    text = _read_small_text(path, limit=limit)
    digest = (
        hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if text is not None
        else None
    )
    files.append({**meta, "readable": text is not None, "sha256": digest})
    return text


def _bp_load_globs(
    patterns: list[str],
    files: list[dict[str, Any]],
    seen: set[str],
    limit: int = BP_TEXT_LIMIT,
) -> list[tuple[str, str]]:
    loaded: list[tuple[str, str]] = []
    for pattern in patterns:
        for path in sorted(glob.glob(pattern, recursive=True))[:BP_MAX_FILES]:
            if path in seen or len(files) >= BP_MAX_FILES:
                continue
            text = _bp_read(path, files, seen, limit=limit)
            if text is not None:
                loaded.append((path, text))
    return loaded


def _bp_ssh_checks(
    loaded: list[tuple[str, str]], unreadable: bool
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not loaded:
        return [
            _bp_check(
                "SSH", "ssh_config_lectura", "/etc/ssh/sshd_config", None,
                "no_evaluable" if unreadable else "no_aplica", "info",
                "sin lectura", "Revisar sshd_config con sudo",
                "No se pudo leer la configuración de SSH.",
                "Ejecuta la auditoría con sudo o revisa los permisos.",
            )
        ]

    directives: dict[str, list[tuple[str, int, str, str]]] = {}
    for path, text in loaded:
        for number, line in _bp_lines(text):
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            key = parts[0].lower()
            directives.setdefault(key, []).append(
                (path, number, line, parts[1].strip())
            )

    for path, number, raw, value in directives.get("permitrootlogin", []):
        low = value.lower()
        if low == "yes":
            checks.append(_bp_check(
                "SSH", "ssh_permit_root_login", path, number, "fallo", "alta",
                raw, "PermitRootLogin prohibit-password",
                "Permite el login directo de root por SSH.",
                "Cambia el valor y recarga sshd.",
            ))
        elif low in ("prohibit-password", "without-password"):
            checks.append(_bp_check(
                "SSH", "ssh_permit_root_login", path, number, "aviso", "media",
                raw, "PermitRootLogin no",
                "Root puede iniciar sesión con clave SSH.",
                "Valora prohibir también el acceso directo de root.",
            ))
        elif low == "no":
            checks.append(_bp_check(
                "SSH", "ssh_permit_root_login", path, number, "ok", "info",
                raw, "PermitRootLogin no",
                "El acceso directo de root por SSH está deshabilitado.",
                "",
            ))

    for path, number, raw, value in directives.get("passwordauthentication", []):
        low = value.lower()
        checks.append(_bp_check(
            "SSH", "ssh_password_authentication", path, number,
            "aviso" if low == "yes" else "ok",
            "media" if low == "yes" else "info",
            raw,
            "PasswordAuthentication no",
            "La autenticación por contraseña permite ataques de fuerza bruta."
            if low == "yes" else "La autenticación por contraseña está deshabilitada.",
            "Usa claves SSH y deshabilita la contraseña si no la necesitas.",
        ))

    for path, number, raw, value in directives.get("permitemptypasswords", []):
        low = value.lower()
        checks.append(_bp_check(
            "SSH", "ssh_permit_empty_passwords", path, number,
            "fallo" if low == "yes" else "ok",
            "alta" if low == "yes" else "info",
            raw, "PermitEmptyPasswords no",
            "Permite cuentas con contraseña vacía." if low == "yes"
            else "No se permiten contraseñas vacías.",
            "Deshabilítalo de inmediato." if low == "yes" else "",
        ))

    for path, number, raw, value in directives.get("x11forwarding", []):
        low = value.lower()
        checks.append(_bp_check(
            "SSH", "ssh_x11_forwarding", path, number,
            "aviso" if low == "yes" else "ok",
            "baja" if low == "yes" else "info",
            raw, "X11Forwarding no",
            "X11 forwarding amplía la superficie de ataque."
            if low == "yes" else "X11 forwarding está deshabilitado.",
            "Deshabilítalo si no lo usas.",
        ))

    for path, number, raw, value in directives.get("maxauthtries", []):
        try:
            tries = int(value)
        except ValueError:
            continue
        checks.append(_bp_check(
            "SSH", "ssh_max_auth_tries", path, number,
            "aviso" if tries > 6 else "ok",
            "baja" if tries > 6 else "info",
            raw, "MaxAuthTries 6",
            f"Permite {tries} intentos por conexión."
            if tries > 6 else "El límite de intentos es razonable.",
            "Reduce el valor a 6 o menos.",
        ))

    for path, number, raw, value in directives.get("logingracetime", []):
        match = re.match(r"(?i)^(\d+)([smh]?)$", value.strip())
        if not match:
            continue
        seconds = int(match.group(1))
        unit = match.group(2).lower()
        if unit == "m":
            seconds *= 60
        elif unit == "h":
            seconds *= 3600
        checks.append(_bp_check(
            "SSH", "ssh_login_grace_time", path, number,
            "aviso" if seconds > 60 else "ok",
            "baja" if seconds > 60 else "info",
            raw, "LoginGraceTime 60",
            f"La ventana de autenticación es de {seconds} segundos."
            if seconds > 60 else "La ventana de autenticación es corta.",
            "Reduce LoginGraceTime a 60 segundos o menos.",
        ))

    for path, number, raw, value in directives.get("usepam", []):
        low = value.lower()
        checks.append(_bp_check(
            "SSH", "ssh_use_pam", path, number,
            "aviso" if low == "no" else "ok",
            "baja" if low == "no" else "info",
            raw, "UsePAM yes",
            "Sin PAM se pierden controles de bloqueo y políticas de cuenta."
            if low == "no" else "PAM está integrado con SSH.",
            "Activa UsePAM y revisa la política de PAM.",
        ))

    weak = {
        "ciphers": (BP_WEAK_SSH_CIPHERS, "Ciphers"),
        "macs": (BP_WEAK_SSH_MACS, "MACs"),
        "kexalgorithms": (BP_WEAK_SSH_KEX, "KexAlgorithms"),
    }
    for key, (bad_values, label) in weak.items():
        for path, number, raw, value in directives.get(key, []):
            values = [item.strip().lower() for item in value.split(",") if item.strip()]
            found = sorted(set(values) & bad_values)
            if found:
                checks.append(_bp_check(
                    "SSH", f"ssh_weak_{key}", path, number, "fallo", "media",
                    raw, f"{label} con algoritmos modernos",
                    f"Algoritmos débiles o antiguos: {', '.join(found)}.",
                    f"Elimina esos valores de {label}.",
                ))
    checks.extend(_bp_ssh_extra_checks(directives))
    return checks


def _bp_ssh_extra_checks(
    directives: dict[str, list[tuple[str, int, str, str]]]
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(
        key: str,
        check_id: str,
        recommended: str,
        why: str,
        fix: str,
        bad: set[str],
        severity: str = "media",
        state_bad: str = "aviso",
    ) -> None:
        for path, number, raw, value in directives.get(key, []):
            low = value.strip().lower()
            is_bad = low in bad
            checks.append(_bp_check(
                "SSH", check_id, path, number,
                state_bad if is_bad else "ok",
                severity if is_bad else "info",
                raw, recommended, why, fix if is_bad else "",
            ))

    add(
        "ignorerhosts", "ssh_ignore_rhosts", "IgnoreRhosts yes",
        "Rhosts permite autenticación basada en el nombre del equipo.",
        "Configura IgnoreRhosts yes.", {"no"},
    )
    add(
        "hostbasedauthentication", "ssh_hostbased_auth",
        "HostbasedAuthentication no",
        "La autenticación hostbased es débil y difícil de auditar.",
        "Deshabilita HostbasedAuthentication.", {"yes"}, "alta", "fallo",
    )
    add(
        "permituserenvironment", "ssh_permit_user_env",
        "PermitUserEnvironment no",
        "Permite modificar variables de entorno al iniciar sesión.",
        "Deshabilita PermitUserEnvironment.", {"yes"}, "media",
    )
    add(
        "gatewayports", "ssh_gateway_ports", "GatewayPorts no",
        "Expone túneles reenviados en todas las interfaces.",
        "Configura GatewayPorts no.", {"yes"}, "alta", "fallo",
    )
    add(
        "allowtcpforwarding", "ssh_allow_tcp_forwarding",
        "AllowTcpForwarding no",
        "El reenvío TCP amplía el uso del equipo como pivote.",
        "Deshabilítalo si no se necesita.", {"yes"}, "baja",
    )
    add(
        "allowagentforwarding", "ssh_allow_agent_forwarding",
        "AllowAgentForwarding no",
        "El reenvío del agente expone la clave al equipo remoto.",
        "Deshabilítalo salvo que sea imprescindible.", {"yes"}, "baja",
    )
    add(
        "permittunnel", "ssh_permit_tunnel", "PermitTunnel no",
        "Los túneles de capa 2/3 amplían la superficie de ataque.",
        "Configura PermitTunnel no.", {"yes"}, "media",
    )
    add(
        "loglevel", "ssh_log_level", "LogLevel VERBOSE",
        "Un nivel de log bajo dificulta la investigación de accesos.",
        "Configura LogLevel VERBOSE.", {"quiet", "fatal", "error"}, "baja",
    )

    for path, number, raw, value in directives.get("clientaliveinterval", []):
        try:
            seconds = int(value.strip())
        except ValueError:
            continue
        bad = seconds == 0 or seconds > 900
        checks.append(_bp_check(
            "SSH", "ssh_client_alive_interval", path, number,
            "aviso" if bad else "ok", "baja" if bad else "info",
            raw, "ClientAliveInterval 300",
            "Sin intervalo de vida las sesiones inactivas no se cierran."
            if bad else "Las sesiones inactivas se cierran.",
            "Configura un intervalo entre 1 y 900 segundos." if bad else "",
        ))
    for path, number, raw, value in directives.get("clientalivecountmax", []):
        try:
            count = int(value.strip())
        except ValueError:
            continue
        bad = count > 3
        checks.append(_bp_check(
            "SSH", "ssh_client_alive_count", path, number,
            "aviso" if bad else "ok", "baja" if bad else "info",
            raw, "ClientAliveCountMax 3",
            "Demasiados reintentos antes de cerrar la sesión inactiva."
            if bad else "El número de reintentos es razonable.",
            "Reduce ClientAliveCountMax a 3 o menos." if bad else "",
        ))

    banners = directives.get("banner", [])
    if not banners:
        checks.append(_bp_check(
            "SSH", "ssh_banner", "/etc/ssh/sshd_config", None, "aviso",
            "baja", "sin Banner", "Banner /etc/issue.net",
            "No se muestra un aviso legal antes de autenticar.",
            "Configura Banner y revisa /etc/issue.net.",
        ))
    else:
        for path, number, raw, value in banners:
            low = value.strip().lower()
            bad = low in ("none", "")
            checks.append(_bp_check(
                "SSH", "ssh_banner", path, number,
                "aviso" if bad else "ok", "baja" if bad else "info",
                raw, "Banner /etc/issue.net",
                "El banner está deshabilitado." if bad else "Se muestra un banner.",
                "Configura Banner y revisa /etc/issue.net." if bad else "",
            ))
    return checks


def _bp_permission_checks(files: list[dict[str, Any]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    rules = {
        "/etc/shadow": (0o640, "root", "alta", "Contiene hashes de contraseñas."),
        "/etc/gshadow": (0o640, "root", "alta", "Contiene hashes de grupos."),
        "/etc/passwd": (0o644, "root", "media", "Define las cuentas del sistema."),
        "/etc/group": (0o644, "root", "media", "Define los grupos del sistema."),
        "/etc/sudoers": (0o440, "root", "alta", "Define quién puede usar sudo."),
        "/etc/ssh/sshd_config": (0o644, "root", "alta", "Define la política de SSH."),
        "/etc/crontab": (0o644, "root", "alta", "Programa tareas automáticas como root."),
        "/etc/cron.d": (0o755, "root", "alta", "Directorio de tareas automáticas."),
        "/etc/cron.hourly": (0o755, "root", "media", "Directorio de tareas automáticas."),
        "/etc/cron.daily": (0o755, "root", "media", "Directorio de tareas automáticas."),
        "/etc/cron.weekly": (0o755, "root", "media", "Directorio de tareas automáticas."),
        "/etc/cron.monthly": (0o755, "root", "media", "Directorio de tareas automáticas."),
        "/etc/cron.allow": (0o640, "root", "media", "Restringe quién puede usar cron."),
        "/etc/at.allow": (0o640, "root", "media", "Restringe quién puede usar at."),
    }
    by_path = {item["path"]: item for item in files if item.get("path")}
    for path, (max_mode, owner_expected, severity, why) in rules.items():
        meta = by_path.get(path)
        if not meta:
            continue
        mode = int(str(meta.get("mode") or "0"), 8)
        owner = str(meta.get("owner") or "")
        problems = []
        if mode & 0o022:
            problems.append("escribible por grupo o por todos")
        if mode & 0o004 and path in ("/etc/shadow", "/etc/gshadow"):
            problems.append("legible por todos")
        if mode & 0o777 > max_mode:
            problems.append(f"permisos {meta.get('mode')} más amplios de lo recomendado")
        if owner and owner != owner_expected:
            problems.append(f"propietario {owner}")
        if problems:
            checks.append(_bp_check(
                "Permisos", f"perm_{path.strip('/').replace('/', '_')}", path, None,
                "fallo" if severity == "alta" else "aviso", severity,
                f"{meta.get('mode')} {owner}:{meta.get('group')}",
                f"{max_mode:04o} {owner_expected}",
                why, f"Corrige propietario y permisos de {path}.",
            ))
        else:
            checks.append(_bp_check(
                "Permisos", f"perm_{path.strip('/').replace('/', '_')}", path, None,
                "ok", "info", f"{meta.get('mode')} {owner}:{meta.get('group')}",
                f"{max_mode:04o} {owner_expected}", why, "",
            ))

    # Ficheros dentro de directorios de cron: solo se revisan metadatos.
    for path in sorted(
        glob.glob("/etc/cron.d/*")
        + glob.glob("/etc/cron.hourly/*")
        + glob.glob("/etc/cron.daily/*")
        + glob.glob("/etc/cron.weekly/*")
        + glob.glob("/etc/cron.monthly/*")
    ):
        meta = by_path.get(path)
        if not meta:
            continue
        mode = int(str(meta.get("mode") or "0"), 8)
        owner = str(meta.get("owner") or "")
        if mode & 0o022 or (owner and owner != "root"):
            checks.append(_bp_check(
                "Permisos",
                f"perm_{path.strip('/').replace('/', '_')}", path, None,
                "fallo", "alta",
                f"{meta.get('mode')} {owner}:{meta.get('group')}",
                "0600 root:root",
                "Un script de cron modificable permite ejecutar código como root.",
                f"Corrige propietario y permisos de {path}.",
            ))
    return checks


def _bp_sudoers_checks(
    loaded: list[tuple[str, str]], files: list[dict[str, Any]], unreadable: bool
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not loaded:
        return [
            _bp_check(
                "Sudo", "sudoers_lectura", "/etc/sudoers", None,
                "no_evaluable" if unreadable else "no_aplica", "info",
                "sin lectura", "Revisar sudoers con sudo",
                "No se pudo leer la política de sudo.",
                "Ejecuta la auditoría con sudo para evaluarla.",
            )
        ]
    for path, text in loaded:
        for number, line in _bp_lines(text):
            if "nopasswd" in line.lower():
                checks.append(_bp_check(
                    "Sudo", "sudoers_nopasswd", path, number, "aviso", "media",
                    line, "Evitar NOPASSWD salvo para tareas concretas",
                    "Permite ejecutar comandos con sudo sin contraseña.",
                    "Limita la regla al comando mínimo necesario o pide contraseña.",
                ))
    return checks


def _bp_login_defs_checks(
    loaded: list[tuple[str, str]]
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    if not loaded:
        return checks
    path, text = loaded[0]
    values: dict[str, tuple[int, str, str]] = {}
    for number, line in _bp_lines(text):
        parts = line.split(None, 1)
        if len(parts) == 2:
            values.setdefault(
                parts[0].upper(), (number, parts[1].strip(), line)
            )
    for key, (number, value, raw) in values.items():
        low = value.lower()
        if key == "PASS_MAX_DAYS":
            try:
                days = int(value)
            except ValueError:
                continue
            checks.append(_bp_check(
                "Contraseñas", "login_pass_max_days", path, number,
                "aviso" if days > 365 or days <= 0 else "ok",
                "media" if days > 365 or days <= 0 else "info",
                raw, "PASS_MAX_DAYS 365",
                f"La contraseña caduca a los {days} días."
                if days > 365 else "La caducidad de contraseña es razonable.",
                "Configura una caducidad máxima de 365 días o menos.",
            ))
        elif key == "PASS_MIN_DAYS":
            try:
                days = int(value)
            except ValueError:
                continue
            checks.append(_bp_check(
                "Contraseñas", "login_pass_min_days", path, number,
                "aviso" if days < 1 else "ok",
                "baja" if days < 1 else "info",
                raw, "PASS_MIN_DAYS 1",
                "Permite cambiar la contraseña varias veces seguidas."
                if days < 1 else "Se exige un mínimo entre cambios.",
                "Configura al menos 1 día.",
            ))
        elif key == "PASS_WARN_AGE":
            try:
                days = int(value)
            except ValueError:
                continue
            checks.append(_bp_check(
                "Contraseñas", "login_pass_warn_age", path, number,
                "aviso" if days < 7 else "ok",
                "baja" if days < 7 else "info",
                raw, "PASS_WARN_AGE 7",
                "El aviso de caducidad llega con poca antelación."
                if days < 7 else "El aviso de caducidad es suficiente.",
                "Configura al menos 7 días de aviso.",
            ))
        elif key == "ENCRYPT_METHOD":
            secure = low in ("yescrypt", "sha512")
            checks.append(_bp_check(
                "Contraseñas", "login_encrypt_method", path, number,
                "ok" if secure else "aviso",
                "info" if secure else "media",
                raw, "ENCRYPT_METHOD YESCRYPT",
                f"Algoritmo de hash: {value}.",
                "Usa YESCRYPT o SHA512 si la distribución lo permite.",
            ))
        elif key == "UMASK":
            try:
                mask = int(value, 8)
            except ValueError:
                continue
            secure = (mask & 0o027) == 0o027
            checks.append(_bp_check(
                "Permisos", "login_umask", path, number,
                "ok" if secure else "aviso",
                "info" if secure else "baja",
                raw, "UMASK 027",
                f"UMASK {value} puede crear ficheros más permisivos.",
                "Valora UMASK 027 si no rompe aplicaciones.",
            ))
    return checks


def _bp_docker_checks(loaded: list[tuple[str, str]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for path, text in loaded:
        try:
            data = json.loads(text)
        except ValueError:
            checks.append(_bp_check(
                "Contenedores", "docker_json_invalido", path, None, "aviso",
                "baja", "JSON inválido", "JSON válido",
                "Docker no podrá aplicar esta configuración.",
                "Corrige la sintaxis de daemon.json.",
            ))
            continue
        if not isinstance(data, dict):
            continue
        if data.get("icc") is True:
            checks.append(_bp_check(
                "Contenedores", "docker_icc", path, None, "aviso", "media",
                '"icc": true', '"icc": false',
                "Permite comunicación libre entre contenedores.",
                "Desactiva ICC si no necesitas que los contenedores se hablen.",
            ))
        if data.get("no-new-privileges") is False:
            checks.append(_bp_check(
                "Contenedores", "docker_no_new_privileges", path, None,
                "aviso", "media", '"no-new-privileges": false',
                '"no-new-privileges": true',
                "Los contenedores pueden escalar privilegios.",
                "Activa no-new-privileges en el demonio.",
            ))
        hosts = data.get("hosts") or []
        if isinstance(hosts, str):
            hosts = [hosts]
        if any(str(item).startswith(("tcp://0.0.0.0", "tcp://[::]")) for item in hosts):
            tls = data.get("tls") is True
            checks.append(_bp_check(
                "Contenedores", "docker_api_expuesta", path, None,
                "fallo" if not tls else "aviso", "alta" if not tls else "media",
                ", ".join(str(item) for item in hosts),
                "API solo local o TLS mutuo",
                "La API de Docker queda expuesta en red"
                + (" sin TLS." if not tls else " con TLS."),
                "Escucha solo en un socket local o exige TLS y autenticación.",
            ))
    return checks


def _bp_web_checks(loaded: list[tuple[str, str]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for path, text in loaded:
        for number, line in _bp_lines(text):
            low = line.lower()
            match = re.match(r"(?i)^ssl_protocols\s+([^;]+)", line)
            if match and BP_WEAK_TLS_RE.search(match.group(1)):
                checks.append(_bp_check(
                    "Web", "web_tls_protocolos", path, number, "fallo", "alta",
                    line, "ssl_protocols TLSv1.2 TLSv1.3",
                    "Se permiten versiones antiguas de TLS/SSL.",
                    "Deshabilita SSLv2, SSLv3, TLSv1.0 y TLSv1.1.",
                ))
            match = re.match(r"(?i)^sslprotocol\s+(.+)$", line)
            if match and BP_WEAK_TLS_RE.search(match.group(1)):
                checks.append(_bp_check(
                    "Web", "web_tls_protocolos", path, number, "fallo", "alta",
                    line, "SSLProtocol -all +TLSv1.2 +TLSv1.3",
                    "Se permiten versiones antiguas de TLS/SSL.",
                    "Deshabilita SSLv2, SSLv3, TLSv1.0 y TLSv1.1.",
                ))
            match = re.match(r"(?i)^(ssl_ciphers|sslcipherSuite)\s+(.+)$", line)
            if match and BP_WEAK_WEB_CIPHER_RE.search(match.group(2)):
                checks.append(_bp_check(
                    "Web", "web_tls_cifrados", path, number, "fallo", "media",
                    line, "Cifrados modernos (AEAD, ECDHE, sin RC4/3DES)",
                    "La lista de cifrados incluye algoritmos débiles.",
                    "Elimina RC4, 3DES, DES, NULL, EXPORT, MD5 y cifrados anónimos.",
                ))
            if re.match(r"(?i)^server_tokens\s+on\b", line):
                checks.append(_bp_check(
                    "Web", "web_server_tokens", path, number, "aviso", "baja",
                    line, "server_tokens off",
                    "Expone la versión del servidor web.",
                    "Oculta la versión y el sistema operativo.",
                ))
            if re.match(r"(?i)^servertokens\s+(full|os|minimal|minor)\b", line):
                checks.append(_bp_check(
                    "Web", "web_server_tokens", path, number, "aviso", "baja",
                    line, "ServerTokens Prod",
                    "Expone la versión del servidor web.",
                    "Configura ServerTokens Prod.",
                ))
            if re.match(r"(?i)^autoindex\s+on\b", line):
                checks.append(_bp_check(
                    "Web", "web_autoindex", path, number, "aviso", "media",
                    line, "autoindex off",
                    "Permite listar el contenido de directorios.",
                    "Desactiva el listado salvo en directorios públicos concretos.",
                ))
            if re.match(r"(?i)^options\s+.*\bindexes\b", line):
                checks.append(_bp_check(
                    "Web", "web_autoindex", path, number, "aviso", "media",
                    line, "Options -Indexes",
                    "Permite listar el contenido de directorios.",
                    "Desactiva Indexes salvo donde sea imprescindible.",
                ))
            if re.match(r"(?i)^display_errors\s*=\s*on\b", line):
                checks.append(_bp_check(
                    "PHP", "php_display_errors", path, number, "aviso", "media",
                    line, "display_errors = Off",
                    "Muestra errores internos a los usuarios.",
                    "Desactiva display_errors en producción.",
                ))
            if re.match(r"(?i)^expose_php\s*=\s*on\b", line):
                checks.append(_bp_check(
                    "PHP", "php_expose", path, number, "aviso", "baja",
                    line, "expose_php = Off",
                    "Añade la versión de PHP en las cabeceras.",
                    "Desactiva expose_php.",
                ))
            if re.match(r"(?i)^allow_url_include\s*=\s*on\b", line):
                checks.append(_bp_check(
                    "PHP", "php_url_include", path, number, "fallo", "alta",
                    line, "allow_url_include = Off",
                    "Permite incluir código remoto.",
                    "Desactiva allow_url_include de inmediato.",
                ))
            if re.match(r"(?i)^session\.cookie_secure\s*=\s*off\b", line):
                checks.append(_bp_check(
                    "PHP", "php_cookie_secure", path, number, "aviso", "media",
                    line, "session.cookie_secure = On",
                    "La cookie de sesión puede viajar por HTTP.",
                    "Actívalo si el sitio usa HTTPS.",
                ))
            if re.match(r"(?i)^session\.cookie_httponly\s*=\s*off\b", line):
                checks.append(_bp_check(
                    "PHP", "php_cookie_httponly", path, number, "aviso", "media",
                    line, "session.cookie_httponly = On",
                    "JavaScript puede leer la cookie de sesión.",
                    "Activa HttpOnly.",
                ))
    return checks


def _bp_database_checks(loaded: list[tuple[str, str]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    for path, text in loaded:
        for number, line in _bp_lines(text):
            if re.match(r"(?i)^protected-mode\s+no\b", line):
                checks.append(_bp_check(
                    "Bases de datos", "redis_protected_mode", path, number,
                    "fallo", "alta", line, "protected-mode yes",
                    "Redis acepta conexiones sin protecciones.",
                    "Activa protected-mode y limita bind a localhost.",
                ))
            if re.match(r"(?i)^bind\s+(0\.0\.0\.0|\*)\b", line):
                checks.append(_bp_check(
                    "Bases de datos", "redis_bind_externo", path, number,
                    "fallo", "alta", line, "bind 127.0.0.1 ::1",
                    "Redis escucha en todas las interfaces.",
                    "Escucha solo en localhost o en una red privada.",
                ))
            if re.match(r"(?i)^requirepass\s+(['\"]{2}|)$", line):
                checks.append(_bp_check(
                    "Bases de datos", "redis_sin_password", path, number,
                    "aviso", "alta", line, "requirepass con secreto fuerte",
                    "No hay contraseña configurada.",
                    "Configura requirepass o usa autenticación ACL.",
                ))
            if re.match(r"(?i)^bind-address\s*=\s*(0\.0\.0\.0|::)\b", line):
                checks.append(_bp_check(
                    "Bases de datos", "mysql_bind_externo", path, number,
                    "aviso", "media", line, "bind-address = 127.0.0.1",
                    "MySQL/MariaDB escucha en todas las interfaces.",
                    "Limita la escucha a localhost o a una red privada.",
                ))
            if re.match(r"(?i)^local-infile\s*=\s*(1|on)\b", line):
                checks.append(_bp_check(
                    "Bases de datos", "mysql_local_infile", path, number,
                    "aviso", "media", line, "local-infile = 0",
                    "Permite cargar ficheros locales desde SQL.",
                    "Desactiva local-infile salvo que sea necesario.",
                ))
            if re.match(r"(?i)^listen_addresses\s*=\s*['\"]?\*", line):
                checks.append(_bp_check(
                    "Bases de datos", "postgres_escucha_externa", path, number,
                    "aviso", "media", line, "listen_addresses = 'localhost'",
                    "PostgreSQL escucha en todas las interfaces.",
                    "Limita listen_addresses y revisa pg_hba.conf.",
                ))
            if re.match(r"(?i)^\s*bindIp\s*:\s*0\.0\.0\.0", line):
                checks.append(_bp_check(
                    "Bases de datos", "mongo_bind_externo", path, number,
                    "aviso", "media", line, "bindIp: 127.0.0.1",
                    "MongoDB escucha en todas las interfaces.",
                    "Limita bindIp y exige autenticación.",
                ))
            if re.match(r"(?i)^\s*authorization\s*:\s*disabled", line):
                checks.append(_bp_check(
                    "Bases de datos", "mongo_sin_auth", path, number,
                    "fallo", "alta", line, "authorization: enabled",
                    "MongoDB no exige autenticación.",
                    "Activa la autorización y crea usuarios con privilegios mínimos.",
                ))
            parts = line.split()
            if (
                len(parts) >= 5
                and parts[0].lower() in ("host", "hostssl", "hostnossl")
                and parts[-1].lower() == "trust"
            ):
                address = parts[3]
                remote = address not in (
                    "127.0.0.1/32", "::1/128", "localhost", "samehost",
                )
                checks.append(_bp_check(
                    "Bases de datos", "postgres_trust", path, number,
                    "fallo" if remote else "aviso",
                    "alta" if remote else "media",
                    line, "método scram-sha-256",
                    "PostgreSQL acepta conexiones sin contraseña"
                    + (" desde red." if remote else " locales."),
                    "Sustituye trust por scram-sha-256 y revisa los rangos.",
                ))
    return checks


def _bp_kv(
    loaded: list[tuple[str, str]]
) -> dict[str, tuple[str, int, str, str]]:
    """Pares clave/valor de ficheros tipo `clave = valor` o `clave valor`."""
    values: dict[str, tuple[str, int, str, str]] = {}
    for path, text in loaded:
        for number, line in _bp_lines(text):
            if "=" in line:
                key, value = line.split("=", 1)
            else:
                parts = line.split(None, 1)
                if len(parts) != 2:
                    continue
                key, value = parts
            key = key.strip().lower()
            if key and key not in values:
                values[key] = (path, number, line, value.strip())
    return values


def _bp_pam_checks(loaded: list[tuple[str, str]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    values = _bp_kv(loaded)

    def numeric(
        key: str, check_id: str, minimum: int | None, maximum: int | None,
        recommended: str, why: str, fix: str,
    ) -> None:
        if key not in values:
            return
        path, number, raw, value = values[key]
        try:
            number_value = int(value.split()[0])
        except (ValueError, IndexError):
            return
        bad = (
            (minimum is not None and number_value < minimum)
            or (maximum is not None and number_value > maximum)
        )
        checks.append(_bp_check(
            "PAM", check_id, path, number,
            "aviso" if bad else "ok", "media" if bad else "info",
            raw, recommended,
            why if bad else "El valor cumple la recomendación.",
            fix if bad else "",
        ))

    numeric(
        "minlen", "pam_pwquality_minlen", 14, None,
        "minlen = 14",
        "La longitud mínima de contraseña es demasiado corta.",
        "Configura minlen = 14 o superior.",
    )
    numeric(
        "minclass", "pam_pwquality_minclass", 3, None,
        "minclass = 3",
        "Se exigen pocas clases de caracteres.",
        "Configura minclass = 3 o superior.",
    )
    numeric(
        "deny", "pam_faillock_deny", None, 5,
        "deny = 5",
        "Se permiten demasiados intentos fallidos antes del bloqueo.",
        "Reduce deny a 5 o menos.",
    )
    numeric(
        "unlock_time", "pam_faillock_unlock_time", 900, None,
        "unlock_time = 900",
        "El desbloqueo tras demasiados fallos es demasiado rápido.",
        "Configura unlock_time en 900 segundos o más.",
    )
    return checks


def _bp_auditd_checks(
    loaded: list[tuple[str, str]],
    files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    values = _bp_kv(loaded)

    for key, check_id, minimum, recommended, why in (
        (
            "max_log_file", "auditd_max_log_file", 8,
            "max_log_file = 8",
            "El log de auditoría puede rotar demasiado pronto.",
        ),
    ):
        if key not in values:
            continue
        path, number, raw, value = values[key]
        try:
            number_value = int(value.split()[0])
        except (ValueError, IndexError):
            continue
        bad = number_value < minimum
        checks.append(_bp_check(
            "Auditoría", check_id, path, number,
            "aviso" if bad else "ok", "media" if bad else "info",
            raw, recommended, why if bad else "El tamaño del log es razonable.",
            "Aumenta max_log_file a 8 MB o más." if bad else "",
        ))

    for key, check_id, good, recommended in (
        (
            "space_left_action", "auditd_space_left",
            {"email", "syslog", "exec", "suspend", "halt", "single"},
            "space_left_action = email",
        ),
        (
            "admin_space_left_action", "auditd_admin_space",
            {"single", "halt", "exec", "suspend"},
            "admin_space_left_action = single",
        ),
    ):
        if key not in values:
            continue
        path, number, raw, value = values[key]
        bad = value.strip().lower() not in good
        checks.append(_bp_check(
            "Auditoría", check_id, path, number,
            "aviso" if bad else "ok", "media" if bad else "info",
            raw, recommended,
            "La acción ante falta de espacio no es segura."
            if bad else "La acción ante falta de espacio es adecuada.",
            f"Configura {recommended}." if bad else "",
        ))

    rule_files = [
        (path, text) for path, text in loaded
        if path.endswith(".rules") or path.endswith("/audit.rules")
    ]
    rule_count = sum(
        len(_bp_lines(text)) for _, text in rule_files
    )
    if rule_files:
        first_path = rule_files[0][0]
        checks.append(_bp_check(
            "Auditoría", "auditd_rules", first_path, None,
            "ok" if rule_count else "aviso", "info" if rule_count else "media",
            f"{rule_count} reglas", "Reglas de auditoría para identidad y accesos",
            "Hay reglas de auditoría configuradas." if rule_count
            else "No se han encontrado reglas de auditoría.",
            "" if rule_count else "Añade reglas en /etc/audit/rules.d/.",
        ))
    else:
        if any(path.endswith("/auditd.conf") for path, _ in loaded):
            checks.append(_bp_check(
                "Auditoría", "auditd_rules", "/etc/audit/audit.rules", None,
                "no_evaluable", "info", "sin lectura",
                "Reglas de auditoría para identidad y accesos",
                "No se pudieron leer las reglas de auditoría.",
                "Ejecuta la auditoría con sudo para revisarlas.",
            ))
    return checks


def _bp_sysctl_checks(loaded: list[tuple[str, str]]) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []
    values = _bp_kv(loaded)
    rules = (
        ("net.ipv4.conf.all.rp_filter", "sysctl_rp_filter", "1",
         "El filtrado inverso de rutas está desactivado."),
        ("net.ipv4.tcp_syncookies", "sysctl_syncookies", "1",
         "La protección contra SYN flood está desactivada."),
        ("net.ipv4.conf.all.accept_redirects", "sysctl_accept_redirects", "0",
         "Se aceptan redirecciones ICMP."),
        ("net.ipv4.conf.all.send_redirects", "sysctl_send_redirects", "0",
         "El equipo puede enviar redirecciones ICMP."),
        ("net.ipv4.conf.all.accept_source_route", "sysctl_accept_source_route", "0",
         "Se aceptan rutas de origen."),
        ("net.ipv6.conf.all.accept_redirects", "sysctl_ipv6_redirects", "0",
         "Se aceptan redirecciones ICMPv6."),
        ("fs.protected_hardlinks", "sysctl_protected_hardlinks", "1",
         "No se protegen los enlaces duros."),
        ("fs.protected_symlinks", "sysctl_protected_symlinks", "1",
         "No se protegen los enlaces simbólicos."),
    )
    for key, check_id, expected, why in rules:
        if key not in values:
            continue
        path, number, raw, value = values[key]
        bad = value.split()[0] != expected
        checks.append(_bp_check(
            "Red y kernel", check_id, path, number,
            "aviso" if bad else "ok", "media" if bad else "info",
            raw, f"{key} = {expected}",
            why if bad else "El parámetro cumple la recomendación.",
            f"Configura {key} = {expected}." if bad else "",
        ))
    return checks


def collect_best_practices(
    errors: list[dict[str, str]]
) -> dict[str, Any]:
    """Comprobaciones de configuración de solo lectura.

    Nunca se guarda el fichero completo: solo metadatos y las líneas que
    generan una comprobación. Los valores se tratan como datos y no se
    ejecutan.
    """
    files: list[dict[str, Any]] = []
    seen: set[str] = set()
    checks: list[dict[str, Any]] = []

    ssh_paths = ["/etc/ssh/sshd_config"] + sorted(
        glob.glob("/etc/ssh/sshd_config.d/*.conf")
    )
    ssh_loaded = _bp_load_globs(ssh_paths, files, seen)
    checks.extend(_bp_ssh_checks(ssh_loaded, unreadable=not ssh_loaded))

    sudo_paths = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    sudo_loaded = _bp_load_globs(sudo_paths, files, seen)
    checks.extend(_bp_sudoers_checks(sudo_loaded, files, unreadable=not sudo_loaded))

    login_loaded = _bp_load_globs(["/etc/login.defs"], files, seen)
    checks.extend(_bp_login_defs_checks(login_loaded))

    pam_patterns = [
        "/etc/security/pwquality.conf",
        "/etc/security/pwquality.conf.d/*.conf",
        "/etc/security/faillock.conf",
    ]
    pam_loaded = _bp_load_globs(pam_patterns, files, seen, limit=32768)
    pam_checks = _bp_pam_checks(pam_loaded)
    if not pam_checks:
        pam_checks.append(_bp_check(
            "PAM", "pam_config_lectura", "/etc/security/pwquality.conf", None,
            "no_aplica", "info",
            "sin directivas activas" if pam_loaded else "sin configuración",
            "pwquality.conf / faillock.conf",
            "Los ficheros PAM existen pero no fijan directivas activas."
            if pam_loaded else
            "No se encontró configuración de calidad o bloqueo de contraseñas.",
            "Revisa /etc/security/pwquality.conf y faillock.conf."
            if pam_loaded else
            "Revisa /etc/security/pwquality.conf y faillock.conf.",
        ))
    checks.extend(pam_checks)

    audit_patterns = [
        "/etc/audit/auditd.conf",
        "/etc/audit/rules.d/*.rules",
        "/etc/audit/audit.rules",
    ]
    audit_loaded = _bp_load_globs(audit_patterns, files, seen, limit=32768)
    audit_checks = _bp_auditd_checks(audit_loaded, files)
    if not audit_checks:
        audit_checks.append(_bp_check(
            "Auditoría", "auditd_config_lectura", "/etc/audit/auditd.conf", None,
            "no_aplica", "info", "sin configuración",
            "auditd.conf y rules.d/*.rules",
            "No se encontró configuración de auditd.",
            "Instala y configura auditd si necesitas trazabilidad.",
        ))
    checks.extend(audit_checks)

    sysctl_patterns = ["/etc/sysctl.conf", "/etc/sysctl.d/*.conf"]
    sysctl_loaded = _bp_load_globs(sysctl_patterns, files, seen, limit=32768)
    sysctl_checks = _bp_sysctl_checks(sysctl_loaded)
    if not sysctl_checks:
        sysctl_checks.append(_bp_check(
            "Red y kernel", "sysctl_config_lectura", "/etc/sysctl.conf", None,
            "no_aplica", "info", "sin configuración",
            "Parámetros de red y kernel",
            "No se encontraron parámetros sysctl persistentes.",
            "Revisa /etc/sysctl.conf y /etc/sysctl.d/.",
        ))
    checks.extend(sysctl_checks)

    docker_loaded = _bp_load_globs(["/etc/docker/daemon.json"], files, seen)
    checks.extend(_bp_docker_checks(docker_loaded))

    web_loaded = _bp_load_globs(WEB_CONFIG_GLOBS, files, seen, limit=65536)
    checks.extend(_bp_web_checks(web_loaded))

    db_patterns = [
        "/etc/redis/redis.conf",
        "/etc/redis/*.conf",
        "/etc/mysql/my.cnf",
        "/etc/mysql/**/*.cnf",
        "/etc/postgresql/*/main/postgresql.conf",
        "/etc/postgresql/*/main/pg_hba.conf",
        "/var/lib/pgsql/data/postgresql.conf",
        "/var/lib/pgsql/data/pg_hba.conf",
        "/etc/mongod.conf",
    ]
    db_loaded = _bp_load_globs(db_patterns, files, seen, limit=65536)
    checks.extend(_bp_database_checks(db_loaded))

    # Permisos de ficheros sensibles, independientemente de que su contenido
    # se haya podido leer.
    for path in (
        "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group",
        "/etc/sudoers", "/etc/ssh/sshd_config",
        "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
        "/etc/cron.weekly", "/etc/cron.monthly", "/etc/cron.allow",
        "/etc/at.allow",
    ):
        if path not in seen:
            _bp_read(path, files, seen, limit=1)
    # Metadatos de los scripts de cron, sin leer su contenido.
    for path in sorted(
        glob.glob("/etc/cron.d/*")
        + glob.glob("/etc/cron.hourly/*")
        + glob.glob("/etc/cron.daily/*")
        + glob.glob("/etc/cron.weekly/*")
        + glob.glob("/etc/cron.monthly/*")
    ):
        if path in seen or len(files) >= BP_MAX_FILES:
            continue
        meta = _file_meta(path)
        if meta:
            seen.add(path)
            files.append({**meta, "readable": False, "sha256": None})
    checks.extend(_bp_permission_checks(files))

    # Unidades systemd editables por usuarios no privilegiados.
    systemd_loaded = _bp_load_globs(
        ["/etc/systemd/system/*.service", "/etc/systemd/system/*.timer"],
        files, seen, limit=65536,
    )
    for path, text in systemd_loaded:
        meta = next((item for item in files if item.get("path") == path), {})
        mode = int(str(meta.get("mode") or "0"), 8)
        if mode & 0o022:
            checks.append(_bp_check(
                "Systemd", "systemd_unidad_escribible", path, None, "fallo",
                "alta", f"{meta.get('mode')} {meta.get('owner')}",
                "0644 root:root",
                "Una unidad modificable permite ejecutar código como root.",
                "Corrige permisos y propietario de la unidad.",
            ))
        for number, line in _bp_lines(text):
            if re.match(r"(?i)^nonewprivileges\s*=\s*no\b", line):
                checks.append(_bp_check(
                    "Systemd", "systemd_no_new_privileges", path, number,
                    "aviso", "baja", line, "NoNewPrivileges=yes",
                    "El servicio permite ganar privilegios.",
                    "Activa NoNewPrivileges si el servicio no lo necesita.",
                ))

    if not checks:
        errors.append({
            "scope": "best_practices",
            "error": "No se pudo evaluar ninguna configuración.",
        })
    return {
        "files": files,
        "checks": checks,
        "truncated": len(files) >= BP_MAX_FILES,
    }


def collect_hardening(
    errors: list[dict[str, str]],
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    def note(message: str) -> None:
        if progress:
            try:
                progress(message)
            except Exception:  # noqa: BLE001
                pass

    note("Revisando parámetros del kernel")
    kernel = collect_kernel_hardening(errors)

    note("Revisando AppArmor, SELinux y firewall")
    security = collect_security_modules(errors)
    firewall = collect_firewall(errors)

    note("Verificando integridad de paquetes (puede tardar)")
    packages = collect_package_integrity(errors)

    note("Revisando contenedores y dispositivos USB")
    containers = collect_containers(errors)
    usb = collect_usb(errors)

    return {
        "kernel": kernel,
        "security": security,
        "firewall": firewall,
        "packages": packages,
        "containers": containers,
        "usb": usb,
    }


WEB_SERVER_SPECS = [
    {
        "name": "nginx",
        "bins": ["nginx"],
        "services": ["nginx"],
        "ports": {80, 443, 8080, 8443},
        "process": ["nginx"],
        "version": [["nginx", "-v"]],
    },
    {
        "name": "apache",
        "bins": ["apache2", "httpd"],
        "services": ["apache2", "httpd"],
        "ports": {80, 443, 8080, 8443},
        "process": ["apache2", "httpd"],
        "version": [["apache2", "-v"], ["httpd", "-v"]],
    },
    {
        "name": "caddy",
        "bins": ["caddy"],
        "services": ["caddy"],
        "ports": {80, 443, 2019},
        "process": ["caddy"],
        "version": [["caddy", "version"]],
    },
    {
        "name": "lighttpd",
        "bins": ["lighttpd"],
        "services": ["lighttpd"],
        "ports": {80, 443},
        "process": ["lighttpd"],
        "version": [["lighttpd", "-v"]],
    },
    {
        "name": "php-fpm",
        "bins": ["php-fpm", "php-fpm8.4", "php-fpm8.3", "php-fpm8.2"],
        "services": ["php-fpm", "php8.4-fpm", "php8.3-fpm", "php8.2-fpm"],
        "ports": set(),
        "process": ["php-fpm"],
        "version": [["php-fpm", "-v"]],
    },
]

WEB_CONFIG_GLOBS = [
    "/etc/nginx/nginx.conf",
    "/etc/nginx/conf.d/*.conf",
    "/etc/nginx/sites-enabled/*",
    "/etc/nginx/sites-available/*",
    "/etc/apache2/apache2.conf",
    "/etc/apache2/ports.conf",
    "/etc/apache2/sites-enabled/*",
    "/etc/apache2/sites-available/*",
    "/etc/apache2/conf-enabled/*",
    "/etc/httpd/conf/httpd.conf",
    "/etc/httpd/conf.d/*.conf",
    "/etc/lighttpd/lighttpd.conf",
    "/etc/caddy/Caddyfile",
    "/etc/php.ini",
    "/etc/php/*/fpm/php-fpm.conf",
    "/etc/php/*/fpm/pool.d/*.conf",
    "/etc/php/*/cli/php.ini",
    "/etc/php/*/apache2/php.ini",
    "/usr/local/etc/php.ini",
    "/usr/local/nginx/conf/nginx.conf",
]

WEB_STANDARD_ROOTS = [
    "/var/www",
    "/var/www/html",
    "/usr/share/nginx/html",
    "/srv/www",
    "/srv/http",
    "/usr/local/www",
]

SENSITIVE_WEB_NAMES = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "wp-config.php",
    "configuration.php",
    "local_settings.py",
    "settings.py",
    "backup.sql",
    "dump.sql",
    "database.sql",
    "db.sql",
    ".htpasswd",
    "phpinfo.php",
    "info.php",
    ".DS_Store",
]

DB_SERVER_SPECS = [
    {
        "name": "mysql",
        "bins": ["mysqld", "mariadbd"],
        "services": ["mysql", "mariadb"],
        "ports": {3306},
        "process": ["mysqld", "mariadbd"],
        "version": [["mysqld", "--version"], ["mariadbd", "--version"]],
    },
    {
        "name": "postgresql",
        "bins": ["postgres"],
        "services": ["postgresql"],
        "ports": {5432},
        "process": ["postgres"],
        "version": [["postgres", "--version"]],
    },
    {
        "name": "mongodb",
        "bins": ["mongod"],
        "services": ["mongodb", "mongod"],
        "ports": {27017},
        "process": ["mongod"],
        "version": [["mongod", "--version"]],
    },
    {
        "name": "redis",
        "bins": ["redis-server"],
        "services": ["redis", "redis-server"],
        "ports": {6379},
        "process": ["redis-server"],
        "version": [["redis-server", "--version"]],
    },
    {
        "name": "memcached",
        "bins": ["memcached"],
        "services": ["memcached"],
        "ports": {11211},
        "process": ["memcached"],
        "version": [],
    },
    {
        "name": "elasticsearch",
        "bins": ["elasticsearch"],
        "services": ["elasticsearch"],
        "ports": {9200, 9300},
        "process": ["elasticsearch"],
        "version": [],
    },
    {
        "name": "couchdb",
        "bins": ["couchdb"],
        "services": ["couchdb"],
        "ports": {5984},
        "process": ["couchdb"],
        "version": [],
    },
    {
        "name": "influxdb",
        "bins": ["influxd"],
        "services": ["influxdb"],
        "ports": {8086},
        "process": ["influxd"],
        "version": [],
    },
]

DB_CONFIG_GLOBS = [
    "/etc/mysql/my.cnf",
    "/etc/mysql/mysql.conf.d/*.cnf",
    "/etc/mysql/mariadb.conf.d/*.cnf",
    "/etc/my.cnf",
    "/etc/my.cnf.d/*.cnf",
    "/etc/postgresql/*/main/postgresql.conf",
    "/etc/postgresql/*/main/pg_hba.conf",
    "/var/lib/pgsql/data/postgresql.conf",
    "/var/lib/pgsql/data/pg_hba.conf",
    "/etc/mongod.conf",
    "/etc/mongodb.conf",
    "/etc/redis/redis.conf",
    "/etc/redis.conf",
    "/etc/memcached.conf",
    "/etc/elasticsearch/elasticsearch.yml",
    "/etc/influxdb/influxdb.conf",
    "/etc/couchdb/local.ini",
]

DB_DATA_DIRS = [
    "/var/lib/mysql",
    "/var/lib/mariadb",
    "/var/lib/postgresql",
    "/var/lib/pgsql",
    "/var/lib/mongodb",
    "/var/lib/redis",
    "/var/lib/elasticsearch",
    "/var/lib/influxdb",
    "/var/lib/couchdb",
    "/var/lib/cassandra",
    "/var/lib/memcached",
]

CERT_SEARCH_DIRS = [
    "/etc/letsencrypt",
    "/etc/ssl",
    "/etc/pki",
    "/etc/nginx",
    "/etc/apache2",
    "/etc/httpd",
    "/etc/caddy",
    "/usr/local/share/ca-certificates",
    "/var/lib/caddy",
    "/opt",
    "/srv",
]


def _file_meta(path: str | Path) -> dict[str, Any] | None:
    """Metadatos de un fichero. Nunca lee su contenido."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    info: dict[str, Any] = {
        "path": str(path),
        "mode": format(stat.S_IMODE(st.st_mode), "04o"),
        "size": st.st_size,
        "mtime": ts_to_iso(st.st_mtime),
        "world_writable": bool(st.st_mode & 0o002),
        "group_writable": bool(st.st_mode & 0o020),
        "world_readable": bool(st.st_mode & 0o004),
        "group_readable": bool(st.st_mode & 0o040),
        "symlink": os.path.islink(path),
    }
    try:
        info["owner"] = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        info["owner"] = str(st.st_uid)
    try:
        info["group"] = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        info["group"] = str(st.st_gid)
    return info


def _read_small_text(path: str | Path, limit: int = 262144) -> str | None:
    """Lee como máximo `limit` bytes de un fichero de configuración."""
    try:
        if os.stat(path).st_size > 4 * 1024 * 1024:
            return None
    except OSError:
        return None
    text, _ = read_privileged_text(path)
    if text is None:
        return None
    return text[:limit]


def _service_active(services: list[str]) -> bool:
    for service in services:
        rc, out, _ = run(["systemctl", "is-active", service], timeout=4)
        if rc == 0 and out.strip() == "active":
            return True
    return False


def _first_line(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:200]
    return ""


def _listener_matches(listeners: list[dict[str, Any]], spec: dict[str, Any]) -> list[dict[str, Any]]:
    ports = spec.get("ports") or set()
    tokens = [token.lower() for token in spec.get("process") or []]
    matched = []
    for item in listeners:
        process = str(item.get("process") or "").lower()
        try:
            port = int(item.get("port"))
        except (TypeError, ValueError):
            port = None
        if port in ports or any(token in process for token in tokens):
            matched.append(item)
    return matched


def _sensitive_kind(path: str) -> str:
    name = os.path.basename(path)
    if path.endswith("/.git/config") or path.endswith("/.git/HEAD"):
        return "git"
    if name.startswith(".env"):
        return "env"
    if name == "wp-config.php":
        return "wp-config"
    if name in ("configuration.php", "local_settings.py", "settings.py"):
        return "app-config"
    if name in ("backup.sql", "dump.sql", "database.sql", "db.sql"):
        return "sql-dump"
    if name == ".htpasswd":
        return "htpasswd"
    if name in ("phpinfo.php", "info.php"):
        return "phpinfo"
    if name == ".DS_Store":
        return "ds-store"
    if name == ".htaccess":
        return "htaccess"
    if name == "robots.txt":
        return "robots"
    return "other"


def _is_safe_web_root(path: str) -> bool:
    if not path.startswith("/"):
        return False
    normalized = path.rstrip("/") or "/"
    if normalized in (
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64",
        "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp",
        "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/sbin",
        "/usr/share", "/var", "/var/lib", "/var/log", "/var/tmp",
    ):
        return False
    return normalized.startswith(
        ("/var/www", "/srv", "/usr/share/nginx", "/usr/local", "/home", "/opt", "/var/lib")
    )


def collect_web(
    network: dict[str, Any], errors: list[dict[str, str]]
) -> dict[str, Any]:
    listeners = network.get("listeners") or []

    servers: list[dict[str, Any]] = []
    for spec in WEB_SERVER_SPECS:
        binary = next((shutil.which(name) for name in spec["bins"] if shutil.which(name)), None)
        matched = _listener_matches(listeners, spec)
        active = _service_active(spec["services"]) or bool(matched)
        if not binary and not active and not matched:
            continue
        version = ""
        for command in spec["version"]:
            if not shutil.which(command[0]):
                continue
            rc, out, err = run(command, timeout=5)
            text = out or err
            if text.strip():
                version = _first_line(text)
                break
        servers.append(
            {
                "name": spec["name"],
                "binary": binary,
                "version": version,
                "active": active,
                "listeners": [
                    {
                        "proto": item.get("proto"),
                        "local": item.get("local"),
                        "port": item.get("port"),
                        "process": item.get("process"),
                    }
                    for item in matched[:20]
                ],
            }
        )

    config_paths: list[str] = []
    for pattern in WEB_CONFIG_GLOBS:
        for path in sorted(glob.glob(pattern))[:200]:
            if path not in config_paths:
                config_paths.append(path)
    configs = []
    roots: set[str] = set(WEB_STANDARD_ROOTS)
    for path in config_paths[:300]:
        meta = _file_meta(path)
        if not meta:
            continue
        meta["kind"] = "config"
        configs.append(meta)
        text = _read_small_text(path)
        if not text:
            continue
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            match = re.match(
                r"^(?:root|documentroot|document_root)\s+([^\s;#]+)", stripped, re.I
            )
            if not match:
                match = re.match(r"^root\s+\*\s+([^\s;#]+)", stripped)
            if not match:
                continue
            candidate = match.group(1).strip("\"'")
            if candidate.startswith("/") and len(candidate) < 500:
                roots.add(candidate.rstrip("/") or "/")

    existing_roots = [
        root for root in roots
        if Path(root).is_dir() and _is_safe_web_root(root)
    ][:40]
    root_entries = []
    for root in existing_roots:
        meta = _file_meta(root)
        if not meta:
            continue
        meta["kind"] = "root"
        meta["has_htaccess"] = Path(root, ".htaccess").exists()
        meta["has_robots"] = Path(root, "robots.txt").exists()
        root_entries.append(meta)

    tests: list[str] = ["("]
    for index, name in enumerate(SENSITIVE_WEB_NAMES):
        if index:
            tests.append("-o")
        tests += ["-name", name]
    tests += ["-o", "-path", "*/.git/config", "-o", "-path", "*/.git/HEAD", ")"]
    entries, truncated = _find_entries(
        existing_roots,
        tests,
        400,
        ["-maxdepth", "3"],
        timeout=45,
    )

    sensitive = []
    seen_sensitive: set[str] = set()
    for entry in entries:
        if entry["path"] in seen_sensitive:
            continue
        seen_sensitive.add(entry["path"])
        kind = _sensitive_kind(entry["path"])
        entry["kind"] = kind
        entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
        entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
        entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
        entry["web_root"] = next(
            (root for root in existing_roots if entry["path"].startswith(root.rstrip("/") + "/")),
            "",
        )
        sensitive.append(entry)

    htaccess_entries, htaccess_truncated = _find_entries(
        existing_roots,
        ["(", "-name", ".htaccess", "-o", "-name", "robots.txt", ")"],
        200,
        ["-maxdepth", "3"],
        timeout=30,
    )
    files = []
    seen_files: set[str] = set()
    for entry in htaccess_entries:
        if entry["path"] in seen_files:
            continue
        seen_files.add(entry["path"])
        entry["kind"] = _sensitive_kind(entry["path"])
        entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
        entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
        files.append(entry)

    return {
        "servers": servers,
        "configs": configs,
        "roots": root_entries,
        "sensitive": sensitive,
        "files": files,
        "truncated": bool(truncated or htaccess_truncated),
    }


def _parse_openssl_date(value: str) -> datetime | None:
    value = value.strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def _parse_certificate(path: str) -> dict[str, Any] | None:
    rc, out, _ = run(
        [
            "openssl",
            "x509",
            "-in",
            path,
            "-noout",
            "-subject",
            "-issuer",
            "-startdate",
            "-enddate",
            "-fingerprint",
            "-sha256",
            "-ext",
            "subjectAltName",
        ],
        timeout=5,
    )
    if rc != 0:
        rc, out, _ = run(
            [
                "openssl",
                "x509",
                "-in",
                path,
                "-noout",
                "-subject",
                "-issuer",
                "-startdate",
                "-enddate",
                "-fingerprint",
                "-sha256",
            ],
            timeout=5,
        )
    if rc != 0 or not out:
        return None

    def field(name: str) -> str:
        match = re.search(rf"^{name}=(.*)$", out, re.M | re.I)
        return match.group(1).strip() if match else ""

    subject = field("subject")
    issuer = field("issuer")
    not_before = _parse_openssl_date(field("notBefore"))
    not_after = _parse_openssl_date(field("notAfter"))
    fingerprint = field("SHA256 Fingerprint").replace(":", "").lower()
    san: list[str] = []
    san_block = re.search(
        r"X509v3 Subject Alternative Name:\s*\n\s*(.+)", out
    )
    if san_block:
        for token in san_block.group(1).split(","):
            token = token.strip()
            if token and len(token) < 300:
                san.append(token)
    now = datetime.now(timezone.utc)
    days_left = None
    expired = False
    if not_after:
        days_left = (not_after - now).days
        expired = days_left < 0
    return {
        "subject": subject[:500],
        "issuer": issuer[:500],
        "not_before": not_before.isoformat(timespec="seconds") if not_before else None,
        "not_after": not_after.isoformat(timespec="seconds") if not_after else None,
        "days_left": days_left,
        "expired": expired,
        "self_signed": bool(subject and subject == issuer),
        "fingerprint_sha256": fingerprint[:128],
        "san": san[:50],
    }


def _key_marker(path: str) -> tuple[bool | None, bool | None]:
    """Detecta si un fichero es una clave privada y si está cifrada.

    Devuelve (es_clave, cifrada). Si no se puede leer, (None, None).
    Nunca devuelve ni registra el contenido.
    """
    try:
        head = Path(path).read_bytes()[:2048]
    except OSError:
        return None, None
    if b"PRIVATE KEY" not in head:
        return False, None
    return True, b"ENCRYPTED" in head


def collect_certificates(errors: list[dict[str, str]]) -> dict[str, Any]:
    existing = [path for path in CERT_SEARCH_DIRS if Path(path).is_dir()]
    tests = [
        "(",
        "-name", "*.pem",
        "-o", "-name", "*.crt",
        "-o", "-name", "*.cer",
        "-o", "-name", "*.der",
        "-o", "-name", "*.p12",
        "-o", "-name", "*.pfx",
        "-o", "-name", "*.jks",
        "-o", "-name", "*.key",
        "-o", "-name", "*.p8",
        "-o", "-name", "*.csr",
        ")",
    ]
    entries, truncated = _find_entries(
        existing,
        tests,
        800,
        ["-maxdepth", "6"],
        timeout=60,
    )

    openssl = shutil.which("openssl")
    certificates: list[dict[str, Any]] = []
    keys: list[dict[str, Any]] = []
    parsed_certs = 0
    for entry in entries:
        path = entry["path"]
        suffix = os.path.splitext(path)[1].lower()
        if suffix in (".p12", ".pfx", ".jks"):
            entry["kind"] = "pkcs12"
            entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
            entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
            entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
            entry["encrypted"] = None
            keys.append(entry)
            continue

        parsed = None
        if openssl and parsed_certs < 250:
            parsed = _parse_certificate(path)
            if parsed:
                parsed_certs += 1
        if parsed:
            entry.update(parsed)
            entry["kind"] = "certificate"
            entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
            entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
            entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
            certificates.append(entry)
            continue

        marker, encrypted = _key_marker(path)
        if marker is not True and suffix in (".crt", ".cer", ".der", ".pem"):
            entry["kind"] = "certificate"
            entry["parsed"] = False
            entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
            entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
            entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
            certificates.append(entry)
            continue

        is_key = False
        if suffix == ".pem":
            is_key = marker is True
        elif suffix == ".p8":
            is_key = True
        elif suffix == ".key":
            is_key = marker is not False
        if not is_key and suffix == ".csr":
            entry["kind"] = "csr"
            entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
            entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
            entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
            certificates.append(entry)
            continue
        if not is_key:
            continue
        entry["kind"] = "private_key"
        entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
        entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
        entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
        entry["encrypted"] = encrypted
        keys.append(entry)

    return {
        "certificates": certificates,
        "keys": keys,
        "truncated": bool(truncated),
        "openssl": bool(openssl),
        "scanned_paths": existing,
    }


def collect_databases(
    network: dict[str, Any], errors: list[dict[str, str]]
) -> dict[str, Any]:
    listeners = network.get("listeners") or []
    servers: list[dict[str, Any]] = []
    external: list[dict[str, Any]] = []

    for spec in DB_SERVER_SPECS:
        binary = next((shutil.which(name) for name in spec["bins"] if shutil.which(name)), None)
        matched = _listener_matches(listeners, spec)
        active = _service_active(spec["services"]) or bool(matched)
        if not binary and not active and not matched:
            continue
        version = ""
        for command in spec["version"]:
            if not shutil.which(command[0]):
                continue
            rc, out, err = run(command, timeout=5)
            text = out or err
            if text.strip():
                version = _first_line(text)
                break
        binds = []
        exposed = False
        for item in matched[:20]:
            local = str(item.get("local") or "")
            is_external = not (
                local in ("127.0.0.1", "::1", "localhost")
                or local.startswith("127.")
                or local.startswith("::1")
            )
            binds.append(
                {
                    "proto": item.get("proto"),
                    "local": local,
                    "port": item.get("port"),
                    "process": item.get("process"),
                    "external": is_external,
                }
            )
            if is_external:
                exposed = True
                external.append(
                    {
                        "server": spec["name"],
                        "proto": item.get("proto"),
                        "local": local,
                        "port": item.get("port"),
                        "process": item.get("process"),
                    }
                )
        servers.append(
            {
                "name": spec["name"],
                "binary": binary,
                "version": version,
                "active": active,
                "exposed": exposed,
                "listeners": binds,
            }
        )

    config_paths: list[str] = []
    for pattern in DB_CONFIG_GLOBS:
        for path in sorted(glob.glob(pattern))[:200]:
            if path not in config_paths:
                config_paths.append(path)
    configs = []
    for path in config_paths[:250]:
        meta = _file_meta(path)
        if not meta:
            continue
        meta["kind"] = "config"
        configs.append(meta)

    data_dirs = []
    for path in DB_DATA_DIRS:
        if not Path(path).is_dir():
            continue
        meta = _file_meta(path)
        if meta:
            meta["kind"] = "data_dir"
            data_dirs.append(meta)

    sqlite_entries, truncated = _find_entries(
        ["/var/lib", "/var/www", "/srv", "/opt", "/usr/local", "/home"],
        [
            "(",
            "-name", "*.db",
            "-o", "-name", "*.sqlite",
            "-o", "-name", "*.sqlite3",
            "-o", "-name", "*.db3",
            ")",
        ],
        400,
        ["-maxdepth", "5"],
        timeout=60,
    )
    sqlite_files = []
    for entry in sqlite_entries:
        entry["kind"] = "sqlite"
        entry["world_writable"] = bool(_mode_bits(entry["mode"]) & 0o002)
        entry["world_readable"] = bool(_mode_bits(entry["mode"]) & 0o004)
        entry["group_readable"] = bool(_mode_bits(entry["mode"]) & 0o040)
        sqlite_files.append(entry)

    sqlite_version = ""
    if shutil.which("sqlite3"):
        rc, out, _ = run(["sqlite3", "--version"], timeout=5)
        if rc == 0:
            sqlite_version = _first_line(out)

    return {
        "servers": servers,
        "configs": configs,
        "data_dirs": data_dirs,
        "sqlite": sqlite_files,
        "external": external,
        "sqlite_version": sqlite_version,
        "truncated": bool(truncated),
    }


def _home_entries(accounts: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Devuelve pares (usuario, home) únicos de cuentas humanas y root."""
    homes: list[tuple[str, str]] = []
    seen: set[str] = set()
    for account in accounts:
        if account.get("account_type") not in ("human", "root"):
            continue
        home = str(account.get("home") or "")
        name = str(account.get("username") or account.get("name") or "")
        if not home.startswith("/") or home in ("/", "/nonexistent"):
            continue
        if not Path(home).is_dir() or home in seen:
            continue
        seen.add(home)
        homes.append((name, home))
    if not homes:
        try:
            me = pwd.getpwuid(os.getuid())
            if Path(me.pw_dir).is_dir():
                homes.append((me.pw_name, me.pw_dir))
        except KeyError:
            pass
    return homes[:20]


def _read_head_bytes(path: str | Path, limit: int) -> bytes | None:
    """Lee solo el principio de un fichero, incluso con permisos de root."""
    try:
        with open(path, "rb") as handle:
            return handle.read(limit)
    except PermissionError:
        pass
    except OSError:
        return None
    try:
        proc = subprocess.run(
            ["sudo", "-n", "head", "-c", str(limit), "--", str(path)],
            capture_output=True,
            timeout=8,
        )
        if proc.returncode == 0:
            return proc.stdout
    except Exception:  # noqa: BLE001
        pass
    return None


def _redact_command(value: Any) -> str:
    text = ANSI_RE.sub("", str(value or ""))
    text = URL_USERINFO_RE.sub(r"\1[usuario]:[oculto]@", text)
    text = SECRET_FLAG_RE.sub(r"\1[oculto]", text)
    text = SECRET_KEYVALUE_RE.sub(r"\1[oculto]", text)
    text = SSHPASS_RE.sub(r"\1[oculto]", text)
    text = CURL_USER_RE.sub(r"\1[oculto]", text)
    text = TOKEN_VALUE_RE.sub("[token]", text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_SHELL_COMMAND]


NON_SECRET_ENV_NAMES = {
    "SSH_AUTH_SOCK",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_ID",
    "XDG_SESSION_CLASS",
    "XDG_SESSION_DESKTOP",
    "KRB5CCNAME",
    "GPG_AGENT_INFO",
}


def _redact_value(name: str, value: Any) -> str:
    text = str(value or "").strip()
    if name.upper() not in NON_SECRET_ENV_NAMES and SECRET_NAME_RE.search(name):
        return "[oculto]"
    if "BEGIN " in text and "PRIVATE KEY" in text:
        return "[clave privada]"
    if re.search(r"(?i)(proxy|_url|endpoint)", name):
        text = URL_USERINFO_RE.sub(r"\1[usuario]:[oculto]@", text)
    return text[:300]


def _suspicious_reasons(text: str) -> list[str]:
    reasons: list[str] = []
    for reason, pattern in SHELL_SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            reasons.append(reason)
    return reasons


def _history_shell(path: Path) -> str | None:
    text = str(path)
    for suffix, shell in SHELL_HISTORY_NAMES.items():
        if text.endswith("/" + suffix) or text.endswith(suffix):
            return shell
    return None


def collect_shell_activity(
    errors: list[dict[str, str]],
    accounts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Historial de shell, entorno y autorun con redacción de secretos.

    No se guarda el historial completo: solo comandos que coinciden con
    patrones de riesgo, truncados y redactados. Tampoco se guardan valores de
    variables sensibles.
    """
    notes: list[str] = []
    histories: list[dict[str, Any]] = []
    commands: list[dict[str, Any]] = []
    seen_commands: set[tuple[str, str]] = set()
    truncated = False
    total_lines = 0
    homes = _home_entries(accounts)

    for user, home in homes:
        for rel, _shell in SHELL_HISTORY_NAMES.items():
            path = Path(home) / rel
            if path.name in SKIP_HISTORY_NAMES or not path.is_file():
                continue
            shell = _history_shell(path) or "sh"
            meta = _file_meta(path)
            text = _read_small_text(path, MAX_HISTORY_BYTES)
            if text is None:
                notes.append(f"No se pudo leer el historial {path}.")
                continue
            lines = text.splitlines()
            matches: list[dict[str, Any]] = []
            seen_local: set[tuple[str, str]] = set()
            pending_ts: int | None = None
            last_item: dict[str, Any] | None = None
            first_ts: int | None = None
            last_ts: int | None = None
            for index, raw in enumerate(lines, start=1):
                if total_lines >= MAX_HISTORY_LINES:
                    truncated = True
                    break
                total_lines += 1
                text_line = raw.rstrip("\r\n")
                timestamp: int | None = None
                if shell == "fish":
                    when_match = re.match(r"^\s*when:\s*(\d{9,})$", text_line)
                    if when_match:
                        timestamp = int(when_match.group(1))
                        if last_item is not None:
                            last_item["timestamp"] = ts_to_iso(timestamp)
                    if when_match:
                        first_ts = timestamp if first_ts is None else min(first_ts, timestamp)
                        last_ts = timestamp if last_ts is None else max(last_ts, timestamp)
                        continue
                    if not text_line.startswith("- cmd:"):
                        continue
                    command = text_line[len("- cmd:"):].strip()
                elif shell == "zsh":
                    zsh_match = re.match(r"^: (\d{9,}):\d+;(.*)$", text_line)
                    if zsh_match:
                        timestamp = int(zsh_match.group(1))
                        command = zsh_match.group(2).strip()
                    else:
                        command = text_line.strip()
                elif shell == "bash":
                    bash_match = re.match(r"^#(\d{9,})$", text_line.strip())
                    if bash_match:
                        pending_ts = int(bash_match.group(1))
                        continue
                    command = text_line.strip()
                    timestamp = pending_ts
                    pending_ts = None
                else:
                    command = text_line.strip()
                if timestamp is not None:
                    first_ts = timestamp if first_ts is None else min(first_ts, timestamp)
                    last_ts = timestamp if last_ts is None else max(last_ts, timestamp)
                if not command:
                    continue
                reasons = _suspicious_reasons(command)
                if not reasons:
                    last_item = None
                    continue
                redacted = _redact_command(command)
                key = (reasons[0], redacted[:220])
                if key in seen_local or key in seen_commands:
                    last_item = None
                    continue
                seen_local.add(key)
                seen_commands.add(key)
                item = {
                    "user": user,
                    "home": home,
                    "shell": shell,
                    "path": str(path),
                    "line": index,
                    "timestamp": ts_to_iso(timestamp),
                    "reason": reasons[0],
                    "reasons": reasons,
                    "command": redacted,
                    "related_files": [],
                }
                matches.append(item)
                commands.append(item)
                last_item = item
                if len(matches) >= 50 or len(commands) >= MAX_HISTORY_MATCHES:
                    truncated = True
                    break
            histories.append(
                {
                    "user": user,
                    "shell": shell,
                    "path": str(path),
                    "mode": (meta or {}).get("mode"),
                    "owner": (meta or {}).get("owner"),
                    "group": (meta or {}).get("group"),
                    "size": (meta or {}).get("size"),
                    "mtime": (meta or {}).get("mtime"),
                    "lines": len(lines),
                    "suspicious_count": len(matches),
                    "first_timestamp": ts_to_iso(first_ts),
                    "last_timestamp": ts_to_iso(last_ts),
                    "world_readable": (meta or {}).get("world_readable"),
                    "world_writable": (meta or {}).get("world_writable"),
                    "owner_mismatch": bool(
                        meta and meta.get("owner") not in (user, "root")
                    ),
                }
            )
            if len(histories) >= MAX_HISTORY_FILES or len(commands) >= MAX_HISTORY_MATCHES:
                truncated = True
                break
        if len(histories) >= MAX_HISTORY_FILES or len(commands) >= MAX_HISTORY_MATCHES:
            break

    environment = _collect_environment(errors, homes)
    autorun = _collect_autorun(errors, homes)
    if not histories:
        notes.append("No se encontraron historiales de shell legibles.")
    if not environment["files"]:
        notes.append("No se encontraron variables de entorno sensibles.")
    if not autorun["items"]:
        notes.append("No se encontraron entradas de autorun de usuario.")
    return {
        "available": bool(histories or environment["files"] or autorun["items"]),
        "generated_at": iso_now(),
        "histories": histories,
        "commands": commands,
        "environment": environment,
        "autorun": autorun["items"],
        "notes": notes,
        "truncated": truncated or environment["truncated"] or autorun["truncated"],
    }


def _parse_env_assignment(line: str, pam: bool = False) -> tuple[str, str] | None:
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    match = re.match(
        r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", text
    )
    if match:
        name = match.group(1)
        value = match.group(2).strip()
        if value[:1] in ("'", '"') and value[-1:] == value[:1]:
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
        return name, value
    if pam:
        parts = text.split(None, 1)
        if len(parts) == 2 and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", parts[0]):
            return parts[0], parts[1].strip()
    return None


def _env_reasons(name: str, value: str) -> list[str]:
    upper = name.upper()
    reasons: list[str] = []
    if upper in ("LD_PRELOAD", "LD_AUDIT"):
        reasons.append("ld_preload")
    elif upper == "LD_LIBRARY_PATH":
        reasons.append("ld_library_path")
    elif upper in (
        "BASH_ENV", "ENV", "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT",
    ):
        reasons.append("interprete_secundario")
    elif upper in ("PROMPT_COMMAND", "PS4") and _suspicious_reasons(str(value)):
        reasons.append("interprete_sospechoso")
    elif upper == "IFS":
        reasons.append("ifs_modificado")
    elif upper in ("HISTSIZE", "HISTFILESIZE") and str(value).strip() in ("0", ""):
        reasons.append("historial_desactivado")
    elif upper == "HISTFILE":
        if value and not value.endswith(("bash_history", "zsh_history", "fish_history")):
            reasons.append("historial_redirigido")
    elif upper == "PATH":
        for component in str(value).split(":"):
            component = component.strip()
            if not component or not component.startswith("/"):
                continue
            if component in ("/tmp", "/var/tmp", "/dev/shm") or component.startswith(
                ("/tmp/", "/var/tmp/", "/dev/shm/")
            ):
                reasons.append("path_escribible")
                break
            meta = _file_meta(component)
            if meta and meta.get("world_writable"):
                reasons.append("path_escribible")
                break
    elif SEARCH_PROXY_RE.search(name):
        reasons.append("proxy")
    if (
        upper not in NON_SECRET_ENV_NAMES
        and SECRET_NAME_RE.search(name)
        and str(value).strip()
    ):
        reasons.append("secreto_en_entorno")
    return list(dict.fromkeys(reasons))


SEARCH_PROXY_RE = re.compile(r"(?i)(http|https|ftp|all|no)_proxy$")


def _collect_environment(
    errors: list[dict[str, str]],
    homes: list[tuple[str, str]],
) -> dict[str, Any]:
    files: list[str] = [
        "/etc/environment",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/zsh/zshenv",
        "/etc/zsh/zshrc",
        "/etc/fish/config.fish",
    ]
    files.extend(glob.glob("/etc/profile.d/*.sh")[:40])
    files.extend(glob.glob("/etc/environment.d/*.conf")[:20])
    for _user, home in homes:
        files.extend(
            [
                str(Path(home) / ".profile"),
                str(Path(home) / ".bash_profile"),
                str(Path(home) / ".bash_login"),
                str(Path(home) / ".bashrc"),
                str(Path(home) / ".zshrc"),
                str(Path(home) / ".zshenv"),
                str(Path(home) / ".zprofile"),
                str(Path(home) / ".config/fish/config.fish"),
                str(Path(home) / ".pam_environment"),
            ]
        )
        files.extend(
            glob.glob(str(Path(home) / ".config/environment.d/*.conf"))[:20]
        )

    rows: list[dict[str, Any]] = []
    variables: list[dict[str, Any]] = []
    seen: set[str] = set()
    truncated = False
    for raw_path in files:
        if len(seen) >= MAX_ENV_FILES:
            truncated = True
            break
        if raw_path in seen:
            continue
        seen.add(raw_path)
        path = Path(raw_path)
        if not path.is_file():
            continue
        text = _read_small_text(path, 262144)
        if text is None:
            continue
        meta = _file_meta(path)
        pam = path.name == ".pam_environment"
        items: list[dict[str, Any]] = []
        for index, line in enumerate(text.splitlines(), start=1):
            parsed = _parse_env_assignment(line, pam=pam)
            if not parsed:
                continue
            name, value = parsed
            reasons = _env_reasons(name, value)
            if not reasons:
                continue
            item = {
                "name": name,
                "value": _redact_value(name, value),
                "reason": reasons[0],
                "reasons": reasons,
                "line": index,
            }
            items.append(item)
            variables.append(
                {
                    **item,
                    "path": str(path),
                    "scope": "sistema" if str(path).startswith("/etc/") else "usuario",
                }
            )
            if len(variables) >= 200:
                truncated = True
                break
        if items:
            rows.append(
                {
                    "path": str(path),
                    "scope": "sistema" if str(path).startswith("/etc/") else "usuario",
                    "mode": (meta or {}).get("mode"),
                    "owner": (meta or {}).get("owner"),
                    "world_writable": (meta or {}).get("world_writable"),
                    "variables": items,
                }
            )
        if len(variables) >= 200:
            break
    return {
        "files": rows,
        "variables": variables,
        "truncated": truncated,
    }


def _desktop_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in ("Name", "Exec", "TryExec", "Hidden", "Terminal",
                   "X-GNOME-Autostart-enabled", "OnlyShowIn", "NotShowIn"):
            fields.setdefault(key, value.strip())
    return fields


def _unit_exec(text: str) -> str:
    for line in text.splitlines():
        match = re.match(
            r"^\s*(ExecStart|ExecStartPre|ExecStop|ExecReload)\s*=\s*(.+)$",
            line,
        )
        if match:
            return match.group(2).strip()
    return ""


def _unit_enabled(unit: str) -> bool | None:
    rc, out, _ = run(
        ["systemctl", "--user", "is-enabled", unit], timeout=4
    )
    if rc != 0:
        return None
    value = out.strip().splitlines()[0] if out.strip() else ""
    return value in ("enabled", "enabled-runtime", "static", "indirect")


def _autorun_candidates(homes: list[tuple[str, str]]) -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = []
    for _user, home in homes:
        base = Path(home)
        for pattern in (
            ".config/autostart/*.desktop",
            ".config/systemd/user/*.service",
            ".config/systemd/user/*.timer",
            ".config/systemd/user/*.path",
            ".config/autostart-scripts/*",
            ".config/plasma-workspace/env/*.sh",
            ".config/environment.d/*.conf",
        ):
            for item in sorted(glob.glob(str(base / pattern)))[:80]:
                candidates.append(("usuario", Path(item)))
        for name, kind in (
            (".xinitrc", "shell-startup"),
            (".xsessionrc", "shell-startup"),
            (".xsession", "shell-startup"),
            (".config/openbox/autostart", "wm-autostart"),
            (".config/i3/config", "wm-autostart"),
            (".config/sway/config", "wm-autostart"),
            (".config/hypr/hyprland.conf", "wm-autostart"),
        ):
            path = base / name
            if path.is_file():
                candidates.append((kind, path))
    for pattern, kind in (
        ("/etc/xdg/autostart/*.desktop", "desktop"),
        ("/etc/udev/rules.d/*.rules", "udev"),
    ):
        for item in sorted(glob.glob(pattern))[:120]:
            candidates.append((kind, Path(item)))
    for path, kind in (
        ("/etc/rc.local", "rc-local"),
        ("/etc/xprofile", "shell-startup"),
        ("/etc/X11/xinit/xinitrc", "shell-startup"),
    ):
        if Path(path).is_file():
            candidates.append((kind, Path(path)))
    return candidates[:MAX_AUTORUN_FILES]


def _autorun_entries(text: str, kind: str) -> list[str]:
    if kind == "desktop":
        fields = _desktop_fields(text)
        return [fields.get("Exec", "")] if fields.get("Exec") else []
    if kind == "systemd-user":
        exec_line = _unit_exec(text)
        return [exec_line] if exec_line else []
    if kind == "udev":
        return [
            line.split("RUN+=", 1)[1].strip()
            for line in text.splitlines()
            if "RUN+=" in line
        ][:20]
    entries: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(
            r"^(?:exec(?:_always|-once)?(?:\s*=\s*|\s+)|"
            r"bindsym\s+\S+\s+exec\s+)(.+)$",
            stripped,
        )
        if match:
            entries.append(match.group(1).strip())
            continue
        if kind in ("shell-startup", "rc-local") and re.search(
            r"(&|\bexec\b)", stripped
        ):
            entries.append(stripped)
        if len(entries) >= 20:
            break
    return entries


def _collect_autorun(
    errors: list[dict[str, str]],
    homes: list[tuple[str, str]],
) -> dict[str, Any]:
    items: list[dict[str, Any]] = []
    truncated = False
    seen: set[tuple[str, str]] = set()
    for kind, path in _autorun_candidates(homes):
        if not path.is_file():
            continue
        text = _read_small_text(path, 262144)
        if text is None:
            continue
        if kind == "usuario":
            if path.suffix == ".desktop":
                kind = "desktop"
            elif path.suffix in (".service", ".timer", ".path"):
                kind = "systemd-user"
            elif path.suffix == ".sh":
                kind = "shell-startup"
            else:
                kind = "environment"
        meta = _file_meta(path)
        fields = _desktop_fields(text) if path.suffix == ".desktop" else {}
        entries = _autorun_entries(text, kind)
        if kind == "environment":
            # environment.d ya se trata en _collect_environment.
            continue
        if not entries and kind in ("desktop", "systemd-user"):
            entries = [""]
        if not entries:
            continue
        name = fields.get("Name") or path.name
        enabled: bool | None = True
        if kind == "desktop":
            if fields.get("Hidden", "").lower() == "true":
                enabled = False
            if fields.get("X-GNOME-Autostart-enabled", "").lower() == "false":
                enabled = False
        elif kind == "systemd-user":
            enabled = _unit_enabled(path.name)
        for entry in entries:
            if not entry and kind not in ("desktop", "systemd-user"):
                continue
            key = (str(path), entry[:220])
            if key in seen:
                continue
            seen.add(key)
            reasons = _suspicious_reasons(entry)
            if re.search(r"(?i)(/tmp/|/var/tmp/|/dev/shm/)", entry):
                reasons.append("ruta_temporal")
            if meta and meta.get("world_writable"):
                reasons.append("fichero_escribible")
            if path.name.startswith("."):
                reasons.append("oculto")
            items.append(
                {
                    "kind": kind,
                    "path": str(path),
                    "name": name,
                    "exec": _redact_command(entry),
                    "enabled": enabled,
                    "mode": (meta or {}).get("mode"),
                    "owner": (meta or {}).get("owner"),
                    "world_writable": (meta or {}).get("world_writable"),
                    "reasons": list(dict.fromkeys(reasons)),
                }
            )
            if len(items) >= MAX_AUTORUN_FILES:
                truncated = True
                break
        if len(items) >= MAX_AUTORUN_FILES:
            break
    return {"items": items, "truncated": truncated}


def _human_size(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def _is_recent(value: Any, days: int = 14) -> bool:
    try:
        parsed = datetime.fromisoformat(str(value))
        if parsed.tzinfo is None:
            parsed = parsed.astimezone()
        return parsed >= NOW() - timedelta(days=days)
    except (TypeError, ValueError):
        return False


def _prune_options(max_depth: int) -> list[str]:
    options = ["-maxdepth", str(max_depth), "("]
    for index, name in enumerate(sorted(PRUNE_DIR_NAMES)):
        if index:
            options.append("-o")
        options.extend(["-path", f"*/{name}"])
    options.extend([")", "-prune", "-o"])
    return options


def _annotate_files(
    entries: list[dict[str, Any]],
    category: str,
) -> list[dict[str, Any]]:
    temp_roots = ("/tmp/", "/var/tmp/", "/dev/shm/")
    for entry in entries:
        path = str(entry.get("path") or "")
        mode = _mode_bits(entry.get("mode") or "0")
        entry["category"] = category
        entry["world_writable"] = bool(mode & 0o002)
        entry["in_temp"] = path.startswith(temp_roots)
        entry["size_human"] = _human_size(entry.get("size"))
        entry["recent"] = _is_recent(entry.get("mtime"), 14)
        entry["under_home"] = path.startswith("/home/")
    return entries


def _walk_entries(
    roots: list[str],
    max_depth: int = 3,
    max_entries: int = 9000,
) -> tuple[list[tuple[str, str, os.stat_result]], bool]:
    """Recorrido acotado para propiedades raras; no sigue enlaces simbólicos."""
    found: list[tuple[str, str, os.stat_result]] = []
    stack = [(root, 0) for root in dict.fromkeys(roots) if Path(root).is_dir()]
    count = 0
    truncated = False
    while stack:
        directory, depth = stack.pop()
        try:
            with os.scandir(directory) as iterator:
                for entry in iterator:
                    if count >= max_entries:
                        truncated = True
                        break
                    count += 1
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if (
                            depth < max_depth
                            and entry.name not in PRUNE_DIR_NAMES
                        ):
                            stack.append((entry.path, depth + 1))
                    elif entry.is_file(follow_symlinks=False):
                        found.append((entry.path, entry.name, info))
        except (PermissionError, OSError):
            continue
        if truncated:
            break
    return found, truncated


def _rare_reasons(path: str, name: str, info: os.stat_result) -> list[str]:
    reasons: list[str] = []
    lower = name.lower()
    if name.startswith("-"):
        reasons.append("guion_inicial")
    if any(character.isspace() for character in name):
        reasons.append("espacios")
    if any(
        ord(character) < 32 or character in RARE_BIDI_CHARS
        for character in name
    ):
        reasons.append("unicode_oculto")
    if any(lower.endswith(extension) for extension in RARE_DOUBLE_EXTENSIONS):
        reasons.append("doble_extension")
    if len(name) > 180:
        reasons.append("nombre_largo")
    now = time.time()
    if info.st_mtime > now + 86400:
        reasons.append("fecha_futura")
    if info.st_mtime < 631152000 and info.st_size > 0:
        reasons.append("fecha_antigua")
    if info.st_nlink > 1 and path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
        reasons.append("enlace_duro")
    if name.startswith(".") and info.st_mode & 0o111:
        reasons.append("oculto_ejecutable")
    if info.st_size == 0 and info.st_mode & 0o111:
        reasons.append("vacio_ejecutable")
    try:
        pwd.getpwuid(info.st_uid)
    except KeyError:
        reasons.append("sin_propietario")
    try:
        grp.getgrgid(info.st_gid)
    except KeyError:
        reasons.append("sin_grupo")
    return reasons


def collect_files(
    errors: list[dict[str, str]],
    accounts: list[dict[str, Any]],
    deep: bool = False,
) -> dict[str, Any]:
    """Ficheros recientes, ejecutables, permisos, rarezas, grandes y EXIF."""
    notes: list[str] = []
    truncated = False
    homes = [home for _user, home in _home_entries(accounts)]
    roots = list(homes)
    for path in ("/tmp", "/var/tmp", "/dev/shm", "/opt", "/srv"):
        if Path(path).is_dir():
            roots.append(path)
    if Path("/var/www").is_dir():
        roots.append("/var/www")
    roots = list(dict.fromkeys(roots))
    depth = 6 if deep else 4

    recent, cut = _find_entries(
        roots, ["-mtime", "-14"], MAX_FILES_RECENT,
        _prune_options(4), timeout=30,
    )
    recent = [item for item in recent if not _shm_noise(str(item.get("path") or ""))]
    truncated = truncated or cut
    executables, cut = _find_entries(
        roots, ["-perm", "-u+x"], MAX_FILES_EXEC,
        _prune_options(4), timeout=30,
    )
    executables = [item for item in executables if not _shm_noise(str(item.get("path") or ""))]
    truncated = truncated or cut
    large, cut = _find_entries(
        roots, ["-size", "+100M"], MAX_FILES_LARGE,
        _prune_options(depth), timeout=35,
    )
    large = [item for item in large if not _shm_noise(str(item.get("path") or ""))]
    truncated = truncated or cut
    world_files, cut = _find_entries(
        roots, ["-perm", "-0002"], MAX_FILES_PERM,
        _prune_options(4), timeout=30,
    )
    truncated = truncated or cut
    world_dirs, cut = _find_entries(
        roots, ["-perm", "-0002"], 300,
        _prune_options(4), timeout=25, entry_type="d",
    )
    truncated = truncated or cut
    unowned, cut = _find_entries(
        roots, ["(", "-nouser", "-o", "-nogroup", ")"], 300,
        _prune_options(4), timeout=25,
    )
    truncated = truncated or cut

    permissions = (
        _annotate_files(world_files, "mundo_escribible")
        + _annotate_files(world_dirs, "directorio_escribible")
        + _annotate_files(unowned, "sin_propietario")
    )
    permissions = permissions[:MAX_FILES_PERM]
    if len(permissions) >= MAX_FILES_PERM:
        truncated = True

    rare: list[dict[str, Any]] = []
    walked, cut = _walk_entries(roots, max_depth=3 if not deep else 5)
    truncated = truncated or cut
    for path, name, info in walked:
        reasons = _rare_reasons(path, name, info)
        if not reasons:
            continue
        meta = _file_meta(path)
        rare.append(
            {
                "path": path,
                "name": name,
                "size": info.st_size,
                "size_human": _human_size(info.st_size),
                "mtime": ts_to_iso(info.st_mtime),
                "owner": (meta or {}).get("owner"),
                "group": (meta or {}).get("group"),
                "mode": (meta or {}).get("mode"),
                "reasons": reasons,
            }
        )
        if len(rare) >= MAX_FILES_RARE:
            truncated = True
            break

    image_tests = [
        "(", "-iname", "*.jpg", "-o", "-iname", "*.jpeg",
        "-o", "-iname", "*.tif", "-o", "-iname", "*.tiff",
        "-o", "-iname", "*.png", ")",
        "-mtime", "-90",
    ]
    images, cut = _find_entries(
        roots, image_tests, MAX_EXIF_FILES,
        _prune_options(4), timeout=30,
    )
    truncated = truncated or cut
    exif, exif_notes, exif_source = _collect_exif(
        [item["path"] for item in images], errors
    )
    notes.extend(exif_notes)

    return {
        "available": True,
        "generated_at": iso_now(),
        "roots": roots,
        "recent": _annotate_files(recent, "reciente"),
        "executables": _annotate_files(executables, "ejecutable"),
        "permissions": permissions,
        "rare": rare,
        "large": _annotate_files(large, "grande"),
        "exif": exif,
        "exif_source": exif_source,
        "notes": notes,
        "truncated": truncated,
    }


def _exif_ifd(
    data: bytes, base: int, offset: int, endian: str
) -> tuple[dict[int, tuple[int, int, bytes]], int]:
    if base + offset + 2 > len(data):
        return {}, 0
    count = struct.unpack_from(endian + "H", data, base + offset)[0]
    entries: dict[int, tuple[int, int, bytes]] = {}
    for index in range(min(count, 512)):
        position = base + offset + 2 + index * 12
        if position + 12 > len(data):
            break
        tag, type_code, amount = struct.unpack_from(
            endian + "HHI", data, position
        )
        value_field = data[position + 8:position + 12]
        sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
        total = sizes.get(type_code, 1) * amount
        if total <= 4:
            raw = value_field[:total]
        else:
            value_offset = struct.unpack(endian + "I", value_field)[0]
            raw = data[base + value_offset:base + value_offset + total]
        entries[tag] = (type_code, amount, raw)
    next_position = base + offset + 2 + count * 12
    next_offset = 0
    if next_position + 4 <= len(data):
        next_offset = struct.unpack_from(endian + "I", data, next_position)[0]
    return entries, next_offset


def _exif_ascii(entry: tuple[int, int, bytes] | None) -> str:
    if not entry:
        return ""
    _type_code, _amount, raw = entry
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()[:200]


def _exif_rationals(
    entry: tuple[int, int, bytes] | None, endian: str
) -> list[float]:
    if not entry:
        return []
    _type_code, amount, raw = entry
    values: list[float] = []
    for index in range(min(amount, 8)):
        position = index * 8
        if position + 8 > len(raw):
            break
        numerator, denominator = struct.unpack_from(
            endian + "II", raw, position
        )
        if denominator:
            values.append(numerator / denominator)
    return values


def _exif_gps_coordinate(
    values: list[float], reference: str
) -> float | None:
    if len(values) < 3:
        return None
    degrees = values[0] + values[1] / 60 + values[2] / 3600
    if reference.upper() in ("S", "W"):
        degrees = -degrees
    return round(degrees, 6)


def _exif_jpeg(data: bytes) -> dict[str, Any]:
    if not data.startswith(b"\xff\xd8"):
        return {}
    position = 2
    while position + 4 <= len(data):
        if data[position] != 0xFF:
            position += 1
            continue
        marker = data[position + 1]
        position += 2
        if marker in (0xD8, 0xD9):
            continue
        if position + 2 > len(data):
            break
        length = struct.unpack_from(">H", data, position)[0]
        if length < 2 or position + length > len(data):
            break
        segment = data[position + 2:position + length]
        if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
            base = 6
            if base + 8 > len(segment):
                return {}
            endian = "<" if segment[base:base + 2] == b"II" else ">"
            if segment[base + 2:base + 4] != b"\x00*":
                return {}
            ifd0_offset = struct.unpack_from(endian + "I", segment, base + 4)[0]
            ifd0, _ = _exif_ifd(segment, base, ifd0_offset, endian)
            result: dict[str, Any] = {
                "make": _exif_ascii(ifd0.get(0x010F)),
                "model": _exif_ascii(ifd0.get(0x0110)),
                "software": _exif_ascii(ifd0.get(0x0131)),
                "datetime": _exif_ascii(ifd0.get(0x0132)),
            }
            exif_ifd = ifd0.get(0x8769)
            if exif_ifd and len(exif_ifd[2]) >= 4:
                offset = struct.unpack(endian + "I", exif_ifd[2])[0]
                exif_entries, _ = _exif_ifd(segment, base, offset, endian)
                original = _exif_ascii(exif_entries.get(0x9003))
                if original:
                    result["datetime"] = original
            gps_ifd = ifd0.get(0x8825)
            if gps_ifd and len(gps_ifd[2]) >= 4:
                offset = struct.unpack(endian + "I", gps_ifd[2])[0]
                gps_entries, _ = _exif_ifd(segment, base, offset, endian)
                lat = _exif_gps_coordinate(
                    _exif_rationals(gps_entries.get(2), endian),
                    _exif_ascii(gps_entries.get(1)),
                )
                lon = _exif_gps_coordinate(
                    _exif_rationals(gps_entries.get(4), endian),
                    _exif_ascii(gps_entries.get(3)),
                )
                if lat is not None and lon is not None:
                    result["gps"] = {"lat": lat, "lon": lon}
                altitude = _exif_rationals(gps_entries.get(6), endian)
                if altitude:
                    result["gps_altitude"] = round(altitude[0], 1)
            return {
                key: value
                for key, value in result.items()
                if value not in ("", None, {}, [])
            }
        position += length
    return {}


def _collect_exif(
    paths: list[str],
    errors: list[dict[str, str]],
) -> tuple[list[dict[str, Any]], list[str], str]:
    notes: list[str] = []
    if not paths:
        return [], notes, "ninguno"
    items: list[dict[str, Any]] = []
    source = "integrado"
    exiftool = shutil.which("exiftool")
    if exiftool:
        command = [
            exiftool, "-q", "-q", "-j", "-n",
            "-Make", "-Model", "-Software", "-DateTimeOriginal",
            "-GPSLatitude", "-GPSLongitude", "-GPSAltitude",
            *paths,
        ]
        rc, out, _ = run(command, timeout=30)
        if rc == 0 and out.strip():
            try:
                payload = json.loads(out)
            except (TypeError, ValueError):
                payload = []
            for entry in payload if isinstance(payload, list) else []:
                path = entry.get("SourceFile")
                data = {
                    "path": path,
                    "make": entry.get("Make"),
                    "model": entry.get("Model"),
                    "software": entry.get("Software"),
                    "datetime": entry.get("DateTimeOriginal"),
                }
                lat = entry.get("GPSLatitude")
                lon = entry.get("GPSLongitude")
                if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                    data["gps"] = {"lat": lat, "lon": lon}
                altitude = entry.get("GPSAltitude")
                if isinstance(altitude, (int, float)):
                    data["gps_altitude"] = altitude
                if any(
                    data.get(key) not in (None, "")
                    for key in ("make", "model", "software", "datetime")
                ) or "gps" in data:
                    items.append(data)
            if items:
                return items, notes, "exiftool"

    for path in paths:
        if len(items) >= MAX_EXIF_FILES:
            break
        data = _read_head_bytes(path, 1024 * 1024)
        if not data:
            continue
        parsed = _exif_jpeg(data)
        if parsed:
            parsed["path"] = path
            items.append(parsed)
    if not items:
        notes.append("No se encontraron metadatos EXIF legibles en las imágenes recientes.")
    return items, notes, source


SCANNER_SPECS: tuple[dict[str, Any], ...] = (
    {"name": "rkhunter", "cmd": "rkhunter", "args": ["--version"], "kind": "rootkit"},
    {"name": "chkrootkit", "cmd": "chkrootkit", "args": ["-V"], "kind": "rootkit"},
    {"name": "lynis", "cmd": "lynis", "args": ["--version"], "kind": "auditoría"},
    {"name": "clamscan", "cmd": "clamscan", "args": ["--version"], "kind": "antivirus"},
    {"name": "freshclam", "cmd": "freshclam", "args": ["--version"], "kind": "antivirus"},
    {"name": "yara", "cmd": "yara", "args": ["--version"], "kind": "reglas"},
    {"name": "aide", "cmd": "aide", "args": ["--version"], "kind": "integridad"},
    {"name": "tripwire", "cmd": "tripwire", "args": ["--version"], "kind": "integridad"},
    {"name": "debsums", "cmd": "debsums", "args": ["--version"], "kind": "paquetes"},
    {"name": "fail2ban-client", "cmd": "fail2ban-client", "args": ["--version"], "kind": "intrusos"},
    {"name": "crowdsec", "cmd": "crowdsec", "args": ["-version"], "kind": "intrusos"},
    {"name": "cscli", "cmd": "cscli", "args": ["version"], "kind": "intrusos"},
    {"name": "auditctl", "cmd": "auditctl", "args": ["-v"], "kind": "auditoría"},
)


def _sanitize_scanner_output(text: str) -> tuple[str, int]:
    clean = ANSI_RE.sub("", str(text or ""))
    lines = [line.strip() for line in clean.splitlines() if line.strip()]
    hits = sum(
        1 for line in lines
        if re.search(
            r"(?i)(warning|infected|rootkit|vulnerable|found|detected|error)",
            line,
        )
        and not re.search(
            r"(?i)(0\s+(warnings?|infected|errors?)|no\s+(warning|infected|error))",
            line,
        )
    )
    return "\n".join(lines)[:MAX_SCANNER_OUTPUT], hits


def collect_scanners(errors: list[dict[str, str]]) -> dict[str, Any]:
    """Detecta escáneres instalados y, opcionalmente, ejecuta comprobaciones.

    Por defecto solo detecta versiones y estados ligeros. Con
    ``LOKI_SCANNERS=full`` ejecuta análisis de solo lectura con timeout.
    """
    mode = os.environ.get("LOKI_SCANNERS", "detect").strip().lower()
    if mode not in ("detect", "full", "off"):
        mode = "detect"
    tools: list[dict[str, Any]] = []
    notes: list[str] = []
    if mode == "off":
        return {
            "available": False,
            "mode": mode,
            "tools": [],
            "notes": ["Detección de escáneres desactivada (LOKI_SCANNERS=off)."],
            "truncated": False,
        }

    for spec in SCANNER_SPECS:
        path = shutil.which(spec["cmd"])
        entry: dict[str, Any] = {
            "name": spec["name"],
            "kind": spec["kind"],
            "available": bool(path),
            "path": path,
            "version": "",
            "status": "no instalado" if not path else "detectado",
            "ran": False,
            "hits": 0,
            "summary": "",
        }
        if path:
            rc, out, err = run([path, *spec["args"]], timeout=6)
            text = (out or err).strip().splitlines()
            entry["version"] = (text[0] if text else "")[:200]
            if rc not in (0, 1):
                entry["status"] = "sin versión"
        tools.append(entry)

    status_commands = {
        "fail2ban-client": ["status"],
        "auditctl": ["-s"],
        "cscli": ["decisions", "list", "-o", "json"],
    }
    if mode == "detect":
        for entry in tools:
            if not entry["available"]:
                continue
            command = status_commands.get(entry["name"])
            if not command:
                continue
            rc, out, err = run([entry["path"], *command], timeout=8)
            if rc == 0 and (out or err).strip():
                summary, hits = _sanitize_scanner_output(out or err)
                entry["summary"] = summary
                entry["hits"] = hits
                entry["status"] = "estado leído"

    if mode == "full":
        heavy = {
            "rkhunter": (
                ["--check", "--sk", "--nocolors", "--report-warnings-only"],
                120,
            ),
            "chkrootkit": (["-q"], 120),
            "lynis": (["audit", "system", "--quick", "--no-colors"], 120),
            "clamscan": (
                [
                    "--infected", "--recursive", "--max-filesize=20M",
                    "--max-scansize=100M", "/tmp", "/var/tmp", "/dev/shm",
                ],
                150,
            ),
            "aide": (["--check"], 120),
            "debsums": (["-s"], 120),
        }
        for entry in tools:
            if not entry["available"] or entry["name"] not in heavy:
                continue
            args, timeout = heavy[entry["name"]]
            rc, out, err = run([entry["path"], *args], timeout=timeout)
            summary, hits = _sanitize_scanner_output(out or err)
            entry["ran"] = True
            entry["hits"] = hits
            entry["summary"] = summary
            entry["status"] = "completado" if rc == 0 else f"rc={rc}"
            if rc == 124:
                entry["status"] = "tiempo agotado"

    available = [item for item in tools if item["available"]]
    if not available:
        notes.append("No hay escáneres de seguridad instalados; no se ejecutó ninguno.")
    elif mode == "detect":
        notes.append(
            "Solo se detectaron escáneres y estados ligeros. Para análisis "
            "completos usa LOKI_SCANNERS=full."
        )
    return {
        "available": bool(available),
        "mode": mode,
        "tools": tools,
        "notes": notes,
        "truncated": False,
    }


def collect_system(errors: list[dict[str, str]]) -> dict[str, Any]:
    load = None
    try:
        load = list(os.getloadavg())
    except OSError:
        pass

    memory: dict[str, Any] = {}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                memory[key] = int(value.strip().split()[0]) * 1024
    except (OSError, ValueError):
        pass

    disk: dict[str, Any] = {}
    try:
        usage = shutil.disk_usage("/")
        disk = {
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": round(usage.used / usage.total * 100, 1) if usage.total else 0,
        }
    except OSError:
        pass

    packages = None
    packages_hash = None
    updates = None

    def _inventory(text: str) -> None:
        nonlocal packages, packages_hash
        lines = sorted(line.strip() for line in text.splitlines() if line.strip())
        packages = len(lines)
        digest = hashlib.sha256("\n".join(lines).encode("utf-8", "replace"))
        packages_hash = digest.hexdigest()

    if shutil.which("pacman"):
        rc, out, _ = run(["pacman", "-Q"], timeout=20)
        if rc == 0:
            _inventory(out)
        rc, out, _ = run(["pacman", "-Qu"], timeout=20)
        if rc == 0:
            updates = len(out.splitlines())
        elif rc == 1:
            updates = 0
    elif shutil.which("dpkg-query"):
        rc, out, _ = run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"], timeout=20
        )
        if rc == 0:
            _inventory(out)
    elif shutil.which("rpm"):
        rc, out, _ = run(["rpm", "-qa"], timeout=20)
        if rc == 0:
            _inventory(out)

    failed_services = 0
    rc, out, _ = run(
        ["systemctl", "--failed", "--no-pager", "--no-legend", "--plain"],
        timeout=15,
    )
    if rc == 0:
        failed_services = len([l for l in out.splitlines() if l.strip()])

    return {
        "load": load,
        "memory": memory,
        "disk": disk,
        "packages": packages,
        "packages_hash": packages_hash,
        "updates": updates,
        "failed_services": failed_services,
    }


# ---------------------------------------------------------------------------
# Forensia local: persistencia ampliada, anti-manipulación y estado volátil
# ---------------------------------------------------------------------------

FORENSIC_MAX_ITEMS = 300
FORENSIC_MAX_LINE = 300
FORENSIC_WEB_MAX = 200
FORENSIC_WEB_BYTES = 2 * 1024 * 1024

FORENSIC_SUSPICIOUS_PROFILE_RE = re.compile(
    r"(?i)(curl|wget)\b[^|]*\|\s*(?:ba)?sh\b|base64\s+-d|"
    r"(?:^|[;&|\s])eval\b|/dev/tcp/|"
    r"(?:^|[;&|\s])(?:nc|ncat|socat)\s+-|"
    r"python[0-9.]*\s+-c\s+['\"]"
)

FORENSIC_WEBSHELL_RE = re.compile(
    r"(?i)(eval\s*\(|base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(|"
    r"preg_replace\s*\([^)]*/e|assert\s*\(|shell_exec\s*\(|"
    r"passthru\s*\(|popen\s*\(|proc_open\s*\(|"
    r"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[|"
    r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|"
    r"cmd\.exe|/bin/(?:ba)?sh\s+-c)"
)


def _forensic_add(
    items: list[dict[str, Any]],
    path: str,
    kind: str,
    detail: str,
    severity: str = "info",
    line: int | None = None,
) -> None:
    if len(items) >= FORENSIC_MAX_ITEMS:
        return
    items.append(
        {
            "path": str(path),
            "kind": kind,
            "line": line,
            "detail": str(detail)[:FORENSIC_MAX_LINE],
            "severity": severity,
        }
    )


def _forensic_lines(path: str | Path, limit: int = 256) -> list[tuple[int, str]]:
    text = _read_small_text(path, limit=262144)
    if text is None:
        return []
    found: list[tuple[int, str]] = []
    for number, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        found.append((number, stripped[:FORENSIC_MAX_LINE]))
        if len(found) >= limit:
            break
    return found


def _forensic_persistence(
    accounts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Puntos de persistencia poco visibles, solo metadatos y líneas."""
    items: list[dict[str, Any]] = []

    for number, line in _forensic_lines("/etc/ld.so.preload"):
        _forensic_add(
            items, "/etc/ld.so.preload", "ld_preload", line, "crítica", number
        )

    for path in sorted(glob.glob("/etc/pam.d/*")):
        if not Path(path).is_file():
            continue
        for number, line in _forensic_lines(path):
            if re.search(r"(?i)\bpam_(?:exec|python)\b", line):
                _forensic_add(items, path, "pam", line, "alta", number)

    for path in sorted(glob.glob("/etc/udev/rules.d/*.rules"))[:100]:
        for number, line in _forensic_lines(path):
            if "RUN+=" in line or "PROGRAM=" in line:
                _forensic_add(items, path, "udev", line, "media", number)

    unit_patterns = (
        "/etc/systemd/user/*.service",
        "/etc/systemd/user/*.timer",
        "/home/*/.config/systemd/user/*.service",
        "/home/*/.config/systemd/user/*.timer",
        "/etc/systemd/system/*.d/*.conf",
        "/home/*/.config/systemd/user/*.d/*.conf",
    )
    for pattern in unit_patterns:
        for path in sorted(glob.glob(pattern))[:100]:
            for number, line in _forensic_lines(path):
                if re.match(
                    r"(?i)^(?:ExecStart|ExecStartPre|ExecStartPost|ExecReload)=",
                    line,
                ):
                    severity = (
                        "alta"
                        if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line)
                        else "info"
                    )
                    _forensic_add(
                        items, path, "systemd_usuario", line, severity, number
                    )

    for pattern in (
        "/etc/xdg/autostart/*.desktop",
        "/home/*/.config/autostart/*.desktop",
    ):
        for path in sorted(glob.glob(pattern))[:100]:
            for number, line in _forensic_lines(path):
                if re.match(r"(?i)^Exec=", line):
                    severity = (
                        "alta"
                        if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line)
                        else "info"
                    )
                    _forensic_add(
                        items, path, "autostart", line, severity, number
                    )

    for number, line in _forensic_lines("/etc/rc.local"):
        if line.lower() == "exit 0":
            continue
        severity = (
            "alta" if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line) else "media"
        )
        _forensic_add(items, "/etc/rc.local", "rc_local", line, severity, number)

    for path in sorted(glob.glob("/etc/update-motd.d/*"))[:50]:
        meta = _file_meta(path)
        if not meta:
            continue
        mode = _mode_bits(meta.get("mode"))
        if mode & 0o022 or str(meta.get("owner") or "") != "root":
            _forensic_add(
                items, path, "motd",
                f"{meta.get('mode')} {meta.get('owner')}:{meta.get('group')}",
                "alta",
            )

    hook_re = re.compile(
        r"(?i)(Pre-Install-Pkgs|Pre-Invoke|Post-Invoke|DPkg::Pre)"
    )
    for pattern in ("/etc/apt/apt.conf.d/*", "/etc/dpkg/dpkg.cfg.d/*"):
        for path in sorted(glob.glob(pattern))[:100]:
            for number, line in _forensic_lines(path):
                if hook_re.search(line):
                    _forensic_add(items, path, "hook_paquetes", line, "alta", number)

    rc, out, _ = run(["atq"], timeout=10)
    if rc == 0:
        for line in out.splitlines()[:100]:
            if line.strip():
                _forensic_add(items, "atq", "at", line.strip(), "media")

    for account in accounts:
        home = account.get("home") or ""
        if not home:
            continue
        rc_path = Path(home) / ".ssh" / "rc"
        if not rc_path.is_file():
            continue
        for number, line in _forensic_lines(rc_path):
            severity = (
                "alta"
                if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line)
                else "media"
            )
            _forensic_add(items, str(rc_path), "ssh_rc", line, severity, number)

    profile_paths = ["/etc/profile", "/etc/bash.bashrc", "/etc/zsh/zshrc"]
    profile_paths += sorted(glob.glob("/etc/profile.d/*.sh"))
    for path in profile_paths:
        for number, line in _forensic_lines(path):
            if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line):
                _forensic_add(items, path, "perfil_shell", line, "alta", number)

    for path in ("/etc/environment", "/etc/security/pam_env.conf"):
        for number, line in _forensic_lines(path):
            if re.search(r"(?i)\bLD_(?:PRELOAD|AUDIT|LIBRARY_PATH)=", line):
                _forensic_add(items, path, "entorno_global", line, "alta", number)

    for path in sorted(glob.glob("/etc/modprobe.d/*.conf"))[:100]:
        for number, line in _forensic_lines(path):
            if re.match(r"(?i)^(?:install|remove)\s+", line):
                _forensic_add(items, path, "modprobe", line, "alta", number)

    for pattern in (
        "/etc/cron.d/*",
        "/etc/cron.hourly/*",
        "/etc/cron.daily/*",
        "/etc/cron.weekly/*",
        "/etc/cron.monthly/*",
    ):
        for path in sorted(glob.glob(pattern))[:100]:
            if not Path(path).is_file():
                continue
            for number, line in _forensic_lines(path):
                if FORENSIC_SUSPICIOUS_PROFILE_RE.search(line):
                    _forensic_add(items, path, "cron_contenido", line, "alta", number)

    return {
        "items": items,
        "count": len(items),
        "truncated": len(items) >= FORENSIC_MAX_ITEMS,
        "critical": sum(1 for item in items if item["severity"] == "crítica"),
    }


def _forensic_antitamper(
    network: dict[str, Any],
    hardening: dict[str, Any],
    integrity: dict[str, Any],
    persistence: dict[str, Any],
) -> dict[str, Any]:
    """Comprueba si el sistema ofrece garantías forenses mínimas."""
    checks: list[dict[str, Any]] = []

    def add(
        check_id: str, state: str, detail: str, severity: str = "info"
    ) -> None:
        checks.append(
            {
                "id": check_id,
                "state": state,
                "detail": str(detail)[:FORENSIC_MAX_LINE],
                "severity": severity,
            }
        )

    auditd_active = _systemctl_active("auditd")
    if auditd_active is None:
        add("auditd_estado", "no_evaluable", "systemctl no disponible")
    elif auditd_active:
        add("auditd_estado", "ok", "auditd activo")
    else:
        add("auditd_estado", "aviso", "auditd no está activo", "media")

    rule_lines = 0
    audit_rules: list[str] = []
    rc, out, _ = run(["auditctl", "-l"], timeout=8)
    if rc != 0:
        rc, out, _ = run(["sudo", "-n", "auditctl", "-l"], timeout=8)
    if rc == 0:
        audit_rules = [
            line for line in out.splitlines()
            if line.strip() and not line.lower().startswith("no rules")
        ]
        rule_lines = len(audit_rules)
        add(
            "auditd_reglas",
            "ok" if rule_lines else "aviso",
            f"{rule_lines} regla(s) cargada(s)",
            "media" if not rule_lines else "info",
        )
    else:
        files = sorted(glob.glob("/etc/audit/rules.d/*.rules"))
        files.append("/etc/audit/audit.rules")
        rule_lines = sum(len(_forensic_lines(path)) for path in files)
        add(
            "auditd_reglas",
            "ok" if rule_lines else "no_evaluable",
            f"{rule_lines} línea(s) en ficheros de reglas",
            "media" if not rule_lines else "info",
        )

    journal_dir = Path("/var/log/journal")
    persistent = journal_dir.is_dir() and any(journal_dir.iterdir())
    storage = ""
    for _number, line in _forensic_lines("/etc/systemd/journald.conf"):
        if re.match(r"(?i)^Storage\s*=", line):
            storage = line.split("=", 1)[1].strip().strip('"').lower()
            break
    if storage == "volatile":
        add("journal_persistente", "aviso", "Storage=volatile", "baja")
    elif persistent:
        add("journal_persistente", "ok", "journal persistente en /var/log/journal")
    else:
        add("journal_persistente", "aviso", "journal sin directorio persistente", "baja")

    rc, out, _ = run(
        ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
        timeout=6,
    )
    if rc == 0 and out.strip():
        synced = out.strip().lower() in ("yes", "true", "1")
        add(
            "reloj_ntp",
            "ok" if synced else "aviso",
            "reloj sincronizado" if synced else "reloj sin sincronización NTP",
            "baja" if not synced else "info",
        )
    else:
        add("reloj_ntp", "no_evaluable", "timedatectl no disponible")

    if Path("/sys/firmware/efi").exists():
        rc, out, _ = run(["mokutil", "--sb-state"], timeout=6)
        text = (out or "").lower()
        if rc == 0 and "enabled" in text:
            add("secure_boot", "ok", "Secure Boot habilitado")
        elif rc == 0:
            add("secure_boot", "aviso", "Secure Boot deshabilitado", "baja")
        else:
            add("secure_boot", "no_evaluable", "mokutil no disponible")
    else:
        add("secure_boot", "no_aplica", "sin firmware EFI")

    ima = Path("/sys/kernel/security/ima")
    add(
        "ima",
        "ok" if ima.exists() else "aviso",
        "IMA disponible" if ima.exists() else "IMA no disponible",
        "info" if ima.exists() else "baja",
    )

    try:
        lockdown = Path("/sys/kernel/security/lockdown").read_text().strip()
    except OSError:
        lockdown = ""
    if not lockdown:
        add("lockdown", "no_evaluable", "lockdown no disponible")
    elif "none" in lockdown and "[none]" in lockdown:
        add("lockdown", "aviso", lockdown, "baja")
    else:
        add("lockdown", "ok", lockdown)

    modules_disabled = _read_sysctl("/proc/sys/kernel/modules_disabled")
    if modules_disabled is None:
        add("modules_disabled", "no_evaluable", "sin lectura")
    else:
        add(
            "modules_disabled",
            "ok" if modules_disabled == 1 else "aviso",
            f"modules_disabled={modules_disabled}",
            "info" if modules_disabled == 1 else "baja",
        )

    tainted = _read_sysctl("/proc/sys/kernel/tainted")
    if tainted is None:
        add("kernel_tainted", "no_evaluable", "sin lectura")
    else:
        add(
            "kernel_tainted",
            "ok" if tainted == 0 else "aviso",
            f"tainted={tainted}",
            "media" if tainted else "info",
        )

    immutable = False
    for path in ("/var/log/audit/audit.log", "/var/log/journal"):
        rc, out, _ = run(["lsattr", "-d", path], timeout=6)
        if rc == 0 and re.search(r"\bi\b", out.split()[0] if out.split() else ""):
            immutable = True
    add(
        "logs_inmutables",
        "ok" if immutable else "aviso",
        "atributo inmutable presente" if immutable else "logs sin atributo inmutable",
        "info" if immutable else "baja",
    )

    for mount in ("/tmp", "/var/tmp", "/dev/shm"):
        options = ""
        try:
            for line in Path("/proc/mounts").read_text(errors="replace").splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[1] == mount:
                    options = parts[3]
                    break
        except OSError:
            options = ""
        if not options:
            continue
        missing = [
            flag for flag in ("nosuid", "noexec")
            if flag not in options.split(",")
        ]
        add(
            f"mount_{mount.strip('/').replace('/', '_')}",
            "ok" if not missing else "aviso",
            f"{mount}: {options}" if not missing
            else f"{mount} sin {', '.join(missing)}",
            "baja" if missing else "info",
        )

    deleted = [
        item for item in integrity.get("processes") or []
        if item.get("deleted_exe")
    ]
    memfd = [
        item for item in integrity.get("processes") or []
        if "/memfd:" in str(item.get("exe") or "")
    ]
    add(
        "procesos_borrados",
        "ok" if not deleted else "aviso",
        f"{len(deleted)} proceso(s) con ejecutable borrado"
        if deleted else "sin ejecutables borrados",
        "alta" if deleted else "info",
    )
    add(
        "procesos_memfd",
        "ok" if not memfd else "aviso",
        f"{len(memfd)} proceso(s) desde memfd" if memfd else "sin memfd",
        "alta" if memfd else "info",
    )

    preload = [
        item for item in persistence.get("items") or []
        if item.get("kind") == "ld_preload"
    ]
    add(
        "ld_preload",
        "ok" if not preload else "aviso",
        f"{len(preload)} línea(s) en ld.so.preload"
        if preload else "ld.so.preload vacío o inexistente",
        "crítica" if preload else "info",
    )

    public = [
        item for item in network.get("listeners") or []
        if str(item.get("local") or "") in ("0.0.0.0", "::", "*")
    ]
    add(
        "listeners_publicos",
        "ok" if not public else "aviso",
        f"{len(public)} servicio(s) escuchando en todas las interfaces"
        if public else "sin listeners públicos",
        "media" if public else "info",
    )

    return {
        "checks": checks,
        "available": True,
        "counts": {
            state: sum(1 for item in checks if item["state"] == state)
            for state in ("ok", "aviso", "no_evaluable", "no_aplica")
        },
    }


def _forensic_network(
    network: dict[str, Any], integrity: dict[str, Any]
) -> dict[str, Any]:
    neighbors: list[str] = []
    rc, out, _ = run(["ip", "neigh"], timeout=10)
    if rc == 0:
        neighbors = [line.strip()[:300] for line in out.splitlines() if line.strip()][:200]

    namespaces: list[str] = []
    rc, out, _ = run(["ip", "netns", "list"], timeout=8)
    if rc == 0:
        namespaces = [line.strip()[:200] for line in out.splitlines() if line.strip()][:100]

    promisc: list[str] = []
    for path in sorted(glob.glob("/sys/class/net/*/flags")):
        try:
            flags = int(Path(path).read_text().strip(), 16)
        except (OSError, ValueError):
            continue
        if flags & 0x100:
            promisc.append(Path(path).parent.name)

    conntrack: dict[str, int | None] = {"count": None, "max": None}
    try:
        conntrack["count"] = int(
            Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text().strip()
        )
    except (OSError, ValueError):
        pass
    try:
        conntrack["max"] = int(
            Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text().strip()
        )
    except (OSError, ValueError):
        pass

    peers: dict[str, dict[str, Any]] = {}
    for item in integrity.get("connections") or []:
        peer = str(item.get("peer") or "")
        if not peer or peer in ("0.0.0.0", "::", "127.0.0.1", "::1"):
            continue
        entry = peers.setdefault(
            peer,
            {"peer": peer, "count": 0, "ports": set(), "processes": set()},
        )
        entry["count"] += 1
        if item.get("peer_port"):
            entry["ports"].add(str(item.get("peer_port")))
        if item.get("process"):
            entry["processes"].add(str(item.get("process")))
    peer_items = [
        {
            "peer": value["peer"],
            "count": value["count"],
            "ports": sorted(value["ports"])[:20],
            "processes": sorted(value["processes"])[:20],
        }
        for value in sorted(
            peers.values(), key=lambda value: value["count"], reverse=True
        )[:200]
    ]

    return {
        "neighbors": neighbors,
        "namespaces": namespaces,
        "promisc": promisc,
        "conntrack": conntrack,
        "peers": peer_items,
        "public_listeners": sum(
            1 for item in network.get("listeners") or []
            if str(item.get("local") or "") in ("0.0.0.0", "::", "*")
        ),
        "truncated": False,
    }


def _forensic_web(web: dict[str, Any]) -> dict[str, Any]:
    roots = [
        str(item.get("path"))
        for item in web.get("roots") or []
        if item.get("path")
    ]
    if not roots:
        return {"items": [], "count": 0, "truncated": False}

    entries, truncated = _find_entries(
        roots,
        ["(", "-mtime", "-14", ")"],
        FORENSIC_WEB_MAX,
        ["-maxdepth", "4", "-size", "-5M"],
        timeout=45,
    )

    dangerous_ext = {
        ".php", ".phtml", ".php3", ".php4", ".php5", ".phar",
        ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py", ".sh",
    }
    items: list[dict[str, Any]] = []
    for entry in entries:
        path = Path(entry["path"])
        suffix = path.suffix.lower()
        reasons: list[str] = []
        digest = None
        if suffix in dangerous_ext:
            text = _read_small_text(path, limit=65536)
            if text:
                for match in FORENSIC_WEBSHELL_RE.finditer(text):
                    token = match.group(0).strip().lower()
                    if token not in reasons:
                        reasons.append(token[:40])
                if reasons:
                    try:
                        if path.stat().st_size <= FORENSIC_WEB_BYTES:
                            digest = hashlib.sha256(path.read_bytes()).hexdigest()
                    except OSError:
                        digest = None
        if not reasons and suffix not in dangerous_ext:
            continue
        severity = "alta" if len(reasons) >= 2 else "media"
        items.append(
            {
                **entry,
                "suffix": suffix,
                "reasons": reasons[:10],
                "sha256": digest,
                "severity": severity,
            }
        )
        if len(items) >= FORENSIC_WEB_MAX:
            truncated = True
            break

    return {
        "items": items,
        "count": len(items),
        "suspicious": sum(1 for item in items if item["reasons"]),
        "truncated": bool(truncated),
    }


def _forensic_packages(system: dict[str, Any]) -> dict[str, Any]:
    events: list[dict[str, Any]] = []

    for path in ("/var/log/dpkg.log", "/var/log/dpkg.log.1"):
        text = _read_small_text(path, limit=2 * 1024 * 1024)
        if not text:
            continue
        for line in text.splitlines()[-8000:]:
            match = re.match(
                r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove) (\S+)",
                line,
            )
            if not match:
                continue
            events.append(
                {
                    "time": match.group(1).replace(" ", "T"),
                    "action": match.group(2),
                    "package": match.group(3)[:200],
                    "source": "dpkg",
                }
            )

    text = _read_small_text("/var/log/pacman.log", limit=4 * 1024 * 1024)
    if text:
        for line in text.splitlines()[-12000:]:
            match = re.match(
                r"\[([^\]]+)\] \[ALPM\] (installed|upgraded|removed|downgraded) (\S+)",
                line,
            )
            if not match:
                continue
            events.append(
                {
                    "time": match.group(1)[:40],
                    "action": match.group(2),
                    "package": match.group(3)[:200],
                    "source": "pacman",
                }
            )

    events.sort(key=lambda item: item.get("time") or "", reverse=True)
    return {
        "events": events[:200],
        "count": len(events),
        "fingerprint": system.get("packages_hash"),
    }


def collect_forensic(
    errors: list[dict[str, str]],
    accounts: list[dict[str, Any]],
    network: dict[str, Any],
    persistence: dict[str, Any],
    system: dict[str, Any],
    hardening: dict[str, Any],
    integrity: dict[str, Any],
    web: dict[str, Any],
) -> dict[str, Any]:
    """Recolecta el estado forense local sin ejecutar cambios."""
    persistence_extra = _forensic_persistence(accounts)
    antitamper = _forensic_antitamper(
        network, hardening, integrity, persistence_extra
    )
    network_extra = _forensic_network(network, integrity)
    web_forensic = _forensic_web(web)
    packages = _forensic_packages(system)

    boot_id = None
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        pass
    uptime = None
    try:
        uptime = float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass

    volatile = {
        "captured_at": iso_now(),
        "boot_id": boot_id,
        "uptime_seconds": int(uptime) if uptime is not None else None,
        "timezone": datetime.now().astimezone().tzname(),
        "kernel": (hardening.get("kernel") or {}).get("tainted"),
        "processes": len(integrity.get("processes") or []),
        "connections": len(integrity.get("connections") or []),
        "listeners": len(network.get("listeners") or []),
        "modules": int(
            (hardening.get("kernel") or {}).get("modules_count") or 0
        ),
        "packages": system.get("packages"),
        "packages_hash": system.get("packages_hash"),
        "load": system.get("load"),
    }

    return {
        "volatile": volatile,
        "persistence": persistence_extra,
        "antitamper": antitamper,
        "network": network_extra,
        "web": web_forensic,
        "packages": packages,
    }


def collect(
    progress: Callable[[int, str], None] | None = None,
    mode: str = "local",
) -> dict[str, Any]:
    from . import analysis

    def step(percent: int, message: str) -> None:
        if progress:
            try:
                progress(percent, message)
            except Exception:  # noqa: BLE001
                pass

    started_at = iso_now()
    errors: list[dict[str, str]] = []

    step(5, "Identificando el sistema")
    host = collect_host()

    step(12, "Leyendo cuentas y grupos")
    accounts, groups = collect_accounts(errors)

    step(28, "Analizando contraseñas y privilegios")
    shadow = collect_shadow(accounts, errors)
    sudoers = collect_sudoers(accounts, errors)

    step(42, "Revisando claves SSH")
    collect_ssh_keys(accounts, errors)

    step(52, "Reconstruyendo accesos y sesiones")
    logins = collect_logins(accounts, errors)
    journal = collect_journal(errors)
    sessions = logins["sessions"]

    step(64, "Revisando configuración SSH y fail2ban")
    sshd_config = collect_sshd_config(errors)
    fail2ban = collect_fail2ban(errors)

    step(68, "Agregando accesos SSH, FTP y HTTP")
    service_logs = collect_service_logs(logins, journal, errors)

    step(72, "Revisando persistencia y servicios")
    persistence = collect_persistence(errors)

    step(78, "Revisando red y puertos")
    network = collect_network(errors)

    step(80, "Revisando servidores web y configuración")
    web = collect_web(network, errors)

    step(82, "Revisando certificados y claves privadas")
    certificates = collect_certificates(errors)

    step(84, "Revisando bases de datos (solo metadatos)")
    databases = collect_databases(network, errors)

    step(85, "Recopilando estado del sistema")
    system = collect_system(errors)

    step(87, "Revisando historiales, entorno y autorun")
    deep = os.environ.get("LOKI_DEEP_SCAN", "").lower() in ("1", "true", "yes")
    shell = collect_shell_activity(errors, accounts)

    step(89, "Revisando ficheros, permisos y EXIF")
    files = collect_files(errors, accounts, deep=deep)

    step(91, "Detectando escáneres de seguridad")
    scanners = collect_scanners(errors)

    step(93, "Revisando integridad, procesos y conexiones")
    integrity = collect_integrity(errors, accounts)

    step(94, "Revisando buenas prácticas de configuración")
    best_practices = collect_best_practices(errors)

    step(95, "Revisando hardening, kernel y paquetes")
    hardening = collect_hardening(
        errors, progress=lambda message: step(95, message)
    )

    step(96, "Revisando persistencia, anti-manipulación y estado volátil")
    forensic = collect_forensic(
        errors, accounts, network, persistence, system, hardening, integrity, web
    )

    partial = not shadow["readable"]
    if logins["sources"].get("btmp") == "sin permisos":
        partial = True

    payload: dict[str, Any] = {
        "schema": 1,
        "id": str(uuid.uuid4()),
        "collector": f"lokiforensic {config.VERSION}",
        "mode": mode,
        "started_at": started_at,
        "finished_at": None,
        "partial": partial,
        "host": host,
        "capabilities": {
            "root": host["is_root"],
            "shadow": shadow["readable"],
            "sudoers": sudoers["readable"],
            "btmp": (
                str(logins["sources"].get("btmp", "")).endswith("(binario)")
                or logins["sources"].get("btmp")
                in ("last -F -w -f btmp", "directo", "sudo -n")
            ),
            "journal": journal["available"],
        },
        "errors": errors,
        "accounts": accounts,
        "groups": groups,
        "sudoers": sudoers,
        "logins": {
            "success": logins["success"],
            "failed": logins["failed"],
            "sessions": sessions,
            "sources": logins["sources"],
        },
        "auth": {
            "journal": journal,
            "sshd_config": sshd_config,
            "fail2ban": fail2ban,
        },
        "persistence": persistence,
        "network": network,
        "service_logs": service_logs,
        "web": web,
        "certificates": certificates,
        "databases": databases,
        "system": system,
        "shell": shell,
        "files": files,
        "scanners": scanners,
        "integrity": integrity,
        "hardening": hardening,
        "best_practices": best_practices,
        "forensic": forensic,
        "case": {
            "case_id": "",
            "analyst": "",
            "notes": "",
            "tags": [],
            "legal_hold": False,
            "updated_at": None,
        },
        "findings": [],
        "summary": {},
        "risk": {},
    }

    step(96, "Evaluando hallazgos y calculando riesgo")
    geoip.enrich(payload)
    analysis.analyze(payload)
    payload["finished_at"] = iso_now()

    step(100, "Auditoría completada")
    return payload


def main() -> None:
    payload = collect()
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()

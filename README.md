# LOKI_FORENSIC

Panel local para auditar cuentas, accesos y estado del equipo, inspirado
funcionalmente en [Forensic_GET](https://github.com/yadox666/Forensic_GET) y
visualmente en la estética de ROVSKA. Es un proyecto independiente: **no
modifica ni comparte datos con ROVSKA-MIDGARD2** y escucha en su propio puerto.

- **Puerto:** `8790` (ROVSKA usa `8780`)
- **Interfaz:** `127.0.0.1` únicamente; sin Tailscale ni acceso LAN por defecto
- **Retención:** últimas **10 auditorías** por host, ampliable con auditorías en
  **custodia** (`legal_hold`), con opción de limpiarlas
- **Stack:** Python 3 stdlib + SQLite + HTML/CSS/JS sin dependencias externas

## Arranque rápido

```bash
cd ~/LOKI_FORENSIC
./run.sh init
./run.sh serve
# abre http://127.0.0.1:8790
```

Si el puerto ya está ocupado por otra instancia, `./run.sh serve` lo detecta y
te lo dice sin lanzar un traceback. Otros comandos útiles:

```bash
./run.sh status     # comprueba si responde
./run.sh stop       # detiene la instancia en marcha
./run.sh restart    # reinicia
./run.sh reanalyze  # recalcula hallazgos del historial
./run.sh geoip      # base GeoIP offline y mapa mundial
```

`./run.sh geoip` genera `data/geoip.db` y `web/world.json`. Las banderas PNG
se copian de la colección local con `python3 tools/update_flags.py` (origen por
defecto: `~/Forensic_GET/banderas-flat/Flags PNG`). Las banderas ya están
incluidas en `web/flags/`, así que ese paso solo hace falta para regenerarlas.

## Subir el proyecto a git

El proyecto es autocontenido: todo el código, la web, las banderas y los datos
que necesita viven dentro de este directorio. No hay paquetes instalados fuera
ni rutas absolutas a otros proyectos; `python3 -m lokiforensic` funciona desde la raíz
del repositorio y `run.sh` hace `cd` a su propio directorio.

```bash
cd ~/LOKI_FORENSIC
git init
git add .
git status          # revisa que no aparezcan secretos ni bases de datos
git commit -m "LOKI_FORENSIC"
```

`.gitignore` excluye lo que **no** debe subirse:

- `data/lokiforensic.db*` (auditorías, datos de caso y cadena de custodia);
- `data/export.key` (clave HMAC local);
- logs, PID, `data/lokiforensic.out` y `data/ssh_known_hosts`;
- `data/geoip.db` y las fuentes descargadas (`countries-source.json`,
  `world-source.geojson`), que se regeneran con `./run.sh geoip`.

Sí se incluye `data/dbip-country-lite.csv.gz` (4,5 MB) para poder reconstruir
la base GeoIP sin red con `./run.sh geoip --offline`. Tras un `git clone`, el
primer arranque crea la base de datos vacía automáticamente:

```bash
./run.sh init
./run.sh serve
```

Para una auditoría completa desde terminal (pide la contraseña de sudo):

```bash
./run.sh audit
```

O pulsa **Auditar** en el panel e introduce la contraseña sudo. Esa única
contraseña se usa para **toda** la auditoría (shadow, btmp, sudoers, journal,
red y servicios). Si marcas «Recordar en esta pestaña», se conserva solo en la
memoria del navegador para las siguientes auditorías; nunca se escribe en
disco, `localStorage` ni logs. Puedes olvidarla con el botón correspondiente.

Si dejas la contraseña vacía y no hay ninguna guardada, el panel te avisa y no
lanza una auditoría parcial por sorpresa. Para una parcial deliberada, pulsa
**Auditar sin sudo**.

## Auditoría remota por SSH

En el diálogo **Auditar** cambia el chip a **SSH remoto** e indica:

| Campo | Obligatorio | Notas |
|---|---|---|
| Usuario SSH | Sí | Solo letras, números, `.`, `-` y `_` |
| IP o nombre del equipo | Sí | IPv4, IPv6 o DNS; sin espacios ni metacaracteres |
| Puerto | No | `22` por defecto |
| Contraseña SSH | No | Vacía si usas clave SSH o agente |
| Sudo remoto | No | Marcado por defecto; desmárcalo para una auditoría parcial |
| Contraseña sudo remota | No | Si la dejas vacía se usa la contraseña SSH |

El panel usa el cliente `ssh` del sistema, no `sshpass` ni Paramiko. Envía el
colector en un `tar.gz` por `stdin`, lo ejecuta en un directorio temporal del
equipo remoto y lo elimina al terminar. La contraseña viaja solo por el entorno
del proceso `ssh` y por `stdin` de `sudo -S`; el script `askpass` temporal no
contiene ningún secreto. El comando remoto se ejecuta con `sh` aunque el shell
de login del usuario sea `fish` o `csh`.

Antes de lanzar el colector, el panel valida sudo con `sudo -n` y, si hace
falta, con `sudo -S`. Si el equipo exige una terminal (`requiretty`), reabre la
conexión con PTY, desactiva el eco y envía la contraseña solo después de un
marcador. Así funciona también con configuraciones que rechazan `sudo` sin TTY.
Los errores se distinguen entre contraseña incorrecta, usuario sin permisos
sudo y fallo de conexión, y se registran sin credenciales en
`data/lokiforensic-errors.log`.

La auditoría remota se guarda con la **IP/nombre de conexión** como clave de
equipo y conserva además el hostname y FQDN remotos. Así dos máquinas con el
mismo hostname no se mezclan. La retención de 10 auditorías se aplica por
equipo remoto, igual que en local. La barra lateral **Equipos** y el historial
muestran el usuario, la IP y el hostname remotos.

Variables de entorno del transporte SSH:

```bash
LOKI_SSH_BIN=ssh                    # binario ssh a usar
LOKI_SSH_CONNECT_TIMEOUT=15         # segundos de conexión
LOKI_SSH_KNOWN_HOSTS=...            # known_hosts propio (data/ssh_known_hosts)
LOKI_SSH_STRICT=0                   # 0=accept-new, 1=solo hosts ya conocidos
```

Por defecto se usa `StrictHostKeyChecking=accept-new` y un `known_hosts`
propio en `data/ssh_known_hosts`. Con `LOKI_SSH_STRICT=1` el panel rechaza
hosts cuya clave no esté ya registrada.

Requisitos en el equipo remoto: `sh`, `base64`, `tar` y `python3`, y `sudo` si
marcas la casilla de privilegios. El usuario remoto debe poder leer su propio
home y ejecutar `mktemp`. No se instala nada de forma permanente. En el equipo
local solo hace falta el cliente `ssh`.

## Qué audita

| Bloque | Contenido |
|---|---|
| Cuentas | passwd, group, shadow **solo metadatos**, UID 0, cuentas bloqueadas, caducidad, shells, homes y permisos |
| Privilegios | sudoers, grupos sudo/wheel/admin, reglas NOPASSWD |
| SSH | `authorized_keys`, huellas SHA-256, permisos de `~/.ssh`, configuración de sshd |
| Accesos | `wtmp`, `btmp`, `lastlog`, `who`, journal de sshd, fail2ban |
| Persistencia | cron de sistema y usuario, timers y servicios systemd |
| Red | puertos a la escucha, interfaces, rutas, conexiones establecidas |
| Sistema | uptime, carga, memoria, disco, paquetes, actualizaciones, servicios fallidos |
| Integridad | binarios SUID/SGID con paquete, capabilities, ficheros sospechosos, procesos y conexiones con PID |
| Hardening | parámetros del kernel, AppArmor/SELinux, firewall, integridad de paquetes, contenedores y dispositivos USB |
| Buenas prácticas | configuración de SSH, sudo, contraseñas, PAM, auditd, sysctl, cron, Docker, nginx/Apache/PHP, Redis/MySQL/PostgreSQL/MongoDB, systemd y permisos. Comprobaciones por línea con estado, severidad, valor actual, recomendación y cómo corregir. Cada check se etiqueta con sección y perfil CIS orientativo L1/L2, con puntuación por perfil. Solo se guardan metadatos y las líneas relevantes |
| Servicios | Accesos SSH, FTP y HTTP agregados por IP: correctos, fallos, usuarios, estados HTTP, primera y última vez. Nunca se guardan líneas completas, rutas HTTP ni contenidos |
| Geolocalización | País, bandera y coordenadas de cada IP pública con base **offline**; las IP privadas, loopback y reservadas quedan como red local |
| Web | nginx, Apache, Caddy, Lighttpd y PHP-FPM; configuración, raíces, `.env`, `wp-config.php`, `.git`, volcados SQL, `.htaccess` y `robots.txt` **solo metadatos** |
| Certificados | certificados X.509 con sujeto, emisor, fechas y SAN; claves privadas y PKCS#12 por permisos, sin extraer su contenido |
| Bases de datos | MySQL/MariaDB, PostgreSQL, MongoDB, Redis, memcached, Elasticsearch, CouchDB e InfluxDB; configuración, directorios de datos y ficheros SQLite **sin leer filas** |
| Historial de shell | `.bash_history`, `.zsh_history`, `.sh_history`, `.history`, fish y Python; solo comandos que coinciden con patrones de riesgo, truncados y con secretos ocultos |
| Entorno y autorun | `.profile`, `.bashrc`, `/etc/environment`, `environment.d`, autostart `.desktop`, units de usuario, `rc.local`, udev, `xinitrc` y `hyprland/sway/i3`; variables sensibles redactadas |
| Ficheros | Recientes, ejecutables, permisos world-writable, propietario inválido, nombres engañosos o con Unicode oculto, fechas anómalas y ficheros grandes. Solo metadatos |
| EXIF | Cámara, modelo, software, fecha y GPS de imágenes recientes con `exiftool` o el parser integrado. No se copian las imágenes |
| Escáneres | Detección de rkhunter, chkrootkit, lynis, ClamAV, YARA, AIDE, Tripwire, debsums, fail2ban, CrowdSec y auditd; análisis de solo lectura opcional |
| Forense local | Deriva respecto a la auditoría anterior del mismo equipo: cuentas, UID 0, sudo, claves SSH, SUID/SGID, capabilities, servicios, listeners, módulos, cron, persistencia y paquetes. Solo compara y muestra cambios; no modifica nada |
| Persistencia ampliada | `authorized_keys`, unidades de usuario, `rc.local`, `environment.d`, `profile.d`, `udev`, `systemd` generador, `cron`/`at`, `ld.so.preload` y tareas programadas. Marca rutas temporales, comandos descargados y ganchos de arranque |
| Anti-tamper | Estado de `auditd`, reglas cargadas, persistencia de journald, sincronización de reloj, Secure Boot, IMA, lockdown, taint del kernel, procesos con ejecutable borrado o `memfd`, y `ld.so.preload` |
| Forense web | Ficheros modificados en los últimos 14 días bajo raíces web (<5 MB) con extensiones ejecutables o indicadores de webshell. Guarda ruta, tamaño, fecha, SHA-256 y motivos; **nunca el contenido** |
| Paquetes | Altas, bajas y actualizaciones recientes de `dpkg`/`pacman` para cruzar con la cronología y la integridad de paquetes |

La geolocalización es **offline**: `data/geoip.db` contiene rangos DB-IP Lite y
las consultas se resuelven en SQLite. Las IPs de los logs **nunca se envían** a
un servicio externo. En una auditoría remota el payload trae las IPs de los
logs, pero la base GeoIP y el mapa se calculan en el panel local al importarlo.
Solo se agregan recuentos por IP, servicio, país y zona; no se copian las líneas
de log ni las rutas solicitadas.

El escaneo de integridad es **superficial por defecto**: revisa rutas del
sistema, `/opt`, `/tmp`, `/var/tmp`, `/dev/shm` y los homes con profundidad
limitada. Para incluir `/home`, `/srv` y `/var/lib` en SUID/SGID y ampliar la
profundidad, arranca el panel con `LOKI_DEEP_SCAN=1`.

LOKI_FORENSIC es **complementario** a ROVSKA-MIDGARD2, no un sustituto ni un
duplicado: no hace escaneo activo de red, no busca CVE, no mapea MITRE ATT&CK ni
consulta threat-intel/IOC/STIX. Su foco es la **forensia local de solo lectura**
(estado, integridad, persistencia, configuración y cronología) y la comparación
con auditorías anteriores del mismo equipo.

La **deriva forense** compara cada auditoría con la anterior del mismo host:
cuentas y UID 0 nuevos, concesiones de sudo, claves SSH, SUID/SGID, capabilities,
servicios y listeners, módulos del kernel, cron, persistencia, ficheros web,
paquetes y cambios de configuración. Los cambios se muestran como deriva y
generan hallazgos solo cuando son de riesgo; los duplicados ya cubiertos por
otros hallazgos (por ejemplo, procesos con ejecutable borrado o listeners
públicos) se excluyen para no inflar el riesgo. La primera auditoría de un
equipo no tiene deriva: se informa de que no hay comparación previa.

La **cronología unificada** combina `wtmp`, `btmp`, journal, historial de shell
redactado, procesos sospechosos, ficheros web, persistencia, cambios de paquetes
y configuración en una sola línea de tiempo. La **correlación de sesiones**
agrupa por IP los accesos SSH/FTP/HTTP, sus usuarios, comandos cercanos en el
tiempo (ventana de 15 minutos) y conexiones establecidas. Es un **indicio**, no
una prueba: las marcas de tiempo dependen de relojes sincronizados y de los logs
disponibles.

La verificación de paquetes se controla con `LOKI_PACKAGE_CHECK`:

- `full` (por defecto con root): `pacman -Qkk`, incluye checksums.
- `fast`: `pacman -Qk`, solo existencia de ficheros.
- `off`: no verifica paquetes.

Sin root se usa `fast` automáticamente salvo que pidas `full` de forma
explícita. Los ficheros que no se pueden leer por permisos se marcan como
*ilegibles* y no cuentan como alterados. En Debian/Ubuntu se usa `dpkg --verify`
y en Fedora/RHEL `rpm -Va`.

Los escáneres son **best-effort**: solo se ejecutan si ya están instalados y
nunca modifican el sistema. `LOKI_SCANNERS` controla el modo:

- `detect` (por defecto): versión y estado ligero (fail2ban, auditd, CrowdSec).
- `full`: ejecuta comprobaciones de solo lectura con timeout (rkhunter,
  chkrootkit, lynis, clamscan en `/tmp`, aide, debsums).
- `off`: no detecta ni ejecuta escáneres.

Los historiales de shell **no se guardan completos**: solo coincidencias con
patrones de descarga y ejecución, reverse shells, ofuscación, persistencia,
minería, exfiltración, PowerShell, claves SSH o borrado de historial. Cada
comando se trunca y se redactan contraseñas (`--password`, `sshpass -p`,
`curl -u`, URLs con usuario, tokens y variables sensibles). El entorno guarda
nombres y valores solo cuando son relevantes; los secretos se sustituyen por
`[oculto]`.

Los historiales con marcas de tiempo (fish, zsh y bash con `HISTTIMEFORMAT`)
se correlacionan con los ficheros observados: ruta exacta o mismo nombre dentro
de una ventana de 15 minutos. La correlación se marca como **indicio**, no como
prueba, y también se exporta en `shell_file_correlation.csv`.

Cada comando sospechoso se compara además con las auditorías anteriores del
mismo equipo (misma IP/host remoto o mismo hostname local). La columna
**Visto antes** indica en cuántas auditorías previas apareció; los comandos
nuevos se pueden aislar con la casilla **Solo comandos nuevos**. Es una ayuda
de priorización: no se oculta ni se elimina ningún hallazgo, y la comparación
usa el comando ya redactado, nunca secretos.

Nunca se exportan hashes de contraseñas ni filas de bases de datos. Los
metadatos de shadow se limitan a estado, algoritmo, antigüedad y caducidad.
Los ficheros sospechosos se describen solo por ruta, permisos, propietario,
tamaño y fecha: **nunca se lee su contenido**.

## Panel

- **Resumen:** score de riesgo explicable, KPIs, tipos de cuenta, severidad,
  accesos por día, mapa de calor y estado del equipo.
- **Cuentas:** búsqueda, filtros (humanas, sistema, privilegiadas, NOPASSWD,
  sin contraseña, obsoletas, claves SSH) y detalle por cuenta.
- **Accesos:** sesiones activas, accesos correctos, fallos, journal y bans.
- **Integridad:** SUID/SGID, capabilities, ficheros sospechosos, procesos
  (sospechosos primero) y conexiones establecidas con PID y usuario.
- **Hardening:** parámetros del kernel, LSM (AppArmor/SELinux), firewall,
  anomalías de paquetes, contenedores con privilegios y dispositivos USB.
- **Buenas prácticas:** configuración revisada por línea con estado (fallo,
  aviso, correcta, no evaluable), severidad, valor actual, recomendación,
  motivo y cómo corregir. Incluye:
  - SSH: root, contraseñas, contraseñas vacías, X11, `MaxAuthTries`,
    `LoginGraceTime`, `UsePAM`, cifrados/MAC/KEX débiles, `IgnoreRhosts`,
    `HostbasedAuthentication`, `PermitUserEnvironment`, `GatewayPorts`,
    reenvío TCP/agente, `PermitTunnel`, `LogLevel`, `ClientAlive*` y banner.
  - Sudo, `login.defs` (caducidad, hash, umask) y permisos de `/etc/shadow`,
    `/etc/gshadow`, `/etc/passwd`, `/etc/group`, `/etc/sudoers`,
    `sshd_config`, `/etc/crontab`, directorios `cron.*` y `cron.allow` /
    `at.allow`; también scripts dentro de los directorios de cron.
  - PAM: longitud y clases mínimas (`pwquality.conf`) y bloqueo por intentos
    (`faillock.conf`).
  - Auditoría: `auditd.conf` (tamaño y acciones ante falta de espacio) y
    presencia de reglas en `/etc/audit/rules.d/` y `/etc/audit/audit.rules`.
  - Red y kernel: `sysctl` para `rp_filter`, `tcp_syncookies`, redirecciones
    ICMP/ICMPv6, `accept_source_route` y enlaces protegidos.
  - Docker (`icc`, `no-new-privileges`, API expuesta/TLS).
  - Web/PHP: protocolos TLS antiguos, cifrados débiles (`ssl_ciphers` /
    `SSLCipherSuite`), `server_tokens`, autoindex, `display_errors`,
    `expose_php`, `allow_url_include` y cookies de sesión.
  - Bases de datos: Redis (protected-mode, bind, contraseña), MySQL
    (bind, local-infile), PostgreSQL (`listen_addresses` y `trust` en
    `pg_hba.conf`) y MongoDB (bind, autenticación).
  - Systemd: unidades escribibles y `NoNewPrivileges=no`.

  Filtros por estado y búsqueda por directiva, ruta o recomendación. Nada se
  aplica automáticamente. Cada fichero revisado guarda su SHA-256 y se compara
  con la auditoría anterior del mismo equipo para señalar configuraciones nuevas
  o cambiadas. Un **plan de corrección priorizado** ordena fallos y avisos por
  impacto y severidad, con la acción sugerida y la verificación posterior; se
  exporta como `best_practices_plan.csv` y aparece en el HTML.

  Cada comprobación se etiqueta con **estándar, sección de control y perfil CIS**
  (`L1` o `L2`). L2 incluye L1. La vista permite filtrar por perfil y muestra
  una puntuación orientativa L1/L2 (también en `cis_summary.csv`). Es un mapeo
  **alineado con CIS**, no una certificación oficial: la numeración exacta
  depende de la distribución y de la versión del benchmark.
- **Servicios:** servidores web, configuración y raíces, ficheros sensibles
  publicados, certificados y claves privadas, motores de base de datos,
  configuración y ficheros SQLite. Incluye la sección **Forense web** con
  ficheros recientes y sospechosos bajo las raíces. Todo son metadatos: no se
  muestran secretos, contenidos de configuración ni filas.
- **Forense:** historiales de shell con comandos sospechosos redactados,
  variables de entorno, autorun, ficheros recientes/ejecutables/permisos,
  rarezas, ficheros grandes, EXIF con GPS, estado de los escáneres y
  correlación temporal comando ↔ fichero. Añade **deriva forense**, **sesiones
  correlacionadas**, **puntos de persistencia**, **controles anti-tamper**,
  **forense web** y **actividad de paquetes**. Todo son metadatos; nunca se
  incluye el historial completo ni secretos. Los comandos sospechosos se pueden
  marcar como **revisados**: la decisión se guarda solo como SHA-256 del comando
  redactado (nunca el texto), se aplica por equipo y deja de generar hallazgos
  hasta que se retire la revisión. El CSV incluye `command_sha256` y
  `reviewed`; la decisión no se reaplica sola a otros equipos.
- **Cronología:** línea de tiempo unificada de accesos, journal, comandos,
  procesos, web, persistencia, paquetes y configuración, con filtros por fuente.
  Se muestran los últimos 800 eventos; el CSV conserva la serie disponible.
- **Mapa:** mapa mundial con las IPs públicas de SSH, FTP y HTTP, bandera del
  país, filtros por servicio, país y solo fallos, tabla de países con sus IPs y
  tabla de clientes. Las IPs privadas se muestran como red local y no se
  dibujan. Si una auditoría antigua no trae logs de servicio, la vista lo avisa.
- **Hallazgos:** tarjetas por severidad con detalle y recomendación.
- **Historial:** últimas 10 auditorías **por equipo**, evolución del riesgo,
  comparación entre dos snapshots o entre equipos, borrado individual o total,
  **búsqueda global** y exportación. Cada auditoría puede llevar un **caso**
  (`case_id`, título, analista, organización, fecha, descripción y evidencia)
  con **retención protegida** opcional. La barra lateral solo muestra la última
  auditoría de cada equipo; el resto vive en esta pantalla.

## Caso y cadena de custodia

Cada auditoría puede asociarse a un caso forense desde **Historial → Caso**. Los
campos se guardan en SQLite junto al payload y se incluyen en las exportaciones.
La casilla **Retención protegida (legal hold)**:

- impide que la auditoría se elimine por la retención automática de 10 por host;
- obliga a confirmar un **borrado forzado** desde la interfaz o a usar
  `DELETE /api/audits?id=…&force=1` en la API;
- no impide el borrado deliberado con `force`, pero deja constancia de que la
  protección existía.

`legal_hold` no cuenta para el límite de retención: puedes conservar más de 10
auditorías de un equipo si están protegidas. La interfaz avisa antes de forzar
el borrado. Esta función es una ayuda de organización y trazabilidad, no una
garantía legal por sí sola: para cadena de custodia formal, exporta el paquete,
guarda su SHA-256/HMAC y documenta el soporte y la ubicación.

Exportaciones por auditoría: **JSON**, **CSV/ZIP** (cuentas, hallazgos,
accesos, sudoers, cron, puertos, SUID/SGID, capabilities, ficheros
sospechosos, procesos, conexiones, hardening, módulos del kernel, anomalías de
paquetes, contenedores, privilegios de contenedores, USB, servidores web,
configuración y raíces web, ficheros sensibles, certificados, claves privadas,
bases de datos, configuración y directorios de datos, SQLite, accesos a
servicios, países de origen, historiales de shell, comandos sospechosos,
correlación comando/fichero, entorno, autorun,
ficheros recientes/ejecutables/permisos/raros/grandes, EXIF,
escáneres, buenas prácticas, **cronología, deriva, sesiones, persistencia,
anti-tamper, forense web y paquetes**, y resumen) y **HTML autocontenido**
imprimible. El HTML incluye una sección **Forense local** con la deriva, la
cronología, las sesiones, la persistencia, los controles anti-tamper, los
ficheros web sospechosos y la actividad de paquetes. El HTML y el ZIP incluyen
las banderas usadas: el HTML las embebe como `data:` URI y no necesita red.

El HTML incorpora la huella SHA-256 del payload en una etiqueta `meta` y en el
pie, junto con una **firma HMAC-SHA256** calculada con una clave local. El ZIP
incluye `manifest.json` con la huella, la firma HMAC y el SHA-256 de cada
fichero del paquete. La exportación JSON devuelve ambas en las cabeceras
`X-LokiForensic-SHA256` y `X-LokiForensic-HMAC`.

La clave HMAC se genera en `data/export.key` con permisos `0600` la primera vez
que se exporta y **nunca se incluye** en los informes ni se envía a ningún
sitio. Sirve para detectar manipulaciones de un export en este mismo equipo;
si se pierde o se regenera, las firmas antiguas dejan de verificar. El SHA-256
sigue disponible para verificar la integridad sin la clave.

Las auditorías antiguas sin datos de integridad, hardening o servicios siguen
abriéndose: la vista muestra un aviso y ofrece ejecutar una auditoría nueva.

## Seguridad

- El servidor escucha solo en `127.0.0.1`.
- Las escrituras exigen `X-LokiForensic: 1` y comprobación de origen.
- La contraseña sudo se envía por `stdin` a `sudo -S`, se usa solo en memoria
  y no se guarda en disco, logs ni `localStorage`.
- En SSH, usuario, IP y puerto se validan de forma estricta antes de invocar
  `ssh`; no se interpolan en una shell local. Las contraseñas SSH y sudo viven
  solo en memoria, en el entorno del proceso `ssh` y en la entrada estándar de
  `sudo -S`; nunca se escriben en la base de datos, el DOM, `localStorage`, logs
  ni exportaciones.
- El colector es código fijo y de solo lectura; no hay endpoint de ejecución
  arbitraria.
- **Buenas prácticas** usa una lista blanca de ficheros, limita el tamaño leído y
  solo conserva las líneas que generan una comprobación. Las recomendaciones no
  se ejecutan ni se aplican solas; los includes y la configuración efectiva
  deben revisarse en el equipo original.
- **Perfiles CIS** son orientativos: el mapeo usa secciones estables
  (SSH Server, File Permissions, Web Server, etc.) y no IDs de control que
  cambian entre distribuciones y versiones. No sustituyen a CIS-CAT ni a una
  auditoría formal del benchmark.
- **Comandos revisados** guarda solo el SHA-256 del comando ya redactado, nunca
  el texto ni el usuario, y está separado por equipo. La allowlist no se exporta
  a otras máquinas y puede retirarse desde la propia vista Forense.
- Los datos quedan en `data/lokiforensic.db` con los permisos del usuario que ejecuta
  el panel.
- La **clave HMAC** de exportaciones vive en `data/export.key` (`0600`) y nunca
  se incluye en la base de datos, los informes ni las respuestas de la API. No
  se envía fuera del equipo.
- El **caso/custodia** se guarda como JSON en la propia auditoría. Los campos
  son texto acotado y se validan en el servidor; no se ejecutan ni se
  interpretan. El flag `legal_hold` solo afecta a la retención y al borrado.
- La **búsqueda global** y los endpoints de caso son de solo lectura salvo el
  `POST` del caso, que exige `X-LokiForensic: 1` y mismo origen. No permiten ejecutar
  comandos ni acceder a ficheros fuera de la base de datos.

## Estructura

```
LOKI_FORENSIC/
├── lokiforensic/
│   ├── collector.py   # recolección local (sin privilegios o con sudo)
│   ├── ssh.py         # transporte SSH, validación y colector remoto
│   ├── analysis.py    # hallazgos, riesgo y estadísticas
│   ├── db.py          # SQLite y retención
│   ├── server.py      # HTTP local + API + estáticos
│   ├── geoip.py       # consulta offline y agregación por país
│   ├── reports.py     # exportaciones HTML y CSV/ZIP
│   └── __main__.py    # CLI
├── tools/
│   ├── update_geoip.py   # descarga DB-IP Lite y genera world.json
│   └── update_flags.py   # copia banderas PNG locales como <ISO2>.png
├── web/               # frontend vanilla, world.json y flags/
├── data/              # base de datos, geoip.db y temporales
├── run.sh
└── README.md
```

## Datos geográficos y licencias

- **GeoIP:** [DB-IP Lite](https://db-ip.com/db/lite.php), base de países
  publicada bajo **CC BY 4.0**. `tools/update_geoip.py` descarga el CSV mensual
  y construye `data/geoip.db`; la aplicación solo consulta esa base local.
- **Mapa:** [Natural Earth](https://www.naturalearthdata.com/), dominio público
  (`ne_110m_admin_0_countries.geojson`). Los nombres y centroides de país salen
  de [mledoze/countries](https://github.com/mledoze/countries) (ODbL).
- **Banderas:** PNG de la colección local
  `~/Forensic_GET/banderas-flat/Flags PNG`, copiados a `web/flags/<ISO2>.png`.
  Sus derechos pertenecen a sus autores; la licencia depende de la colección de
  origen. El código de LOKI_FORENSIC sigue siendo GPLv3.

## Sudo

El panel pide la contraseña sudo al lanzar una auditoría y la usa solo en
memoria mediante `sudo -S`. No se guarda en disco. La casilla «Recordar en
esta pestaña» permite reutilizarla durante la sesión del navegador para no
tener que escribirla en cada auditoría; se borra al cerrar la pestaña o con
«Olvidar contraseña guardada».

Si prefieres lanzar la auditoría completa desde una terminal, usa
`./run.sh audit`: sudo pedirá la contraseña una sola vez y el colector se
ejecutará como root para todas las secciones, no una por una.

No se incluye una regla `NOPASSWD` genérica porque el comando exacto que
ejecuta el panel incluye variables de entorno y argumentos; si quieres
automatizarlo, crea un wrapper propio y autoriza solo ese wrapper en
`sudoers`.

## Fase 2 (siguiente)

- ~~Auditoría remota por SSH con usuario y contraseña, sin guardar credenciales.~~
  **Implementada**: transporte `ssh` del sistema, sudo remoto opcional y
  metadatos de host remoto.
- ~~Multi-host en el mismo panel, con el mismo esquema de datos.~~
  **Implementado**: lista **Equipos** y retención por IP/host.
- ~~Comparativas entre hosts y evolución temporal.~~ **Implementado**:
  comparación de la última auditoría de dos equipos y gráfico de evolución
  del riesgo por equipo.
- ~~Colectores restantes: web, certificados y bases de datos (solo metadatos).~~
  **Implementado**: vista **Servicios**, hallazgos de configuración web
  escribible, ficheros `.env`/`wp-config.php`/`.git` publicados, certificados
  caducados o próximos a caducar, claves privadas legibles y bases de datos
  expuestas fuera de loopback. Nunca se exportan secretos, contenidos ni filas.
- ~~Mapa mundial y geolocalización offline de accesos SSH/FTP/HTTP.~~
  **Implementado**: vista **Mapa**, base DB-IP Lite, banderas PNG locales y
  exportación de países/clientes.
- ~~Escáneres best-effort si ya están instalados; historial de shell, entorno y
  autorun; archivos generales, recientes, ejecutables, permisos, propiedades
  raras, ficheros grandes y EXIF.~~
  **Implementado**: vista **Forense**, comandos sospechosos redactados, variables
  de entorno, autorun, ficheros y EXIF, y detección/ejecución opcional de
  escáneres con `LOKI_SCANNERS`.
- ~~Forense local complementaria: deriva, cronología, sesiones, persistencia,
  anti-tamper, forense web, paquetes, caso/custodia y firma de exports.~~
  **Implementado**: vistas **Forense** y **Cronología**, búsqueda global,
  editor de caso con retención protegida, firma HMAC local y nuevas secciones
  CSV/HTML. Sin escaneo de red, CVE, MITRE ni threat-intel: eso sigue en
  ROVSKA-MIDGARD2.

El colector acepta `--mode local|ssh` y el payload lleva `mode` y `remote`, así
que local y remoto reutilizan exactamente el mismo análisis y las mismas vistas.

## Licencia

Deriva funcionalmente de Forensic_GET (GPLv3). Este proyecto se distribuye
bajo **GPLv3**; consulta `LICENSE`.

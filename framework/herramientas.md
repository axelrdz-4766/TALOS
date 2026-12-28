# herramientas.md — stack del laboratorio

Inventario de referencia del entorno ofensivo. No incluye rutas personales ni
binarios de terceros; cada analista instala lo que su distribución permita.

## Requisitos del harness
- `pi` (pi-coding-agent), con un proveedor de modelos configurado.
- `python3` (solo stdlib) para el validador, el runner y los reportes.
- `bash`, `git`, `grep`, `awk`, `sed`.

## Stack ofensivo sugerido
| Área | Herramientas |
| --- | --- |
| Red / recon | `nmap`, `masscan`, `rustscan`, `curl`, `dig` |
| Web | `ffuf`, `feroxbuster`, `gobuster`, `httpx`, `nuclei`, `sqlmap` |
| SMB / AD | `nxc` (NetExec), `impacket-*`, `kerbrute`, `smbclient`, `rpcclient`, `ldapsearch` |
| Shells / túneles | `nc`/`ncat`, `socat`, `chisel`, `ligolo-ng`, `ssh`, `sshpass`, `proxychains4`, `pwncat-cs` |
| Windows remoto | `nxc rdp` (CLI headless), `nxc winrm`, `evil-winrm`, `impacket-*`, `xfreerdp3`/`rdesktop` opcionales para GUI (+ `Xvfb`, `xdotool`, `xclip`), `mingw-w64` |
| Privesc / hashes | `hashcat`, `john`, `searchsploit` |
| Análisis | `strings`, `readelf`, `objdump`, `gdb`, `jadx`, `jdb` |

Los scripts propios del repo viven en `tools/` (recon rápido, kit de
recolección, `rdp-type`, `rdp-push`, `probe-egress.ps1`, `binder.py`/`bcli.py`,
`ssh-retry`). Wordlists: variable `WORDLISTS` (por defecto
`~/wordlists/seclists`).

Para Windows/AD, el pack `win` instala en user-space Impacket, NetExec,
Evil-WinRM, certipy, BloodHound, ldapdomaindump y kerbrute, y (con
`--system`) las dependencias de X/RDP. NetExec RDP no necesita X: autentica,
saca captura y ejecuta comandos con `nxc rdp --screenshot`, `-x` y `-X`.

```bash
scripts/install-tools.sh --pack win            # CLI para Windows/AD
scripts/install-tools.sh --pack win --system   # + xfreerdp/Xvfb/xdotool
```

`tools/argv-secret` muestrea `/proc/*/cmdline` y reporta contraseñas en argv
de procesos (típicamente timers root con `--password`). Por defecto redacta el
stdout y guarda el argv crudo en un fichero 0600; usar `--seconds` para cubrir
la ventana del timer.

`$TALOS_ROOT/tools/edge-probe <base-url> [--timeout S]` prueba el catálogo curado
`framework/recon/control-plane.tsv` (incluye `/status`, `/nginx_status`,
`/server-status`, `/metrics`, `/health`, `/api/version`, etc.) y marca
`OUTLIER` contra una ruta desconocida usada como línea base. Escribe el
request/response resumido, `record.json` y los cuerpos/headers en
`logs/recon/edge-<base>-<timestamp>/`; el gate exige el `catalog_hash` vigente.
`tools/edge-probe.sh` se mantiene como wrapper de compatibilidad.

Para un SSRF, repetir el mismo catálogo a través del endpoint de fetch:

```bash
"$TALOS_ROOT/tools/edge-probe" http://127.0.0.1 \
  --via https://<host>/api/validate \
  --via-body '{"url":"{url}","format":"csv"}' \
  --via-header 'Content-Type: application/json' \
  --register-ssrf logs/recon/ssrf.jsonl
```

`--via` usa una plantilla con `{url}`; `--via-encoding json|url|raw` controla
la sustitución. `--rate S` agrega una pausa entre requests. `--register-ssrf`
deja la plantilla (y su `--resolve`) para la pasada automática.
El activo correspondiente se registra en `ASSETS.md` con `tipo=ssrf`.
Para SNI/Host directo: `--resolve vhost:puerto:IP` o `--vhost vhost`.

Para sostener un hecho HTTP con evidencia exacta, usar el recorder sobre
`curl` (no es proxy ni MITM):

```bash
"$TALOS_ROOT/tools/http-record" --tag ssrf \
  --url 'https://<host>/api/validate' \
  --method POST \
  --header 'Content-Type: application/json' \
  --header 'Authorization: Bearer <token>' \
  --data '{"url":"{url}"}' \
  --resolve '<host>:443:<IP>' \
  --note 'POST /api/validate'
```

`http-record` deja `notes/evidence/E-####/` con `record.json` (HAR 1.2),
`request.trace`, `request.body` (si hay), `response.headers`, `response.body`
y `curl.stderr`; imprime el body en stdout y un resumen en stderr. Por defecto
usa `-k` para laboratorios; `--verify` exige TLS válido. `TALOS_HTTP_EVIDENCE_MAX_BYTES`
limita cuánto body se incluye en el HAR, pero el archivo crudo siempre queda
completo. El hecho cita `notes/evidence/E-####/record.json`.

```bash
python3 "$TALOS_ROOT/scripts/evidence.py" verify .
python3 "$TALOS_ROOT/scripts/evidence.py" index .
python3 "$TALOS_ROOT/scripts/evidence.py" export-har . --out report.har --redact
```

`verify` recalcula los hashes; `index` genera `EVIDENCE.md`; `export-har
--redact` redacta headers/tokens sensibles sin tocar los artefactos crudos.

Para vhosts descubiertos:

```bash
"$TALOS_ROOT/scripts/scope.py" --campaign . propose \
  --host hidden.target.test --source edge-probe \
  --evidence logs/recon/edge-.../record.json
```

`propose` agrega una fila a `SCOPE.md`; en `--yolo` con
`TALOS_SCOPE_AUTOPROMOTE=safe` puede auto-aprobarla (y escribir
`ALLOWED_HOSTS` con motivo). Si no, el humano aprueba con
`scripts/scope.py approve S-###` o `talos scope approve <caja> S-###`.
`extract --evidence RUTA` propone los `vhost_candidates` de un artefacto.
No se auto-agregan IPs, redes, wildcards ni dominios externos.

`scripts/recon_pass.py <campaña>` es el preflight automático del loop:
descubre bases HTTP de `ASSETS.md`/`TARGET.md`, ejecuta el catálogo de
`edge-probe` (también las plantillas de `logs/recon/ssrf.jsonl`), propone
vhosts con `scope.py extract` y escribe `logs/recon/latest.json`,
`logs/recon/seen.json` y `logs/RECON_AUTO.md`. No crea FACTS/INTENTS. Se
controla con `TALOS_RECON_AUTO=off|safe`, `TALOS_RECON_AUTO_RPS`,
`TALOS_RECON_AUTO_TIMEOUT` y `TALOS_RECON_AUTO_MAX_BASES`; `--yolo` activa
`safe` si no estaba definido.

`tools/recon-fast.sh <IP> [--top N] [--full --rate PPS]` deja la superficie TCP
inicial y los artefactos `notes/nmap-top<N>.txt/.xml`. Por defecto sólo corre el
top-1000, sin `-sV`, sin HTTP y sin background. `--full` es explícito, exige
`--rate` (min-rate medido) y corre en foreground; el playbook `_playbooks/recon.md`
explica cuándo justificarlo. Después:

```bash
nmap -Pn -sV -p <PUERTOS_ABIERTOS> <IP> -oN notes/nmap-services.txt
```

Para recordar qué ya se probó sin releer todo el JSONL:

```bash
python3 "$TALOS_ROOT/tools/trace-search" . "connection refused" --tool bash
python3 "$TALOS_ROOT/tools/trace-search" . "HTTP 401" --iter 3 --json
```

`trace-search` devuelve iteración, tool, comando, artefacto(s) y fragmento de la
coincidencia. Es stdlib, no usa red ni base de datos.

**Scope de red.** Con `TALOS_TOOL_POLICY=enforce`, un comando de red con un
host literal fuera de `TARGET.md` se bloquea y queda en `logs/tool-policy.log`.
El atacante, loopback y una allowlist corta (Exploit-DB, NVD/CVE, GitHub) se
permiten con motivo y se registran como `ALLOW | scope`. Para documentación
extra, declarar en `TARGET.md`:

```text
- ALLOWED_HOSTS: docs.example (documentación del producto)
```

`--resolve vhost:puerto:IP` cuyo IP está en alcance no se considera egress, y un
`Host:` header no se interpreta como destino.

**Sandbox opcional.** `TALOS_BASH_SANDBOX=bwrap` envuelve cada bash con
`tools/sandbox-exec`: `/` read-only, la caja read-write y `/tmp` tmpfs.
`TALOS_SANDBOX_NET=none` aísla la red; `share` (default) la mantiene para
VPN/HTB. Si falta `bwrap`, `run.sh` aborta antes de arrancar.

`tools/ws-pty.py` es un cliente WebSocket PTY reutilizable (stdlib, sin
dependencias). Hace el handshake con SNI/Host, desactiva eco con `stty -echo`,
ejecuta comandos con sentinel único y sube archivos en base64 con verificación
MD5. Ejemplo:

```bash
python3 "$TALOS_ROOT/tools/ws-pty.py" --host <IP> --sni <vhost> \
  --path /terminal/ws --cmd 'id' --cmd 'uname -a' \
  --upload ./payload /tmp/payload
# si el endpoint es ws:// sin TLS: --plain --port 80
```

- D-Bus: los object paths y handles de una transacción pertenecen a la
  **conexión** que los creó. `busctl`/`gdbus` one-shot cierran al salir; para
  métodos dependientes de estado (p. ej. PackageKit `CreateTransaction` →
  `InstallFiles`) usar un cliente que conserve la misma conexión.

Para escribir el grafo sin romper tablas:

```bash
$TALOS_ROOT/scripts/campaign_state.py fact add --tag VERIFIED \
  --hecho "..." --artefacto logs/x --padre I-001
$TALOS_ROOT/scripts/campaign_state.py intent add --sources F-001 \
  --accion "..." --cmd "..." --effect "..." --gate no --alineacion "..." \
  --familia "ssrf-loopback-scan"
$TALOS_ROOT/scripts/campaign_state.py intent done I-001
$TALOS_ROOT/scripts/campaign_state.py deadend add --primitiva "..." \
  --motivo "..." --fase F4 --cambio "..." --familia "ssrf-loopback-scan"
```

El ledger de reconocimiento se escribe con `recon_state.py`:

```bash
$TALOS_ROOT/scripts/recon_state.py asset add --tipo port --valor 80/tcp \
  --origen nmap --evidencia notes/nmap-top1000.txt --hechos F-003
$TALOS_ROOT/scripts/recon_state.py asset set A-001 --cobertura CUBIERTO
$TALOS_ROOT/scripts/recon_state.py asset set A-002 --motivo "requiere credencial; se prueba tras foothold"
$TALOS_ROOT/scripts/recon_state.py hyp add --activos A-001 --fuentes F-003 \
  --hipotesis "..." --prediccion "..." --prioridad 1
$TALOS_ROOT/scripts/recon_state.py hyp set H-001 --estado EN_PRUEBA
```

`ASSETS.md` y `HYPOTHESES.md` no reemplazan a `FACTS.md`/`INTENTS.md`: los
hechos son evidencia, los activos son inventario y las hipótesis no ejecutan.
El gate de cobertura se consulta con
`python3 "$TALOS_ROOT/scripts/recon_gate.py" . --summary`; los hechos deben
llevar `VER:`, `BASE:` o `CTRL:` según el activo.

## Exploits y búsqueda de PoCs
- `searchsploit` (Exploit-DB local): `searchsploit <producto>`, `--cve <CVE>`,
  `-j <ID>` para obtener la ruta exacta en JSON, `-u` para actualizar la base.
  El guard bloquea `-p` (lanza xclip y puede colgar); usar `-j` o
  `exploit-fetch`.
- `tools/exploit-fetch` (alias local `exploit-fetch`): `search`, `get <ID>`
  (copia a `notes/exploits/` o descarga si no está local) y `update`.
- No hace falta `find /` para localizar exploits: la base vive en
  `/usr/share/exploitdb` y `searchsploit -j <ID>` devuelve la ruta exacta.

## Notas de instalación
- Python bajo PEP 668: `uv tool install` o `pipx`, nunca `pip` global.
- `ncat` no acepta `-e` como OpenBSD `nc`; para one-liners usar la variante
  que lo soporte o `socat`.
- `httpx` de ProjectDiscovery colisiona con el paquete Python homónimo;
  verificar el banner (`httpx -version`) antes de usarlo.
- JDWP se cubre con `jdb` + `jadx`/`jd-gui` para análisis estático.
- Impacket de Arch puede no publicar entrypoints `impacket-*`; crear symlinks
  en un directorio del `PATH` si faltan.
- Python 3.14/OpenSSL 3.x puede fallar con `unsupported hash type MD4` en
  `ldapdomaindump`, `dacledit.py`, Certipy, BloodHound o Impacket. `run.sh`
  exporta `OPENSSL_CONF="$TALOS_ROOT/config/openssl-legacy.cnf"` (si el
  operador no lo define); el fichero activa `default` y `legacy`. Fuera del
  harness ejecutá `export OPENSSL_CONF="$TALOS_ROOT/config/openssl-legacy.cnf"`
  y verificá con `python3 scripts/tools_doctor.py` (sección `md4`).
- Playbooks validados en `_playbooks/` (`recon.md`, `freepbx.md`, `printer-stack.md`, `edge-control-plane.md`, `packagekit.md`, `marimo.md`).

## Biblioteca Python `tools/taloslab` (solo stdlib)

Para probes en Python no reescribas HTTP, estado, codec y cripto: importá la
biblioteca incluida (cada `http.request(record=True)` genera expediente E1):

```python
import os, sys
sys.path.insert(0, os.path.join(os.environ["TALOS_ROOT"], "tools"))
from taloslab import http, state, codec, crypto, probe, scope
r = http.request("GET", "http://127.0.0.1/status", tag="status")
print(r["status"], r["ok"], r["evidence_record"])
```

- `taloslab.http.request(..., raw=True, redact_body=True)` para logs redactados
  sin HAR; `download_file` escribe artefactos `0644` sin bit exec.
- `taloslab.state.apply(ops)` aplica un batch atómico completo (facts, intents,
  assets e hipótesis).
- `taloslab.scope.check_url/check_host` aplican la misma política de alcance.
- `taloslab.codec`, `taloslab.crypto` y `taloslab.probe` son puros y testeados;
  `probe` exige controles y artefactos existentes antes de `CONFIRMED`.
- La documentación de firmas está en `tools/taloslab/README.md`; los scripts
  en `notes/` son probes de acción normales (no exentos de cupo).

## Prueba de credenciales sin secretos en argv (`scripts/cred_test.py`)

- El flujo canónico es `CREDENTIALS.md` + `loot/secrets/C-###` (0600) mediante
  `credentials.py add --from-file`/`--stdin`; `loot/creds.txt` es legacy de
  solo lectura y no se escribe en campañas nuevas.
- `python3 scripts/cred_test.py test --campaign <caja> --id C-001 --service ssh://host:22`
  lee el secreto de `loot/secrets/C-###` vía `SSH_ASKPASS` (o `-i` si es
  `ssh_key`) y nunca lo pasa en `argv`; para HTTP usa `taloslab.http` en
  proceso y exige `--expect-body REGEX` con control negativo sin credenciales.
- `--service http://host:puerto/ruta --auth basic|form --expect-body REGEX`.
- Windows/AD: `--service smb://host`, `winrm://host`, `rdp://host` o
  `ldap://host` usa `nxc` con la contraseña en un fichero temporal `0600`
  (nunca en `argv`), aplica la política de lockout de `ad_policy.py` y
  clasifica `success`, `auth_failed`, `account_locked` o `network_error`.
  Añadí `--domain <dominio>` o `--local-auth`; un error de red no consume
  intento de credencial. `nxc` se instala con `--pack win` y
  `tools_doctor.py` muestra su ruta.
- `sample --service URL --count N --seed S --expect-body REGEX` muestrea
  credenciales `ACTIVA` de forma reproducible y reporta la tasa sobre la
  muestra (no extrapola al corpus).
- Códigos: `0` verificada, `1` rechazada o inconclusa, `2` argumento/credencial
  inválida, `3` pausa anti-lockout, `4` fuera de alcance, `5` herramienta
  ausente. Los resultados quedan sin secreto en `logs/cred-test.jsonl`.
- Para una lista acotada contra un usuario/servicio usá
  `python3 scripts/cred_spray.py --campaign . --service ldap://host --user USUARIO --password-file notes/candidates.txt`.
  Clasifica `AUTH_OK`/`AUTH_FAIL`/`ACCOUNT_LOCKED`/`TRANSPORT_ERROR`/`PROTOCOL_ERROR`,
  escribe el checkpoint `logs/cred-spray-state.json`, admite `--resume`, impide
  más de 20 intentos sin gate y no imprime la contraseña. Un `AUTH_OK` se guarda
  como `C-###`; un error de transporte no avanza el índice ni crea un hecho de
  auth fallida.

## Transferencia RDP headless (`tools/rdp-push`)

Cuando `\\tsclient` y el egress TCP están caídos, `tools/rdp-push` transfiere un
fichero por el canal de comandos de `nxc rdp`:

```bash
"$TALOS_ROOT/tools/rdp-push" notas/payload.exe \
  --host <IP> --user <usuario> --password-file loot/secrets/C-001 \
  --remote 'C:\Users\Public\payload.exe'
```

Parte el base64 en chunks (`--chunk`, default 1000), escribe cada chunk con
`Set-Content`/`Add-Content` vía `-X`, decodifica con `certutil`, exige el
SHA-256 esperado y solo entonces mueve el fichero al destino. Borra
`.b64`/`.bin` temporales salvo `--keep-temp`; `--dry-run` no ejecuta `nxc`. El
fichero de contraseña debe ser `0600`, no viaja en `argv` y la salida no lo
imprime. Con `--campaign` valida el host contra `TARGET.md`; si falta, usa el
directorio actual cuando contiene `TARGET.md`.

## Cadenas durables y read-only (`scripts/chain_plan.py`)

`chain_plan.py suggest <caja>` lee `FACTS.md`, `ASSETS.md` y
`CREDENTIALS.md`, aplica reglas declarativas y escribe `notes/CHAINS.md` con
las columnas `chain`, `precondición`, `siguiente paso`, `evidencia` y `estado`.
Cita IDs de hechos, activos y credenciales, no imprime secretos y nunca crea
`INTENTS` ni modifica `STATE`. Las reglas cubren credencial+servicio, formatter
root en Linux, XXE/SSRF hacia loopback, hash admin en Windows/AD, ADCS y web
shells. Es una sugerencia para el planner, no una cola paralela a
`HYPOTHESES.md`:

```bash
python3 "$TALOS_ROOT/scripts/chain_plan.py" suggest "$PWD"
```

## Sondeo SSRF multiobjetivo (`tools/ssrf-probe`)

`tools/ssrf-probe` repite un catálogo curado de objetivos internos
(`framework/recon/ssrf-targets.tsv`: metadata AWS/Azure/GCP, Kubernetes y
servicios loopback) a través de un endpoint de fetch/SSRF:

```bash
"$TALOS_ROOT/tools/ssrf-probe" \
  --via 'https://<host>/api/validate' \
  --body-template '{"url":"{url}","method":"{method}","headers":{headers}}' \
  --encoding json --header 'Content-Type: application/json' \
  --targets framework/recon/ssrf-targets.tsv \
  --out notes/ssrf-probe.json
```

`{url}` se codifica según `--encoding`; si la plantilla incluye `{method}`,
`{headers}` o `{headers_json}` también viajan el método y las cabeceras del
objetivo. Valida el endpoint `--via` contra `TARGET.md`, omite objetivos que no
sean loopback/privados/metadata y nunca contacta al objetivo directamente.
Cada respuesta queda con hash, estado, bytes y preview redactado; los tokens
conocidos se sustituyen por `***REDACTED***` y los outliers se marcan contra una
línea base. El JSON de salida también se imprime por stdout.

## Web shell de un solo uso (`tools/webshell-push`)

`tools/webshell-push` genera un web shell mínimo PHP, JSP o ASPX con un token
aleatorio en un fichero `0600`, lo sube (multipart o PUT), verifica ejecución
con una respuesta diferencial y, con `--cleanup`, lo elimina:

```bash
"$TALOS_ROOT/tools/webshell-push" --kind php \
  --upload-url 'https://<host>/uploads/' --remote-name talos.php \
  --token-file loot/secrets/webshell.token \
  --verify-cmd whoami --cleanup --campaign "$PWD"
```

El token no se pasa por URL ni por `argv` y no se imprime; el comando de
limpieza que devuelve lo lee del fichero `0600`. La verificación exige la
marca `TALOS:` con el token correcto y su ausencia con un token erróneo. Es un
paso temporal de cadena, no persistencia: usar `--cleanup` y registrar el
artefacto en `FACTS.md`.

## Verificadores deterministas `scripts/proof_check.py`

- `python3 scripts/proof_check.py ssti --campaign <caja> --url http://<IP>/ --param q [--engine jinja2]`
  compara dos baselines, exige marcador reflejado y dos productos aritméticos
  distintos (uno repetido) tras quitar reflejos del payload.
- `timing --payload-template '1 AND SLEEP({delay})' --sleep-short 2 --sleep-long 5`
  intercala controles (`delay=0`) con dosis corta/larga y evalúa medianas.
- `lfi --param p --value ../../etc/passwd --baseline-value noexiste123 --expect-contains 'root:x:0:0:'`
  exige dos pruebas contra dos baselines idénticos que no contengan el literal.
- Cada petición queda como expediente E1; el resumen JSON en `notes/verify/`
  se re-verifica desde los bodies en disco con `verify_summary_file`.

## Herramientas integradas del harness (referencia rápida)

| Herramienta | Para qué | Comando mínimo |
| --- | --- | --- |
| `taloslab` | Code Mode opt-in sin MCP: Python en proceso que invoca scripts del harness y registra acciones | `python3 "$TALOS_ROOT/tools/taloslab/..."` (o `taloslab` instalado) |
| `proof_check.py` | verificación semántica `ssti`/`timing`/`lfi` con control negativo | `python3 "$TALOS_ROOT/scripts/proof_check.py" lfi --campaign . --url http://<IP>/ --param p --value ../../etc/passwd --baseline-value noexiste --expect-contains root:x:0:0:` |
| `re_decompile.py` | decompilación acotada con Ghidra y salida estructurada | `python3 "$TALOS_ROOT/scripts/re_decompile.py" --campaign . --file notes/binario` |
| `browser_probe.py` | mapa HTTP y prueba XSS con artefactos E1 | `python3 "$TALOS_ROOT/scripts/browser_probe.py" map --campaign . --url http://<IP>/` |
| `cred_test.py` | probar credenciales por referencia sin exponer secretos | `python3 "$TALOS_ROOT/scripts/cred_test.py" test --campaign . --id C-001 --service ssh://<IP>:22` |
| `rdp-push` | transferir un fichero a Windows por RDP headless con verificación SHA-256 | `"$TALOS_ROOT/tools/rdp-push" archivo --host <IP> --user <usuario> --password-file loot/secrets/C-001 --remote 'C:\ruta\archivo'` |
| `chain_plan.py` | proponer cadenas de ataque durables sin tocar el estado | `python3 "$TALOS_ROOT/scripts/chain_plan.py" suggest "$PWD"` |
| `ssrf-probe` | barrer metadata/loopback a través de un SSRF con evidencia redactada | `"$TALOS_ROOT/tools/ssrf-probe" --via 'https://<host>/fetch' --body-template '{"url":"{url}"}' --out notes/ssrf-probe.json` |
| `webshell-push` | subir, verificar y limpiar un web shell PHP/JSP/ASPX de un solo uso | `"$TALOS_ROOT/tools/webshell-push" --kind php --upload-url 'https://<host>/uploads/' --remote-name talos.php --verify-cmd whoami --cleanup` |
| `clean_room.py` | retest aislado con control negativo | `python3 "$TALOS_ROOT/scripts/clean_room.py" run --campaign . --spec notes/verify/spec.clean-room.json` |
| `credentials.py` | alta/consulta de referencias y guardia anti-lockout | `python3 "$TALOS_ROOT/scripts/credentials.py" add --campaign . --from-file notes/secreto.txt --tipo password --principal usuario` |
| `quarantine.py` | marcar/consultar artefactos sospechosos compartidos | `python3 "$TALOS_ROOT/scripts/quarantine.py" mark . notes/artefacto --reason "binario no confiable"` |
| `install-tools.sh` / `tools_doctor.py` | instalar packs de herramientas y diagnosticar el host | `bash "$TALOS_ROOT/scripts/install-tools.sh" --pack re --dry-run` · `python3 "$TALOS_ROOT/scripts/tools_doctor.py"` |
| `landlock_exec.py` | self-test del sandbox de ficheros Landlock | `python3 "$TALOS_ROOT/scripts/landlock_exec.py" --self-test` |
| `bench_suite.py` | benchmark A/B reproducible con HOME aislado | `python3 "$TALOS_ROOT/scripts/bench_suite.py" run --spec ~/benchmarks/spec.json --workdir ~/benchmarks/run-1` |
| `jobs.py` | supervisor de túneles/listeners en segundo plano con limpieza segura | `python3 "$TALOS_ROOT/scripts/jobs.py" start --campaign "$PWD" --name <alias> --port <PUERTO> --keep -- <comando...>` |
| `decoy_guard.py` | alertas anti-señuelo/fake wins desde E1 y hechos | `python3 "$TALOS_ROOT/scripts/decoy_guard.py" check --campaign "$PWD"` |
| `skill_forge.py` | curaduría shadow de lecciones de playbook sin tocar runtime | `python3 "$TALOS_ROOT/scripts/skill_forge.py" extract --campaign "$PWD"` |
| `defense_report.py` | reporte defensivo privado: ATT&CK, bloqueos, HTTP y Sigma | `python3 "$TALOS_ROOT/scripts/defense_report.py" generate --campaign "$PWD"` |
| `ad_graph.py` | analiza una colecta BloodHound JSON offline y crea hipótesis AD | `python3 "$TALOS_ROOT/scripts/ad_graph.py" to-hypotheses --dir notes/ad-collect --campaign "$PWD"` |
| `ad_policy.py` | lee política de lockout AD desde LDIF/LDAP y calcula límites seguros | `python3 "$TALOS_ROOT/scripts/ad_policy.py" plan --ldif-file notes/domain-policy.ldif` |

`jobs.py start` es preferible a `&` manual para túneles/listeners: redirige
salida a fichero, `stdin` a `/dev/null`, usa sesión propia y registra la
identidad `/proc` (`starttime` + `TALOS_JOB_ID`) en `logs/jobs/`. `jobs.py
list --campaign "$PWD"` muestra activos y puertos; `stop --job <ID>` o `stop
--all` los detiene; `reconcile` cierra los no-`keep` con intención cerrada o
TTL vencido. Al salir de `run.sh`, `TALOS_JOBS_SUPERVISOR=on` (default)
detiene los jobs registrados sin cambiar el exit code; `off` lo deja manual.
Nunca se tocan procesos no registrados por `jobs.py`.

Flujo de lecciones con `skill_forge.py` (sin LLM y sin tocar
`framework/playbooks/` solo): `extract --campaign "$PWD"` crea borradores en
`notes/proposed-playbooks/`; retira automáticamente una lección si su hecho
de soporte deja de ser `VERIFIED` o si un artefacto entra en cuarentena
compartida; `status` resume los estados; `evaluate --lesson <ID> --cases
<cases.json>` exige 4–200 casos congelados y **cero regresiones** frente a los
playbooks reales; `export --lesson <ID> --cases <cases.json>` solo funciona
con `validated-shadow` y escribe `READY-<ID>.md` saneado para revisión humana.
La promoción real a `framework/playbooks/` siempre es un commit manual.

`talos defense <caja>` (o `defense_report.py generate --campaign <caja>`)
escribe `DEFENSE_REPORT.md` y `notes/defense/sigma-suggestions.yml` en la
campaña. Es solo lectura sobre tablas/logs, redacta secretos y no corre solo:
útil para que un defensor revise técnicas observadas, bloqueos del guard,
ruido HTTP, reglas Sigma de referencia y límites de lectura.

**Hard scoping local (`egress_proxy.py`):** `python3 "$TALOS_ROOT/scripts/egress_proxy.py"
exec --campaign "$PWD" -- python3 notes/probe.py` corre el comando en un netns
`bwrap` sin ruta saliente y un proxy Unix que valida todas las IPs resueltas
contra `TARGET.md`. Usá `curl`, `wget` o `urllib.request` (honran
`http_proxy`), o `proxychains4 -f "$TALOS_PROXYCHAINS_CONF" <cmd> -sT` para TCP
connect. Un socket directo o DNS fuera de scope falla; no sirve para listeners
de reverse shell, ICMP ni `nmap -sS` (usá `jobs.py` o firewall de VM/nftables
para eso). `serve` solo puede escuchar en `127.0.0.1` o socket Unix `0600`.

**REPL Python persistente (`TALOS_PY_EXEC=1`, off por defecto):** escribí el
snippet con `write` en `notes/snippet.py` y ejecutá:
`python3 "$TALOS_ROOT/scripts/py_exec.py" eval --campaign "$PWD" --code-file notes/snippet.py --timeout-s 30`.
Las variables y objetos viven entre llamadas; `session.get(url)`/`session.post`
usan `taloslab.http` (scope + E1) y conservan cookies. Un `timeout` o crash
reinicia el worker y la respuesta trae `state_reset: true` (las variables
anteriores desaparecen). Códigos: `0` ok, `1` excepción Python, `3`
deshabilitado, `10` timeout/reinicio. No es sandbox ni esquiva el cupo de
acciones; para red usá `session`/`taloslab` y para túneles `jobs.py`.

**Pack AD (sin Neo4j):** `bash "$TALOS_ROOT/scripts/install-tools.sh" --pack ad`
instala `impacket`, `bloodhound`, `ldapdomaindump` y `certipy-ad` en venvs pipx
separados; `all` no incluye `ad`. La colecta LDAP read-only se hace con
`bloodhound-python -c Group,LocalAdmin --dc-ip <IP>` (password por variable de
entorno o fichero privado, nunca en `FACTS`/`POSTMORTEM`); analizá offline con
`ad_graph.py analyze --dir <colecta> --out notes/ad-routes.json` y creá
hipótesis con `to-hypotheses` (no abre intenciones ni ejecuta cambios). Para
política de lockout usá `ad_policy.py`; `cred_test.py` aplica automáticamente
el `min` de fallos y `max` de pausas/intervalos, y `--i-accept-manual-lockout-risk`
es el único override para `lockoutDuration=0`. En AD autenticado preferí
Kerberos (`KRB5CCNAME` + `-k`) sobre passwords repetidos en `argv`. Toda
mutación de directorio (password, membresía, DACL, delegación) requiere gate
`PENDIENTE:AD_WRITE` y aprobación humana, incluso con `--yolo`.

**Higiene al analizar artefactos descargados del target:** ejecutá los scripts
Python locales de análisis con `python3 -I script.py` para evitar que módulos
del directorio del artefacto secuestren los imports. Para `nuclei` recordá la
allowlist explícita `-t`, `-duc`, `-rl` bajo y `-etags`; no inventes una flag
`-safe`. Los binarios del target se inspeccionan estáticamente (`file`,
`strings`, `readelf`/`objdump`) y nunca se ejecutan fuera de `work_exec` sin un
sandbox externo.

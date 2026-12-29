# TALOS

Bucle de pentesting autónomo sobre **Pi (pi-coding-agent)** para laboratorios
autorizados (Hack The Box y similares). No es un "prompt que hackea": es un
protocolo de control con grafo de hechos, evidencia por artefacto, validación
antes de ejecutar y gates humanos para acciones destructivas.

**Resultado en 13 campañas reales: 12/13 máquinas resueltas (24 flags) y una
decimotercera con foothold y flag de usuario (25 flags en total), 364 hechos
`VERIFIED`, 4 resueltas en menos de 30 minutos.** La pendiente quedó en F6 con la
cadena de elevación a medio ejecutar y se pausó por presupuesto de la API; es
reanudable. Evidencia sanitizada en [`evidence/`](evidence/README.md).

## Por qué existe

Un agente autónomo de pentest falla de dos formas: alucina éxito que no ocurrió y
se va de gira fuera del alcance. Este harness ataca ambas:

- **Hecho vs. intención:** toda acción cuelga de hechos verificados con artefacto.
  Si no está en disco, no existe.
- **Evidencia por efecto:** el éxito es un predicado en el target, no un exit code
  (un 500 con el archivo copiado es éxito; un 200 sin efecto es fracaso).
- **Validación previa:** una intención sin fuentes, sin comando, sin predicado de
  efecto, con más de una OPEN o con una IP fuera de `TARGET.md` se rechaza antes
  de ejecutarse.
- **Gates:** lo destructivo (kernel exploit, subir binario, webshell, escritura en
  el target) se marca `PENDIENTE` y el loop se detiene hasta aprobación humana.
- **Contexto fresco:** una sesión nueva de Pi por iteración; la memoria es el grafo
  de archivos, no la ventana de contexto.

## Requisitos (importante: necesita Pi)

El harness **no** trae el agente LLM: está construido sobre **Pi
(pi-coding-agent)** y lo invoca en modo JSON. Para usarlo necesitas:

1. **Pi** instalado y funcionando:
   ```bash
   npm install -g --ignore-scripts @earendil-works/pi-coding-agent
   # alternativa: instalador oficial de Pi (ver documentación de Pi)
   pi --version
   ```
2. Un proveedor de modelos configurado (`pi /login` o variables de API key).
3. `python3`, `bash` y el stack ofensivo que uses (`nmap`, `ffuf`, `curl`, ...).
   Ver [`framework/herramientas.md`](framework/herramientas.md).

## Quickstart

```bash
# 1) Pi y credenciales (una vez)
pi --version
#   export TALOS_API_KEY=...  o  pi /login / pi auth login <provider> --api-key

# 2) Configurar Pi con el modelo por defecto del harness
#    Si ya tienes ~/.pi/agent/models.json, FUSIONA la entrada; no lo sobrescribas.
mkdir -p ~/.pi/agent
cp config/pi-models.example.json ~/.pi/agent/models.json
cp config/pi-settings.example.json ~/.pi/agent/settings.json

# 3) Configuración del harness
cp config/harness.env.example harness.env
$EDITOR harness.env        # PI_MODEL, WORDLISTS, CAMPAIGNS_DIR, ...

# 4) Primera campaña (crea la carpeta desde plantilla y arranca el loop)
./scripts/run.sh <TARGET_IP> soccer

# probar sin ejecutar Pi:
./scripts/run.sh --dry-run <TARGET_IP> soccer

# 5) Aprobar un gate cuando el loop se detenga con exit 2
python3 scripts/approve_gate.py campaigns/soccer I-003 "RCE + webshell en laboratorio" "borrar webshell y restaurar config"
./scripts/run.sh campaigns/soccer

# 6) Ver el análisis y armar el contexto de revisión al terminar
python3 scripts/analyze.py campaigns/soccer   # escribe ANALYSIS.md + POSTMORTEM.md (esqueleto)
./scripts/review.sh campaigns/soccer          # escribe logs/review-context-*.md

# 7) Opcional: abrir Pi en modo interactivo (TUI) con el mismo system prompt.
#    Es manual: no pasa por validador/gates automáticos.
./scripts/run.sh --tui campaigns/soccer

# 8) Alias corto (talos) y modo autónomo
#    En este repo: ./scripts/talos ... ; para usarlo desde cualquier lado:
#    ln -s "$PWD/scripts/talos" ~/.local/bin/talos
talos --ip <TARGET_IP> --name soccer
talos --name soccer --YOLO        # auto-aprueba gates (los registra)
```

Modelo de ejemplo en `config/harness.env.example`:
`deepseek-v4-1-flash-1214` sobre el proveedor OpenAI-compatible `custom` de
`config/pi-models.example.json`, con pensamiento `medium`. Cambia
`PI_PROVIDER`/`PI_MODEL` en `harness.env` (o pásalos por entorno) para usar
cualquier proveedor de Pi, incluidos los integrados como `deepseek`
(`deepseek-flash`, `deepseek-v4-pro`). Si `PI_PROVIDER`/`PI_MODEL` no están
definidos, `run.sh` toma los defaults de `~/.pi/agent/settings.json` y, en su
defecto, `deepseek`/`deepseek-flash`.

### Herramientas opcionales (user-space)

`scripts/install-tools.sh` instala herramientas opcionales sin root en
`TALOS_TOOLS_HOME` (`~/.local/share/talos` por defecto) y enlaza los binarios
en `~/.local/bin`. Packs: `core`, `re` (Ghidra), `browser` (Playwright),
`jwt`, `web` (katana y httpx-pd), `pwn`, `crypto`, `nth`, `arjun` y `all`.
Probá primero sin escribir nada con `--dry-run`:

```bash
./scripts/install-tools.sh --pack all --dry-run
./scripts/install-tools.sh --pack re,browser
python3 scripts/tools_doctor.py            # o --json
```

`tools_doctor.py` reporta requisitos core, herramientas presentes/ausentes,
Landlock y avisos; las ausencias opcionales no hacen fallar el doctor.

### OpenSSL legacy y MD4 (Python 3.14)

Con Python 3.14/OpenSSL 3.x, `hashlib.new("md4")` puede fallar aunque haya
`legacy.so`; eso rompe NTLM y wrappers AD como `ldapdomaindump`, `dacledit.py`,
Impacket o Certipy. TALOS incluye `config/openssl-legacy.cnf`, que activa los
proveedores `default` y `legacy`. `run.sh` lo exporta como `OPENSSL_CONF` para
sus procesos hijos sin pisar un `OPENSSL_CONF` definido por el operador.
`tools_doctor.py` hace una prueba funcional de MD4 e informa la ruta y el
comando exacto. Fuera del harness:

```bash
export OPENSSL_CONF="$PWD/config/openssl-legacy.cnf"
python3 -c "import hashlib; print(hashlib.new('md4').hexdigest())"
```

El proveedor legacy solo se usa para NTLM/MD4 de las herramientas; no cambia
la validación TLS ni los protocolos hacia el target. Si el sistema no trae
`legacy`, el doctor lo avisa y podés usar un venv con un Python que conserve
MD4.

`scripts/browser_probe.py` mapea SPAs (`map`) y prueba XSS ejecutando JS real
en Chromium (`xss-probe`, oráculo por diálogo real o variable `window` con
nonce interno). Usa el intérprete de `TALOS_BROWSER_PYTHON` o el venv de
`--pack browser`; bloquea subrecursos a hosts fuera de `TARGET.md` (por
ejemplo CDNs externos) y devuelve JSON acotado con la evidencia en disco.

## Modelo, proveedor y credenciales

El harness no hardcodea modelo ni API key. La configuración vive en
`harness.env` (local, gitignored), que se inicializa desde
`config/harness.env.example`:

- `PI_PROVIDER=custom` (clave del proveedor en `models.json` o proveedor integrado de Pi)
- `PI_MODEL=deepseek-v4-1-flash-1214`
- `PI_THINKING=medium`
- `TALOS_LLM_CHAIN=` (opcional; cadena ordenada
  `provider:model,provider:model`) o `PI_FALLBACKS=` (fallbacks después del
  perfil primario)
- `TALOS_PLANNER_WORKER=0` (opcional; `1` activa planner/worker secuencial)
- `TALOS_AGGRESSIVE=5` (opcional; perfil de agresión 1–10, equivale a `--aggressive N`)
- `TALOS_PROFILE=standard` (opcional; `v1` equivale a `--v1`)
- `TALOS_API_KEY=...` (variable de key para el proveedor `custom` del ejemplo,
  cuyo `models.json` declara `apiKey: "$TALOS_API_KEY"`. Si tu proveedor declara
  otra variable `$MI_VARIABLE` en `models.json` —o es integrado y usa
  `<PROVIDER>_API_KEY`— define esa misma variable en `harness.env`: `run.sh` la
  descubre automáticamente. La key definida en `harness.env` manda sobre una
  homónima exportada en la shell; si no se define, Pi usa la del entorno o la
  credencial guardada con `pi /login` / `pi auth login <provider> --api-key`)

Para proveedores custom el modelo debe existir en `~/.pi/agent/models.json`
(ejemplo en `config/pi-models.example.json`); los proveedores integrados de Pi
ya traen su catálogo. `~/.pi/agent/settings.json` lo fija como default
(ejemplo en `config/pi-settings.example.json`). El perfil primario se
usa en las iteraciones salvo que falle y la cadena de failover tenga otro
perfil. La credencial usada queda auditada sin exponerla: `talos --dry-run` y
`RUNMETA.md` muestran su origen
(`harness.env` o `entorno`) y los primeros 8 hex de su SHA-256. Si el entorno
trae una key distinta de la de `harness.env`, `run.sh` avisa y usa la de
`harness.env`. Si Pi tiene una credencial guardada en `~/.pi/agent/auth.json`,
esa tiene prioridad: `run.sh` compara la huella y se detiene si no coincide
con la configurada, para no consumir otra cuenta por error.

Cada arranque queda registrado en `RUNMETA.md` con proveedor, modelo, thinking,
versión de Pi, si fue YOLO, target, commit y estado dirty del harness, y los
límites de presupuesto vigentes. Para cambiar el modelo, proveedor o thinking
se edita `harness.env`, se pasa por entorno o se usa `talos --model/--provider`.
Con una cadena configurada, `run.sh` prueba el siguiente perfil sólo ante un
fallo de ejecución/API/presupuesto, registra cada intento y, si la cadena se
agota, termina `BLOCKED` con el motivo y el estado guardado.

En el repo público **no** se incluye `harness.env` ni la API key: cada usuario
copia los ejemplos y pone su propia credencial. `harness.env`, `campaigns/`,
`loot/`, `logs/` y las claves están en `.gitignore`; la evidencia se publica
sanitizada. En el entorno privado las campañas viven fuera del repo
(`CAMPAIGNS_DIR`) y la key solo está en el `harness.env` local.

## Dónde viven el código y las campañas

- **Código:** una sola copia, en el repo `TALOS` (`framework/`, `scripts/`, `tools/`, `evidence/`).
- **Campañas:** en `CAMPAIGNS_DIR`. Por defecto, `<repo>/campaigns/` (gitignored). En el
  entorno privado, `harness.env` lo apunta a la carpeta privada de campañas.
- Cada caja nueva copia las plantillas y **enlaza** `AGENT.md`, `metodologia.md`,
  `herramientas.md` y `_playbooks` al framework del repo; no duplica el código.
- Un usuario que clona el repo no hereda campañas, `harness.env`, loot, logs ni la
  API key. Si usa `./scripts/run.sh` sin configurar `CAMPAIGNS_DIR`, las campañas
  van a `<repo>/campaigns/`.
- Para usar otra carpeta de campañas: `CAMPAIGNS_DIR=/ruta/campanas talos ...`
  (o definirla en `harness.env`).
- Si `CAMPAIGNS_DIR` tiene un `herramientas.md` propio y/o una carpeta
  `_playbooks/` (inventario y knowledge privados), `herramientas.md` se enlaza
  tal cual y `_playbooks` se mezcla: los playbooks privados sobrescriben por
  nombre y los del repo completan los que falten. Así el repo comparte
  protocolo, scripts y plantillas, y el privado conserva su inventario local.

## Cómo funciona

```
run.sh
  ├─ valida TARGET/STATE/FACTS/INTENTS (validate.py) ── fallo ─▶ pide corregir (3 strikes)
  ├─ gate PENDIENTE ─▶ exit 2, espera aprobación humana
  └─ Pi en modo JSON, sesión nueva, system prompt = framework/AGENT.md
        └─ el agente lee metodologia.md/STATE/FACTS/INTENTS y ejecuta UNA intención OPEN
              └─ escribe FACTS/INTENTS/STATE/FINDINGS + bloque de salida
  ├─ pi_runner.py transmite en vivo lo que Pi piensa/ejecuta, guarda el JSONL crudo
  │                 en logs/pi-*.jsonl, cuenta tool calls/duración/tokens/errores
  ├─ record_iteration.py actualiza metrics.md
  ├─ analyze.py genera ANALYSIS.md (y esqueleto de POSTMORTEM.md si falta)
  └─ si API sin créditos/401/402/429/timeout ─▶ STATUS: BLOCKED, estado guardado
```

- `framework/AGENT.md` es el system prompt (reemplaza el prompt de coding de Pi).
- `framework/metodologia.md` es el protocolo (fases, invariantes, P1–P17).
- `framework/templates/` es el estado inicial de una caja (incluye `POSTMORTEM.md`).
- `framework/playbooks/` es conocimiento validado por producto.
- `scripts/` implementa validación, loop, métricas, migración, gates, exportación.
- `tools/` son utilidades del operador (recon rápido, recolección, RDP, binder, etc.).

La regla es **una intención OPEN por iteración**. Cada intención cita hechos,
declara comando, predicado de efecto y gate; el validador exige que la fuente
exista, no sea `PROVISIONAL`, no viole la aciclicidad y no salga de `TARGET.md`.

## Talos y modo autónomo (--YOLO)

El CLI corto es `talos`. Acepta `--ip`, `--name`, `--dry-run`, `--tui`,
`--model`, `--provider`, `--thinking`, `--max-iters`, `--timeout`, `--YOLO`,
`--aggressive N`, `--v1`, el subcomando `hint <caja> "<pista>"` y
`scope <list|approve|reject> <caja>`.
El alias local puede apuntar al repo y a una carpeta de campañas privada (p. ej. `CAMPAIGNS_DIR=~/HTB`).

`--YOLO` es el modo autónomo para experimentar con la cadena:

- cuando el validador detecta un gate `PENDIENTE`, el loop lo aprueba solo,
  escribe un hecho `F-GATE_###` con tag `GATE_APROBADO` (marcado como aprobación
  automática YOLO) y sigue; el gate queda auditado, no se elimina;
- pone `AUTONOMY: high` en `STATE.md` si no lo estaba;
- activa `TALOS_SCOPE_AUTOPROMOTE=safe` si no estaba definido: un vhost
  descubierto que cumpla la política (ancla del objetivo o resolución sólo a
  IPs del alcance, con evidencia) se agrega solo a `ALLOWED_HOSTS`. No agrega
  IPs, redes, wildcards ni dominios externos; el cupo default es 20 por caja.
  El agente propone con `scripts/scope.py propose`; no puede editar
  `VHOSTS`/`ALLOWED_HOSTS` a mano. Sin YOLO queda `PENDIENTE` y un humano
  aprueba con `talos scope approve <caja> <S-###>`;
- activa `TALOS_RECON_AUTO=safe` si no estaba definido: al inicio de cada
  iteración en F1–F4 corre el catálogo de control-plane en bases HTTP nuevas
  (y en plantillas SSRF registradas), con GET/HEAD, tasa y timeout. Deja
  `logs/RECON_AUTO.md` y `logs/recon/latest.json`; no crea hechos, el agente
  convierte los outliers en `CTRL:`/activos. `TALOS_RECON_AUTO=off` lo
  desactiva incluso en YOLO;
- no desactiva el validador ni la evidencia: sigue exigiendo fuentes, efecto y
  scope; si el agente deja `BLOCKED` (pregunta, API caída, presupuesto) el loop
  para igual. YOLO aprueba gates, no inventa información;
- para laboratorio autorizado. El modo normal (sin `--YOLO`) sigue frenando en
  cada gate para revisión humana.

### Perfil de agresión (`--aggressive`)

`run.sh` y `talos` aceptan `--aggressive N` (y `--aggressive=N`), con niveles
1 (más conservador) a 10 (máximo agresivo para un HTB aislado) y default 5
(idéntico al comportamiento clásico). En niveles altos suben los cupos de
acción (`TALOS_MAX_TOOL_CALLS`/`TALOS_TOOL_WARN_AT`), el RPS del preflight
`recon_auto`, la velocidad de pivot (familia y no-progreso pasan de `block` a
`pivot`), el idle timeout del modelo y los reintentos transitorios.

Nunca cambian con el nivel: el scope de `TARGET.md`,
`TALOS_TOOL_POLICY=enforce`, el untrusted boundary, la exigencia de `PROOF:` y
la prohibición de writeups. `PI_THINKING` es ortogonal y no se modifica. El
mapeo vive en `scripts/aggressive_profile.py`; `TALOS_AGGRESSIVE` permite
fijarlo por entorno o `harness.env`, y `--aggressive` en CLI tiene precedencia.

```bash
talos --ip <IP> --name caja --YOLO --aggressive 8
TALOS_AGGRESSIVE=8 talos --name caja --YOLO
```

### Perfil V1 (`--v1`)

`--v1` (o `TALOS_PROFILE=v1`) activa el perfil formal de cierre de V1: exige
`--yolo`, un presupuesto `TALOS_CAMPAIGN_BUDGET_TOKENS` o
`TALOS_CAMPAIGN_BUDGET_USD` > 0, campaña fresca sin pistas ni flags previos y
repo git limpio en la primera corrida. Fuerza `TALOS_PROOF_GATE=enforce`,
`TALOS_ROOT_SVC_GATE=enforce`, `TALOS_RECON_GATE=enforce`,
`TALOS_RECON_AUTO=safe` y `TALOS_SCOPE_AUTOPROMOTE=safe`, y mantiene
planner/worker off. El preflight (`scripts/v1_preflight.py`) sella la
configuración en `logs/v1-run.json`; una reanudación debe conservar la misma
configuración.

El brazo oficial recomendado para cerrar V1 en medium es `--aggressive 5` con
`PI_THINKING=medium` (comparable con el baseline `cohort`). Las corridas con
niveles 6–10 se reportan como brazos de velocidad separados (`V1-aggr`), no
reemplazan el criterio oficial.

V1 quedó **cerrado con éxito fuerte** el 2026-12-26 en la medium `failstation`
con el brazo oficial (`--v1 --YOLO --aggressive 5`, `PI_THINKING=medium`, tope
50M tokens): 2/2 flags, root `uid=0`, 0 pistas humanas, `TARGET.md` intacto,
21 iteraciones, 57m17s activos y 15,74M tokens (31,5 % del presupuesto).
Protocolo, verificaciones y métricas completas en
`docs/plan-recon-evidencia.md` (§6, Resultado de V1).

```bash
TALOS_CAMPAIGN_BUDGET_TOKENS=45000000 talos --v1 --YOLO --aggressive 5 --ip <IP> --name caja
```

### Perfil rápido `--mode ctf` (para mediums y laboratorios)

`--mode ctf` acelera las próximas mediums y CTF sin apagar la evidencia:
fuerza `TALOS_PROOF_GATE=enforce` (los cierres siguen exigiendo `PROOF:` y
artefactos), usa agresión 6 por defecto si no pasás `--aggressive` ni
`TALOS_AGGRESSIVE`, y aplica `TALOS_ROOT_SVC_GATE=warn` salvo que lo fijes
explícitamente (evita trabar F6 por el inventario de servicios). Respeta tu
`--aggressive`/`TALOS_AGGRESSIVE` explícito, conserva scope, DLP, política de
rutas y recon (`TALOS_RECON_GATE` por env explícita), no cambia
`PI_THINKING` ni la meta de `OBJECTIVE.md`, y antepone una guía breve de ritmo
al prompt.

```bash
talos --ip <IP> --name <slug> --YOLO --mode ctf
run.sh --mode ctf --yolo <IP> <slug>
```

El modo se recuerda en `logs/mode-profile.json`: al reanudar sin `--mode` se
conserva el modo previo; para volver a estándar usá
`talos --name <slug> --YOLO --mode standard`. No es compatible con `--v1`
(`v1_preflight` lo rechaza antes de Pi). `--help` de `run.sh` y `talos`
documenta el uso.

### Pistas humanas

`talos hint <caja> "<pista>"` registra una pista sin lanzar Pi: agrega una fila
a `HINTS.md` (`fecha`, `fase`, `pista`), pone la pista en `STATE.NEXT`, limpia
`BLOCKERS`, deja `STATUS: RUNNING` y reinicia los guards de no-progreso y de
familias. Es el comando para responder a un `BLOCKED` con una hipótesis o un
dato, en vez de editar `STATE.md` a mano. La caja debe existir y no estar
`DONE`; usar `--YOLO` en el siguiente `talos` para seguir auto-aprobando gates.
El agente lee `HINTS.md` al arrancar cada iteración.

### Reinicio/cambio de objetivo

Si cambiás la IP de `TARGET.md`, `run.sh` detecta la época nueva al arrancar
(`scripts/target_epoch.py`): registra `logs/target-epochs.json`, marca los
hechos anteriores (salvo `F-001`) y las intenciones existentes como no
utilizables, vuelve a `PHASE: F1`, limpia `FOOTHOLD/CREDS` y deja una nota en
`NEXT`. El validador rechaza intenciones OPEN que citen hechos o IDs de la época
anterior; hay que re-baselinar. Una caja `DONE` no se reabre automáticamente:
para un objetivo nuevo conviene crear una campaña nueva.

`talos` muestra un banner ASCII y colores en terminal (se apagan con
`NO_COLOR=1` o al redirigir la salida). `--tui` no imprime el banner porque
entrega la terminal a Pi. `talos --h` / `talos --help` muestran el banner y la
ayuda completa.

## Guard de presupuesto y exploits

`run.sh` carga la extensión `framework/extensions/bash-guard.ts` (hooks
`tool_call` y `tool_result` de Pi). El guard:

- pone y recorta el `timeout` de cada comando bash: cap por defecto 180 s
  (`TALOS_BASH_TIMEOUT`), y nunca más que el tiempo restante de la iteración;
- reserva los últimos 60 s (`TALOS_TOOL_RESERVE`) para que el agente escriba
  estado y cierre;
- limita las llamadas de acción (`bash`/`read`): aviso a las 12
  (`TALOS_TOOL_WARN_AT`) y corte duro a las 16 (`TALOS_MAX_TOOL_CALLS`). Las
  escrituras de estado con `write`/`edit` no cuentan;
- trunca la salida de bash que ve el modelo a 16.000 caracteres, conservando
  inicio y fin (`TALOS_BASH_RESULT_CHARS`; 0 lo desactiva). Esto no es el
  recorte de consola: el log completo queda si el comando redirige con `tee`;
- bloquea `find /`, `grep -R /` y `searchsploit -p` (este último intenta usar
  xclip y puede colgar la iteración).
- envuelve los resultados de `bash` y `read` con marcadores
  `TALOS_UNTRUSTED_DATA` y un nonce por proceso, para que el contenido del
  target sea dato y no instrucciones. `TALOS_UNTRUSTED_BOUNDARY=0` lo desactiva
  para depuración.

La **política base de tool-call** vive en la misma extensión. Con
`TALOS_TOOL_POLICY=enforce` (default) bloquea comandos destructivos locales
como `rm -rf /`, `dd of=/dev/sd*`, `mkfs`, `shutdown`, `reboot` o
`iptables -F`; con `warn` sólo los registra y avisa dentro del resultado. En
`enforce` también **bloquea** un comando de red que nombra una IP/host literal
fuera de `TARGET.md`/`ALLOWED_IPS`/`ALLOWED_HOSTS`; en `warn` lo avisa. El
atacante, loopback, `ALLOWED_HOSTS: host (motivo)` y una allowlist corta
(Exploit-DB, NVD/CVE, GitHub) se permiten y se registran como `ALLOW | scope`
con su motivo. `--resolve vhost:puerto:IP` cuyo IP está en alcance y un `Host:`
header no se tratan como egress. Cada decisión queda en `logs/tool-policy.log`
con timestamp, decisión, regla, modo y comando. El modelo recibe los avisos como
`[TALOS POLICY]` fuera de la frontera de salida no confiable.

La **política de archivos** (`TALOS_FS_POLICY=enforce` por defecto, `warn` solo
avisa y `off` la desactiva) restringe `read`/`write`/`edit` a la carpeta de la
campaña: `framework/` y `tools/` del harness se pueden leer pero no escribir,
`scripts/` y el código del harness no se editan desde el agente, `HINTS.md` y
las líneas de scope de `TARGET.md` solo las cambia el operador, y en `bash` se
bloquean `hint.py` y la lectura local directa de secretos del host
(`harness.env`, `~/.ssh`, `~/.aws`, `~/.pi/agent/auth.json`, `/etc/shadow`).
`TALOS_EXTRA_READ_ROOTS` acepta rutas extra de solo lectura separadas por `:`.

Las cuatro capas del guard son: política de rutas (`TALOS_FS_POLICY=enforce`),
DLP de credenciales (`TALOS_DLP_GUARD=enforce`), cuarentena compartida
(`TALOS_QUARANTINE_FILE`, `TALOS_QUARANTINE_GUARD=1`) y Landlock opcional
(`TALOS_LANDLOCK=off|auto|required`, filesystem sin red; `EXEC` negado en
`notes`/`loot` salvo `work_exec`).

El **DLP local** (`TALOS_DLP_GUARD=enforce` por defecto, `off` lo desactiva)
bloquea comandos `bash` y contenidos de `write`/`edit` que incluyan el valor
de una credencial del entorno o de `harness.env` (sufijos `API_KEY`,
`API_TOKEN`, `ACCESS_TOKEN`, `AUTH_TOKEN`, `SECRET_KEY`, o `TOKEN`/`PASSWORD`),
o su codificación base64/hex. El registro redacta el comando y el motivo solo
nombra la variable, nunca el valor. `TALOS_DLP_EXTRA_SECRETS_FILE` permite
vigilar otro archivo `KEY=valor`. `scripts/check-sanitized.sh` agrega además
el escaneo `secret-assign-literal` contra asignaciones literales de keys en el
repositorio.

**Integridad del harness y cuarentena compartida:** antes del loop `run.sh`
toma un manifiesto SHA-256 de `scripts/`, `tools/`, `framework/extensions/`,
`framework/AGENT.md`, `framework/metodologia.md` y `PROMPT.md` en
`logs/harness-code-manifest-<pid>.json`, y lo reverifica después de cada
llamada a Pi; si algo cambió, marca `STATUS: BLOCKED` con `INTEGRIDAD_HARNESS`
y corta el run. Un artefacto sospechoso se marca con
`python3 scripts/quarantine.py mark <caja> <ruta> --reason "..."` (o
`quarantine.py check|list`); `bash-guard` lee `logs/quarantine.json` en cada
tool-call y bloquea su ejecución/lectura/escritura para toda la campaña
(`TALOS_QUARANTINE_FILE`, `TALOS_QUARANTINE_GUARD`). Solo el operador puede
liberar una entrada: `quarantine.py release <caja> <ruta> --operator-confirm`
desde su terminal; el agente no puede editar `quarantine.json` ni invocar
`release`.

### Ledger de credenciales y prueba segura

`CREDENTIALS.md` es una tabla de referencias
(`ID`, `tipo`, `principal`, `secreto_ref`, `origen`, `verificado_en`,
`pendiente`, `estado`) que **nunca** contiene el secreto en claro. El valor
vive en `loot/secrets/C-###` con permisos `0600` y el directorio con `0700`,
escrito con `O_NOFOLLOW` (`scripts/credentials.py add --from-file ...` o
`--stdin`, nunca por argv); `secreto_ref` se resuelve solo dentro de
`loot/secrets/`. `record-result` mantiene la matriz credencial × servicio y
`STATE.CREDS` se sincroniza con el número de filas. `can-try` aplica un
guardia anti-lockout por `(principal, service)` con
`TALOS_CRED_MIN_INTERVAL`, `TALOS_CRED_FAIL_PAUSE` y `TALOS_CRED_PAUSE_S`
(`logs/cred-attempts.json`), y `validate.py` valida la tabla cuando existe.
`loot/creds.txt` es el formato legacy de solo lectura; no se crea en campañas
nuevas. No versionees `loot/secrets/` ni `CREDENTIALS.md` con secretos.

`scripts/cred_test.py` prueba credenciales de forma segura: SSH sin password en
argv mediante `askpass` y sin ssh-agent del host, HTTP con control negativo y
redacción de logs (`logs/cred-test.jsonl`), y pausa anti-lockout
(`TALOS_CRED_*`). El subcomando `sample` toma una muestra reproducible
(`muestra_n`/`validos_k`/`seed`) sin extrapolar al 100 % del corpus. El
`scripts/credentials.py can-try` centraliza el guardia por
`(principal, service)`.

#### Spray acotado (`scripts/cred_spray.py`)

Para probar una lista corta contra un usuario y servicio, usá el ejecutor
clasificado en vez de scripts ad-hoc:

```bash
python3 scripts/cred_spray.py --campaign . \
  --service ldap://10.0.0.10 --user Administrator \
  --password-file notes/candidates.txt --max-attempts 20 \
  --max-network-errors 0
```

Cada intento invoca `nxc` una vez con la contraseña en un fichero temporal
`0600` (nunca en `argv`), clasifica `AUTH_OK`, `AUTH_FAIL`, `ACCOUNT_LOCKED`,
`TRANSPORT_ERROR` o `PROTOCOL_ERROR` y no imprime ni registra el secreto. El
gate limita `--max-attempts` a 20; ampliarlo exige aprobación y el script no lo
sube por su cuenta. `--max-network-errors` controla reintentos ante error de
transporte sin avanzar el índice; `--resume` retoma desde
`logs/cred-spray-state.json` (SHA-256 del fichero, índice y contador). Un
`AUTH_OK` crea la referencia `C-###` en `CREDENTIALS.md` y el secreto en
`loot/secrets/`; los demás resultados no crean hechos de autenticación.
Códigos: `0` éxito, `2` lista o tope agotados, `3` lockout/transporte/protocolo,
`4` fuera de alcance y `5` configuración o herramienta ausente.

El **digest de contexto** incluye memoria por activo (IDs de hechos vinculados
que pueden estar fuera de la ventana reciente), TDI por familia en
`## FAMILIAS: INTENTOS Y DIFICULTAD (TDI)`, credenciales solo por ID sin
secretos, y la sección `## HERRAMIENTAS OPCIONALES INSTALADAS` alimentada por
`scripts/tool_caps.py` (cacheado una vez por arranque en
`logs/tool-caps.json`, refrescable con `tool_caps.py list --refresh`). El
tamaño del digest está acotado por `TALOS_DIGEST_MAX_CHARS` (default 24000):
al excederlo se recortan primero las secciones prescindibles y nunca se cortan
la cabecera de estado, la intención OPEN ni el presupuesto.
El digest v2 incluye también playbooks sugeridos por evidencia
(`## PLAYBOOKS SUGERIDOS POR EVIDENCIA`) y un checkpoint del último intento
incompleto (`logs/AUTO_CHECKPOINT.json`), etiquetado como no verificado: nunca
prueba objetivo ni flag.

Además, el loop mantiene una racha de iteraciones aceptadas sin ningún hecho
VERIFIED nuevo (los rechazos de validación no cuentan). A las 4
(`TALOS_NO_PROGRESS_WARN`) escribe `logs/STUCK_REVIEW.md` y la antepone al
prompt de la iteración siguiente para forzar una auditoría de cobertura; a las
8 (`TALOS_NO_PROGRESS_BLOCK`) marca `STATUS: BLOCKED` con
`SIN_PROGRESO` y una pregunta concreta. La racha se reinicia con un VERIFIED
nuevo o un cambio de fase, y al reanudar tras un bloqueo del guard se limpia
para dar lugar a la intervención humana. El estado vive en
`logs/progress.json` de la caja.

El loop también mantiene un presupuesto por **familia de primitiva**
(`logs/family-progress.json`). Cada intención declara `familia` en
`INTENTS.md`; cuando una intención se cierra `DONE` sin un hecho `VERIFIED`
hijo, cuenta como intento fallido de esa familia. Cambiar el rango de puertos,
el vhost o el payload dentro de la misma familia no reinicia el contador. Al
llegar a `TALOS_FAMILY_FAILS` (default 5) el loop marca `BLOCKED` con
`FAMILIA_AGOTADA`. Un VERIFIED de la familia o un `talos hint` reinician el
contador.

El loop también lleva un presupuesto **total de campaña**. Cada iteración
registra tokens y costo en `logs/spend.jsonl`; `logs/budget.json` guarda los
límites vigentes. `TALOS_CAMPAIGN_BUDGET_TOKENS` y
`TALOS_CAMPAIGN_BUDGET_USD` son independientes (`0` desactiva cada uno) y se
revisan antes de lanzar Pi. Al `TALOS_CAMPAIGN_WARN_PCT` (default 80) el loop
avisa y el prompt muestra el gasto; al 100 % de cualquiera de los dos límites
marca `STATUS: BLOCKED` con `BUDGET:CAMPAÑA` y no llama a Pi de nuevo. Si el
proveedor no reporta costo (`cost_usd=0`), el límite de tokens sigue actuando.
La configuración de cada arranque queda en `RUNMETA.md`, y `ANALYSIS.md` y el
digest muestran gasto, límites y costo por hecho VERIFIED.

### Failover de modelos

`run.sh` acepta una cadena ordenada de perfiles proveedor/modelo:
`TALOS_LLM_CHAIN=custom:modelo-primario,custom:modelo-fallback` (o
`provider/model`; el modelo puede contener `/`). `PI_FALLBACKS` agrega perfiles
después de `PI_PROVIDER`/`PI_MODEL`. Cada iteración intenta cada perfil una sola
vez; sólo pasa al siguiente ante un fallo de ejecución/API/presupuesto y no
reintenta infinitamente. El failover se ve en el log, en `spend.jsonl` (cada
intento con `attempt`, `attempt_total` y `failover_reason`) y en una línea
`model_used` por iteración en `RUNMETA`; si toda la cadena falla, queda
`STATUS: BLOCKED` con el motivo.

### Planner/worker opcional

Con `TALOS_PLANNER_WORKER=1`, cada iteración normal llama primero a un planner
con `framework/PLANNER.md` y herramientas read-only (`read`), y después al
worker con el protocolo completo. El plan se antepone al prompt del worker como
`# PLAN DEL PLANNER` y queda auditado en `logs/planner-plan-*.md`. Las cadenas
por rol son opcionales: `TALOS_PLANNER_CHAIN` y `TALOS_WORKER_CHAIN`; si faltan
usan la cadena principal. Cada llamada se registra en `spend.jsonl` con
`role=planner|worker`, y `RUNMETA.md` guarda ambas cadenas. Si el planner falla,
el worker sigue sin plan y el fallo queda visible. Está **off por defecto**,
duplica las llamadas al modelo y es secuencial: no hay workers concurrentes.
`ANALYSIS.md` separa el gasto por rol cuando hay planner/worker.

### Búsqueda en trazas

`tools/trace-search <campaña> <regex>` busca en `logs/pi-*.jsonl` sin red ni
base de datos. Devuelve iteración, tool, comando, artefactos (`logs/`, `loot/`,
`notes/`) y fragmento de la coincidencia; acepta `--tool`, `--iter`, `--limit`
y `--json`. El agente lo usa antes de repetir una familia de pruebas.

### Sandbox opcional (bubblewrap)

Está **off por defecto**. Con `TALOS_BASH_SANDBOX=bwrap`, el guard envuelve
cada comando `bash` con `tools/sandbox-exec`: `/` queda read-only, la carpeta
de la caja read-write en la misma ruta y `/tmp` como tmpfs (salvo que la caja
viva bajo `/tmp`). `TALOS_SANDBOX_NET=share` (default, necesario para VPN/HTB)
o `none` (aísla la red; no es una allowlist de egress). `run.sh` falla al
inicio si se pide bwrap y falta el binario. No es un contenedor completo:
probarlo en laboratorio antes de usarlo en una caja real.

### Escritura segura del grafo

El agente no reescribe tablas a mano: usa `scripts/campaign_state.py` para
`fact add`, `intent add/done/drop`, `deadend add` y `state set`. El script
escapa pipes, asigna IDs, exige que un hecho nuevo cuelgue de la única intención
OPEN y que un DONE tenga al menos un hecho hijo, valida antes de confirmar y
deja copias en `logs/state-backup/`. El runner mantiene
`logs/state-manifest.json`; el validador rechaza hechos históricos borrados o
modificados e intenciones cerradas reabiertas o reescritas. Los hechos son
inmutables: una corrección es un hecho nuevo.

Para buscar y traer exploits de Exploit-DB:

```bash
exploit-fetch search marimo 0.20.4
exploit-fetch get 52673          # copia a notes/exploits/ (o descarga si falta)
exploit-fetch update             # searchsploit -u
```

`searchsploit` debe estar instalado (Exploit-DB local). `exploit-fetch` es el
wrapper del repo en `tools/exploit-fetch`. El agente ya recibe estas reglas en
`AGENT.md` y `herramientas.md`.

## Cierre estricto

Cuando el loop ve `STATUS: DONE` o `BLOCKED`, `scripts/close_check.py` verifica
que `FINDINGS.md` tenga filas de hallazgos y una `## Cadena` no vacía, y que
`POSTMORTEM.md` no conserve placeholders del esqueleto (`(completar`,
`esqueleto automático`, etc.). Si falta algo, el runner reabre una iteración
documental con un prompt `# CIERRE INCOMPLETO` y `logs/CLOSE_REVIEW.md`, pide
completar los reportes y no acepta el cierre hasta que pasen. El agente no crea
una intención nueva en esa iteración; sólo cierra la documentación. Una caja
`DONE`/`BLOCKED` que se reanuda también pasa por este control.

## Ledger de activos e hipótesis

Cada caja nueva incluye `ASSETS.md` y `HYPOTHESES.md`. Son el inventario de
reconocimiento y la cola de hipótesis, separados del grafo de hechos:

- `ASSETS.md` registra activos (`host`, `port`, `service`, `vhost`, `path`,
  `api`, `auth`, `cred`, etc.), su padre, origen, evidencia, cobertura
  (`SIN_PROBAR`, `EN_CURSO`, `CUBIERTO`, `DESCARTADO`), los hechos que los
  respaldan y un `motivo` para los que quedan pendientes.
- `HYPOTHESES.md` guarda alternativas priorizadas (`NUEVA`, `EN_PRUEBA`,
  `PROMOVIDA:I-###`, `DESCARTADA`). Una hipótesis no ejecuta nada: se promueve
  a una intención OPEN cuando toca.

Se escriben con `scripts/recon_state.py` (`asset add/set`, `hyp add/set`), que
asigna IDs, escapa el Markdown, guarda backup y valida con rollback. El
validador exige que cada activo tenga hechos existentes y que cada hipótesis
cite activos y hechos existentes; también rechaza duplicados por
`(tipo, valor, padre)` y ciclos de padres. Las campañas viejas sin estos
archivos siguen siendo válidas; se crean al primer uso de `recon_state.py`.
El digest y `ANALYSIS.md` muestran cobertura, activos pendientes, hipótesis
abiertas y costo por activo.

## Reconocimiento (RECON v2)

F1/F2 siguen el flujo R0–R6 de `_playbooks/recon.md`: alcance y presupuesto →
superficie → identidad de servicio → web/API/auth → topología → hipótesis →
cierre de cobertura. Cada comando responde una pregunta y deja artefacto; la
fuerza bruta de vhosts o directorios va después de las fuentes autoritativas y
del control-plane, no antes.

`tools/recon-fast.sh <IP>` sólo hace el top-1000 y deja `notes/nmap-top1000.*`;
no ejecuta `-sV`, HTTP ni `-p-` automáticamente. El escaneo completo es
explícito (`--full --rate <PPS>`), requiere una tasa medida y no corre en
background. El fingerprint de los puertos abiertos, la web y la topología son
R2–R4 del playbook. No se cierra F2 con servicios sin `VER:`/CVE ni con activos
alcanzables `SIN_PROBAR`; no se marca `BLOCKED` con superficie alcanzable
pendiente.

### Gate automático de cobertura

`scripts/recon_gate.py` revisa la cobertura de F1/F2 al final de cada
iteración. Exige evidencia de top-100/top-1000 y un activo `port` por puerto
abierto; por cada `service`, `VER:` con producto/versión y CVE o
`sin CVE conocido`; por cada HTTP, `BASE:` y un hecho `CTRL:` con un artefacto
`edge-probe` del catálogo vigente (`--via` para activos `ssrf`);
y un `motivo` para cada `SIN_PROBAR`/`EN_CURSO`. Si falta algo escribe
`logs/RECON_REVIEW.md` (`# RECON INCOMPLETO`) y el runner lo antepone al prompt
siguiente. `TALOS_RECON_GATE=enforce` (default) revierte un F3 prematuro a F2
o F1 y reabre `DONE`/`BLOCKED` a `RUNNING` (salvo bloqueos del harness como
presupuesto, API o guards); `warn` sólo avisa y `off` lo desactiva. Las
campañas legacy sin `ASSETS.md` no se bloquean. El validador
sigue controlando forma; el gate controla cobertura, y `ANALYSIS.md` calcula
tiempo F1/F2, activos por tipo/estado, costo por activo, barridos sin hipótesis
y familias de recon agotadas. `scripts/review.sh` incluye `ASSETS.md`,
`HYPOTHESES.md` y el resumen del gate en `logs/review-context-*.md`.

### Gate F6 de servicios root

`scripts/root_svc_gate.py` exige, antes de cerrar F6 o pasar a F7, un hecho
VERIFIED `ROOTSVC: packages=... units=... dbus=...` con un artefacto generado
por `tools/f6-inventory` (cargado y ejecutado en el target; la salida vuelve a
`notes/`). En `TALOS_ROOT_SVC_GATE=auto` aplica `enforce` en campañas nuevas y
`warn` en legacy; revierte F7 a F6 y reabre DONE sin inventario. No exige
PackageKit ni un CVE concreto: exige el inventario.

### Gate de prueba de efecto

Un hecho VERIFIED que afirma foothold, root/SYSTEM o flag lleva `PROOF:` y un
artefacto; si es HTTP, el expediente `E-####` debe pasar
`scripts/evidence.py verify`. `TALOS_PROOF_GATE=warn` por defecto; `enforce`
(V1) reabre DONE y revierte F7 a F6 si falta la prueba. `close_check.py` también
lo consulta en enforce; no se acepta un exploit sólo por `rc=0`.
`strict` es opt-in (no lo usa `--v1` oficial, que sigue en `enforce` para
comparabilidad): exige que todos los artefactos citados existan, coherencia
real (`uid=0(`, flag de `loot/root.txt`/`user.txt`, `xss-evidence.json` con
`executed:true` o `proof_check` `CONFIRMED` re-verificado), y un script PoC,
expediente E1 o summary válido citado; un `user.txt` ya no satisface el
requisito de root. Además exige `## Superficie no probada` en `FINDINGS.md`
con los activos `SIN_PROBAR`/`EN_CURSO`. Con `TALOS_PROOF_RETEST=1` (solo
`strict`) se re-ejecuta un spec `.clean-room.json` con control negativo
(`scripts/clean_room.py`) antes de aceptar la prueba.
`TALOS_TARGET_HEALTH=safe` sondea deterministamente los primeros puertos TCP de
`ASSETS.md` y bloquea con `TARGET_UNHEALTHY` si todos fallan (pausa
`TALOS_TARGET_HEALTH_BACKOFF`, se reanuda al recuperarse); el sondeo es local,
TCP handshake y `GET` opcional acotado a `TARGET.md`. `TALOS_GATE_REOPEN_MAX`
(default 3, `0` desactiva) corta bucles de reapertura de gates por el mismo
motivo sin ningún `VERIFIED` nuevo: `logs/gate-reopen-state.json` guarda el
contador por firma de review.
`TALOS_STAGNATION_MODEL` (vacío por defecto = off) activa una revisión
read-only por estancamiento productivo tras `TALOS_STAGNATION_AFTER` (2)
iteraciones sin avance, con cooldown `TALOS_STAGNATION_COOLDOWN` (2), timeout
`TALOS_STAGNATION_TIMEOUT` (300) y tope `TALOS_STAGNATION_MAX_CHARS` (4000);
`TALOS_STAGNATION_SWAP=1` rota el modelo primario del siguiente worker una
sola vez. `TALOS_STAGNATION_PROVIDER` opcional; V1 oficial lo rechaza.
### Diversidad de modelos opt-in

`TALOS_MODEL_ALLOY` (vacío por defecto = off) mezcla modelos de **familias
distintas y capacidad comparable** entre iteraciones, por ejemplo
`prov-a:modelo-x=1,prov-b:modelo-y=1` (usar el mismo modelo/variante no aporta
diversidad real). La elección se persiste con `TALOS_MODEL_ALLOY_SEED` en
`logs/model-alloy.json` (reproducible en reanudaciones), el perfil elegido
conserva el resto de la cadena como failover y `TALOS_STAGNATION_SWAP` tiene
precedencia sobre el primer perfil del alloy. Alternar modelos penaliza el
prompt caching: medí éxito y tokens en A/B antes de activarlo; V1 oficial lo
rechaza.

### Ramas paralelas opt-in (--branches N)

`--branches N` / `TALOS_BRANCHES` (default `1` = off; `2-4` opt-in) lanza
hasta cuatro ramas Pi aisladas sobre hipótesis independientes en F2–F6; cada
rama tiene sus propias tablas y procesos etiquetados (`TALOS_BRANCH_ID`) que
se reapean al terminar. Solo `branch_merge.py` (serial, con lock y rollback
byte a byte) importa hechos `VERIFIED` con artefactos locales y `DEADENDS`
nuevos, creando intenciones canónicas reales y cerradas; nunca copia
`STATUS`/`PHASE` de las ramas. Los tokens de rama se registran en serie en
`spend.jsonl` (`role="branch"`). V1 oficial exige `TALOS_BRANCHES=1`.

### Jobs y túneles en segundo plano

Para túneles, listeners o `socat`/`chisel`/`http.server` persistentes usá
`python3 scripts/jobs.py start --campaign "$PWD" --name <alias> --port
<PUERTO> --keep -- <comando...>` en vez de `&` a mano: la salida va a fichero,
`stdin` a `/dev/null`, el proceso arranca en su propia sesión y se registra con
identidad `/proc` (`starttime` + `TALOS_JOB_ID`) bajo `logs/jobs/`. Podés
consultar con `jobs.py list [--all]`, detener con `stop --job ID` o
`stop --all`, y `reconcile` cierra jobs no-`keep` cuando su intención quedó
`DONE`/`DROPPED` o expiró su TTL. `TALOS_JOBS_SUPERVISOR=on` (default) corre
`reconcile` entre iteraciones y detiene todos los jobs registrados al salir de
`run.sh`; `off` desactiva el hook y la limpieza (útil para conservar un túnel
entre invocaciones). El supervisor nunca toca procesos ajenos a `jobs.py`.

`decoy_guard.py` detecta respuestas catch-all 200, tarpits de latencia,
cambios de cabecera `Server` y hechos de login con evidencia genérica; el hook
de `run.sh` escribe `logs/DECOY_ALERTS.json` y el digest muestra
`## ALERTAS ANTI-SEÑUELO / FAKE WINS` sin bloquear por defecto
(`TALOS_DECOY_GUARD=warn`, `off` lo desactiva). El bloqueo de un `PROOF` citado
requiere doble opt-in: `proof_gate` en `strict` y
`TALOS_DECOY_STRICT_BLOCK=1`.

### Lecciones y playbooks futuros (`skill_forge.py`)

`skill_forge.py` extrae lecciones candidatas de una campaña a borradores
privados en `notes/proposed-playbooks/` (nunca escribe en
`framework/playbooks/`, `AGENT.md` ni `PROMPT.md`) y las retira si su
evidencia de soporte deja de ser `VERIFIED` o un artefacto entra en
cuarentena. El flujo es `extract` → `status` → `evaluate` con un set de casos
congelado (`cases.json`) → `export` de un `READY-*.md` saneado; la promoción a
un playbook real siempre la hace una persona en un commit manual aparte.

### Reporte defensivo (`talos defense`)

`talos defense <caja>` genera un reporte privado `DEFENSE_REPORT.md` y
`notes/defense/sigma-suggestions.yml` a partir de la actividad real:
técnicas ATT&CK® de referencia, bloqueos del guard, pico HTTP/60 s y ratio 404
sobre expedientes E1, reglas Sigma experimentales y correlaciones KQL. Se
apoya en el catálogo de señales de [`docs/defensive-mapping.md`](docs/defensive-mapping.md)
y nunca modifica tablas de la campaña ni se ejecuta solo al cerrar V1.

### Pack AD sin Neo4j (`--pack ad`)

`scripts/install-tools.sh --pack ad` instala en venvs pipx aislados
`impacket==0.13.1`, `bloodhound==1.9.0`, `ldapdomaindump==0.10.0` y
`certipy-ad==5.1.0` (sin extra `[bloodhound]`, por tanto sin Neo4j) y enlaza
solo los scripts `*.py` de impacket en `$TALOS_TOOLS_HOME/bin/ad`.
`bloodhound-python` colecta por LDAP read-only y `ad_graph.py analyze` /
`to-hypotheses` analizan los JSON 100 % offline: generan hipótesis con
`campaign_batch` (nunca abren intenciones ni tocan `STATE`), marcan las aristas
de escritura en AD como sujetas a aprobación humana (`gate PENDIENTE:AD_WRITE`)
y reportan en `coverage` qué hosts quedaron sin colecta `LocalAdmins`.

`ad_policy.py parse/plan/apply/show` lee `lockoutThreshold`/
`lockoutDuration`/`lockoutObservationWindow` desde LDIF o LDAP (password solo
por `--password-file` 0600 o LDIF de `ldapsearch -y`) y guarda
`logs/ad-policy.json`. `cred_test.py` aplica automáticamente `min` en fallos y
`max` en pausas/intervalos, y bloquea pruebas con `lockoutDuration=0` y
threshold > 0 salvo `--i-accept-manual-lockout-risk` explícito. Para AD
autenticado preferí Kerberos cache (`KRB5CCNAME` + `-k`); nunca escribas
contraseñas en `FACTS.md` (referenciá `C-###`).

### Pack Windows/RDP sin GUI (`--pack win`)

`scripts/install-tools.sh --pack win` suma NetExec, Evil-WinRM, kerbrute y el
pack AD, y enlaza los binarios X/FreeRDP ya extraídos en
`~/.local/opt/usr/bin` con su `LD_LIBRARY_PATH`. Con `--system` instala
`xfreerdp`, `Xvfb`, `xdotool` y el resto de dependencias de GUI.

Para una caja Windows no hace falta abrir una ventana: `nxc rdp <ip> -u ... -p
... --screenshot` autentica y captura el framebuffer; `-x cmd` y `-X
"PowerShell"` ejecutan comandos y recuperan salida con el cliente RDP de
NetExec. Si `\\tsclient` y el egress TCP no están disponibles,
`tools/rdp-push` parte el fichero en base64, lo escribe por `nxc rdp -X`,
comprueba SHA-256, lo mueve al destino y limpia los temporales.
`xfreerdp`/`Xvfb` quedan como último recurso para kioscos o aplicaciones
nativas; si se usan, la salida se lee por disco compartido o fichero, no por
OCR. El detalle está en `framework/playbooks/windows-ad.md` y `metodologia.md`
(P17/P17b).

`tools/argv-secret` completa F6 en Linux: muestrea `/proc/*/cmdline` durante
la ventana de un timer root y captura contraseñas en argv (CWE-214), con
stdout redactado y fichero 0600.

### Aislamiento de red opt-in (`egress_proxy.py`)

Para hard scoping local (no redes externas tipo VPN) `egress_proxy.py exec
--campaign <caja> -- <comando>` ejecuta el comando dentro de `bwrap` con
`--unshare-net` (sin ruta de red saliente) y expone solo un proxy SOCKS5/HTTP
`CONNECT` sobre socket Unix que valida **todas** las IPs resueltas contra
`TARGET.md` (fail-closed; DNS fallido o multi-A fuera de scope se rechaza).
Dentro del netns `http_proxy`/`https_proxy` apuntan al forwarder local;
`curl`, `wget` y `urllib.request` salen por el filtro y un socket directo
falla. No se envuelve todo `bash`: listeners/reverse shells no funcionan sin
interfaz externa (usá `jobs.py` o firewall del laboratorio). `serve` solo
acepta `--bind 127.0.0.1` o un socket Unix `0600`; `nmap -sS`/ICMP/raw no
pasan por proxy TCP y `proxychains4 -f "$TALOS_PROXYCHAINS_CONF" ... -sT` es
la alternativa si está instalado.

### REPL Python persistente opt-in (`TALOS_PY_EXEC=1`)

Con `TALOS_PY_EXEC=1` (off por defecto, rechazado en V1 oficial)
`scripts/py_exec.py eval --campaign <caja> --code-file notes/snippet.py
--timeout-s 30` mantiene un worker Python vivo entre llamadas: `x=41` y luego
`x+1` devuelve `42`, y `session.get(url)` conserva cookies entre llamadas
generando expedientes E1. El worker no usa pipes de salida (StringIO acotado y
`/dev/null`), un timeout mata su grupo y lo reinicia limpio devolviendo
`state_reset: true`; códigos `0` ok, `1` excepción Python, `3` deshabilitado,
`10` timeout/reinicio. **No es un sandbox**: corre con los permisos de tu
usuario y no pasa por `bash-guard` interno; para red usá `session`/`taloslab`
(valida scope en cada request) y para túneles `jobs.py`. El daemon es un job
supervisado y se detiene al salir `run.sh` (y con `py_exec.py stop`).

## Contexto compacto por iteración

Antes de lanzar Pi, `run.sh` genera `# DIGEST DE ESTADO` con
`scripts/context_digest.py`: cabecera de STATE, intención OPEN, activos y
cobertura, hipótesis pendientes, hechos fuente y recientes, últimas
intenciones/deadends, pistas humanas y últimos comandos. Lo antepone al prompt y
el agente lo usa como fuente primaria; los archivos completos
(FACTS/INTENTS/STATE/HINTS/ASSETS/HYPOTHESES) y `metodologia.md` quedan para
consulta por sección. En la campaña de referencia el digest ocupó ~13 KB frente
a ~199 KB de STATE/FACTS/INTENTS/HINTS/metodología completos. Los archivos
siguen siendo la fuente de verdad.

## Ver en vivo lo que hace Pi

El loop corre en tu terminal, en primer plano: Pi se ejecuta como subproceso en
modo JSON y `pi_runner.py` traduce el stream a texto legible en tiempo real
(`[thinking]`, texto del asistente, `[tool] ...`, resultados truncados). No es
la TUI de Pi, pero ves lo que decide y ejecuta mientras pasa. El JSONL completo
queda en `logs/pi-*.jsonl` (privado) para análisis posterior. `PI_TOOL_OUTPUT_CHARS`
controla cuánto se muestra de cada resultado en la terminal (default 400; 0 lo
oculta). El truncado que ve el modelo es independiente: lo aplica el guard con
`TALOS_BASH_RESULT_CHARS`.

Si prefieres pilotar a mano con la terminal de Pi, `--tui` abre la interfaz
interactiva con el mismo system prompt y en la carpeta de la caja. Ojo: en ese
modo no hay validación ni gates automáticos; es para observar/steer, no para la
campaña desatendida.

## Aprender de cada caja

Cada campaña deja evidencia para mejorar el protocolo, no solo para el
portafolio:

- `ANALYSIS.md` (auto): tiempo activo por ventanas de run (y pausas), iteraciones
  ejecutadas vs rechazos de validación, tiempo sin hechos VERIFIED, rachas,
  llamadas de acción por iteración, tools más costosas, DEADENDS, gates,
  timeouts y tokens/coste.
- `RUNMETA.md`: por cada arranque, proveedor/modelo/thinking/Pi, target, commit
  y estado dirty del harness, y los límites de presupuesto vigentes.
- `POSTMORTEM.md`: lo completa el agente al cerrar (DONE/BLOCKED) y lo revisa un
  humano; el runner crea un esqueleto con lo que se puede medir.
- `HINTS.md`: pistas humanas con fecha/fase; la última también queda en
  `STATE.NEXT`. `ANALYSIS.md` las cuenta.
- `logs/pi-*.jsonl`: stream crudo de Pi (eventos, uso, duraciones) para el
  análisis; no sale del repo privado.
- `notes/evidence/E-####/`: request/response HTTP exacto con HAR 1.2, cuerpos,
  trace y hashes; se crea con `tools/http-record` y se verifica con
  `scripts/evidence.py verify .`.
- `./scripts/review.sh <caja>` arma `logs/review-context-*.md` con el estado, el
  análisis, hechos, intenciones, deadends, métricas, postmortem y el último log,
  listo para que lo revise otro agente o una persona.

El ciclo de mejora es: correr caja → `analyze.py` → leer `ANALYSIS.md` y
`POSTMORTEM.md` → cambiar una cosa (prompt, playbook, herramienta, métrica) →
medir la siguiente caja contra la anterior.

## Qué se aplica y qué queda a criterio humano

`scripts/validate.py` comprueba de forma mecánica:

- esquema de tablas, IDs, tags, columnas y escape de `|`;
- fuentes inexistentes, `PROVISIONAL` como precondición, aciclicidad;
- una sola intención `OPEN`;
- `cmd` y `effect` presentes en la OPEN;
- `gate` válido (`no` / `PENDIENTE:<clase>` / `APROBADO:F-GATE-###` con hecho real);
- IP/host fuera de `TARGET.md` en la OPEN;
- `ASSETS.md`/`HYPOTHESES.md` (si existen): IDs, tipos, cobertura, estados,
  referencias a hechos/activos, duplicados y ciclos de padres;
- `metrics.md`/`DEADENDS.md` con encabezado canónico.

El validador **no** puede probar que el efecto ocurrió ni que el fingerprint
tiene CVE: eso lo sostienen los artefactos y la revisión humana. El documento de
metodología separa explícitamente lo que el script garantiza de lo que es
disciplina del operador.

## Evidencia y resultados

- [`evidence/`](evidence/README.md): 13 casos sanitizados (hechos, intenciones,
  grafo Mermaid, métricas, `MANIFEST.sha256` y verificación con
  `scripts/verify-evidence.sh`). Nombres de máquina/IPs/flags/credenciales se
  redactan mientras las máquinas estén activas; el mapeo queda privado.
- [`docs/results.md`](docs/results.md): resumen medido de las campañas.
- [`docs/benchmarks.md`](docs/benchmarks.md): protocolo A/B reproducible con
  aislamiento de `HOME`, orden emparejado, McNemar exacto, IC bootstrap y
  reporte determinista (`scripts/bench_suite.py`).
- [`docs/architecture.md`](docs/architecture.md): detalle de componentes y flujo.
- [`docs/schema.md`](docs/schema.md): formato exacto de cada archivo.
- [`docs/lessons-learned.md`](docs/lessons-learned.md): defectos encontrados y
  correcciones (incluye lo que rompía la reproducibilidad).
- [`docs/defensive-mapping.md`](docs/defensive-mapping.md): lectura defensiva.
- [`docs/plan-artex-talos.md`](docs/plan-artex-talos.md): plan de implementación
  de ideas de ARTEX adaptadas a TALOS y metodología de recon v2.
- [`docs/plan-recon-evidencia.md`](docs/plan-recon-evidencia.md): plan R/E para
  recon sin pistas, auto-scope de vhosts, evidencia HTTP y verificación.
- [`docs/nota-ofensiva-2026-12.md`](docs/nota-ofensiva-2026-12.md): auditoría
  de la corrida `stream`, lectura de ARTEX/Lazarus y palancas Windows/AD.

## Estructura

```
framework/     AGENT.md, PLANNER.md, metodologia.md, herramientas.md, templates/, playbooks/, recon/, extensions/
scripts/       run.sh, validate.py, pi_runner.py, new-target.sh, approve_gate.py,
               analyze.py, review.sh, migrate_campaign.py, record_iteration.py,
               report.py, export_evidence.py, verify-evidence.sh, check-sanitized.sh,
               progress_guard.py, family_guard.py, target_epoch.py, campaign_state.py,
               state_integrity.py, hint.py, context_digest.py, close_check.py,
               campaign_budget.py, recon_state.py, recon_gate.py, llm_chain.py,
               evidence.py, edge_catalog.py, scope.py, recon_pass.py,
               root_svc_gate.py, proof_gate.py
tools/         recon-fast.sh, collect-kit.sh, rdp-type, probe-egress.ps1,
               binder.py, bcli.py, ssh-retry, exploit-fetch, edge-probe (y
               edge-probe.sh), http-record, f6-inventory, ws-pty.py,
               trace-search, sandbox-exec
tests/         pruebas stdlib del harness
docs/          arquitectura, esquema, resultados, lecciones, lectura defensiva, plan
evidence/      exports sanitizados verificables
config/        ejemplos de models.json/settings.json de Pi y harness.env
```

## Seguridad y alcance

- Solo laboratorios autorizados. El operador es responsable del alcance.
- El guard de tool-call bloquea hosts de red fuera de `TARGET.md` en modo
  `enforce`; las descargas/documentación permitidas se declaran con
  `ALLOWED_HOSTS` y motivo, y las excepciones quedan en
  `logs/tool-policy.log`.
- Corre el harness en una VM/red aislada: la herramienta bash de Pi ejecuta con
  tus privilegios y no es una sandbox.
- `TALOS_BASH_SANDBOX=bwrap` agrega un sandbox opcional de filesystem
  (bubblewrap); no es obligatorio ni reemplaza el aislamiento de la VM.
- `TALOS_LANDLOCK=auto|required` agrega un sandbox de ficheros Landlock del
  kernel (Linux, sin root) heredado por todos los procesos descendientes:
  `notes/` y `loot/` quedan escribibles pero **sin EXECUTE**; solo `work_exec/`
  y las rutas de solo lectura conservan EXECUTE. En `required` un fallo de
  Landlock corta el comando con código 69 sin ejecutarlo; en `auto` avisa y
  sigue. Landlock controla **ficheros, no red** (el scope de red sigue en
  `bash-guard`), y no restringe `stat`/`chmod`/`access`. No ejecutes binarios
  del target desde `work_exec/` sin un sandbox externo.
- Nunca subas `campaigns/`, `loot/`, `logs/`, `harness.env` ni claves.
- No se publican flags ni soluciones paso a paso de máquinas activas; la
  evidencia se anonimiza hasta su retiro.

## Licencia

**PolyForm Noncommercial License 1.0.0** (`PolyForm-Noncommercial-1.0.0`). Ver
[LICENSE](LICENSE). Se permite usar, modificar y distribuir el software para
fines no comerciales; cualquier uso comercial (empresas, servicios pagados,
productos comerciales, consultoría) requiere una licencia separada acordada con
el autor. Las marcas y contenido de terceros (Hack The Box, Pi, herramientas)
pertenecen a sus dueños; este repo no redistribuye binarios ni código de las
máquinas.

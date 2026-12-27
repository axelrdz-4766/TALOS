# Arquitectura

## Componentes

| Pieza | Rol |
| --- | --- |
| `framework/AGENT.md` | system prompt que reemplaza el de Pi en cada iteración |
| `framework/PLANNER.md` | system prompt del rol planner (plan breve, read-only) |
| `framework/metodologia.md` | protocolo (fases, invariantes, patrones P1–P17) |
| `framework/templates/` | estado inicial de una caja (FACTS, INTENTS, STATE, ...) |
| `framework/playbooks/` | recetas validadas por producto |
| `scripts/run.sh` | orquestador: valida, lanza Pi, mide, para en gate/error |
| `scripts/taloslab` / `tools/taloslab/` | Code Mode opt-in sin MCP: Python en proceso que llama scripts del harness y registro de acciones |
| `scripts/branch_packet.py` / `branch_runner.py` | preparación y ejecución aislada de ramas con reaper por etiqueta |
| `scripts/branch_merge.py` | merge serial adjudicado bajo lock, con remapeo y rollback byte a byte |
| `scripts/model_alloy.py` / `stagnation_review.py` | diversidad de modelos y revisión por estancamiento opt-in |
| `scripts/bench_suite.py` | runner A/B reproducible con HOME aislado y reporte determinista |
| `scripts/credentials.py` / `cred_test.py` | ledger de credenciales por referencia y prueba segura anti-lockout |
| `scripts/target_health.py` / `gate_reopen_guard.py` | salud determinista del target y corte de reaperturas estériles |
| `scripts/playbook_index.py` | sugerencias de playbooks por tags y evidencia VERIFIED |
| `scripts/proof_check.py` / `re_decompile.py` / `browser_probe.py` / `clean_room.py` | verificadores semánticos, decompilación Ghidra, sondeo web y retest aislado |
| `scripts/defense_report.py` | reporte defensivo privado de solo lectura (ATT&CK, señales, Sigma) sobre logs/evidencia; se invoca con `talos defense` |
| `scripts/campaign_budget.py` | ledger de gasto (`logs/spend.jsonl`) y presupuesto acumulado de campaña |
| `scripts/validate.py` | única implementación de las reglas estructurales |
| `scripts/new-target.sh` | crea carpeta, enlaza framework y rellena TARGET/STATE |
| `scripts/pi_runner.py` | ejecuta Pi en `--mode json`, streamea eventos a la terminal, guarda JSONL crudo y métricas |
| `scripts/approve_gate.py` | materializa GATE_APROBADO y desbloquea la intención |
| `scripts/record_iteration.py` | escribe la fila de métricas de la iteración |
| `scripts/progress_guard.py` | racha sin VERIFIED: aviso y corte por no-progreso |
| `scripts/family_guard.py` | presupuesto de intentos fallidos por familia de primitiva |
| `scripts/target_epoch.py` | detecta cambio de IP y marca hechos/intenciones de épocas anteriores |
| `scripts/context_digest.py` | arma el digest de estado que se antepone al prompt |
| `scripts/close_check.py` | exige FINDINGS/Cadena y POSTMORTEM completos al cerrar |
| `scripts/campaign_state.py` | escritura segura del grafo y validación con rollback |
| `scripts/recon_state.py` | escritura segura de `ASSETS.md` y `HYPOTHESES.md` |
| `scripts/recon_gate.py` | gate de cobertura F1/F2: scan, fingerprint/CVE, baseline, control-plane y motivos |
| `scripts/scope.py` | propuestas de vhosts, auto-scope seguro en YOLO y `SCOPE.md` |
| `scripts/recon_pass.py` | preflight automático de control-plane/SSRF y revisión `RECON_AUTO` |
| `scripts/root_svc_gate.py` | gate F6 de inventario root/D-Bus y `ROOTSVC:` |
| `scripts/proof_gate.py` | gate de prueba de efecto `PROOF:` y cierre |
| `scripts/edge_catalog.py` | lee y hashea el catálogo `framework/recon/control-plane.tsv` |
| `scripts/evidence.py` | verifica hashes, indexa y exporta expedientes HTTP |
| `scripts/llm_chain.py` | parsea `TALOS_LLM_CHAIN`/`PI_FALLBACKS` en perfiles ordenados |
| `scripts/state_integrity.py` | manifiesto append-only de hechos e intenciones |
| `scripts/hint.py` | registra pistas humanas y reanuda |
| `scripts/analyze.py` | genera `ANALYSIS.md` y el esqueleto de `POSTMORTEM.md` |
| `scripts/review.sh` | arma `logs/review-context-*.md` para revisar una campaña |
| `scripts/talos` | CLI corta (`talos --ip ... --name ... [--YOLO]`) |
| `framework/extensions/bash-guard.ts` | guard de Pi: timeout, presupuesto de acciones, bloqueos, truncado, frontera no confiable con nonce y política de tool-call |
| `tools/exploit-fetch` | search/copy/download de Exploit-DB al directorio de la caja |
| `tools/edge-probe` | diferencial de control-plane directo y `--via` SSRF; deja `record.json` |
| `tools/http-record` | expediente HTTP exacto (HAR + trace + hashes) en `notes/evidence/` |
| `tools/f6-inventory` | inventario read-only de packages/systemd/D-Bus para F6 |
| `tools/trace-search` | busca errores/comandos/resultados en `logs/pi-*.jsonl` |
| `tools/sandbox-exec` | wrapper opcional con bubblewrap para los comandos bash |
| `scripts/migrate_campaign.py` | convierte cajas legacy (bullets, tablas viejas) a SCHEMA 3 |
| `scripts/report.py` | tabla agregada de campañas |
| `scripts/export_evidence.py` | export sanitizado + grafo + manifiesto |
| `scripts/check-sanitized.sh` | escaneo de secretos antes de publicar |
| `scripts/verify-evidence.sh` | verifica los `MANIFEST.sha256` |

**Filosofía y límites:** TALOS no usa PostgreSQL, ni UI web obligatoria, ni MCP,
ni contenedores Docker obligatorios; el núcleo es stdlib y archivos Markdown.
La decisión se apoya en evidencia medida: las consolas de agentes expuestas
fueron un fallo repetido (Check Point/FBI), los estados sin verificación
produce alucinaciones operativas (GTG-1002/Check Point), la pizarra compartida
mejora la coordinación pero con coste alto de tokens (CSI), y el ramp-up de
subagentes consume presupuesto antes de llegar al target (XBOW). Por eso el
estado canónico sigue siendo un blackboard de archivos: un único escritor
serial (`campaign_batch.py`/`campaign_state.py`), `flock`, `validate.py` y
`state_integrity.py`; las ramas aisladas solo aportan candidatos al merge
adjudicado.

## Flujo de una iteración

1. `run.sh` comprueba Pi, el proveedor y herramientas básicas; crea la caja si no
   existe (`new-target.sh`) y abre un log en `logs/loop-<fecha>.log`.
2. Ejecuta `validate.py --json`:
   - exit 0 → lee `PROMPT.md` y llama a Pi.
   - exit 1 → escribe el motivo en el prompt de corrección; tres fallos seguidos
     marcan `STATUS: BLOCKED`.
   - si `TALOS_RECON_AUTO=safe`, ejecuta el preflight de recon antes del prompt y
     deja `# RECON AUTO`; no crea hechos.
   - al cerrar F6/F7/DONE, `proof_gate.py` exige `PROOF:` con artefacto; en
     `enforce` reabre el cierre sin esa prueba.
   - exit 2 → imprime la intención pendiente y termina sin llamar a Pi.
3. `pi_runner.py` lanza Pi con el perfil activo:
   ```
   pi --mode json --no-session --no-context-files --no-extensions --no-mcp \
      --no-skills --tools bash,read,write,edit \
      --provider <provider> --model <model> --thinking <nivel> \
      --system-prompt "$(cat framework/AGENT.md)" "<PROMPT.md>"
   ```
   Traduce el stream en vivo a la terminal (`[thinking]`, texto, `[tool]`,
   resultados truncados a `PI_TOOL_OUTPUT_CHARS`), guarda el JSONL completo en
   `logs/pi-*.jsonl`, cuenta tool calls/duración/errores y suma tokens/coste de
   `message_end`. Cada iteración deja además `logs/iter-*.log`.
   La extensión `framework/extensions/bash-guard.ts` aplica el presupuesto antes
   de cada tool: timeout de bash, tope de llamadas de acción (bash/read), bloqueo
   de `find /`/`grep -R /`/`searchsploit -p` y truncado de la salida de bash que
   ve el modelo (inicio+fin), sin tocar el artefacto que el comando haya volcado
   a `logs/`. Además envuelve los resultados de `bash`/`read` con marcadores
   `TALOS_UNTRUSTED_DATA` y un nonce por proceso, para que el contenido del
   target se trate como dato y no como instrucciones.

   Entre `run.sh` y `pi_runner.py` hay hooks finos a scripts Python que no
   llaman a Pi: digest de contexto v2, salud del target, playbook index,
   cuarentena/integridad, gates de recon/F6/PROOF, presupuesto, auto-checkpoint
   y protección de reaperturas. La defensa del guard se divide en cuatro
   capas: política de rutas, DLP, cuarentena compartida y Landlock opcional.
4. El runner antepone al prompt un `# DIGEST DE ESTADO` compacto
   (`scripts/context_digest.py`). El agente lo usa como fuente primaria, lee
   archivos/secciones solo si falta un dato, ejecuta **una** intención OPEN y
   actualiza el estado. El grafo se escribe con `campaign_state.py` y el ledger
   de activos/hipótesis con `recon_state.py`; el runner guarda
   `logs/state-manifest.json` antes de cada llamada a Pi y verifica después que
   no se hayan borrado hechos ni reabierto intenciones.
   Con `TALOS_PLANNER_WORKER=1`, después del digest se ejecuta el planner con
   `PLANNER.md` y herramientas `read`; su plan se antepone al prompt del worker
   y se registra con `role=planner` en `spend.jsonl`.
5. `record_iteration.py` calcula deltas (hechos VERIFIED, DROPPED) y añade la
   fila a `metrics.md`. `progress_guard.py` mantiene la racha de iteraciones sin
   VERIFIED (excluyendo rechazos), inyecta una revisión de cobertura al alcanzar
   el umbral blando y para con `SIN_PROGRESO` al alcanzar el duro.
   `recon_gate.py` revisa cobertura F1/F2 al cerrar la iteración: si falta
   evidencia escribe `logs/RECON_REVIEW.md`, que el prompt siguiente recibe
   como `# RECON INCOMPLETO`; en `enforce` revierte F3 prematuro y reabre
   `DONE`/`BLOCKED` a `RUNNING` salvo bloqueos del harness.
6. Si Pi devuelve rc != 0 o el stream crudo indica falta de modelos/credenciales/
   crédito/429/timeout, `run.sh` prueba el siguiente perfil de la cadena
   (`TALOS_LLM_CHAIN`/`PI_FALLBACKS`) y registra cada intento; si la cadena se
   agota, marca `STATUS: BLOCKED` con el motivo y para.
7. Al salir del loop, `analyze.py` actualiza `ANALYSIS.md` y crea el esqueleto de
   `POSTMORTEM.md` si aún no existe; el agente lo completa al cerrar la caja.
8. `run.sh --tui <caja>` abre Pi en modo interactivo con el mismo system prompt
   (sin validador ni gates automáticos) para observar o pilotar a mano.

## Modo YOLO

`run.sh --yolo` (expuesto por `scripts/talos --YOLO`) auto-aprueba gates: cuando
`validate.py` devuelve exit 2, el loop llama a `approve_gate.py ... --auto`,
registra `F-GATE-###` con `GATE_APROBADO` y marca el hecho como aprobación
automática; luego revalida y sigue. También fija `AUTONOMY: high`. No desactiva
la validación, la evidencia, ni la parada por `BLOCKED`/error de API. El modo
normal (sin `--yolo`) sigue esperando aprobación humana.

## Gate (aprobación humana)

El agente no ejecuta una intención con `gate: PENDIENTE:<clase>`: el validador
devuelve exit 2. El humano revisa alcance y rollback y ejecuta:

```bash
python3 scripts/approve_gate.py <campaña> <I-###> "<alcance>" "<rollback>"
```

Eso añade `F-GATE-###` con tag `GATE_APROBADO` y cambia la celda de la intención a
`APROBADO:F-GATE-###`. La siguiente validación deja pasar la intención. El
aprobado es por clase, no por operación suelta.

## Política de tool-call

`bash-guard.ts` aplica una política local y conservadora sobre los comandos
bash antes de ejecutarlos. `TALOS_TOOL_POLICY=enforce` (default) bloquea
comandos destructivos del host (`rm` sobre `/` o home, `dd` sobre dispositivos
de bloque, `mkfs`, `shutdown`/`reboot`/`halt`, `iptables -F`); `warn` sólo los
registra y avisa en el resultado. La detección busca comandos simples (con
wrappers habituales como `sudo`, `doas`, `env`, `timeout`) y no entra en
comillas: `ssh target 'rm -rf /'` no se bloquea como comando local.

En `enforce`, un comando de herramienta de red (`nmap`, `curl`, `ffuf`, `ssh`,
`nxc`, etc.) que nombra una IP o host literal fuera de
`TARGET.md`/`ALLOWED_IPS`/`ALLOWED_HOSTS` se bloquea; en `warn` produce un aviso
de scope. El atacante, loopback, `ALLOWED_HOSTS: host (motivo)` y una allowlist
corta (Exploit-DB, NVD/CVE, GitHub) se permiten y se registran como
`ALLOW | scope ... reason=...` (una vez por host/motivo). Un `--resolve
vhost:puerto:IP` con IP en alcance no se considera egress y un `Host:` header no
se interpreta como destino. Cada decisión se anexa a `logs/tool-policy.log` con
timestamp, decisión, regla, modo, cwd y comando. Los avisos se agregan como
`[TALOS POLICY]` fuera de la frontera de salida no confiable. El permiso de
intención y el scope declarado siguen siendo la última palabra; el guard no
pretende parsear shells completos.

## Ledger de activos e hipótesis

`ASSETS.md` y `HYPOTHESES.md` complementan el grafo `FACTS → INTENTS`:

- `ASSETS.md` es el inventario de lo que existe (host, puerto, servicio, vhost,
  path, api, auth, etc.), su padre, origen, evidencia, cobertura, hechos y un
  `motivo` para los pendientes. La cobertura es `SIN_PROBAR`, `EN_CURSO`,
  `CUBIERTO` o `DESCARTADO`.
- `HYPOTHESES.md` es la cola de alternativas que no ejecutan por sí solas:
  `NUEVA`, `EN_PRUEBA`, `PROMOVIDA:I-###` o `DESCARTADA`. Se promueven a una
  intención OPEN cuando se decide ejecutarlas.

`recon_state.py` es el escritor seguro (`asset add/set`, `hyp add/set`):
asigna IDs, escapa celdas, guarda backup y valida toda la campaña con
rollback. `validate.py` rechaza activos sin hechos existentes, duplicados por
`(tipo, valor, padre)`, padres inexistentes o ciclos, coberturas/tipos
inválidos, hipótesis sin activos/fuentes o con referencias inexistentes y
estados inválidos. Las campañas legacy sin los archivos siguen validando.

`context_digest.py` muestra cantidad de activos por cobertura, pendientes y
hipótesis abiertas; `analyze.py` agrega cobertura, activos por tipo/estado,
tiempo F1/F2, hipótesis abiertas, costo/tokens por activo, barridos sin
hipótesis y familias de recon agotadas. El procedimiento operativo de F1/F2 es
`framework/playbooks/recon.md` (R0–R6).

`recon_gate.py` es el control de cobertura, separado de `validate.py` (forma).
Lee marcas en los hechos (`VER:` con versión y CVE/ausencia, `BASE:` de línea
base HTTP, `CTRL:` de control-plane con un artefacto `edge-probe` vigente y
`--via` para activos `ssrf`) y el `motivo` de los pendientes; revisa
que cada puerto abierto de un artefacto tenga activo. Su modo se controla con
`TALOS_RECON_GATE` (`enforce` default, `warn`, `off`). `review.sh` incluye
`ASSETS.md`, `HYPOTHESES.md` y el resumen del gate en
`logs/review-context-*.md`.

## Modelo proveedor-agnóstico

El harness no hardcodea el LLM ni un proveedor: `PI_PROVIDER`, `PI_MODEL` y
`PI_THINKING` vienen de `harness.env` (o del entorno). El ejemplo incluido
configura un proveedor OpenAI-compatible `custom` con el modelo
`deepseek-v4-1-flash-1214` en `~/.pi/agent/models.json` y lo deja como default
en `settings.json`; también admite cualquier proveedor integrado de Pi (como
`deepseek`). Si `PI_PROVIDER`/`PI_MODEL` no están definidos, `run.sh` toma los
defaults de `~/.pi/agent/settings.json`. Con Pi instalado, cambiar de modelo es
cambiar esas variables y, para proveedores custom, añadir la entrada en
`models.json`. Para failover, `TALOS_LLM_CHAIN` define la cadena completa y
`PI_FALLBACKS` agrega perfiles después del primario.

La variable de API key del proveedor definida en `harness.env` tiene prioridad
sobre una variable homónima exportada en la shell, para que la key del harness
no la pise otra key de la shell. `run.sh` descubre el nombre de esa variable del
campo `apiKey` de `models.json` (referencia `$VAR`) o, si no está declarada, usa
`<PROVIDER>_API_KEY` en mayúsculas. `RUNMETA.md` y el log guardan origen y huella
SHA-256 corta sin exponer el secreto. Pi sigue priorizando `~/.pi/agent/auth.json`;
antes de arrancar, `run.sh` compara la credencial que Pi resolvería y aborta si
difiere de la configurada.

## Presupuesto y reanudación

`MAX_ITERS`, `ITER_TIMEOUT` y el chequeo de errores del proveedor evitan que una
campaña quede colgada. Cuando la API se queda sin créditos, `STATE.md` queda con
`STATUS: BLOCKED` y `BLOCKERS: BUDGET: API_CREDITS`; los hechos e intenciones ya
escritos se conservan. Al reanudar con crédito, el loop retoma desde la única
intención OPEN o crea una nueva si no hay.

Además, `run.sh` configura el presupuesto acumulado de la campaña en
`logs/budget.json` (`TALOS_CAMPAIGN_BUDGET_TOKENS`,
`TALOS_CAMPAIGN_BUDGET_USD`, `TALOS_CAMPAIGN_WARN_PCT`). Cada iteración se
anota en `logs/spend.jsonl` con tokens, cache, costo, modelo y resultado; al
importar una campaña existente se reconstruye desde los `logs/pi-*.jsonl`.
Antes de cada llamada a Pi, `campaign_budget.py check` devuelve `OK`, `WARN`
(≥80 % por defecto) o `BLOCK` (≥100 % en tokens o USD). El bloqueo deja
`STATUS: BLOCKED`, `BLOCKERS: BUDGET:CAMPAÑA (...)` y no lanza otra iteración.
El digest y `ANALYSIS.md` muestran gasto, remanente y costo por hecho VERIFIED.

## Failover de modelos

`llm_chain.py` convierte `TALOS_LLM_CHAIN` (cadena completa) o `PI_FALLBACKS`
(fallbacks después de `PI_PROVIDER`/`PI_MODEL`) en una lista ordenada de pares
`provider<TAB>model`. `run.sh` la recorre por iteración: cada perfil se intenta
una sola vez, se registra su gasto/intento en `logs/spend.jsonl` y, si falla,
se registra el motivo y el siguiente destino en el log. `RUNMETA.md` guarda la
cadena y una línea por iteración con `model_used`, `attempts`, `failovers` y el
motivo. Cuando la cadena se agota, la campaña queda `BLOCKED`; no hay reintentos
infinitos. El perfil primario de la cadena es el que usan `--tui`, el chequeo de
credenciales y los campos de cabecera de `RUNMETA`.

## Planner/worker opcional

`TALOS_PLANNER_WORKER=1` separa la decisión de la ejecución en dos llamadas
secuenciales. El planner usa `PLANNER.md`, sólo la herramienta `read`, la
cadena `TALOS_PLANNER_CHAIN` (o la principal) y devuelve un plan breve; el
worker recibe ese texto como `# PLAN DEL PLANNER` y ejecuta con
`TALOS_WORKER_CHAIN`. El plan queda en `logs/planner-plan-*.md`. Cada intento
de cada rol se anota en `logs/spend.jsonl` con `role=planner|worker`; un fallo
del planner no detiene al worker, pero queda en el log. Está off por defecto,
duplica las llamadas y no introduce workers concurrentes.

## Sandbox opcional

`TALOS_BASH_SANDBOX=off` (default) deja el bash normal. Con `bwrap`, el guard
reescribe cada comando a `sandbox-exec '<comando>'` y el wrapper ejecuta
bubblewrap con `/` read-only, la caja actual read-write en la misma ruta y
`/tmp` como tmpfs. `TALOS_SANDBOX_NET=share` (default) mantiene la red de la
VPN/HTB; `none` usa `--unshare-net`. Si falta `bwrap`, `run.sh` falla al
inicio. No es un contenedor completo ni una allowlist de egress; la política
de scope de la extensión se sigue aplicando antes de envolver el comando.

## Observabilidad y aprendizaje

- **Streaming:** el loop escribe en la terminal lo que Pi piensa y ejecuta mientras
  corre; no hay que esperar al resumen final ni mirar solo el export.
- **JSONL crudo:** `logs/pi-*.jsonl` conserva eventos, resultados de tools,
  duraciones (`durationMs`), errores y uso de tokens; es la fuente de `ANALYSIS.md`.
- **Búsqueda en trazas:** `tools/trace-search <caja> <regex>` indexa esos JSONL
  por llamada (comando + resultado) y devuelve iteración, artefacto y fragmento
  sin red ni base de datos.
- **Análisis:** `analyze.py` agrega por fase (iteraciones, segundos, hechos,
  llamadas, rechazos), por tool (llamadas, segundos, errores, máxima), detecta
  iteraciones sin hechos nuevos, DEADENDS y gates/rechazos en logs.
- **Postmortem:** `POSTMORTEM.md` recoge lo que las métricas no saben (decisiones,
  hipótesis, qué faltó) y propone cambios concretos; el agente lo completa y un
  humano lo revisa.
- **Handoff:** `review.sh <caja>` arma un único `review-context-*.md` con todo lo
  anterior para revisión humana o de otro agente.

## Evidencia

`export_evidence.py` toma las campañas privadas, redacta (flags/hashes, bcrypt,
JWT/API keys, claves privadas, passwords, IPs, hosts `.htb`, e-mails, nombres de
máquina vía mapeo) y escribe un directorio por caso con grafo Mermaid, tablas
sanitizadas y `MANIFEST.sha256`. El mapeo caso→máquina nunca se commitea; los
artefactos crudos (loot/logs) permanecen privados.

Para un request concreto, `tools/http-record` guarda el expediente exacto en
`notes/evidence/E-####/` (HAR 1.2, trace, request/response y hashes) y
`scripts/evidence.py` lo verifica, indexa o exporta redactado. Sigue siendo
evidencia local de la campaña; `export_evidence.py` no la publica en crudo.

## Pruebas y CI

- `tests/test_validate.py` cubre esquema, fuentes, PROVISIONAL, ciclos, doble
  OPEN, gates, scope, etc.
- `tests/test_campaign_budget.py` y `tests/test_run_budget.py` cubren el ledger
  y el corte por tokens/USD; `tests/test_untrusted_boundary.py` carga la
  extensión con los helpers de Pi 1.10.0 (se omite si Pi/Node no están
  instalados). `tests/test_tool_policy.py` verifica denegaciones, avisos de
  scope y el log con el mismo mecanismo. `tests/test_recon_state.py` cubre
  `ASSETS.md`/`HYPOTHESES.md`, rollback, duplicados y ciclos;
  `tests/test_recon_fast.py` valida las guardas de `recon-fast.sh` sin red.
  `tests/test_recon_gate.py` cubre cobertura, reapertura y modos;
  `tests/test_run_recon_gate.py` verifica la inyección en `run.sh`;
  `tests/test_review.py` y `tests/test_analyze.py` cubren el reporte de recon.
  `tests/test_trace_search.py` ejercita `tools/trace-search` con JSONL fixture;
  `tests/test_llm_chain.py` y `tests/test_run_fallback.py` cubren el parser y
  el failover real de `run.sh`; `tests/test_tool_policy.py` cubre el bloqueo de
  scope, la allowlist y los falsos positivos (`--resolve`/`Host:`).
  `tests/test_sandbox.py` cubre el wrapper, el guard y (si hay bwrap) el
  filesystem read-only/read-write.
  `tests/test_planner_worker.py` cubre el plan inyectado, el fallo del planner
  y el registro de roles/costos.
- `make check`: unittest, `bash -n`, shellcheck (si está), `py_compile`,
  `check-sanitized.sh`, `verify-evidence.sh`.
- CI ejecuta lo mismo en cada push/PR.

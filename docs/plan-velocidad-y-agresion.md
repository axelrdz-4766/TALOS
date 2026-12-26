# Plan — Velocidad, robustez de ejecución, `--aggressive` y cierre formal de V1

**Estado:** plan de ejecución (generado por rol Arquitecto; a implementar por agente ejecutor).
**Base analizada:** commit `94d1a8c` de `TALOS`, corrida piloto `dutybound` (HTB medium, terminada `DONE` el 2026-12-26 a las 04:28:01-06:00).
**Relación con otros planes:** este plan **no cierra por sí solo V1** de `docs/plan-recon-evidencia.md`. Prepara la robustez/medición, añade `--aggressive`, mejora metodología F2/F6 y deja herramienta `--v1` para correr V1 formal después.
**Seguimiento (2026-12-26):** V1 formal ejecutado y cerrado en éxito fuerte con el brazo oficial (`--aggressive 5`, `PI_THINKING=medium`) en la medium `failstation` sobre `dd1e886`; detalle en `docs/plan-recon-evidencia.md` §6. Tras la revisión se corrigieron dos casos borde de telemetría (`scan_run_windows` y `metrics_close`) en commit posterior al de la corrida.

---

## 0. Instrucciones obligatorias para el agente ejecutor

1. **Modo de trabajo:** sos el agente **ejecutor**. Implementás los contratos `C-01` a `C-25` siguiendo el orden de dependencias indicado en el mapa de la sección 5.
2. **Ritmo de entrega:** **un contrato = un commit separado + push** (salvo que un contrato indique explícitamente más de un archivo de producción cohesionado, que sigue siendo un solo commit). Antes de cada commit/push:
   - Corré el comando de verificación exacto del contrato (debe dar exit 0).
   - Corré `make check` (tests completos + `lint` + `sanitize` + `verify` de evidencia histórica). Debe dar exit 0.
   - Marcá `[x]` el contrato en el índice de progreso de este mismo archivo e incluí `docs/plan-velocidad-y-agresion.md` en el commit.
   - Verificá que el push quede con CI (`ci.yml` en GitHub) en verde antes de avanzar al siguiente contrato. `shellcheck` 0.10.0 ya está instalado localmente en `~/.local/bin/shellcheck` (en `PATH`), así que `make lint` lo ejecuta de verdad: escribí bash compatible con `shellcheck -S error` (arrays para argumentos opcionales, sin `eval`, sin SC2086). Todo contrato que modifique `scripts/run.sh` o `scripts/talos` debe pasar también `shellcheck -S error` directo sobre ese archivo (además del `bash -n` y `make lint` de su contrato).
3. **Restricciones globales de seguridad (aplican a TODOS los contratos):**
   - Raíz del repo: la raíz del checkout de TALOS (carpeta que contiene `scripts/`, `framework/` y `Makefile`). Todas las rutas de archivos de los contratos son relativas a esa raíz. Nunca escribas rutas personales literales `/home/<usuario>/...` en archivos del repo.
   - **Nunca** modifiques ni leas para pruebas el `harness.env` real del usuario (el `harness.env` en la raíz del repo, que contiene secretos). Los tests de `run.sh`/`talos` copian el repo a un `tempfile.TemporaryDirectory` usando el patrón `_copy_repo` de `tests/test_run_env.py` (excluyendo `.git`, `__pycache__`, `campaigns`, `evidence`, `tests`, `logs`, `loot`, `harness.env`) y usan un `PI_BIN` falso.
   - **Nunca** modifiques campañas históricas o corridas reales (carpetas de campañas externas al repo o `CAMPAIGNS_DIR` real del usuario) ni `evidence/` versionado (sus hashes se verifican con `verify-evidence.sh`).
   - **Regla `check-sanitized.sh` (bloquea `make check` y CI si se viola):** el escáner busca en **todos** los archivos versionados (incluidos `docs/` y `tests/`) hashes hex de 32 caracteres, IPs literales `10.129.x.x`/`10.10.x.x`, rutas `/home/<algo>`, claves privadas y strings `password=...`. Por eso: (a) ejemplos en docs/README usan placeholders como `<IP>`; (b) los tests anti-overfitting **no** escriben IPs reales ni flags literales, sino regex seguras `re.search(r"\b10\.129\.\d+\.\d+\b", texto)` y `re.search(r"\b[0-9a-fA-F]{32}\b", texto)` (el código fuente de la regex no matchea el escáner y comprueba mejor la ausencia de IPs de laboratorio y flags/hashes de 32 hex); (c) corré `bash scripts/check-sanitized.sh` como parte de `make check` antes de pushear.
   - `tests/` no tiene `__init__.py`: usá siempre `python3 -m unittest discover -s tests -p 'test_*.py' -v` (nunca `python3 -m unittest tests.foo`).
   - Las firmas Python públicas existentes no se rompen: los parámetros nuevos llevan siempre default compatible. En las firmas de este documento `...` representa el cuerpo a implementar; **no** copies puntos suspensivos en el código final.
   - En `run.sh` recordá que usa `set -uo pipefail` (sin `set -e`): capturá `$?` o usá `|| true` en guards auxiliares para que una falla auxiliar no aborte el loop.
4. **Regla de nombres de la flag de agresión (decisión del dueño):**
   - Existe **una única flag**: `--aggressive` (inglés estándar: dos `g`, dos `s`), en sus dos formas sintácticas habituales de la **misma** opción: `--aggressive N` y `--aggressive=N`.
   - **No existen aliases con otra grafía** (`--agresive`, `--aggresive`, ni ninguna otra): deben caer en el caso `-*)` de opción desconocida con exit `2`.
   - La variable de entorno asociada es `TALOS_AGGRESSIVE` (entero `1..10`, default `5`); también se acepta en `harness.env` siguiendo el mecanismo estándar `CONFIG_VARS` de `run.sh`.
   - `--help` (`-h`, `--h`, `--help`) de **ambos** `scripts/run.sh` y `scripts/talos` debe documentar `--aggressive` (rango 1–10, default 5, y qué significa subirlo en laboratorio HTB) y, tras C-19, `--v1`. Hay tests específicos de `--help` (C-15, C-16, C-19).
5. **Fuentes de verdad únicas:**
   - El mapeo nivel `1–10` → knobs vive **únicamente** en `scripts/aggressive_profile.py` (Python). `run.sh` lo resuelve y exporta variables concretas ya existentes/nuevas. `bash-guard.ts` **no** mapea niveles 1–10.
   - `PI_THINKING` es **ortogonal** a `--aggressive`: el perfil de agresión **nunca** cambia `PI_THINKING`.

---

## 1. Diagnóstico de Dutybound (contexto del porqué de cada bloque)

### Resultado de la corrida piloto
- Terminó `DONE` (F9) con **2/2 flags** y **0 pistas humanas** en **2 h 40 m 51 s** de reloj activo (9,651 s), 36 iteraciones (35 de ataque + 1 documental), 22.63M tokens (2.62M input, 19.11M cache_read, 0.90M output — ~74% del output era razonamiento), 638 tool calls (560 `bash`), 0 rechazos de validación, 1 gate auto-aprobado (`F-GATE-001`).
- Flags en `loot/`: `user.txt` y `root.txt` (ambas strings hex de 32 caracteres guardadas en esos archivos; no se reproducen sus valores aquí para no activar `check-sanitized.sh`), verificadas en `F-047` con `PROOF:` y md5, root vía SUID bash `/tmp/rb` (`euid=0`).
- Cadena ganadora: SQLi stacked en BCBP `raw` (`tail[16:]`) → `COPY FROM PROGRAM` como `postgres` → lectura de código world-readable `/opt/vrs` → unit `.path` `vrs-duty-apply` + script root con `eval` sobre `duty-rates.csv` → CSV escribible por grupo `pos-ops` → X11 `:0` sin auth → Openbox/EWMH/XTEST lanza xterm como `dutyfree-kiosk` → CSV con inyección → SUID root.
- **Por qué no cierra V1:** `proof_gate=warn`, `root_svc_gate=auto`, presupuesto `tokens=0 usd=0` (sin límite) y cadena de modelos de un solo eslabón. Es piloto diagnóstico exitoso.

### Desvíos y bugs del harness detectados (con evidencia)
1. **Stall de ~12.3 min dentro de Pi en iter 23 (reloj monotónico vs reloj de pared):** los `timestamp` de eventos Pi (`Date.now()`) avanzaron 1,070 s mientras `time.monotonic()` de `pi_runner` avanzó solo 343 s. Hubo un hueco de 739.9 s en un `message_start` con `auto_retry_end attempt:3` y errores `Connection error: getaddrinfo EAI_AGAIN api.venice.ai`. Resultados:
   - `pi_runner` usa `threading.Timer` (monotonic) → el timeout de 900 s no cortó la iteración de 1,070 s.
   - `bash-guard.ts` calcula con `Date.now()` → bloqueó tools a los `1070s de 900s` mientras `pi_runner` creía que solo pasaban 343 s.
   - `metrics.md` registró `seg=344` (monotonic) en vez de wall (~1,070 s), ocultando el stall en `analyze.py`. El overhead real entre iteraciones era en cambio **1–2 s por iteración (~98 s total)**; las tools `bash` sumaron ~2,011 s (~21% del reloj activo) y el resto es modelo + stall.
   - Pi recuperó tras 3 auto-retries (`rc=0`), así que no hubo failover ni retry del loop (`failovers=0` en toda la corrida).
2. **H-001 prioridad 1 postergada ~75 min:** fuentes `F-009`/`F-011` existían desde `01:52:28`; H-001 quedó `NUEVA` hasta `I-021` (`03:07:55`). F2 sumó 18 iteraciones (~75.9 min de Pi): D-001 rutas (69 paths 404), D-002 vhosts/rutas, D-003 blind/OOB, D-004 sweep `item17`, D-005 crack de 14.5M secretos. `progress_guard` no avisó porque casi cada iteración agregaba un VERIFIED de parser (reset de racha). `prioridad` de hipótesis no la enforcea ningún guard.
3. **P2TR PackageKit en 3 intentos sin tope efectivo:** `I-027` DROPPED, `I-028`/`I-029` DONE con hijos `FAILED` (`F-042..F-044`). `family-progress.json` terminó con `packagekit-p2tr fails=2`: `family_guard` ignora DROPPED, resetea a 0 con cualquier VERIFIED hijo y usa umbral default 5 (mientras metodología dice 3). Además `D-006` quedó con `primitiva=F-043`, `fase=F-043`, `cambio=F-043` y motivo citando `I-031` en lugar de `I-029` — pasó `validate.py` porque solo cuenta columnas. El desbloqueo vino de **leer código fuente/units root** (`F-037..F-039`), no de D-Bus.
4. **Presupuesto de 16 acciones mal gastado en bookkeeping:** promedio 15.7 acciones/iteración; >16 en 16/36 iteraciones. **126 de 560 llamadas bash (22.5%)** fueron a `campaign_state.py`/`recon_state.py`, que **sí** consumen el cupo de acción, mientras `PROMPT.md` decía «cerrá con write/edit que no cuentan» contradiciendo «usá el CLI». Cada corte cierra una sesión `--no-session` fría (~4.5k tokens `AGENT.md` + ~1.4k `PROMPT.md` + ~3k digest).
5. **Pivot en X11 costó intentos por bugs del propio script:** `python3 -` compitiendo por stdin con `sh`, `translate_coords` en dirección invertida, y `chmod 4755` antes que `chown root:root` (chown limpia SUID). No existe playbook X11; `packagekit.md` no exige sesión logind como precondición.
6. **Cierre y telemetría defectuosos:**
   - `POSTMORTEM.md` reescrito con `## Resultado` en lugar de `## 1. Resultado`; `close_check.py` devuelve exit 0 cuando `STATUS != DONE` (el agente leyó su código para descubrirlo) → iteración documental 36 extra.
   - `ANALYSIS.md` final reportó `Tiempo activo: 0s · reloj total: 0s` porque `run.sh` corre `analyze.py` antes de escribir `=== fin` y `scan_run_windows` descarta ventanas sin `fin`.
   - La segunda tabla de `metrics.md` (`## Cierre`) quedó vacía: ningún script la escribe.

### Qué funcionó bien y NO se toca
Grafo `FACTS`/`INTENTS` con `SOURCES`, manifest/integridad de estado, YOLO con `GATE_APROBADO` y `scope_auto=safe`, `recon_auto=safe`, `http-record` + `evidence.py`, `trace-search`, digest de contexto al inicio del prompt, formato de `PROOF:` con segunda vía, y `TALOS_TOOL_POLICY=enforce` (scope y comandos destructivos locales). **En ningún nivel de agresión** se relaja scope, untrusted boundary, exigencia de evidencia/`PROOF:` ni prohibición de writeups.

---

## 2. Metodología para bajar tiempos (y expectativas honestas)

### Palancas por impacto esperado
1. **Cero stalls silenciosos y timeouts reales:** deadline con reloj de pared, matar el grupo de procesos (`start_new_session` + `killpg`), lectura con `selectors` para no colgarse en pipes de nietos, e `idle_timeout` que corta solo si no hay tools activas y no llegan eventos del modelo. Reintentos transitorios acotados del loop y failover por razón clasificada (`MODEL_STALL`, `API_TRANSIENT`). Evita repetir los 12 min de iter 23.
2. **Menos round trips y cortes artificiales por iteración:**
   - Cerrar el estado con **1 llamada batch atómica** (`campaign_batch.py`, exenta del cupo de acción) en vez de ~4–6 llamadas `campaign_state.py` que además consumen acciones.
   - Subir `TALOS_MAX_TOOL_CALLS` en niveles altos (20→40) manteniendo aviso proporcional.
   - Metodología de **matriz en un solo script**: 15–40 payloads del mismo vector en un script con resumen tabular, no 15 llamadas `bash`/curl del modelo.
3. **Menos exploración ciega y retries por sunk cost:**
   - `hypothesis_guard` mide edad en iteraciones de hipótesis `prioridad=1` `NUEVA` desde `max(ts de fuentes)`; al vencer inyecta revisión exigiendo promoverla **o** cerrar el prerequisito concreto citado (`F-###`), evitando barridos laterales.
   - F6 **source-first**: tras `f6-inventory`, revisar units/scripts custom root, `eval`/inputs de archivos, permisos de grupo, código legible y sesiones gráficas/sockets X11 antes de perseguir exploits D-Bus sin sesión logind o apport/kernel.
   - Distinguir fallo por precondición ausente (1–2 intentos máx.) de falta de movimiento con precondición presente (P9: 3).
   - `family_guard` `strict` cuenta `FAILED` nuevos y `DROPPED` sin doble conteo; `family_guard` y `progress_guard` pueden emitir **`PIVOT`** en vez de `BLOCK` (dropea intent OPEN de esa familia, inyecta `PIVOT_REVIEW.md`, no pone `STATUS=BLOCKED`), con freno anti-bucle `TALOS_PIVOT_MAX` (3) tras el cual sí bloquea.

### Expectativa sobre medium y hard (orienta al ejecutor; no cambia criterios de aceptación)
- **Mediums más rápidas:** objetivo realista. En una corrida con desvíos tipo Dutybound, eliminar ~75 min de postergación de hipótesis P1, 1–2 retries extra de LPE (~15–20 min), un stall de 12 min y bookkeeping extra puede bajar de 2 h 40 a ~1 h 45–2 h 00; en cajas que ya salen directas la mejora puede ser modesta (5–15%). La tasa de éxito en mediums variadas **no** está garantizada solo por velocidad: puede subir indirectamente porque alcanza a explorar más superficie dentro del mismo presupuesto y hace pivot sin frenar por humano, pero el A/B es obligatorio para comprobarlo (agresión excesiva puede generar falsos negativos o pivotear demasiado pronto).
- **Hards:** este plan **no** pretende que TALOS ya resuelva hards de forma autónoma. Deja resueltas velocidad y disciplina de medium, que son prerequisito. Las brechas específicas para hards quedan fuera de alcance de este plan y se documentan para una fase futura:
  1. Inventario estructurado de **credenciales × activos/servicios** (matriz de prueba de creds, hashes, Kerberos/AD) — hoy solo `CREDS: 0` y `loot/creds.txt` en texto libre.
  2. Trabajo multi-host/multi-pivote con túneles persistentes y tareas largas en background supervisadas (hoy 1 intent OPEN global y espera bloqueante por iteración).
  3. Cobertura Windows/AD interno y cadenas largas multi-salto; modelo/planner de mayor capacidad para replanteos conceptuales en stalls (no solo revisión de cobertura).
  4. Resúmenes estructurados por entidad/subsistema (no solo últimos 12 hechos) para memoria a 50–100 iteraciones.

---

## 3. Perfil `--aggressive` (1–10) — semántica y tabla canónica

- **Default `5`:** comportamiento actual. A nivel 5 `run.sh` no pisa ninguna de las 7 variables legacy de presupuesto/guardas (respetando incluso un `harness.env` personalizado) y los modos nuevos quedan en `legacy`/`block`/`0` (off).
- **Precedencia de resolución del nivel:**
  1. `--aggressive` en CLI (si `talos` lo pasa o directo en `run.sh`).
  2. `TALOS_AGGRESSIVE` efectivo tras `harness.env` y restauración de env del caller (`_env_was_set`), incluyendo valor definido en `harness.env` si el caller no lo exportó.
  3. Reanudación: `campaign/logs/aggressive.json` existente válido (`source="resume"`).
  4. Default `5` (`source="default"`).
- **Qué knobs aplica el perfil sobre las demás variables:** `run.sh` aplica cada par `(CLAVE, VALOR)` devuelto por `aggressive_profile.py` **solo si** `CLAVE` **no** estaba predefinida en el entorno del caller (`_env_was_set[CLAVE] != 1`, lo que cubre también `--thinking`, `--timeout` etc. exportados desde `talos` cuando aplica). Como a nivel 5 `env_overrides` omite las variables legacy, a nivel 5 tampoco pisa `harness.env`.
- **Seguridad invariante en 1–10:** `TALOS_TOOL_POLICY=enforce` (destructivo local y scope fuera de `TARGET.md`), `scope.py`, untrusted boundary, gates `proof/root_svc/recon` según su modo propio, y prohibición de writeups. El perfil no los toca. `PI_THINKING` tampoco.

### Tabla canónica de los 14 knobs (implementar exactamente en C-14)

| Campo dataclass | Variable de entorno | 1 | 2 | 3 | 4 | **5** | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `max_tool_calls` | `TALOS_MAX_TOOL_CALLS` | 8 | 10 | 12 | 14 | **16** | 20 | 24 | 28 | 32 | 40 |
| `tool_warn_at` | `TALOS_TOOL_WARN_AT` | 6 | 8 | 9 | 11 | **12** | 15 | 18 | 22 | 26 | 32 |
| `bash_timeout` | `TALOS_BASH_TIMEOUT` | 240 | 220 | 200 | 190 | **180** | 180 | 170 | 150 | 140 | 120 |
| `no_progress_warn` | `TALOS_NO_PROGRESS_WARN` | 6 | 6 | 5 | 5 | **4** | 4 | 3 | 3 | 3 | 2 |
| `no_progress_block` | `TALOS_NO_PROGRESS_BLOCK` | 12 | 12 | 10 | 10 | **8** | 8 | 7 | 6 | 6 | 5 |
| `family_fails` | `TALOS_FAMILY_FAILS` | 7 | 7 | 6 | 6 | **5** | 4 | 4 | 3 | 3 | 3 |
| `family_fail_mode` | `TALOS_FAMILY_FAIL_MODE` | legacy | legacy | legacy | legacy | **legacy** | strict | strict | strict | strict | strict |
| `family_exhaust_action` | `TALOS_FAMILY_EXHAUST_ACTION` | block | block | block | block | **block** | pivot | pivot | pivot | pivot | pivot |
| `noprog_exhaust_action` | `TALOS_NOPROG_EXHAUST_ACTION` | block | block | block | block | **block** | block | block | pivot | pivot | pivot |
| `recon_auto_rps` | `TALOS_RECON_AUTO_RPS` | 1.0 | 1.0 | 1.0 | 1.0 | **1.0** | 2.0 | 3.0 | 5.0 | 8.0 | 10.0 |
| `hypothesis_max_age` | `TALOS_HYPOTHESIS_MAX_AGE` | 0 | 0 | 0 | 0 | **0** | 5 | 4 | 3 | 2 | 2 |
| `llm_idle_timeout` | `TALOS_LLM_IDLE_TIMEOUT` | 0 | 0 | 0 | 0 | **0** | 300 | 240 | 240 | 180 | 150 |
| `transient_retries` | `TALOS_TRANSIENT_RETRIES` | 0 | 0 | 0 | 0 | **0** | 2 | 2 | 2 | 2 | 2 |
| `pivot_max` | `TALOS_PIVOT_MAX` | 3 | 3 | 3 | 3 | **3** | 3 | 3 | 3 | 3 | 3 |

---

## 4. Metodología de benchmark y cierre formal de V1 (operativa)

1. **Benchmark A (agresión, aislando variables):**
   - Elegir 2 cajas medium de calibración (distintas de la futura V1 oficial). Mismo modelo worker, `PI_THINKING=medium`, `--yolo`, `TALOS_PROOF_GATE=enforce`, `TALOS_CAMPAIGN_BUDGET_TOKENS` fijo (p. ej. 40M) y `TALOS_LLM_CHAIN` con al menos un modelo fallback real para que `API_TRANSIENT`/`MODEL_STALL` tengan a dónde hacer failover.
   - Brazo 1: `--aggressive 5`. Brazo 2: `--aggressive 8`. Idealmente 2 corridas por brazo si hay presupuesto (el LLM tiene varianza; 1 corrida sola solo es screening orientativo).
   - Registrar la configuración exacta y commit de TALOS de cada corrida.
2. **Benchmark B (thinking, separado de A):** con `--aggressive` fijo en el ganador (o 5), comparar `PI_THINKING=low` vs `medium`. Nunca variar `PI_THINKING` y `--aggressive` en la misma comparación sin brazo de control cruzado.
3. **V1 formal oficial (`plan-recon-evidencia.md`):**
   - Medium **nueva nunca vista**, 0 hints, `--v1 --yolo` (o `talos --v1 --YOLO ...`) y `TALOS_CAMPAIGN_BUDGET_TOKENS` entre 40M y 50M.
   - Con `--aggressive 5` y `PI_THINKING=medium` para preservar comparabilidad con el baseline `cohort` (3h06 activas, 72 iteraciones, 2 hints, ~50.6M tokens) y aislar R/E como exige el plan original.
   - Cualquier corrida adicional con `--aggressive 8` se reporta etiquetada como brazo `V1-aggr` (informativo), no reemplaza silenciosamente el criterio oficial.
4. **KPIs de decisión (medidos con `analyze.py`/`metrics.md` ya corregidos):**
   - Primarios: tiempo wall a foothold, tiempo wall a root, tiempo wall activo total (`scan_run_windows`), 2/2 flags, 0 hints, `proof_gate` en `enforce` y `evidence.py verify` OK.
   - Diagnóstico de velocidad: % de bash de bookkeeping (meta <8% tras batch; era 22.5%), cantidad de stalls cortados por idle timeout y reintentos transitorios, failovers por razón, iteraciones cortadas por `MAX_TOOL_CALLS`, edad en iteraciones de H-001-equivalente al promoverse, intentos por vector descartado, y `reasoning_tokens` respecto de `output_tokens`.

---

## 5. Índice de progreso y mapa de dependencias

Marcar cada contrato al completarse (commit+push verificados) cambiando `- [ ]` por `- [x]`.

**Bloque A — Medición real y robustez del runner:**
- [x] **C-01** — `scan_run_windows` cierra ventanas abiertas (`analyze.py`). Sin dependencias.
- [x] **C-02** — Tabla `## Cierre` de `metrics.md` (`metrics_close.py` + hook en `analyze.py`). Depende de: **C-01**.
- [x] **C-03** — `pi_runner.py` wall deadline, killpg, selectors, idle timeout, `reasoning_tokens`. Sin dependencias.
- [x] **C-04** — `classify_pi_result.py` clasificador único de razones y transitorios. Sin dependencias. (C-03 y C-04 son independientes entre sí.)

**Bloque B — Estado atómico, guardas inteligentes y presupuesto de acción:**
- [x] **C-05** — `close_check.py` con `require_closed_status` y `--ignore-status`. Sin dependencias.
- [x] **C-06** — `campaign_state.py` pre-check `STATUS DONE` y validación de campos `deadend`. Depende de: **C-05**.
- [x] **C-07** — `campaign_batch.py` batch atómico con auto-orden y rollback completo. Depende de: **C-06**.
- [x] **C-08** — `family_guard.py` modo `strict` y veredicto `PIVOT`. Sin dependencias.
- [x] **C-09** — `progress_guard.py` acción `pivot` (`TALOS_NOPROG_EXHAUST_ACTION`). Sin dependencias.
- [x] **C-10** — `pivot_review.py` revisión de pivot y freno anti-bucle. Sin dependencias.
- [x] **C-11** — `hypothesis_guard.py` edad de hipótesis P1 y revisión obligatoria. Sin dependencias.
- [x] **C-12** — `context_digest.py` edad en hipótesis, `CMD` acotado y nivel agresión. Depende de: **C-11**.
- [x] **C-13** — `bash-guard.ts` exención de scripts de estado y reset en `before_agent_start`. Recomendado tras **C-07** (usa el nombre `campaign_batch.py`; solo como string).

**Bloque C — Perfil `--aggressive` e integración en `run.sh` y `talos`:**
- [x] **C-14** — `aggressive_profile.py` única fuente de verdad 1–10. Sin dependencias.
- [x] **C-15** — `run.sh` parte 1 (config, `--aggressive`, `usage()`, RUNMETA/dry-run). Depende de: **C-14**.
- [x] **C-16** — `talos` flag `--aggressive` y `--help`. Depende de: **C-15**.
- [x] **C-17** — `run.sh` parte 2 (loop: clasificador, retries transitorios, `PIVOT`, reviews en prompt, `=== fin` antes de `analyze.py`). Depende de: **C-04, C-08, C-09, C-10, C-11, C-15**.

**Bloque D — Perfil V1 formal:**
- [x] **C-18** — `v1_preflight.py` validación de config, frescura, git limpio y config inmutable. Sin dependencias.
- [x] **C-19** — Integración `--v1` en `run.sh`, `talos` y `--help` con tests. Depende de: **C-15, C-16, C-18**.

**Bloque E — Metodología, playbooks, prompts y documentación:**
- [x] **C-20** — Playbook `x11-pivot.md` + índice `playbooks/README.md`. Sin dependencias.
- [x] **C-21** — `packagekit.md` precondiciones logind y presupuesto de intentos. Recomendado tras **C-20** (tests comparten comprobación anti-overfitting, en archivos separados).
- [x] **C-22** — `metodologia.md` (P7b matrices, P9 precondición, R5 promoción P1, F6 source-first). Sin dependencias.
- [x] **C-23** — `AGENT.md` coherencia batch/estado/presupuesto/anti-retry/pre-DONE. Depende de: **C-07, C-22**.
- [x] **C-24** — `templates/PROMPT.md` coherente con batch y nivel variable. Depende de: **C-07, C-23**.
- [x] **C-25** — Documentación env/README/schema + test sincronización `harness.env.example`. Depende de: **todos los que añaden variables** (**C-08, C-09, C-11, C-14, C-15, C-19**).

> **Orden lineal válido sin pensar:** ejecutar estrictamente `C-01 → C-02 → C-03 → C-04 → … → C-25` en orden numérico cumple todas las dependencias anteriores. (C-21 solo recomienda ir tras C-20, que ya cumple el orden numérico.)

---

## 6. Contratos técnicos atómicos

---

### C-01 — Ventanas de run abiertas en `analyze.py`

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/analyze.py`
   - Modificar (tests): `tests/test_analyze.py`
2. **Firmas exactas, tipos y esquemas:**
   - Cambiar firma a:
     `def scan_run_windows(campaign: Path, now: datetime | None = None) -> dict`
   - Mantener **exactamente** las claves de retorno actuales: `{"runs": int, "active_seconds": float, "wall_seconds": float, "paused_seconds": float}`. No añadir ni quitar claves.
   - Parseo por archivo `logs/loop-*.log` (`sorted(campaign.glob("logs/loop-*.log"))`), recorriendo sus líneas en orden:
     - Reconocer marcador de inicio con `re.match(r"^=== run (\S+)", line)` y de fin con `re.match(r"^=== fin (\S+)", line)`. Otros prefijos `=== ITER`, `=== BLOQUE` etc. se ignoran.
     - Parsear fecha con `datetime.fromisoformat(match.group(1))` dentro de `try/except ValueError`.
     - Al llegar un `start` válido habiendo un `start` previo abierto sin `fin`: cerrar la ventana previa con `end = nuevo_start` y abrir la nueva con `start = nuevo_start`.
     - Al llegar un `fin` válido habiendo `start` abierto: cerrar con `end` y dejar `start = None`. Un `fin` sin `start` abierto se ignora.
     - Al terminar el archivo con un `start` abierto: cerrarlo con `end = now` efectivo (`now` pasado, o `datetime.now().astimezone()` si `None`; si el `now` usado es naive, convertirlo con `.astimezone()` para hacerlo aware). Si `end` y `start` difieren en `tzinfo` (una naive y otra aware), normalizar ambas con `.astimezone()` antes de restar.
     - Solo agregar a la lista `runs` el par `(start, end)` si `(end - start).total_seconds() >= 0`.
     - Si `runs` no está vacía: `active = sum((e - s).total_seconds() for s, e in runs)`, `wall = (max(e for _, e in runs) - min(s for s, _ in runs)).total_seconds()`, `paused = max(0.0, wall - active)`. Retornar floats y `"runs": len(runs)`. Si `runs` está vacía: retornar `{"runs": 0, "active_seconds": 0.0, "wall_seconds": 0.0, "paused_seconds": 0.0}`.
3. **Manejo de errores:**
   - `OSError`/`UnicodeError` leyendo un log → ignorar ese archivo (`errors="replace"` en lectura) y continuar con los demás.
   - Fechas inválidas (`ValueError`) → tratar esa línea como marcador no válido (no modifica estado de ventana abierta).
   - No lanza excepciones por ausencia de directorio `logs` (`glob` devuelve vacío).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_analyze.py' -v`
   - Requisito de test nuevo: `loop-test.log` con solo `=== run 2026-12-26T01:00:00-06:00 ...` e `now` inyectado `2026-12-26T01:10:00-06:00` → `runs == 1` y `active_seconds == 600.0`. Y test con `=== fin` presente → mismo resultado que el comportamiento previo.
5. **Restricciones:**
   - NO modificar `build_analysis`, `write_postmortem`, `scan_raw`, `read_deadends` ni la redacción de `ANALYSIS.md`.
   - NO tocar todavía el orden de líneas finales de `run.sh` (se hace en C-17).

---

### C-02 — Poblar la tabla `## Cierre` de `metrics.md`

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/metrics_close.py`
   - Modificar: `scripts/analyze.py` (únicamente `main()`, añadir llamada después de escribir `ANALYSIS.md`)
   - Crear (tests): `tests/test_metrics_close.py`
2. **Firmas exactas, tipos y esquemas:**
   - `def first_run_start(campaign: Path) -> datetime | None: ...`
     - Busca en `logs/loop-*.log` ordenados el primer `datetime.fromisoformat` válido de `^=== run (\S+)`.
     - Fallback si no hay ninguno: mínimo `datetime.fromisoformat` válido de la columna `ts` (índice 5) de `FACTS.md`; si tampoco hay, `None`.
   - `def compute_close_rows(campaign: Path) -> list[list[str]]: ...`
     - Retorna exactamente 8 listas de 2 strings con estas etiquetas exactas en posición `[0]` y en este orden:
       1. `"tiempo a foothold"`: menor `ts` (orden por instante `.timestamp()`) entre hechos `FACTS.md` con `row[1] == "VERIFIED"`, regex `\bPROOF\s*:` (case-insensitive) en `row[2]` y **sin** coincidencia de `proof_gate.ROOT_RE` ni `proof_gate.FLAG_RE` en `row[2]`. Duración `t_foot_ts - first_run_start.timestamp()`. Formato `_fmt_duration(seconds: float) -> str`: si `s < 0` → `"—"`; si `s < 3600` → `f"{int(s//60)}m{int(s%60)}s"`; si `s >= 3600` → `f"{int(s//3600)}h{int((s%3600)//60)}m{int(s%60)}s"`. Si no hay hecho que califique o `first_run_start is None` → `"—"`.
       2. `"tiempo a root"`: misma regla pero exigiendo `proof_gate.PROOF_RE.search(row[2])` Y (`proof_gate.ROOT_RE.search(row[2])` o `proof_gate.FLAG_RE.search(row[2])`). Mismo `_fmt_duration`; si no existe → `"—"`.
       3. `"llamadas totales"`: suma de `int()` de la columna `llamadas` (índice 5 según `METRIC_COLUMNS`, localizar por nombre de header minúscula por robustez) de la **primera** tabla de `metrics.md` (ignorar celdas no enteras). Devolver `str(total)`.
       4. `"llamadas por hecho VERIFIED"`: contar hechos `VERIFIED` en `FACTS.md` (`facts_verified`); si `facts_verified > 0` → `f"{llamadas_totales / facts_verified:.2f}"`, si `0` → `"—"`.
       5. `"rechazos de precondición"`: suma de `int()` de la columna `rechazos` de la primera tabla de `metrics.md` (ignorar no enteras). Devolver `str(total)`.
       6. `"DROPPED por fase"`: suma de `intents_dropped` por valor de `fase` en la primera tabla de `metrics.md`. Ordenar por clave alfabéticamente; excluir entradas con valor 0. Si dict final vacío → `"ninguno"`, si no → `", ".join(f"{k}:{v}" for k, v in items)`.
       7. `"DROPPED por clase de fallo"`: por cada fila de `INTENTS.md` con `row[1] == "DROPPED"`, buscar coincidencias `re.search(r"\bFAILCLASS:([A-Za-z0-9_-]+)", fact["hecho"])` en todos los hechos de `FACTS.md` cuyo `padre` (índice 6) sea `row[0]`. Tomar la primera clase encontrada del intent (o `"sin-etiqueta"` si ningún hijo la tiene) y acumular conteo por clase. Formato `", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))`, o `"ninguno"` si no hay intents DROPPED.
       8. `"flags obtenidos"`: `names = [name for name in ("user.txt", "root.txt") if (campaign/"loot"/name).is_file() and (campaign/"loot"/name).stat().st_size > 0]`. Si `names` vacío → `"0"`, si no → `f"{len(names)} (" + ", ".join(names) + ")"`.
   - `def write_close_table(campaign: Path) -> list[list[str]]: ...`
     - Lee texto de `metrics.md`. Localiza la línea cuyo `.strip()` sea exactamente `## Cierre`.
     - Después de esa línea busca el primer bloque contiguo de líneas que empiezan con `|` (ignorando líneas en blanco previas). Reemplaza **solo ese bloque de tabla** por `render_table(["métrica", "valor"], rows).splitlines()` importado de `campaign_lib`.
     - Si `## Cierre` no existe: agregar al final del texto `"\n\n## Cierre\n" + render_table(...) + "\n"`. Si existe `## Cierre` pero no tiene tabla: insertar la tabla justo debajo de la línea `## Cierre` (más una línea en blanco).
     - Preservar intacta la primera tabla (métricas por iteración) y todo el texto exterior al bloque reemplazado. Escribir con `campaign_lib.write_text_atomic`.
     - Retorna `rows` (la lista de 8 filas calculada).
   - Hook en `analyze.py` `main()`:
     - Importar `metrics_close` al inicio de `analyze.py` junto a los demás imports de scripts locales (mismo directorio, `sys.path` ya configurado o import directo — ver cómo importa `analyze.py` módulos locales hoy, si no importa ninguno usar `sys.path.insert(0, str(Path(__file__).resolve().parent))` ya existente en el archivo; revisar líneas 1–40 antes de editar).
     - Tras la escritura final de `ANALYSIS.md` en `main()`, ejecutar `metrics_close.write_close_table(campaign)` envuelto en `try ... except Exception as exc:` imprimiendo `print(f"AVISO metrics_close: {exc}", file=sys.stderr)` sin modificar el `return` ni el exit code de `analyze.py`.
3. **Manejo de errores:**
   - En `compute_close_rows`, si `metrics.md` no existe lanzar `campaign_lib.TableError("metrics.md no existe")` (o `OSError`); `write_close_table` propaga esa excepción.
   - El wrapper de `analyze.py` `main()` atrapa **cualquier** `Exception` y la degrada a warning en `stderr` (telemetría best-effort).
   - `ValueError` al convertir enteros de celdas en `metrics.md` se captura y esa celda cuenta como `0`.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_metrics_close.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_analyze.py' -v`
   - `python3 -m py_compile scripts/metrics_close.py`
   - Tests obligatorios: (a) la primera tabla conserva exactamente sus filas y `metrics.md` tiene las 8 filas rellenas en `## Cierre`; (b) llamar `write_close_table` dos veces es idempotente (no duplica tablas ni secciones `## Cierre`).
5. **Restricciones:**
   - NO usar `replace_first_table` para escribir la tabla de cierre (esa función toca la primera tabla, que son las iteraciones).
   - NO importar `analyze` desde `metrics_close` (evitar import circular); duplicar la pequeña lógica `_fmt_duration` localmente.
   - NO imprimir valores de flags ni hashes en `metrics.md` (solo nombres `user.txt`/`root.txt`).

---

### C-03 — `pi_runner.py`: wall-clock deadline, kill de grupo, anti-pipe-hang, idle timeout y `reasoning_tokens`

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/pi_runner.py`
   - Crear (tests): `tests/test_pi_runner.py`
2. **Firmas exactas, tipos y esquemas:**
   - CLI (`main()`): añadir `ap.add_argument("--idle-timeout", type=int, default=None)`.
     - Resolución: si `args.idle_timeout is None` → `raw_idle = int(os.environ.get("TALOS_LLM_IDLE_TIMEOUT", "0") or "0")` (env no entero o `ValueError` → `0`); si no `args.idle_timeout`. Valores `< 0` → `0`. `idle_timeout = 0` significa **desactivado**.
   - Clase nueva a nivel de módulo:
     - `class EventTracker:`
       - `def __init__(self) -> None: ...` — atributos públicos iniciales: `self.events = 0`, `self.tool_calls = 0`, `self.tool_errors = 0`, `self.assistant_messages = 0`, `self.active_tools = 0`, `self.last_assistant_text = ""`, `self.usage = {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "reasoning": 0, "cost": 0.0}`, `self.tool_stats: dict[str, dict] = {}`, `self.raw_lines: list[str] = []`.
       - `def handle_event(self, ev: dict, now_wall: float) -> None: ...`
         - `self.events += 1`. No acumula tokens aquí salvo en `message_end`.
         - `etype == "tool_execution_start"`: `self.tool_calls += 1`, `self.active_tools += 1`, inicializar `tool_stats[name]` con `{"calls": 0, "seconds": 0.0, "errors": 0, "max_seconds": 0.0}` y sumar `calls += 1` (igual que hoy).
         - `etype == "tool_execution_end"`: `self.active_tools = max(0, self.active_tools - 1)`, sumar `durationMs` a `seconds` y `max_seconds`, `errors` y `self.tool_errors` si `ev.get("isError")` (igual que hoy).
         - `etype == "message_end"` y `msg.get("role") == "assistant"`: `self.assistant_messages += 1`; si `msg.get("stopReason") == "error" or msg.get("errorMessage")` → `self.raw_lines.append(f"PI_ERROR: {msg.get('errorMessage') or 'stopReason=error'}")`; actualizar `self.last_assistant_text` con concatenación de bloques `type == "text"` si no está vacía; sumar `u.get(k)` para `("input", "output", "cacheRead", "cacheWrite")`, `int(u.get("reasoning") or 0)` a `self.usage["reasoning"]`, y `cost` (`dict.get("total")` o numérico directo) a `self.usage["cost"]` (igual que el código actual, solo `message_end`).
       - `def summary_fields(self) -> dict: ...` — retorna dict con exactamente: `events`, `tool_calls`, `tool_errors`, `assistant_messages`, `input_tokens` (`usage["input"]`), `output_tokens` (`usage["output"]`), `reasoning_tokens` (`int(usage["reasoning"])`), `cache_read_tokens` (`usage["cacheRead"]`), `cache_write_tokens` (`usage["cacheWrite"]`), `total_tokens` (`input + output + cacheRead + cacheWrite` — reasoning **no** se suma aparte porque ya está incluido en output), `cost_usd` (`round(usage["cost"], 6)`), `tool_stats`, `raw_tail` (`"\n".join(self.raw_lines[-20:])[:4000]`).
   - Función de terminación:
     - `def terminate_process_group(proc: subprocess.Popen, grace_seconds: float = 5.0) -> None: ...`
       - Intentar `os.killpg(proc.pid, signal.SIGKILL)` capturando `ProcessLookupError` y `PermissionError` sin relanzar. (Fallback si `proc.pid` no es líder de grupo por excepción de SO: si `ProcessLookupError` solo ignorar; NO usar killpg sobre otro pgid distinto de `proc.pid`.)
       - Intentar `proc.wait(timeout=grace_seconds)` capturando `subprocess.TimeoutExpired` sin relanzar.
   - Reescritura del loop de ejecución en `main()` (manteniendo `main() -> int`, el streaming en vivo por stdout/log y los mensajes de `pi.on` equivalentes a los tipos JSON actuales):
     - `started_wall = time.time()` y `started_mono = time.monotonic()` antes de `Popen`.
     - Lanzar `proc = subprocess.Popen(command, cwd=args.cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0, start_new_session=True)` (binario crudo, `start_new_session=True` para que `killpg` abarque subprocesos locales de herramientas).
     - NO usar `threading.Timer`. Usar `selectors.DefaultSelector()`, `selector.register(proc.stdout, selectors.EVENT_READ)` y bucle `while True` con `events = selector.select(timeout=1.0)`:
       - Al inicio de cada vuelta calcular `now_wall = time.time()`, `wall_deadline_reached = (now_wall - started_wall) >= args.timeout` y `idle_reached = idle_timeout > 0 and tracker.active_tools == 0 and (now_wall - last_event_wall) >= idle_timeout` (`last_event_wall` se inicializa en `started_wall` y se actualiza a `now_wall` **cada vez que se procesa una línea/evento recibido del pipe**, incluidas líneas no-JSON). Si `wall_deadline_reached` o `idle_reached`: marcar `timed_out = True`, `stalled = bool(idle_reached and not wall_deadline_reached)` (si coinciden ambos gana wall timeout → `stalled=False`, `rc=124` igual en ambos), llamar `terminate_process_group(proc)` y hacer `break`.
       - Si `events` trae datos: leer bytes con `os.read(proc.stdout.fileno(), 65536)` (capturar `OSError` → tratar como EOF). Si retorna `b""` → procesar resto del buffer como última línea si no está vacío y hacer `break` (EOF). Si trae bytes: agregar a `bytearray` `buf` y extraer todos los segmentos terminados en `b"\n"` decodificándolos con `.decode("utf-8", errors="replace")`; procesar cada línea igual que hoy (guardar en `raw_handle` si `--raw-file`, `json.loads` con manejo de `JSONDecodeError` a `raw_lines` + impresión amarilla en vivo, `tracker.handle_event(ev, now_wall)` para métricas/estado, y el formateo de deltas/thinking/texto/tool `[tool]`/`[result]`/`[event:...]` en vivo preservando la lógica visual actual de `main()`, usando `_result_text` y `_short` ya existentes y `PI_TOOL_OUTPUT_CHARS` igual que hoy).
     - Salida del bucle: cerrar `selector` (`selector.close()`), cerrar `proc.stdout` si no está cerrado (capturar `OSError`), esperar `proc.wait(timeout=10)` con `except subprocess.TimeoutExpired: terminate_process_group(proc)`.
     - Cálculo final: `seconds = round(time.time() - started_wall, 1)`, `mono_seconds = round(time.monotonic() - started_mono, 1)`, `rc = 124 if timed_out else (proc.returncode if proc.returncode is not None else 1)`.
   - Esquema JSON de `--summary-file` (todos los keys existentes se mantienen con su tipo):
     - Claves antiguas obligatorias: `rc`, `timed_out`, `events`, `tool_calls`, `tool_errors`, `assistant_messages`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `total_tokens`, `cost_usd`, `seconds` (ahora **wall**), `tool_stats`, `raw_file`, `raw_tail`, `final_text`.
     - Claves nuevas añadidas: `"reasoning_tokens": int`, `"mono_seconds": float`, `"stalled": bool`.
     - Escribir el archivo de log humano `--log-file` con la primera línea `"[pi_runner] rc=... timed_out=... tool_calls=... seconds=..."` (mantener ese formato para no romper parsers externos; opcional añadir `stalled=True` solo si `stalled` es True al final de esa primera línea, sin quitar los 4 campos iniciales).
3. **Manejo de errores y reintentos:**
   - `OSError` al crear `Popen`: escribir `args.log_file` con `f"error al ejecutar pi: {exc}\n"`, escribir `summary_file` con todas las claves actuales + nuevas (`rc: 127`, `timed_out: False`, `stalled: False`, `tool_calls: 0`, `seconds: 0`, `reasoning_tokens: 0`, `mono_seconds: 0.0`, `error: str(exc)`, `raw_tail: ""`), imprimir error en stdout con `flush=True` y `return 0` desde `main()` (**preservar este contrato actual**, que `run.sh` espera).
   - `pi_runner.py` no reintenta internamente: reporta `rc`/`stalled`/`timed_out` y devuelve `0` desde `main()` cuando el wrapper funcionó (como hace hoy incluso con `rc` del hijo != 0). Los reintentos los hace `run.sh` en C-17.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_pi_runner.py' -v`
   - `make lint`
   - Casos obligatorios en `test_pi_runner.py` usando scripts Python temporales invocados como `sys.executable script.py` tras `--`:
     (a) emite `message_end` assistant con `usage={"input":10,"output":50,"cacheRead":20,"cacheWrite":0,"reasoning":30,"cost":{"total":0}}` y termina rc=0 → `output_tokens == 50`, `reasoning_tokens == 30`, `total_tokens == 80`, `stalled == False`;
     (b) script que duerme 30 s con `--timeout 2` → termina en **wall < 10 s** con `rc == 124` y `timed_out == True` y `seconds >= 2`;
     (c) script que lanza subproceso background (`subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)]")` heredando stdout) y el padre imprime `{"type":"agent_settled"}` y termina → `pi_runner` no se queda colgado 20 s esperando cierre de pipe (pasa el test en menos de ~12 s; debe manejar EOF del pipe principal o timeout máximo del `select` — para pasarlo sin esperar a los 20 s de `sleep` de nieto, si `proc.poll() is not None` y el pipe quedó sin eventos nuevos por >2 s tras EOF parcial o sin procesos escribiendo, cortar la espera y cerrar `proc.stdout`. Regla exacta adicional: en cada vuelta del bucle, si `proc.poll() is not None` y `tracker.active_tools == 0` y pasaron `>= 2.0 s` de wall desde la última línea recibida (`now_wall - last_event_wall >= 2.0`), hacer `break` aunque el pipe no haya dado EOF, porque el proceso Pi principal ya terminó);
     (d) script que duerme 10 s sin emitir nada con `--idle-timeout 2 --timeout 30` → corta por idle en <10 s wall con `stalled == True` y `rc == 124`;
     (e) script que emite `tool_execution_start` (sin `tool_execution_end`) y duerme 5 s con `--idle-timeout 2 --timeout 30` → NO corta por idle durante esos 5 s y termina con `stalled == False` y `rc == 0` tras el `sleep`.
5. **Restricciones:**
   - NO acumular `usage` en eventos `message_update` (en Dutybound se repite usage acumulado por cada delta; multiplicaría los tokens).
   - NO usar `text=True` junto con `selectors` sobre wrapper de texto de Python (usar fd crudo binario como se especificó).
   - NO matar procesos fuera del grupo de `proc` (`os.killpg(proc.pid, ...)` únicamente; jamás `pkill` por nombre).
   - NO eliminar ninguna clave antigua del summary JSON (`run.sh` y `campaign_budget.py` las leen).

---

### C-04 — `classify_pi_result.py`: clasificador único de resultados de Pi

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/classify_pi_result.py`
   - Crear (tests): `tests/test_classify_pi_result.py`
2. **Firmas exactas, tipos y esquemas:**
   - Constantes de módulo exportadas:
     - `REASON_AUTH = "API_AUTH"`
     - `REASON_BUDGET = "API_BUDGET"`
     - `REASON_STALL = "MODEL_STALL"`
     - `REASON_TIMEOUT = "TIMEOUT"`
     - `REASON_TRANSIENT = "API_TRANSIENT"`
     - `REASON_PI_ERROR = "PI_ERROR"`
     - `REASON_OK = ""`
   - `def classify(summary: Mapping[str, Any], raw_tail: str | None = None) -> str: ...`
     - `text = "\n".join([str(summary.get("raw_tail") or ""), raw_tail or "", str(summary.get("error") or "")])`
     - Parsear `rc` con `try: rc = int(summary.get("rc", 1)) except (TypeError, ValueError): rc = 1`.
     - Evaluar **estrictamente en este orden** y devolver en la primera regla que matchee:
       1. `re.search(r"no api key found|authentication fails|authentication failed|unauthorized|http 401|\b401\b", text, re.I)` → `REASON_AUTH`
       2. `re.search(r"insufficient|quota|credit limit|http 402", text, re.I)` → `REASON_BUDGET`
       3. `summary.get("stalled") is True` → `REASON_STALL`
       4. `bool(summary.get("timed_out")) or rc == 124` → `REASON_TIMEOUT`
       5. `re.search(r"unknown option|no models available", text, re.I)` → `REASON_PI_ERROR`
       6. `re.search(r"connection error|eai_again|econnreset|econnrefused|etimedout|socket hang up|overloaded|rate limit|http 429|http 502|http 503|http 504|\b429\b|\b502\b|\b503\b|\b504\b", text, re.I)` **y** (`rc != 0` **o** `"PI_ERROR:"` en `text`) → `REASON_TRANSIENT`
       7. `rc != 0` → `REASON_PI_ERROR`
       8. En otro caso → `REASON_OK` (`""`)
   - `def is_transient(reason: str) -> bool: ...` → retorna `reason in {REASON_STALL, REASON_TIMEOUT, REASON_TRANSIENT}`.
   - `def main() -> int: ...` usando `argparse.ArgumentParser`:
     - Modo 1: `--summary PATH` (excluyente con `--is-transient` usando `add_mutually_exclusive_group(required=True)`). Lee JSON de `PATH`, imprime `classify(data)` seguido de newline (si es `""`, imprime solo `\n`) a `stdout`, retorna `0`.
     - Modo 2: `--is-transient REASON` → retorna `0` si `is_transient(REASON)` es `True`, `1` si es `False` (sin imprimir nada).
3. **Manejo de errores:**
   - `--summary` con archivo inexistente, sin permiso o JSON inválido / no dict → imprimir mensaje `ERROR: ...` a `stderr` y retornar `2` (sin traceback).
   - Flags faltantes o inválidos → `argparse` termina con exit `2`.
   - No reintenta lectura de archivo.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_classify_pi_result.py' -v`
   - `python3 -m py_compile scripts/classify_pi_result.py`
   - Tests mínimos: `401` en raw_tail con `rc=0` → `API_AUTH`; `insufficient quota` → `API_BUDGET`; `stalled=True` y `rc=124` → `MODEL_STALL` (regla 3 antes que 4); `timed_out=True` sin `stalled` → `TIMEOUT`; `rc=1` con `Connection error: getaddrinfo EAI_AGAIN` → `API_TRANSIENT`; `rc=0` sin errores → `""`; `--is-transient MODEL_STALL` exit 0 y `--is-transient API_AUTH` exit 1.
5. **Restricciones:**
   - NO ejecutar procesos externos ni importar `run.sh`.
   - NO llamar a `sys.exit` dentro de `classify` ni `is_transient` (funciones puras).

---

### C-05 — `close_check.py` verificable antes de poner `STATUS: DONE`

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/close_check.py`
   - Modificar (tests): `tests/test_close_check.py`
2. **Firmas exactas, tipos y esquemas:**
   - Modificar firma: `def check(campaign: Path, require_closed_status: bool = True) -> list[str]: ...`
     - `require_closed_status=True`: comportamiento **idéntico** al actual (si `STATUS` no empieza por `DONE` ni `BLOCKED` devuelve `[]` sin comprobar documentos).
     - `require_closed_status=False`: no retorna `[]` temprano por `STATUS`; corre las mismas comprobaciones de `FINDINGS.md` (filas y `## Cadena`), `POSTMORTEM.md` (`PLACEHOLDERS` y `POSTMORTEM_SECTIONS`) y la evaluación `proof_gate.evaluate(campaign)` reportando `PROOF: ...` solo cuando `proof.get("mode") == "enforce"` (misma condición actual).
   - CLI `main()` con `argparse`:
     - Posicional `campaign: str` y flag `action="store_true"` `--ignore-status`.
     - `campaign_path = Path(args.campaign).resolve()`. Si no existe o no es directorio → `print(f"no existe {campaign_path}", file=sys.stderr)` y `return 2`.
     - `errors = check(campaign_path, require_closed_status=not args.ignore_status)`; imprime cada error por línea a `stdout` y `return 1 if errors else 0` (salida idéntica a la actual).
3. **Manejo de errores:**
   - Argumentos faltantes/inválidos → `argparse` exit `2`.
   - Errores de lectura dentro de los archivos ya se manejan con `errors="replace"` y chequeos de existencia actuales (mantenerlos).
   - No escribe ningún archivo de la campaña y no reintenta.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_close_check.py' -v`
   - `python3 -m py_compile scripts/close_check.py`
   - Test nuevo obligatorio: `STATUS: RUNNING` y `POSTMORTEM.md` con `## Resultado` sin numerar → `check(c)` retorna `[]` mientras `check(c, require_closed_status=False)` retorna los 5 errores de secciones, y CLI `close_check.py <dir> --ignore-status` sale con código `1`.
5. **Restricciones:**
   - NO cambiar `POSTMORTEM_SECTIONS` ni `PLACEHOLDERS` (se preserva la especificación actual).
   - NO modificar `run.sh` ni `validate.py` en este contrato.

---

### C-06 — `campaign_state.py`: pre-check documental en `STATUS DONE` y campos válidos en `deadend add`

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/campaign_state.py`
   - Crear (tests): `tests/test_campaign_state_rules.py`
2. **Firmas exactas, tipos y esquemas:**
   - Importar arriba junto a los imports locales existentes: `from close_check import check as close_check_check`.
   - Constantes de módulo:
     - `FASE_RE = re.compile(r"^F\d+$")`
     - `FACT_ID_ONLY_RE = re.compile(r"^F-\d+$")`
   - Modificar `deadend_add(args, campaign: Path) -> str` (firma sin cambio). Antes de construir `row` o llamar a `commit_table`:
     - `fase = str(args.fase or "").strip().upper()`; si `not FASE_RE.match(fase)` → `raise StateError("deadend --fase debe ser F<n> (p. ej. F2, F6), no un ID de hecho")`.
     - `primitiva = str(args.primitiva or "").strip()`; si `not primitiva` o `primitiva in {"—", "-"}` o `FACT_ID_ONLY_RE.match(primitiva)` → `raise StateError("deadend --primitiva debe describir la primitiva, no estar vacía ni ser solo F-###")`.
     - `cambio = str(args.cambio or "").strip()`; si `not cambio` o `FACT_ID_ONLY_RE.match(cambio)` → `raise StateError("deadend --cambio debe describir qué información cambia, no un F-###")`.
     - Guardar en `row` los valores `primitiva`, `cambio` (originales limpios) y `fase` (normalizada en mayúsculas).
   - Modificar `state_set(args, campaign: Path) -> str` (firma sin cambio). Antes de `backup(path)` / `set_field(...)`:
     - `new_value = " ".join(args.value).strip()`; si `args.key.upper() == "STATUS"` y `new_value.upper().startswith("DONE")`:
       - `doc_errors = close_check_check(campaign, require_closed_status=False)`
       - Si `doc_errors`: `raise StateError("cierre documental incompleto antes de STATUS DONE:\n" + "\n".join(f"  - {e}" for e in doc_errors))`
3. **Manejo de errores:**
   - `StateError` es capturada por `main()` existente (`except (StateError, TableError)` → imprime `ERROR: ...` a `stderr` y `return 1`). No se escribe ningún archivo cuando salta (pre-checks antes de tocar disco).
   - Reanudaciones o `STATUS RUNNING`/`BLOCKED` no invocan el pre-check documental (solo `STATUS` con prefijo `DONE`). Sin reintentos automáticos.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_campaign_state_rules.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_state_safety.py' -v`
   - Tests mínimos: `deadend add --fase F-043` falla exit 1 sin fila nueva; `--fase f6` guarda `F6`; `--primitiva F-043` falla; `state set STATUS DONE` con `POSTMORTEM.md` de plantilla incompleta (`(completar` presente en template — verificar que el template trae placeholders, si trae placeholders falla por placeholder y si no por campos vacíos/estructura del test) falla exit 1 y `STATE.md` queda byte-idéntico con `STATUS` anterior.
5. **Restricciones:**
   - NO tocar `scripts/validate.py` (campañas históricas como Dutybound con `D-006` siguen validando igual).
   - NO cambiar nombres ni firmas de `fact_add`, `intent_add`, `close_intent`, `commit_table` ni `INTENT_COLUMNS`/`DEADEND_COLUMNS` (`SCHEMA: 3` sin migración).

---

### C-07 — `campaign_batch.py`: batch atómico de mutaciones de estado en una llamada

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/campaign_batch.py` (marcar ejecutable `chmod +x`, como los demás scripts del repo).
   - Crear (tests): `tests/test_campaign_batch.py`
2. **Esquema de datos de entrada (JSON UTF-8 en `--file`):**
   - Objeto raíz: `{"version": 1, "ops": [ <op>, ... ]}` con `1 <= len(ops) <= 30`.
   - `<op>` es un `dict` con `"op"` string perteneciente a los 6 tipos siguientes; los valores de campos deben ser `str` (salvo `value` de `state_set`, que también se acepta numérico/bool y se convierte con `str()`):

     | `op` | Campos obligatorios (str no vacíos) | Campos opcionales (str, con default) | Llamada exacta a `campaign_state` con `argparse.Namespace` |
     |---|---|---|---|
     | `"fact_add"` | `tag`, `hecho`, `artefacto`, `padre` | `comando` (`"—"`), `ts` (`""`) | `campaign_state.fact_add(Namespace(tag=..., hecho=..., artefacto=..., padre=..., comando=..., ts=...), campaign)` |
     | `"intent_add"` | `sources`, `accion`, `cmd`, `effect`, `alineacion`, `familia` | `gate` (`"no"`), `creada` (`""`) | `campaign_state.intent_add(Namespace(sources=..., accion=..., cmd=..., effect=..., alineacion=..., familia=..., gate=..., creada=...), campaign)` |
     | `"intent_done"` | `id` | — | `campaign_state.close_intent(Namespace(intent=op["id"]), campaign, "DONE")` |
     | `"intent_drop"` | `id` | — | `campaign_state.close_intent(Namespace(intent=op["id"]), campaign, "DROPPED")` |
     | `"deadend_add"` | `primitiva`, `motivo`, `fase`, `cambio`, `familia` | `params_hash` (`""`), `fecha` (`""`) | `campaign_state.deadend_add(Namespace(primitiva=..., motivo=..., fase=..., cambio=..., familia=..., params_hash=..., fecha=...), campaign)` |
     | `"state_set"` | `key`, `value` (`value` admite str/int/float/bool no vacío tras `str()`) | — | `campaign_state.state_set(Namespace(key=..., value=[str(op["value"])]), campaign)` |

   - Campos extra desconocidos dentro de un `<op>`: se ignoran (no fallan), pero el campo `"op"` y los obligatorios sí se validan antes de empezar.
**Firmas exactas:**
   - `class BatchError(RuntimeError): ...`
   - `OP_ORDER = {"fact_add": 0, "deadend_add": 1, "intent_done": 2, "intent_drop": 2, "intent_add": 3, "state_set": 4}` (constante exportada).
   - `TRACKED_FILES = ("FACTS.md", "INTENTS.md", "DEADENDS.md", "STATE.md")` (constante exportada).
   - `def apply_batch(campaign: Path, spec: dict[str, Any]) -> list[str]: ...`
     - Validación previa en memoria (antes de tocar disco): `isinstance(spec, dict)`, `spec.get("version") == 1`, `isinstance(spec.get("ops"), list)` y `1 <= len(ops) <= 30`, cada elemento dict con `op` en `OP_ORDER` y obligatorios presentes y no vacíos (tras `str(v).strip()` para strings). Si falla → `raise BatchError("spec inválido: <detalle>")` sin tocar archivos.
     - Orden de ejecución: índices ordenados por `sorted(range(len(ops)), key=lambda idx: (OP_ORDER[ops[idx]["op"]], idx))` (orden estable dentro de igual prioridad). Ejecuta en ese orden y acumula los strings retornados por cada función de `campaign_state` en `results` **en orden de ejecución**.
     - Antes de ejecutar la primera op: snapshot `originals: dict[str, str | None]` leyendo cada uno de `TRACKED_FILES` (`path.read_text(encoding="utf-8")` si existe, si no `None`).
     - Ejecutar ops llamando a `campaign_state.<fn>(ns, campaign)`.
     - Retornar `results` al completar todas con éxito.
   - CLI:
     - `build_parser()` / `main()` con `argparse`: opción global `--campaign` (`default="."`, igual que `campaign_state.py`) y subparsers `apply` (requerido) con opción `--file` requerida.
     - Invocación canónica (la que se citará en `AGENT.md` y tests): `python3 "$TALOS_ROOT/scripts/campaign_batch.py" --campaign . apply --file notes/ops.json`
     - Éxito: imprime `json.dumps({"ok": True, "results": results}, ensure_ascii=False)` a `stdout` y `return 0`.
     - Fallo de `BatchError` (incluye fallos durante ops ya revertidos): imprime `json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)` a `stderr` y `return 1`.
     - Archivo `--file` inexistente, JSON sintácticamente inválido o args inválidos: mensaje a `stderr` y `return 2` (sin modificar estado de campaña).
3. **Manejo de errores y rollback:**
   - Envolver el bucle de ejecución de ops en `try ... except Exception as exc:` que:
     1. Para cada `name` en `TRACKED_FILES` cuyo `originals[name]` no es `None`: escribe ese contenido original de vuelta con `campaign_lib.write_text_atomic(campaign / name, originals[name])`. Si `originals[name]` es `None` y el archivo existe ahora: `path.unlink(missing_ok=True)`.
     2. Lanza `raise BatchError(f"batch revertido en op {idx} ({op_name}): {exc}") from exc` (usar el `idx`/`op_name` de la op que falló guardados en variables antes de ejecutarla).
   - No borrar directorios de `logs/state-backup/` creados por las sub-ops (son backups inocuos que `validate.py` ignora; borrarlos en caliente es más riesgoso que dejarlos).
   - Gracias al pre-check de `state_set` (C-06), un batch que intenta terminar en `STATUS DONE` con `POSTMORTEM` inválido falla en esa op y revierte también los `fact_add`/`intent_done` anteriores del batch: atomicidad completa.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_campaign_batch.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_state_safety.py' -v`
   - `python3 -m py_compile scripts/campaign_batch.py`
   - Tests obligatorios: (a) atomicidad de rollback: `fact_add` válido seguido en ejecución de `intent_add` con `sources` inexistente (p. ej. `F-999`) → exit 1, `FACTS.md` e `INTENTS.md` byte-idénticos al estado previo; (b) auto-orden: pasar en el JSON `intent_done` antes que su `fact_add` hijo y `state_set PHASE` al final → `apply_batch` reordena y termina OK; (c) solo un backup/resultado consistente: `apply_batch` exitoso devuelve la lista de IDs creados en orden de ejecución (p. ej. `F-002` antes que `I-002`).
5. **Restricciones:**
   - Nunca ejecutar `cmd` ni lanzar `subprocess` con comandos del JSON: solo muta tablas vía funciones de `campaign_state`.
   - NO modificar `FACTS.md`/`INTENTS.md` escribiéndolos directamente en el script (solo el rollback restaura el texto original con `write_text_atomic`).

---

### C-08 — `family_guard.py`: modo `strict` (FAILED/DROPPED nuevos, sin falsos resets) y veredicto `PIVOT`

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/family_guard.py`
   - Modificar (tests): `tests/test_family_guard.py`
2. **Firmas exactas, tipos y esquemas:**
   - Mantener intacta `def completed_intents(campaign: Path) -> list[tuple[str, str, bool]] | None: ...` y su uso en modo `legacy`.
   - Nueva función:
     `def strict_events(campaign: Path, manifest: dict) -> dict[str, dict[str, int]] | None: ...`
     - Si no puede leer tablas (`TableError`) → `return None`.
     - `old_fact_ids = set(manifest.get("facts", {}).keys())`; `old_intents = manifest.get("intents", {})`.
     - Leer `INTENTS.md` y construir mapa `intent_family = {row[0]: row[9].strip() for row in intent_rows if len(row) > 9}`.
     - Inicializar `out: dict[str, dict[str, int]] = {}` y helper interno para obtener `out.setdefault(fam, {"failed_facts": 0, "dropped_no_fact": 0, "done_verified": 0})` solo si `fam and fam not in {"—", "-"}`.
     - Hechos `FAILED` nuevos: filas de `FACTS.md` con `row[1] == "FAILED"` y `row[0] not in old_fact_ids`, cuyo padre `row[6]` tenga familia válida en `intent_family` → `failed_facts += 1` de esa familia.
     - Intents `DONE` recién cerrados: filas con `row[1] == "DONE"` y `old_intents.get(row[0], [None, ""])[1] != "DONE"` (mismo criterio defensivo de `completed_intents`) → si el intent tiene algún hijo en `FACTS.md` con `tag == "VERIFIED"` (`fact[6] == row[0] and fact[1] == "VERIFIED"`), sumar `1` a `done_verified` de su familia.
     - Intents `DROPPED` recién cerrados: filas con `row[1] == "DROPPED"` y `old_intents.get(row[0], [None, ""])[1] != "DROPPED"`. Primero contar todos los `failed_facts` del lote; luego sumar `+1` a `dropped_no_fact` por cada intent DROPPED nuevo cuya familia tenga `failed_facts == 0` en ese lote global de la iteración. Esta regla evita contar dos veces el mismo intento fallido cuando el agente ya registró un hecho `FAILED` para él, y sí cuenta un `DROPPED` que quedó sin hecho `FAILED` asociado.
     - Retornar `out`.
   - Modificar `update(campaign: Path) -> str` (misma firma):
     - Leer `mode = os.environ.get("TALOS_FAMILY_FAIL_MODE", "legacy").strip().lower()` y `action = os.environ.get("TALOS_FAMILY_EXHAUST_ACTION", "block").strip().lower()`.
     - Si `mode != "strict"`: ejecutar la ruta **legacy actual sin ningún cambio** (usa `completed_intents`, `threshold = env_limit("TALOS_FAMILY_FAILS", 5)`, devuelve `OK` o `BLOCK family fails` y guarda `family-progress.json` como hoy).
     - Si `mode == "strict"`:
       - Mantener chequeos iniciales de `STATE.md` `STATUS` (`DONE*`/`BLOCKED*` → `"SKIP"`).
       - Cargar `manifest = load_manifest(campaign)` dentro de `try/except TableError`; si `manifest is None` → `"SKIP"`.
       - `ev = strict_events(campaign, manifest)`; si `ev is None` → `"SKIP"`.
       - Cargar `families` previo desde `logs/family-progress.json` (igual que hoy) y `threshold = env_limit("TALOS_FAMILY_FAILS", 5)`.
       - Unir conjunto de familias presentes en `ev` que además tengan `failed_facts + dropped_no_fact > 0` o `done_verified > 0`. Para cada una:
         - `n_ev = item["failed_facts"] + item["dropped_no_fact"]`.
         - `previous_fails = int(families.get(fam, {}).get("fails", 0) or 0)` (con `try/except` como hoy).
         - `fails = 0 if (n_ev == 0 and item["done_verified"] > 0) else previous_fails + n_ev`.
         - Guardar `families[fam] = {"fails": fails}`.
         - Candidata a umbral solo si `threshold > 0` y `n_ev > 0` y `fails >= threshold`.
       - Elegir candidata de mayor `fails` (desempate: orden alfabético de familia). Si no hay candidata: guardar estado con `"blocked": False` y retornar `"OK"`.
       - Si hay candidata `(fam, fails)`:
         - Si `action == "pivot"`: setear `families[fam] = {"fails": 0}` y guardar con `"blocked": False`; retornar `f"PIVOT {fam} {fails}"`.
         - Si `action != "pivot"`: guardar con `"blocked": True` y retornar `f"BLOCK {fam} {fails}"`.
     - Estructura de `logs/family-progress.json` **sin cambios de schema**: claves de nivel raíz `families` (`{fam: {"fails": int}}`), `blocked` (bool), `updated` (ISO UTC con `timespec="seconds"` como hoy).
3. **Manejo de errores:**
   - `family-progress.json` corrupto/ausente → `load_state` devuelve `{}` (ya existente).
   - Errores `TableError`/`OSError`/`ValueError` parseando contadores → `previous_fails = 0` o `"SKIP"` (no propagar traceback al loop). `main()` mantiene exit codes: `2` campaña inexistente, `0` en ejecución normal del script (el veredicto se comunica por `stdout`).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_family_guard.py' -v`
   - Tests nuevos mínimos (simulando manifest vía `state_integrity.py snapshot` como hacen otros tests del repo, o creando manifiesto de prueba con el formato real — verificar cómo lo hacen `tests/` actuales para `load_manifest` antes de escribir el test):
     (a) `strict` cuenta un intent DROPPED sin FAILED como 1 fallo y un intent con 2 hechos FAILED nuevos mientras sigue OPEN como 2 fallos;
     (b) en `strict` un intent `DONE` con 1 VERIFIED y 1 FAILED nuevo de la familia suma `n_ev=1` (no resetea `fails` a 0);
     (c) al alcanzar `TALOS_FAMILY_FAILS` con `TALOS_FAMILY_EXHAUST_ACTION=pivot` retorna string que empieza por `"PIVOT "` y resetea `fails` de esa familia a 0;
     (d) con `TALOS_FAMILY_FAIL_MODE` sin definir (`legacy`) todos los tests previos de `test_family_guard.py` pasan sin modificar sus expectativas.
5. **Restricciones:**
   - NO cambiar el valor default del módulo (`legacy` cuando la env no existe).
   - NO contar dos veces el mismo fallo (hecho FAILED + DROPPED de la misma primitiva en la misma iteración): por eso `dropped_no_fact` solo suma si la familia tuvo `failed_facts == 0` en ese lote.

---

### C-09 — `progress_guard.py`: acción `pivot` configurable en el umbral duro

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/progress_guard.py`
   - Modificar (tests): `tests/test_progress_guard.py`
2. **Firmas exactas, tipos y esquemas:**
   - `update(campaign: Path, before_raw: str, after_raw: str, rejected: bool) -> str` (firma sin cambio).
   - Mantener exactamente el cálculo actual de `streak` (`verified_delta > 0` → 0, cambio de fase → 0, `rejected` → `OK <streak>` sin tocar estado).
   - Leer `exhaust_action = os.environ.get("TALOS_NOPROG_EXHAUST_ACTION", "block").strip().lower()`.
   - En la rama actual `elif block_at > 0 and streak >= block_at:`:
     - Si `exhaust_action == "pivot"`:
       - `reached_streak = streak`
       - En el `state.update` posterior guardar `streak = 0`, `warned = False`, `blocked = False` (y conservar `phase` y `updated` como hoy).
       - Llamar `remove_warning(campaign)` (borra `STUCK_REVIEW.md`).
       - Retornar `f"PIVOT {reached_streak} {phase}".rstrip()` (formato de 3 campos `PIVOT <n> <phase>`, compatible con `read -r p_verdict p_streak p_phase` de `run.sh`).
     - Si `exhaust_action != "pivot"` (incluye `"block"` default): ejecutar exactamente el comportamiento actual (`verdict = "BLOCK"`, `blocked = True`, `remove_warning`, guardar `streak` alcanzado, retorna `BLOCK <streak> <phase>`).
   - Para implementar el retorno limpio, en vez de hacer `return` temprano perdiendo el `state.update`, usar una variable `verdict_override: str | None = None` o ajustar los campos locales (`streak_for_state`, `verdict`) y componer el string final con `streak_for_state` en los casos actuales y `reached_streak` en `PIVOT` (asegurarse con tests de que `OK`/`WARN`/`BLOCK` siguen devolviendo exactamente los mismos strings que antes).
3. **Manejo de errores:**
   - `env_limit` actual ya tolera valores no numéricos de umbrales; `load_state` ya tolera JSON corrupto. Exit codes CLI sin cambios (`0` normal, `2` argumentos/carpeta inválidos). Sin reintentos.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_progress_guard.py' -v`
   - Test nuevo: con `TALOS_NOPROG_EXHAUST_ACTION=pivot`, `TALOS_NO_PROGRESS_BLOCK=2`, dos updates sin VERIFIED nuevo → el segundo devuelve `"PIVOT 2 F4"` (o la fase del fixture), `logs/progress.json` tiene `streak == 0` y `blocked == False`, y no existe `STATUS=BLOCKED` ni se tocó `STATE.md` (este script nunca lo toca). El test previo de bloqueo por defecto (`block`) sigue pasando sin editarlo.
5. **Restricciones:**
   - NO tocar `warning_text` ni `STUCK_FILE` para el caso `block`/`WARN`.
   - NO cambiar defaults `TALOS_NO_PROGRESS_WARN=4` ni `TALOS_NO_PROGRESS_BLOCK=8`.

---

### C-10 — `pivot_review.py`: escritura de revisión de pivot y contador anti-bucle

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/pivot_review.py` (ejecutable `chmod +x`).
   - Crear (tests): `tests/test_pivot_review.py`
2. **Esquema de datos y firmas:**
   - Constantes: `STATE_FILE = Path("logs/pivot-state.json")`, `REVIEW_FILE = Path("logs/PIVOT_REVIEW.md")`.
   - Esquema de `logs/pivot-state.json`: `{"consecutive_pivots": int, "last_family": str, "last_verified_seen": int, "updated": str}` (`updated` = `datetime.now(timezone.utc).isoformat(timespec="seconds")`).
   - `def register_pivot(campaign: Path, kind: str, subject: str, detail: str, max_pivots: int) -> tuple[bool, str]: ...`
     - Validar `kind in {"family", "noprogress"}` si no → `raise ValueError("kind debe ser family o noprogress")`. Si `max_pivots < 1` → `raise ValueError("max_pivots debe ser >= 1")`.
     - Leer `verified_now` = cantidad de filas con `row[1] == "VERIFIED"` en `FACTS.md` (`campaign_lib.read_table` dentro de `try/except (OSError, TableError)` → `0` si falla).
     - Cargar `prev` desde `STATE_FILE` (`try/except` → `{}`). Extraer `prev_consec` como entero con seguridad (`0` por defecto).
     - Determinar `consecutive`: si `"last_verified_seen"` está en `prev` y `verified_now > int(prev.get("last_verified_seen", 0))` → `consecutive = 1` (hubo progreso desde el pivot previo, este nuevo pivot reinicia la cuenta consecutiva en 1); si no → `consecutive = prev_consec + 1`.
     - Guardar `new_state` en `STATE_FILE` de forma atómica (`campaign_lib.write_text_atomic` o escritura `.tmp` + `replace` como hacen los otros guards) con `consecutive_pivots = consecutive`, `last_family = subject if kind == "family" else str(prev.get("last_family") or "—")`, `last_verified_seen = verified_now`, `updated`.
     - Si `consecutive > max_pivots`: **no** escribir `REVIEW_FILE` (si existe de antes borrarla con `unlink(missing_ok=True)`) y retornar `(False, f"PIVOT_BUDGET_EXHAUSTED: {consecutive} pivotes consecutivos sin VERIFIED nuevo (tope {max_pivots})")`.
     - Si `consecutive <= max_pivots`: construir texto markdown de `logs/PIVOT_REVIEW.md` y escribirlo atómicamente. Contenido obligatorio (en español):
       - Línea inicial `# PIVOT OBLIGATORIO DEL HARNESS`
       - Motivo: si `kind == "family"` → explicar que la familia `{subject}` agotó su presupuesto de fallos (`detail`) y que el harness cerró DROPPED la intención OPEN de esa familia si la había. Si `kind == "noprogress"` → explicar racha de `{detail}` sin progreso en fase `{subject}`.
       - Regla 1: prohibido abrir una intención de la familia `{subject}` (si `kind == "family"`) o continuar la misma primitiva de los últimos DEADENDS/intentos sin VERIFIED si `kind == "noprogress"`. Si hay una intención OPEN vieja en `INTENTS.md`, verificar antes de crear otra que no quedan dos OPEN (el runner ya dropeó la de la familia en pivote por familia; si quedara otra OPEN, cerrarla con `campaign_state.py intent drop/done` primero).
       - Regla 2: enumerar 3 candidatas de familias distintas colgadas de hechos `F-###` existentes, priorizando hipótesis pendientes de `HYPOTHESES.md` (menor valor de `prioridad` primero) y sin repetir familias de los últimos `DEADENDS.md` (cuyo último `MAX_DEADENDS` lista el digest; consultar `trace-search` si hace falta).
       - Regla 3: promover/crear **exactamente una** intención OPEN de una de esas familias nuevas y ejecutarla como matriz en script cuando haya varios payloads.
     - Retornar `(True, f"consecutive_pivots={consecutive}/{max_pivots}")`.
   - `def main() -> int: ...` (`argparse`):
     - Posicional `campaign`; opciones obligatorias `--kind`, `--subject`, `--detail` (para `--detail` aceptar string libre, puede ser `""`).
     - `max_pivots`: leer env `TALOS_PIVOT_MAX` con default `"3"`, `try int(...) except ValueError → 3`; si `< 1` → `3`.
     - Campaña inexistente/no directorio → `stderr`, exit `2`.
     - Llamar `register_pivot(...)`: si `(True, msg)` → imprimir `f"PIVOT_OK {msg}"` a `stdout`, exit `0`. Si `(False, msg)` → imprimir `msg` a `stdout`, exit `10`.
3. **Manejo de errores:**
   - `OSError` al escribir estado o review → capturada en `main()`, imprimir `ERROR: ...` a `stderr` y exit `1`.
   - `ValueError` por `kind` inválido → capturada en `main()`, `stderr`, exit `2`.
   - `STATE_FILE` corrupto → `{}` sin fallar. Sin reintentos.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_pivot_review.py' -v`
   - Tests mínimos: 3 pivotes consecutivos sin aumentar VERIFIED con `max_pivots=2` → devuelve `(False, ...)` en el 3er y exit CLI `10` (el 2º devolvió `True` y creó `PIVOT_REVIEW.md`); si entre pivot 1 y pivot 2 se agrega un hecho VERIFIED a `FACTS.md` → `consecutive` se reinicia a 1 y devuelve `True`.
5. **Restricciones:**
   - NO modificar `STATE.md` desde `pivot_review.py` (lo hace `run.sh` con `state_set.py` únicamente cuando toca bloquear por presupuesto agotado).
   - NO borrar `FACTS.md`/`INTENTS.md` ni escribir tablas.

---

### C-11 — `hypothesis_guard.py`: edad de hipótesis prioritarias P1 y revisión por vencimiento

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/hypothesis_guard.py` (ejecutable `chmod +x`).
   - Crear (tests): `tests/test_hypothesis_guard.py`
2. **Firmas exactas, tipos y esquemas:**
   - Índices de columnas: usar `campaign_lib.HYPOTHESIS_COLUMNS` para localizar índices por nombre (o constantes documentadas: `id`=0, `activos`=1, `fuentes`=2, `hipotesis`=3, `prediccion`=4, `prioridad`=5, `estado`=6). En `INTENTS.md`: `id`=0, `estado`=1, `creada`=8. En `FACTS.md`: `id`=0, `tag`=1, `ts`=5. En `STATE.md` usar `read_state`.
   - `def hypothesis_age_iters(hypothesis_row: list[str], fact_rows: list[list[str]], intent_rows: list[list[str]], now: datetime) -> int: ...`
     - Nota: `now` se acepta en la firma para poder extender/medir determinismo en tests y para descartar timestamps absurdamente futuros (> `now.timestamp() + 3600` se ignoran al calcular `ready_ts`, evitando que un `ts` en el futuro dispare edad negativa o falsa).
     - Extraer `fuentes = parse_sources(hypothesis_row[2])` (importar `from validate import parse_sources`). Mapear `facts_by_id` desde `fact_rows` (`row[0]`).
     - Para cada `fid` en `fuentes` que exista en `facts_by_id`, intentar `datetime.fromisoformat(fact_row[5])`; descartar si lanza `ValueError` o si `.timestamp() > now.timestamp() + 3600`. Convertir timestamps con `.timestamp()` (epoch float, evita líos de naive vs aware).
     - Si no hay ningún `ready_ts` válido → retornar `0`.
     - `ready_epoch = max(epochs)`. Contar filas de `intent_rows` cuyo `row[8]` (`creada`) parsea con `datetime.fromisoformat(...).timestamp()` y ese valor es `> ready_epoch` (ignorar `creada` vacía o inválida). Retornar `max(0, count)`. (El parámetro `now` no se usa más allá del filtro de futuro; documentarlo en docstring para que `ruff`/linters no lo consideren muerto — o usar `_ = now` no hace falta porque sí se usa en el filtro.)
   - `def evaluate(campaign: Path) -> dict: ...`
     - Leer `max_age`: `try: max_age = int(os.environ.get("TALOS_HYPOTHESIS_MAX_AGE", "0") or "0") except ValueError: max_age = 0`. Si `max_age < 0` → `0`.
     - Estado de retorno base: `{"active": bool, "max_age": max_age, "due": [], "checked": 0}`.
     - Si `max_age <= 0` o no existe `campaign / "HYPOTHESES.md"` → devolver base con `"active": False`.
     - Leer `state = read_state(campaign / "STATE.md")`; si `state.get("STATUS", "").upper().startswith(("DONE", "BLOCKED"))` → devolver `{"active": True, "max_age": max_age, "due": [], "checked": 0}`.
     - Leer `HYPOTHESES.md`, `FACTS.md`, `INTENTS.md` con `read_table` (si falta alguno o `TableError` → devolver `active: True, due: [], checked: 0` en vez de romper el loop; solo archivo corrupto de HYPOTHESES se loggea en stderr).
     - Cargar `notified` de `logs/hypothesis-guard.json` (esquema `{"notified": {"H-001": 3}}`; JSON inválido/ausente → `{"notified": {}}`).
     - Filtrar filas con `estado.strip() == "NUEVA"`, `priority = int(row[5])` con `try/except ValueError → 9999`, y `priority == 1`. Calcular `age = hypothesis_age_iters(row, fact_rows, intent_rows, datetime.now(timezone.utc))`.
     - Candidata vence si `age >= max_age`. Para las que vencen, incluir en `due` **solo** si `hid` no está en `notified` o `age - int(notified[hid]) >= max(1, max_age)`.
     - Cada elemento de `due` es dict: `{"id": row[0], "priority": priority, "age_iters": age, "fuentes": parse_sources(row[2]), "activos": row[1], "hipotesis": row[3], "prediccion": row[4]}`.
     - `"checked"` = número de hipótesis `NUEVA` con `priority == 1` evaluadas (hayan vencido o no). `"active": True`.
   - `def write_review(campaign: Path, data: dict) -> Path | None: ...`
     - Ruta de review `review_path = campaign / "logs" / "HYPOTHESIS_REVIEW.md"`.
     - Si `not data.get("due")`: borrar `review_path` con `unlink(missing_ok=True)` y retornar `None`. (No tocar `hypothesis-guard.json` cuando `due` está vacío para conservar cooldown histórico de ya notificadas.)
     - Si hay `due`: construir markdown con línea inicial `# HIPÓTESIS PRIORITARIA SIN PROBAR (revisión obligatoria)` y para cada hipótesis un bloque `## H-001 (prioridad 1 · esperando N iteraciones desde sus fuentes)` con sus fuentes (`F-...`), texto `hipotesis` y `prediccion`, y el requisito de la próxima iteración:
       - Vía A (promover): crear intención OPEN para probarla (en familia de esa primitiva) y marcarla con `recon_state.py hyp set <ID> --estado PROMOVIDA:I-###` (tras crear la intención), o
       - Vía B (cerrar prerequisito verificable): si aún no es falsable porque falta una precondición concreta (ej. input válido aceptado por el parser/endpoint), citar en `sources`/`accion` del nuevo intent la fuente `F-###` existente y enunciar en `effect` el predicado exacto del prerequisito que falta; queda prohibido abrir en su lugar un barrido lateral de rutas/vhosts/diccionarios sin relación con ese prerequisito.
       - Regla de ejecución: correr la batería de payloads de la hipótesis como matriz dentro de un solo script (con salida resumida por caso) en vez de N llamadas bash del modelo.
     - Escribir atómicamente `review_path` y actualizar `logs/hypothesis-guard.json` (`{"notified": {..., hid: age_iters}}` para cada una de `due`) de forma atómica. Retornar `review_path`.
   - `def main() -> int: ...`
     - Posicional `campaign`, flag `--write-review` (`store_true`).
     - Campaña inexistente/no directorio → `stderr`, exit `2`.
     - `data = evaluate(campaign_path)`; si `--write-review` → `write_review(campaign_path, data)`.
     - Imprimir a `stdout` `"OK"` si `not data["due"]` o `"DUE " + " ".join(d["id"] for d in data["due"])` si hay `due`.
     - Exit code: `0` si `not data["due"]`, `10` si hay `due`, `1` si `OSError`/`TableError` no recuperada se captura en `main()`.
3. **Manejo de errores:**
   - `logs/hypothesis-guard.json` corrupto → `{"notified": {}}`.
   - `campaign_state`/`recon_state` no se invocan desde aquí: el script **solo lee** tablas de campaña y escribe sus dos archivos auxiliares en `logs/`. No reintentos automáticos.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_hypothesis_guard.py' -v`
   - `python3 -m py_compile scripts/hypothesis_guard.py`
   - Tests mínimos: (a) H-001 con fuentes `F-001` (ts T0) y 5 intents creados después de T0 y `TALOS_HYPOTHESIS_MAX_AGE=3` → entra en `due` (`age_iters == 5`); (b) llamar `evaluate` otra vez sin crear intents nuevos y tras `write_review` → `due` vacío por cooldown y borra el archivo de review; (c) `TALOS_HYPOTHESIS_MAX_AGE=0` (o ausente) → `active=False`, `due=[]` y CLI exit `0`; (d) hecho fuente con `ts` posterior a `now + 1h` → no rompe ni devuelve edad negativa.
5. **Restricciones:**
   - NO añadir columnas a `HYPOTHESES.md` ni modificar `HYPOTHESIS_COLUMNS` (edad derivada de `ts` de `fuentes` e `INTENTS.creada`, sin migración).
   - NO importar `context_digest` desde `hypothesis_guard` (evitar ciclo; C-12 importa desde `hypothesis_guard`). Importar solo de `campaign_lib` y `validate.parse_sources`.

---

### C-12 — `context_digest.py`: edad de hipótesis, `CMD` acotado y nivel de agresión

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/context_digest.py`
   - Modificar (tests): `tests/test_context_digest.py`
2. **Firmas exactas, tipos y esquemas:**
   - `build(campaign: Path) -> str` (sin cambio de firma). `main() -> int` sin cambio.
   - Importar `hypothesis_age_iters` de `hypothesis_guard` (import local junto a `from validate import parse_sources` existente).
   - Dentro de `build`:
     - Calcular `now_dt = datetime.now().astimezone()` una vez (ya existe import `datetime`).
     - En la sección `## HIPÓTESIS PENDIENTES` (líneas ~198–206), para cada `row` de `pending_hypotheses[:MAX_PENDING_HYPOTHESES]` calcular `age = hypothesis_age_iters(row, fact_rows, intent_rows, now_dt)` (protegido con `try/except Exception: age = 0` para que un dato raro jamás rompa el digest) e insertar `edad_iters={age} · ` entre `prioridad={...} · ` y `estado={...}` en la cadena formateada.
     - En intención OPEN (`- CMD: ...`) cambiar a `f"- CMD: {one_line(cell(row, intent_index, 'cmd'), 600)}"` (trunca en 600 chars a una sola línea).
     - Tras armar la lista inicial de cabecera `## STATE (cabecera)` y sus bullets (`for key, value in state.items()`), leer `logs/aggressive.json`: si existe, es JSON dict y `isinstance(data.get("level"), int)` y `1 <= data["level"] <= 10` → añadir a `lines` (antes de las secciones siguientes de presupuesto) el bullet `f"- Nivel agresión del harness: {data['level']}/10"`. Si no existe o falla JSON/`OSError` → no añadir nada (preserva salida idéntica en tests/fixtures que no crean ese archivo).
3. **Manejo de errores:**
   - JSON inválido de `aggressive.json` o `TableError` ya cubierto por `read_table_safe` → ignora o fallback `0` sin lanzar.
   - Sin reintentos. `main()` mantiene exit `2` en uso/campaña inválida y `0` normal.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_context_digest.py' -v`
   - Test nuevo: hipótesis P1 pendiente con fuentes antiguas muestra `edad_iters=` en su línea; `CMD` de 2,000 caracteres aparece truncado a ≤600 con `…`; `logs/aggressive.json` `{"level": 8}` añade `- Nivel agresión del harness: 8/10`, y sin ese archivo la línea no aparece.
5. **Restricciones:**
   - NO cambiar `MAX_FACTS` (12), `MAX_CLOSED_INTENTS` (4), `MAX_DEADENDS` (5), `MAX_PENDING_HYPOTHESES` (6) ni `MAX_OPEN_ASSETS` (8).
   - NO modificar `STATE.md` ni escribir archivos en campaña desde `context_digest.py`.

---

### C-13 — `bash-guard.ts`: exención de scripts de estado y presupuesto reiniciado por run (`before_agent_start`)

1. **Archivo exacto a crear o modificar:**
   - Modificar: `framework/extensions/bash-guard.ts`
   - Crear (tests): `tests/test_bash_guard_budget.py`
2. **Firmas/funciones y contrato de comportamiento:**
   - Cambiar `const STARTED_AT = Date.now();` por `let startedAt = Date.now();` y reemplazar toda referencia a `STARTED_AT` dentro del handler por `startedAt` (solo hay una, línea ~683).
   - Añadir constante junto a `ACTION_TOOLS`:
     `const STATE_SCRIPT_BASENAMES = new Set(["campaign_state.py", "recon_state.py", "validate.py", "close_check.py", "campaign_batch.py"]);`
     `const STATE_PYTHON_BASENAMES = new Set(["python3", "python"]);`
   - Nueva función flecha pura (misma zona que `stripWrappers`):
     `const isStateOnlyBash = (command: string): boolean => { ... }`
     - Si `!command` o `command.includes("`")` o `command.includes("$(")` → `false`.
     - `const segments = splitShellSegments(command);` — si `segments.length === 0` → `false`.
     - Para cada `segment` de `segments`:
       - `const tokens = stripWrappers(shellWords(segment));`
       - Requiere `tokens.length >= 2`.
       - `const interp = baseName(tokens[0]).toLowerCase();` debe estar en `STATE_PYTHON_BASENAMES`.
       - `const script = baseName(tokens[1]);` debe estar en `STATE_SCRIPT_BASENAMES`.
       - Si alguno falla → `return false`.
     - Todos cumplen → `return true`. Envolver cuerpo en `try { ... } catch { return false; }`.
     - Consecuencia exacta deseada (testeada):
       - `python3 campaign_state.py fact add ... && python3 recon_state.py asset set ...` → `true` (todos los segmentos son scripts de estado).
       - `python3 "$TALOS_ROOT/scripts/campaign_batch.py" --campaign . apply --file notes/ops.json` → `true` (`baseName(tokens[1])` = `campaign_batch.py` aunque contenga `$TALOS_ROOT/`).
       - `python3 campaign_state.py ... && curl http://target/` → `false`.
       - `python3 campaign_state.py ... $(curl http://target/)` → `false`.
   - En `export default function (pi: ExtensionAPI)`:
     - Añadir al inicio (antes de `tool_call`):
       `pi.on("before_agent_start", async () => { startedAt = Date.now(); actionCalls = 0; warned = false; warningIds.clear(); });`
       (No retorna objeto → no altera systemPrompt ni mensajes.)
     - En `pi.on("tool_call", async (event) => {`:
       - Calcular `isPureStateBash = event.toolName === "bash" && isStateOnlyBash(String(event.input.command ?? ""))` (usando narrowing TS seguro como hace el archivo en `if (isToolCallEventType("bash", event))` — para evitar errores de tipo antes del narrowing, escribir: `const isStateBash = isToolCallEventType("bash", event) && isStateOnlyBash(String(event.input.command ?? ""));` y luego `const isAction = ACTION_TOOLS.has(event.toolName) && !isStateBash;`).
       - Los chequeos de `remaining <= TOOL_RESERVE` (usando `(Date.now() - startedAt) / 1000`) y de `MAX_ACTION_CALLS` e incremento final de `actionCalls` siguen basados en ese `isAction` (ahora excluye al state-only bash).
       - **Importante:** el resto del handler `tool_call` (política de scope `TARGET.md`, `SCOPE_APPROVAL`, `ROOT_FIND`, `SEARCHSPLOIT_PATH`, `detectDestructiveRule`, `outOfScope`, sandbox `bwrap` y ajuste de `event.input.timeout`) sigue ejecutándose también para state-only bash (solo se eximen del conteo `MAX_ACTION_CALLS`/`WARN` y del bloqueo por `TOOL_RESERVE`).
3. **Manejo de errores:**
   - Excepción inesperada en `isStateOnlyBash` → `false` (cuenta como acción: postura conservadora).
   - El handler `before_agent_start` no lanza excepciones (`Set.clear()` y assignments seguros).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_bash_guard_budget.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_tool_policy.py' -v`
   - `make lint`
   - Diseño de `tests/test_bash_guard_budget.py`: copiar helper `_pi_runtime()` de `tests/test_tool_policy.py` (usa `node` + `jiti` de la instalación real de Pi para cargar `bash-guard.ts` con un fake registrar — **antes de escribir el test, leer las líneas 70–180 de `tests/test_tool_policy.py`** para reutilizar el mismo script `.mjs` inline adaptado). Incluir:
     - Clase `BashGuardBudgetSourceTests(unittest.TestCase)` **sin skip** (corre en CI aunque no haya Pi/Node): verifica que el source contiene `"before_agent_start"`, `"campaign_batch.py"`, `"isStateOnlyBash"` y `"startedAt"`.
     - Clase `BashGuardBudgetTests` con `@unittest.skipUnless(RUNTIME is not None, "requiere Pi (jiti) y Node instalados")` que dispare los handlers reales con `TALOS_MAX_TOOL_CALLS=16` (y `TARGET.md` con IP `10.0.0.5` en cwd temporal):
       (a) 20 llamadas `tool_call` de `python3 campaign_state.py fact add ...` seguidas de 16 `nmap -sV 10.0.0.5` → las 16 `nmap` **no** reciben `{block: true}`; una 17ª `nmap` sí recibe `block: true`;
       (b) `python3 campaign_state.py ... && curl http://10.0.0.5/` cuenta como acción;
       (c) tras disparar el handler `before_agent_start`, el conteo se resetea y permite otras 16 `nmap`;
       (d) comando de estado con `rm -rf /` no aplicaría (no es script de estado), y `TALOS_TOOL_POLICY=enforce` sigue bloqueando `nmap 10.0.0.99` fuera de scope aunque esté mezclado en test.
5. **Restricciones:**
   - NO añadir lógica de niveles `1–10` ni leer `TALOS_AGGRESSIVE` para mapear knobs en este `.ts` (llegan ya resueltos `TALOS_MAX_TOOL_CALLS` etc. desde `run.sh`).
   - NO eximir de `tool_result` (untrusted boundary y truncado `BASH_RESULT_CHARS` se mantienen también para resultados de scripts de estado).
   - NO tocar los bloqueos `ROOT_FIND`, `SEARCHSPLOIT_PATH` ni `detectDestructiveRule`.

---

### C-14 — `aggressive_profile.py`: única fuente de verdad de la tabla 1–10

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/aggressive_profile.py` (ejecutable `chmod +x`).
   - Crear (tests): `tests/test_aggressive_profile.py`
2. **Esquema y tipos de datos:**
   - Tabla exacta: los 14 knobs y valores por nivel `1..10` son los de la **sección 3** de este documento (implementarlos como una tupla/dict de constantes de módulo `_TABLE` indexada por `level` — escribirlos literales, sin fórmulas interpoladas que puedan derivar del valor nivel 5).
   - Dataclass inmutable:
     `@dataclass(frozen=True)` `class AggressiveProfile:` con **15** campos tipados exactos en este orden:
     - `level: int`
     - `max_tool_calls: int`
     - `tool_warn_at: int`
     - `bash_timeout: int`
     - `no_progress_warn: int`
     - `no_progress_block: int`
     - `family_fails: int`
     - `family_fail_mode: str` (`"legacy"` o `"strict"`)
     - `family_exhaust_action: str` (`"block"` o `"pivot"`)
     - `noprog_exhaust_action: str` (`"block"` o `"pivot"`)
     - `recon_auto_rps: float`
     - `hypothesis_max_age: int`
     - `llm_idle_timeout: int`
     - `transient_retries: int`
     - `pivot_max: int`
   - Constantes de módulo:
     - `LEGACY_ENV_KEYS` (`frozenset[str]`, exactamente 7): `TALOS_MAX_TOOL_CALLS`, `TALOS_TOOL_WARN_AT`, `TALOS_BASH_TIMEOUT`, `TALOS_NO_PROGRESS_WARN`, `TALOS_NO_PROGRESS_BLOCK`, `TALOS_FAMILY_FAILS`, `TALOS_RECON_AUTO_RPS`.
     - `NEW_KNOB_ENV_KEYS` (`frozenset[str]`, exactamente las otras 7 knobs): `TALOS_FAMILY_FAIL_MODE`, `TALOS_FAMILY_EXHAUST_ACTION`, `TALOS_NOPROG_EXHAUST_ACTION`, `TALOS_HYPOTHESIS_MAX_AGE`, `TALOS_LLM_IDLE_TIMEOUT`, `TALOS_TRANSIENT_RETRIES`, `TALOS_PIVOT_MAX`.
     - `ENV_BY_FIELD: dict[str, str]` mapeando cada uno de los 14 nombres de campo (sin `level`) a su variable de entorno de la tabla.
**Firmas exactas:**
   - `def parse_level(raw: str | int | None, default: int = 5) -> int: ...`
     - Si `raw is None` o (es `str` y `not raw.strip()`): usar `default` validando que sea `int` con `1 <= default <= 10` (si no → `ValueError`).
     - Si `isinstance(raw, bool)` → `raise ValueError("aggressive debe ser un entero entre 1 y 10 (bool no válido)")`.
     - Intentar `v = int(str(raw).strip())` solo si para strings el string completo cumple `re.fullmatch(r"[+-]?\d+", str(raw).strip())` (así `"5.5"`, `"5abc"`, `"0x5"` dan `ValueError`); para `int` usar directo. Si `ValueError` o `not (1 <= v <= 10)` → `raise ValueError("aggressive debe ser un entero entre 1 y 10")`. Retornar `v`.
   - `def resolve_profile(level: int) -> AggressiveProfile: ...` — llama `parse_level(level)` para validar y construye el dataclass desde la fila literal de `_TABLE`.
   - `def env_overrides(profile: AggressiveProfile) -> dict[str, str]: ...`
     - Construye pares desde `ENV_BY_FIELD` excluyendo `level`, convertiendo float con `str(v)` (`"1.0"`, `"2.0"`, etc.) y enteros con `str(v)`.
     - Añade siempre `overrides["TALOS_AGGRESSIVE"] = str(profile.level)` (así `run.sh` exporta también el nivel efectivo resuelto, que puede venir de resume).
     - Si `profile.level == 5`: elimina de `overrides` todas las claves de `LEGACY_ENV_KEYS` (quedan exactamente las 7 `NEW_KNOB_ENV_KEYS` con sus valores default nivel 5 + `TALOS_AGGRESSIVE=5` → 8 claves).
     - Si `profile.level != 5`: devuelve los 14 knobs + `TALOS_AGGRESSIVE` (15 claves).
   - `def resolve_level(campaign: Path | None, cli_level: int | None, environ: Mapping[str, str]) -> tuple[int, str]: ...`
     - Si `cli_level is not None` → `(parse_level(cli_level), "cli")`.
     - `raw_env = environ.get("TALOS_AGGRESSIVE")`: si `raw_env is not None and str(raw_env).strip() != ""` → `(parse_level(raw_env), "env")` (un `TALOS_AGGRESSIVE` inválido explícito en env lanza `ValueError` — fail fast, no se ignora).
     - Si `campaign is not None`: leer `campaign / "logs" / "aggressive.json"` (`try/except (OSError, ValueError)` → `None`); si es dict y `"level"` parsea con `parse_level(data["level"])` (en try para no fallar con JSON viejo inválido) → `(level_desde_json, "resume")`. **Nota:** si `data` tiene `"level"` numérico válido 1–10 usarlo; si está corrupto o fuera de rango ignorar archivo y seguir a default.
     - Retornar `(5, "default")`.
   - `def save_level(campaign: Path, level: int, source: str) -> None: ...`
     - Valida `level = parse_level(level)`. Crea `campaign / "logs"` con `mkdir(parents=True, exist_ok=True)`.
     - Escribe atómicamente `logs/aggressive.json` con `{"level": level, "source": source, "updated": datetime.now().astimezone().isoformat(timespec="seconds")}` usando `campaign_lib.write_text_atomic` (añadir `sys.path.insert(0, str(Path(__file__).resolve().parent))` antes del import local como hacen los demás scripts).
   - `def main() -> int: ...`
     - Subparser `resolve` con `--campaign` (`default="."`), `--cli-level` (`default=None`, string), `--save` (`store_true`), `--format` (`choices=["json", "tsv"]`, `default="json"`).
     - Flujo de `resolve`:
       - `campaign = Path(args.campaign).resolve()` (si no existe/no es directorio → `stderr` exit `2`).
       - `level, source = resolve_level(campaign, args.cli_level, os.environ)` dentro de `try/except ValueError` → imprime `ERROR: ...` a `stderr` y `return 2`.
       - `profile = resolve_profile(level)`; `env_map = env_overrides(profile)`.
       - Si `args.save`: llamar `save_level(campaign, level, source)` dentro de `try/except OSError as exc` que imprime `AVISO: no se pudo guardar aggressive.json: ...` a `stderr` **sin** cambiar exit code.
       - Si `--format json`: imprime `json.dumps({"level": level, "source": source, "env": env_map}, ensure_ascii=False)` y `return 0`.
       - Si `--format tsv`: imprime una línea por par en orden determinista (`sorted(env_map.items())`) con formato exacto `f"{key}\t{value}"` (sin cabeceras) y `return 0`.
3. **Manejo de errores:**
   - Sin excepciones no controladas en CLI para entrada inválida (`ValueError` → exit `2`; JSON ilegible en resume → fallback documentado).
   - Los valores de `env_map` son siempre cadenas numéricas simples (`str(int)`/`str(float)`) o enums de una lista cerrada de 2 palabras; no contienen espacios ni metacaracteres shell.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_aggressive_profile.py' -v`
   - `python3 -m py_compile scripts/aggressive_profile.py`
   - Tests obligatorios: (a) para `level=5`, `set(env_overrides(resolve_profile(5)))` es disjunto con `LEGACY_ENV_KEYS` y `overrides["TALOS_FAMILY_FAIL_MODE"] == "legacy"`, `overrides["TALOS_MAX_TOOL_CALLS"]` **no está** en el dict; (b) `level=8` produce `max_tool_calls=28`, `family_exhaust_action=pivot`, `noprog_exhaust_action=pivot` (según tabla: para 8 `noprog` es `pivot`, para 6–7 `block` — comprobar los 10 niveles contra la tabla literal del test escrita independientemente); (c) `parse_level` lanza `ValueError` en `0`, `11`, `"5.5"`, `"abc"`, `True`; (d) precedencia `cli > env > resume > default` y `resume` cae a `5` con JSON corrupto; (e) CLI `--format tsv` imprime líneas `CLAVE\tVALOR` válidas.
5. **Restricciones:**
   - NO incluir `PI_THINKING`, `TALOS_TOOL_POLICY`, `TALOS_PROOF_GATE`, `TALOS_ROOT_SVC_GATE`, `TALOS_RECON_GATE`, `TALOS_SCOPE_AUTOPROMOTE`, `MAX_ITERS` ni `ITER_TIMEOUT` en el dataclass ni en `env_overrides`.

---

### C-15 — `run.sh` parte 1: configuración, `--aggressive` único, `--help`/`usage()` y RUNMETA/dry-run

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/run.sh` (**solo líneas 1 a ~465**: cabecera de comentarios, `CONFIG_VARS`, defaults/exports, `usage()`, bucle de opciones, bloque `--yolo`, `log "=== run ..."`, `RUNMETA` y salida `--dry-run`). **No** tocar el loop `for ((i = 1; ...))` en este contrato.
   - Crear (tests): `tests/test_run_aggressive.py`
2. **Cambios exactos:**
   - Comentario de variables al inicio (líneas 11–20): añadir mención a `--aggressive [1-10]` y `TALOS_AGGRESSIVE`.
   - Tras el cierre de `CONFIG_VARS=(...)` (línea 37), añadir línea nueva sin tocar la larga:
     `CONFIG_VARS+=(TALOS_AGGRESSIVE TALOS_FAMILY_FAIL_MODE TALOS_FAMILY_EXHAUST_ACTION TALOS_NOPROG_EXHAUST_ACTION TALOS_HYPOTHESIS_MAX_AGE TALOS_LLM_IDLE_TIMEOUT TALOS_TRANSIENT_RETRIES TALOS_PIVOT_MAX)`
     (Esto hace que el bucle existente de líneas 38–57 guarde/restaure las que el caller tenía exportadas en su shell al invocar `run.sh`, dándoles precedencia sobre `harness.env`.)
   - Defaults tras línea 113 (bloque nuevo):
     - `TALOS_AGGRESSIVE="${TALOS_AGGRESSIVE:-5}"`
     - `TALOS_FAMILY_FAIL_MODE="${TALOS_FAMILY_FAIL_MODE:-legacy}"`
     - `TALOS_FAMILY_EXHAUST_ACTION="${TALOS_FAMILY_EXHAUST_ACTION:-block}"`
     - `TALOS_NOPROG_EXHAUST_ACTION="${TALOS_NOPROG_EXHAUST_ACTION:-block}"`
     - `TALOS_HYPOTHESIS_MAX_AGE="${TALOS_HYPOTHESIS_MAX_AGE:-0}"`
     - `TALOS_LLM_IDLE_TIMEOUT="${TALOS_LLM_IDLE_TIMEOUT:-0}"`
     - `TALOS_TRANSIENT_RETRIES="${TALOS_TRANSIENT_RETRIES:-0}"`
     - `TALOS_PIVOT_MAX="${TALOS_PIVOT_MAX:-3}"`
     - Exportar las 8 en bloque nuevo tras línea 125 (`export TALOS_AGGRESSIVE TALOS_FAMILY_FAIL_MODE ...`).
   - `usage()` (líneas 216–242):
     - En el bloque `uso:` añadir línea `  run.sh --aggressive N <IP|slug>   perfil de agresión 1-10 (default 5 = estándar; 10 = muy agresivo HTB)` (también `--aggressive=N`).
     - En el párrafo de variables añadir `TALOS_AGGRESSIVE` y una línea descriptiva: `--aggressive 1-10: 5 es el comportamiento actual por defecto; niveles altos suben cupo de acción, aceleran pivot y recon y acotan stalls en laboratorios controlados (mantienen scope y política de seguridad local; no cambian PI_THINKING).`
     - Verificar manualmente (y con test) que `bash scripts/run.sh --help`, `-h` y `--h` imprimen `usage()` y salen con exit `0` (ya ocurre en línea 259).
   - Bucle `while [ $# -gt 0 ]` (líneas 248–264):
     - Inicializar `CLI_AGGRESSIVE=""` junto a `YOLO=0` (línea 246).
     - Añadir **únicamente** estos 2 `case`:
       - `--aggressive)` → `[ $# -ge 2 ] || { echo "falta valor para --aggressive" >&2; exit 2; }` luego `CLI_AGGRESSIVE="$2"; shift 2 ;;`
       - `--aggressive=*)` → `CLI_AGGRESSIVE="${1#*=}"; shift ;;`
     - **No** añadir `--agresive` ni `--aggresive`: caen en `-*) echo "opción desconocida: $1" >&2; usage; exit 2 ;;` existente.
   - Resolución y aplicación del perfil: ubicar **después** del bloque que determina `$campaign` (tras línea 298, antes de `if [ -n "$HINT_TEXT" ]` o después de ese `if` — ubicarlo **después** del `if [ -n "$HINT_TEXT" ] ... fi` para no interferir en `--hint`, y antes de `if [ "$DRY_RUN" -eq 0 ]` de validaciones de Pi línea 304, porque `--dry-run` también necesita mostrar el perfil resuelto):
     - Construir array bash local limpio (compatible shellcheck):
       ```
       PROFILE_ARGS=(resolve --campaign "$campaign")
       [ -n "$CLI_AGGRESSIVE" ] && PROFILE_ARGS+=(--cli-level "$CLI_AGGRESSIVE")
       [ "$DRY_RUN" -eq 0 ] && PROFILE_ARGS+=(--save)
       ```
       (En bash con `set -u`, `[ cond ] && cmd` como última línea de bloque no aborta por no tener `set -e`, pero para que el script no termine con rc distinto por una lista AND al final de un bloque envolver en `if ...; then ...; fi` — preferir `if` explícito por claridad shellcheck.)
     - Ejecutar `tsv_out=$(python3 "$REPO_ROOT/scripts/aggressive_profile.py" resolve ... --format tsv 2>&1)` — **mejor** separar stderr del tsv para no mezclar warnings con pares: capturar `tsv_out=$(python3 "$REPO_ROOT/scripts/aggressive_profile.py" "${PROFILE_ARGS[@]}" --format tsv)` y `prof_rc=$?`. Si `prof_rc -ne 0`: `echo "ERROR: configuración --aggressive inválida" >&2` (y mostrar mensaje: redirigir stderr del comando directamente al stderr del script sin capturarlo, usando `2> >(cat >&2)` complica shellcheck — más simple: no redirigir stderr en la sustitución, así `python3` ya imprimió su propio `ERROR: aggressive...` al stderr del script, y bash solo imprime nada más y hace `exit 2` si `prof_rc -ne 0`). Especificar eso: `tsv_out=$(python3 "$REPO_ROOT/scripts/aggressive_profile.py" "${PROFILE_ARGS[@]}" --format tsv)`; `prof_rc=$?`; `if [ "$prof_rc" -ne 0 ]; then exit 2; fi`.
     - `TALOS_AGGRESSIVE` debe quedar con el nivel efectivo resuelto entero: el `tsv_out` incluye la fila `TALOS_AGGRESSIVE\tN`. Aplicar bucle:
       `while IFS=$'\t' read -r p_key p_val; do case "$p_key" in <lista exacta de las 15 claves de env de knobs separadas por | y TALOS_AGGRESSIVE>) if [ -z "${_env_was_set[$p_key]:-}" ]; then printf -v "$p_key" '%s' "$p_val"; export "$p_key"; fi ;; esac; done <<< "$tsv_out"`
       Donde `_env_was_set` fue poblado por el bucle inicial de `CONFIG_VARS` — como las 15 claves (`TALOS_MAX_TOOL_CALLS`, `TALOS_TOOL_WARN_AT`, `TALOS_BASH_TIMEOUT`, etc. y las 7 nuevas) **ya están todas en `CONFIG_VARS`** tras nuestro `CONFIG_VARS+=(...)`, `_env_was_set` las tiene correctamente registradas para todas. Verificar que las 7 legacy ya estaban en `CONFIG_VARS` original: sí (línea 37 incluye `TALOS_BASH_TIMEOUT TALOS_MAX_TOOL_CALLS TALOS_TOOL_WARN_AT TALOS_NO_PROGRESS_WARN TALOS_NO_PROGRESS_BLOCK TALOS_FAMILY_FAILS TALOS_RECON_AUTO_RPS`). Si `_env_was_set[$p_key]` vale `1` (caller lo exportó explícitamente), no pisarlo.
     - Actualizar línea `log "=== run ..."` (línea 387) añadiendo al final `aggressive=$TALOS_AGGRESSIVE` (es string simple).
     - En `RUNMETA` tras línea 439 añadir:
       `printf '%s | aggressive=%s family_fail_mode=%s family_exhaust_action=%s noprog_exhaust_action=%s hypothesis_max_age=%s llm_idle_timeout=%s transient_retries=%s\n' "$(date -Is)" "$TALOS_AGGRESSIVE" "$TALOS_FAMILY_FAIL_MODE" "$TALOS_FAMILY_EXHAUST_ACTION" "$TALOS_NOPROG_EXHAUST_ACTION" "$TALOS_HYPOTHESIS_MAX_AGE" "$TALOS_LLM_IDLE_TIMEOUT" "$TALOS_TRANSIENT_RETRIES" >> "$RUNMETA"`
     - En salida `if [ "$DRY_RUN" -eq 1 ]` (antes de `echo "dry-run: no se ejecutó Pi"`) añadir:
       `echo "aggressive=$TALOS_AGGRESSIVE family_fail_mode=$TALOS_FAMILY_FAIL_MODE family_exhaust_action=$TALOS_FAMILY_EXHAUST_ACTION noprog_exhaust_action=$TALOS_NOPROG_EXHAUST_ACTION max_tool_calls=$TALOS_MAX_TOOL_CALLS llm_idle_timeout=$TALOS_LLM_IDLE_TIMEOUT transient_retries=$TALOS_TRANSIENT_RETRIES"`
3. **Manejo de errores:**
   - `--aggressive` sin segundo argumento → mensaje `falta valor para --aggressive` en `stderr`, exit `2` (incluso en `--dry-run`).
   - `--aggressive 0`, `11`, `abc` o env `TALOS_AGGRESSIVE=99` → `aggressive_profile.py` escribe `ERROR: ...` a stderr, rc != 0, y `run.sh` hace `exit 2` antes de llamar a Pi ni escribir RUNMETA (si la resolución se ubica antes del bloque `RUNMETA` de línea 412, no se ensucia RUNMETA con corridas inválidas — requisito: ubicar la resolución **antes** de la escritura de RUNMETA línea 412).
   - No tocar `_env_was_set` (se sigue usando más abajo; solo lo lee).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_run_aggressive.py' -v`
   - `bash -n scripts/run.sh`
   - `shellcheck -S error scripts/run.sh`
   - `make lint`
   - Casos de test en `test_run_aggressive.py` (con `_copy_repo` sin `harness.env` y `CAMPAIGNS_DIR` temporal; usar `bash scripts/run.sh --dry-run ...` que salta `pi auth` pero ejecuta `validate.py` sobre una caja válida creada con `new-target.sh`):
     (a) `bash scripts/run.sh --help` → exit 0, stdout contiene `--aggressive`, `"1-10"` (o `"1–10"`), `"5"` y `"PI_THINKING"` (o descripción), y no contiene `--agresive` ni `--aggresive` como opción;
     (b) sin flags → dry-run imprime `aggressive=5` y `max_tool_calls=16`;
     (c) `--aggressive 10 --dry-run` → `aggressive=10` y `max_tool_calls=40`, `llm_idle_timeout=150`;
     (d) `--aggressive=8 --dry-run` → `aggressive=8` y `max_tool_calls=28`;
     (e) env caller `TALOS_MAX_TOOL_CALLS=22` + `--aggressive 10` → `max_tool_calls=22` (respeto de env caller);
     (f) env `TALOS_MAX_TOOL_CALLS=30` sin `--aggressive` (nivel 5) → `max_tool_calls=30` (nivel 5 no pisa legacy);
     (g) `--aggressive 0`, `--aggressive 11`, `--aggressive abc` → exit 2;
     (h) `--agresive 8` y `--aggresive 8` → exit 2 (alias inexistentes).
5. **Restricciones:**
   - NO tocar el loop principal de iteraciones ni `build_pi_args` (usa `PI_THINKING` global, que queda intacto).
   - NO usar `eval` en `run.sh` para aplicar `tsv_out`.
   - NO modificar `scripts/talos` ni `--v1` en este contrato (son C-16 y C-19).

---

### C-16 — `scripts/talos`: flag `--aggressive` y `--help` actualizado (sin alias)

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/talos`
   - Crear (tests): `tests/test_talos_cli.py`
2. **Cambios exactos:**
   - Cabecera de comentario (`flags:` líneas 10–16): añadir línea `#   --aggressive N      perfil de agresión 1-10 (default 5; 10 = HTB muy agresivo)`.
   - `usage()` (líneas 24–50):
     - En bloque `uso:` agregar ejemplo `talos --ip <IP> --name <nombre> --YOLO --aggressive 8`.
     - En sección `flags:` agregar línea con formato alineado: `  --aggressive N     perfil de agresión 1-10 (default 5 = actual; 10 = máximo para HTB aislado; mantiene scope y seguridad local)` (y mención en la línea `--thinking N` que `--thinking` no lo modifica `--aggressive`, opcional).
     - Asegurar que NO aparece ningún `--agresive` ni `--aggresive` como opción en `usage()`.
   - Bucle `while [ $# -gt 0 ]` (líneas 87–105): añadir antes del patrón `-*)`:
     - `--aggressive)` `[ $# -ge 2 ] || { echo "falta valor para --aggressive" >&2; exit 2; }` luego `MODE_ARGS+=(--aggressive "$2"); shift 2 ;;`
     - `--aggressive=*)` `MODE_ARGS+=(--aggressive "${1#*=}"); shift ;;`
     - No usar `export TALOS_AGGRESSIVE` en `talos`: pasarlo en `MODE_ARGS` garantiza que `run.sh` lo recibe como `--aggressive` CLI explícito (máxima precedencia, por encima de `harness.env` y de resume). Las 3 líneas `exec "$REPO_ROOT/scripts/run.sh" "${MODE_ARGS[@]}" ...` del final ya pasan `MODE_ARGS` correctamente.
   - Orden de `MODE_ARGS` vs posicionales de `run.sh`: `run.sh` hace `while` de opciones y `break` al primer argumento no-`-` (`*) break ;;` línea 262). Como `talos` ejecuta `run.sh "${MODE_ARGS[@]}" "$IP" "$NAME"`, todas las opciones van **antes** de los posicionales → `run.sh` parsea bien `--aggressive 8` incluso junto a `--yolo`/`--dry-run`.
3. **Manejo de errores:**
   - `--aggressive` sin valor → `talos` imprime `falta valor para --aggressive` a stderr y sale con exit `2` sin llamar a `run.sh`.
   - Valor inválido (`0`, `11`, `abc`) → `run.sh` valida y sale con exit `2` (propagado por `exec`).
   - Alias `--agresive`/`--aggresive` → caen en `-*)` de `talos` → `opción desconocida` + `usage` a stdout/stderr y exit `2`.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_talos_cli.py' -v`
   - `bash -n scripts/talos scripts/run.sh`
   - `shellcheck -S error scripts/talos scripts/run.sh`
   - `make lint`
   - Tests en `test_talos_cli.py` (usando copia limpia del repo sin `harness.env`, `CAMPAIGNS_DIR` temporal):
     (a) `bash scripts/talos --help` y `-h` → exit 0, contiene `--aggressive` y no contiene `--agresive`/`--aggresive`;
     (b) `bash scripts/talos --ip 10.0.0.9 --name boxa --aggressive 8 --dry-run` → exit 0 y salida contiene `aggressive=8`;
     (c) `talos --agressive 8` y `talos --aggresive 8` → exit 2;
     (d) `talos --aggressive` (sin valor) → exit 2.
5. **Restricciones:**
   - NO tocar los subcomandos `hint` y `scope` (líneas 52–84) ni la lógica de banner `talos_banner`.
   - NO añadir aliases de grafía en `case` ni en `usage()`.

---

### C-17 — `run.sh` parte 2: loop con clasificador único, reintentos transitorios, `PIVOT` y reviews en prompt

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/run.sh` (**solo líneas ~466 hasta el final**, el loop y cierre). Asumir C-15 ya integrado y pusheado. También se incluye el movimiento del `analyze.py` final respecto de `=== fin` (que está en esas líneas finales).
   - Crear (tests): `tests/test_run_pivot.py`
   - Crear (tests): `tests/test_run_transient.py`
2. **Cambios exactos por zona:**
   - **A) Ensamblado del prompt (junto a los bloques `if [ "$reject_this" -eq 0 ] ... STUCK_REVIEW.md ... RECON_REVIEW.md ...` líneas 724–751):**
     - Tras el bloque de `STUCK_REVIEW.md`, añadir bloque para hipótesis vencidas y pivot pendiente, **solo** si `[ "$reject_this" -eq 0 ] && [ "$close_iteration" -eq 0 ]`:
       1. Hipótesis:
          - `python3 "$REPO_ROOT/scripts/hypothesis_guard.py" "$campaign" --write-review >>"$LOG" 2>&1`; `hyp_rc=$?` (en entorno sin `set -e` es seguro; anteponer `hyp_rc=0` antes si se usa en subshell? No, invocación normal directa y luego `hyp_rc=$?` es correcto).
          - Si `[ "$hyp_rc" -eq 10 ] && [ -s "$campaign/logs/HYPOTHESIS_REVIEW.md" ]`: anteponer `logs/HYPOTHESIS_REVIEW.md` a `prompt_file` usando un temporal del mismo directorio (`hyp_prompt=$(mktemp)`), con `{ cat "$campaign/logs/HYPOTHESIS_REVIEW.md"; printf '\n\n'; cat "$prompt_file"; } > "$hyp_prompt" && mv "$hyp_prompt" "$prompt_file"`, y `log "HIPÓTESIS: revisión de hipótesis prioritarias añadida al prompt ($hyp_rc)"`. (No borrar el archivo a mano; `hypothesis_guard` lo limpia solo en su próxima corrida cuando `due` esté vacío.)
          - Si `hyp_rc` no es 0 ni 10 → `log "HIPÓTESIS: aviso, hypothesis_guard devolvió rc=$hyp_rc; se continúa"`.
       2. Pivot review (una sola inyección):
          - Si `[ -s "$campaign/logs/PIVOT_REVIEW.md" ]`: anteponer a `prompt_file` con el mismo patrón de `mktemp` + `{ cat ...; printf '\n\n'; cat ...; } > tmp && mv tmp prompt_file`, luego `rm -f "$campaign/logs/PIVOT_REVIEW.md"` y `log "PIVOT: PIVOT_REVIEW añadido al prompt de la iteración $i"`.
   - **B) Clasificación post-Pi sin regex duplicadas en bash:**
     - Reemplazar bloques de cálculo de `reason`/`preason` en planner (líneas ~792–799) y worker (líneas ~894–900) por llamada al script de C-04:
       - Planner: `preason=$(python3 "$REPO_ROOT/scripts/classify_pi_result.py" --summary "$p_summary" 2>>"$LOG") || preason=""`; si el comando falló (`rc != 0` del clasificador) aplicar fallback defensivo `if [ -z "$preason" ]; then prc_chk=...` — simplificar: dado que `--summary` ya existe (`pi_runner` escribe summary incluso en error), el fallback si el clasificador da rc!=0 es: `if [ "$prc" != "0" ]; then preason="PI_ERROR"; fi`. Mantener `prc` definido antes para el log (extraer `prc` del summary igual que ahora).
       - Worker: `reason=$(python3 "$REPO_ROOT/scripts/classify_pi_result.py" --summary "$summary" 2>>"$LOG") || reason=""`; fallback `if [ -z "$reason" ] && [ "$rc" != "0" ]; then reason="PI_ERROR"; fi`.
     - Conservar intacta la lógica de failover al siguiente par de `LLM_CHAIN` cuando `reason`/`preason` no está vacío (ya hace `continue` al siguiente modelo y pasa `--failover-reason "$reason"` a `campaign_budget.py`). Como `classify` ahora devuelve `MODEL_STALL`, `API_TRANSIENT` y `API_AUTH`/`API_BUDGET`, **cualquiera** de ellas dispara failover de cadena igual que hoy lo hacía `PI_ERROR` — comportamiento deseado.
   - **C) Reintentos transitorios del worker cuando se agota la cadena de modelos:**
     - Hoy el worker corre `for pair in "${LLM_CHAIN[@]}"; do ... done` (líneas ~873–926) y luego `if [ -z "$summary_final" ] ...`, `record_iteration.py`, `rm -f "$summary" "$prompt_file"` y `if [ "$pi_failed" -eq 1 ]; then ... STATUS=BLOCKED ... break; fi`.
     - Reestructurar preservando exactamente el código del cuerpo interno en un bucle exterior `while :; do` (o función `run_worker_attempt_chain`) que envuelva **solo** el `for pair in "${LLM_CHAIN[@]}"; do ... done` y el fallback `if [ -z "$summary_final" ]` + cálculo de `rc`/`raw_tail`/`after_stats`? Cuidado con `after_stats`, `record_iteration.py` y `RUNMETA`: deben registrarse **una sola vez por iteración con el resultado final** (los `campaign_budget.py append` por intento ya se hacen dentro del loop por intento de cadena, que es correcto para contabilizar gasto real de cada llamada a Pi). Especificar:
       - Antes del `for pair` worker de la iteración inicializar `transient_used=0`.
       - Mover `before_stats` (línea 858) **fuera** del `while` de reintentos (ya está fuera si `before_stats` se toma una sola vez al inicio de la iteración antes de `run_worker` — requisito: `before_stats` no se recalcula entre reintentos de la misma iteración para que `verified_delta` mida toda la iteración; los intentos fallidos por `API_TRANSIENT`/`TIMEOUT`/`MODEL_STALL` abortan sin escribir estado útil normalmente, y si escribieron algo parcial, `record_iteration` refleja el delta neto total de la iteración, coherente con `progress_guard` que se saltea solo si `pi_failed==1` — mantener llamada a `progress_guard` igual que hoy: `run.sh` la llama tras `pi_failed` block/break, así que en reintento exitoso corre normal).
       - Envolver `for pair in "${LLM_CHAIN[@]}"` + bloque `if [ -z "$summary_final" ]; then ... fi` en `while :; do` con este cierre al final del `while`:
         - `if [ "$pi_failed" -eq 0 ]; then break; fi` (éxito de la iteración → salir del while y seguir con `after_stats`/`record_iteration`/`RUNMETA`).
         - Si falló: comprobar condición de reintento transitorio en un solo if:
           `if [ "$transient_used" -lt "$TALOS_TRANSIENT_RETRIES" ] && python3 "$REPO_ROOT/scripts/classify_pi_result.py" --is-transient "${final_reason:-}"; then ... else break; fi`
           (validar antes de entrar que `TALOS_TRANSIENT_RETRIES` sea numérico con case bash `''|*[!0-9]*) TALOS_TRANSIENT_RETRIES=0 ;;` junto a los defaults de C-15 o al inicio del loop).
         - Cuerpo de reintento:
           - `rm -f "$summary_final"` (liberar summary temporal previo; **NO** borrar `prompt_file` — es indispensable para reintentar con el mismo prompt).
           - `transient_used=$((transient_used + 1))`
           - `log "MODELO: iter $i reintento transitorio $transient_used/$TALOS_TRANSIENT_RETRIES tras $final_reason (mismo prompt)"`
           - Backoff: `delay=$((5 * (1 << (transient_used - 1))))` (5, 10, 20… acotado con `[ "$delay" -gt 30 ] && delay=30`), dormir en pasos de 1 s: bucle `for ((s = 0; s < delay; s++)); do [ -f "$campaign/STOP" ] && break; sleep 1; done`.
           - Si apareció `$campaign/STOP` durante el backoff → `pi_failed` se maneja como corte por STOP: romper el `while` y salir del `for` principal sin marcar `BLOCKED` extra (poner flag `stop_requested=1` o simplemente `break 2` si ambos loops son `while`/`for` anidados — documentar usar `break 2` solo si el contexto exacto son esos 2 loops; más seguro y legible: poner variable `stop_during_retry=0`, salir del while y comprobar antes del bloque `pi_failed == 1` `if [ "$stop_during_retry" -eq 1 ]; then break; fi` del loop principal de iteraciones para que no caiga en `STATUS=BLOCKED` por error de modelo tras `STOP` del usuario).
         - Al volver a entrar al `for pair` en el nuevo intento del `while`, resetear las variables acumuladoras de pasada anterior: `attempt=0`, `summary_final=""`, `pi_failed=0`, `final_reason=""`, `last_failure_reason=""` (¡imprescindible! si no se resetea `pi_failed=0` y `summary_final=""` al inicio de cada pasada del `while`, una pasada exitosa podría heredar `pi_failed=1` o un `summary_final` viejo — especificar esta línea de reset **como primera línea dentro del `while :; do`**).
       - Fuera del `while` (solo en la pasada final, no en cada reintento):
         - `summary="$summary_final"`, `rc="$final_rc"`, `raw_tail="$final_raw_tail"`, `after_stats=...`, `record_iteration.py`, `rm -f "$summary" "$prompt_file"` y línea `RUNMETA` (`... transient_retries=$transient_used` añadido a una línea extra o al final de la línea `iter=` existente para registrar cuántos reintentos transitorios hubo).
         - En `if [ "$pi_failed" -eq 1 ]`: conservar bloqueo actual pero mensaje `BLOCKERS "$final_reason (cadena de $attempt_total modelo(s) agotada tras $transient_used reintentos transitorios; ver $LOG)"` y `break` (no olvidar que `summary` ya fue borrado por `rm -f "$summary"` línea 944 antes del `if` — está bien porque `final_reason` ya está en variable, igual que hoy).
   - **D) Veredicto `PIVOT` de `progress_guard.py` (líneas ~971–988):**
     - En `case "${p_verdict:-}"` añadir rama `PIVOT)` junto a `BLOCK)` y `WARN)`:
       - `pv_msg=$(python3 "$REPO_ROOT/scripts/pivot_review.py" "$campaign" --kind noprogress --subject "${p_phase:-$(grep -m1 '^PHASE:' "$campaign/STATE.md" 2>/dev/null | cut -d: -f2- | xargs || true)}" --detail "${p_streak:-?} iteraciones sin VERIFIED" 2>>"$LOG")`; `pv_rc=$?`
       - Si `[ "$pv_rc" -eq 0 ]`: `log "NO-PROGRESO: pivot automático en vez de BLOCKED (${p_streak} sin VERIFIED; $pv_msg)"` (no toca `STATUS`, no hace `break`).
       - Si `[ "$pv_rc" -ne 0 ]` (tope de pivotes alcanzado → rc 10, o error): ejecutar exactamente el mismo código de bloqueo que la rama `BLOCK)` (`state_set.py STATUS BLOCKED`, `BLOCKERS "SIN_PROGRESO: ${p_streak:-?} iteraciones sin VERIFIED (pivot no disponible: ${pv_msg:-rc=$pv_rc})"`, `NEXT "SIN_PROGRESO ... ¿reviso cobertura/cambio de primitiva o aportás una pista concreta?"`, `log "STOP: ..."` y `break`). Para no duplicar código bash largo, definir función `block_for_no_progress` o reutilizar una variable `p_force_block=1` compartida por `BLOCK` y `PIVOT` fallido (cualquier forma clara y simple está bien; especificar que comparta la misma escritura de `STATUS/BLOCKERS/NEXT`).
   - **E) Veredicto `PIVOT` de `family_guard.py` (líneas ~990–1003):**
     - Tras `read -r f_verdict f_family f_fails`, soportar `PIVOT)` además de `BLOCK`:
       - Buscar intent OPEN de la familia (comando python read-only):
         `open_iid=$(python3 -c 'import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); from campaign_lib import read_table, TableError
try:
    _, rows = read_table(Path(sys.argv[2]) / "INTENTS.md")
    print(next((r[0] for r in rows if len(r) > 9 and r[1] == "OPEN" and r[9] == sys.argv[3]), ""))
except Exception:
    print("")' "$REPO_ROOT/scripts" "$campaign" "$f_family")`
         (Mejor en una sola línea sin saltos de línea en `python3 -c` o usando list comprehension limpia para evitar problemas de quoting en bash — especificar implementar como one-liner con `try` envolvente en función o simplemente sin try porque `family_guard` ya leyó la tabla OK justo antes; simple one-liner con `next(...)` y `2>>"$LOG" || open_iid=""`).
       - Si `[ -n "$open_iid" ]`: `python3 "$REPO_ROOT/scripts/campaign_state.py" --campaign "$campaign" intent drop "$open_iid" >>"$LOG" 2>&1 || log "AVISO: pivot no pudo dropear $open_iid"` (notar orden exacto de CLI: `--campaign` antes de `intent`).
       - `pv_msg=$(python3 "$REPO_ROOT/scripts/pivot_review.py" "$campaign" --kind family --subject "$f_family" --detail "${f_fails:-?} fallos en familia" 2>>"$LOG")`; `pv_rc=$?`
       - Si `pv_rc == 0`: `log "FAMILIA: pivot automático en familia $f_family en vez de BLOCKED ($pv_msg)"` y no cambiar `STATUS`.
       - Si `pv_rc != 0`: misma escritura `STATUS=BLOCKED` / `BLOCKERS "FAMILIA_AGOTADA: $f_family (...)"` / `NEXT` y `break` que hoy hace `BLOCK` (compartir bloque bash).
     - `family_guard.py` y `progress_guard.py` reciben por entorno las variables `TALOS_*` ya exportadas por C-15 (`export` global de C-15 las cubre a todos los subprocesos python).
   - **F) Orden final de `run.sh` (líneas 1027–1029):**
     - Sustituir las 3 líneas finales actuales por exactamente estas 3, en este orden:
       1. `log "=== fin $(date -Is) ==="`
       2. `python3 "$REPO_ROOT/scripts/analyze.py" "$campaign" >/dev/null 2>&1 || true`
       3. `log "análisis actualizado: $campaign/ANALYSIS.md (postmortem: $campaign/POSTMORTEM.md)"`
     - Justificación para el ejecutor (no cambiar): al escribir `=== fin` antes de correr `analyze.py`, `scan_run_windows` encuentra el par `start`/`fin` cerrado; la línea `análisis actualizado` posterior empieza por `análisis` y no matchea `^=== fin ` ni `^=== run `, por lo que no altera el cómputo.
3. **Manejo de errores:**
   - Ningún script auxiliar nuevo (`hypothesis_guard`, `pivot_review`, `classify_pi_result`) puede abortar el loop por exit code inesperado (todos se capturan con `rc` local o `|| true` donde corresponda). `run.sh` sigue sin `set -e`.
   - `campaign_state.py intent drop` que falla por integridad solo deja un `AVISO` en log; si tras un pivot quedó una intención OPEN de la misma familia, la siguiente iteración corre validación normal (`validate.py`) y `PIVOT_REVIEW.md` ya instruyó no continuarla (y para el caso `family`, además el modelo la cerrará o el guard volverá a contarla). Para robustez extra opcional en el mismo contrato: si tras intentar drop sigue existiendo `OPEN` en esa familia, `state_set.py STATUS RUNNING` no hace falta porque nunca cambió a BLOCKED; dejar log de aviso.
   - Tiempos de sleep de backoff interrumpibles por `STOP` como se especificó.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_run_pivot.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_run_transient.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_run_loop.py' -v`
   - `bash -n scripts/run.sh`
   - `shellcheck -S error scripts/run.sh`
   - `make lint`
   - Diseño de `tests/test_run_pivot.py` (patrón fake Pi de `tests/test_run_loop.py`, leyendo antes ese archivo para ver cómo construyen el fake Pi que muta estado en cada iteración — en `test_run_loop.py` usan fake Pi simple `exit 0` para no-progreso; para familia necesitamos que fake Pi ejecute un script Python helper que use `campaign_state.py`/`campaign_lib` o escriba filas en `INTENTS.md` y `FACTS.md` conservando manifiesto con `state_integrity.py snapshot` que ya corre `run.sh` antes de Pi):
     - Caso pivot de familia: env `TALOS_FAMILY_FAIL_MODE=strict`, `TALOS_FAMILY_FAILS=2`, `TALOS_FAMILY_EXHAUST_ACTION=pivot`, `TALOS_PIVOT_MAX=2`, `MAX_ITERS=6`. Fake Pi (script Python invocado por el fake `pi`) en la iteración 1 crea intent `I-001` familia `fam-muerta` + hecho FAILED, en iteración 2 añade otro FAILED y cierra `I-001` DONE (2 fallos → `family_guard` strict emite `PIVOT` tras iter 2). Verificar: tras iter 2 el harness NO pone `STATUS=BLOCKED` por familia; si dejó un intent OPEN de esa familia lo dropeó; y el prompt de la iteración 3 (registrado por fake Pi copiando su último argumento de prompt a un archivo de captura del test) contiene `# PIVOT OBLIGATORIO DEL HARNESS`. (Alternativa más sencilla de fake Pi para `progress_guard`: usar directamente el camino `noprogress` `PIVOT` que no requiere que fake Pi escriba tablas — fake Pi `exit 0` sin tocar estado, con `TALOS_NO_PROGRESS_WARN=2`, `TALOS_NO_PROGRESS_BLOCK=2`, `TALOS_NOPROG_EXHAUST_ACTION=pivot`, `TALOS_PIVOT_MAX=2`, `MAX_ITERS=6`. En iter 2 `progress_guard` devuelve `PIVOT` → no `BLOCKED`; el prompt de iter 3 contiene `# PIVOT OBLIGATORIO DEL HARNESS`. Tras 2 pivotes seguidos sin VERIFIED, el siguiente agotamiento alcanza el 3er pivot consecutivo > `TALOS_PIVOT_MAX=2` → `pivot_review` devuelve exit 10 y `run.sh` sí marca `STATUS=BLOCKED` antes de `MAX_ITERS`. **Implementar ambos tests: este de noprogress (muy robusto, sin tocar tablas a mano) y uno de family con helper Python de estado.**)
     - `tests/test_run_transient.py`: fake Pi bash que guarda contador de llamadas en un archivo en `CAMPAIGNS_DIR`: en llamada 1 imprime en stdout líneas JSONL válidas terminadas en `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"fallo red"}],"stopReason":"error","errorMessage":"Connection error: getaddrinfo EAI_AGAIN api.venice.ai"}}` (o simplemente texto no-JSON `Connection error: EAI_AGAIN` + exit 1 — más simple y fiable: imprimir `Connection error: getaddrinfo EAI_AGAIN` a stdout y `exit 1`, `pi_runner` mete la línea en `raw_lines`/`raw_tail` y `summary.rc=1` → `classify` regla 6 la detecta como `API_TRANSIENT`). En llamada 2: `exit 0` sin cambiar estado (con `MAX_ITERS=1` para que tras la iteración 1 termine sin correr más iteraciones). Con `TALOS_TRANSIENT_RETRIES=2` y `MAX_ITERS=1` → el fake Pi se llamó **2 veces**, `STATUS` queda `RUNNING` (no `BLOCKED` por `API_TRANSIENT`), y `RUNMETA` tiene `transient_retries=1`. Con `TALOS_TRANSIENT_RETRIES=0` → fake Pi se llamó **1 vez** y `STATUS` queda `BLOCKED`. (Nota: `run.sh` línea 304 en modo no-dry-run comprueba `command -v "$PI_BIN"` y ejecuta `"$PI_BIN" auth check` y `"$PI_BIN" --version` — el fake Pi debe responder 0 a `auth check` y `--version` igual que `FAKE_PI` de `test_run_env.py`, y solo contar ejecuciones cuando recibe `--mode json` o primer argumento de prompt; leer `test_run_env.py` líneas 30–50 para el patrón exacto de detección de llamada Pi real vs auth.)
5. **Restricciones:**
   - NO mover ni alterar el bucle YOLO de `validate.py`/`approve_gate.py` (líneas ~624–646) ni `close_check` de inicio de iteración (líneas ~577–597).
   - NO tocar `state_integrity.py snapshot` ni `before_stats` (se toma 1 vez por iteración antes de los intentos/reintentos).
   - NO permitir reintentos transitorios para `API_AUTH`, `API_BUDGET` ni `PI_ERROR` (solo `is_transient`: `MODEL_STALL`, `TIMEOUT`, `API_TRANSIENT`). El failover entre modelos de la cadena sigue ocurriendo para cualquier `reason` no vacía igual que antes.
   - NO borrar `prompt_file` dentro del bucle de reintentos (solo tras salir definitivamente del while de la iteración).

---

### C-18 — `v1_preflight.py`: validación formal de corrida V1

1. **Archivo exacto a crear o modificar:**
   - Crear: `scripts/v1_preflight.py` (ejecutable `chmod +x`).
   - Crear (tests): `tests/test_v1_preflight.py`
2. **Esquema de datos y reglas:**
   - Marcador de corrida: `logs/v1-run.json`, estructura exacta:
     ```json
     {
       "started_at": "2026-12-26T12:00:00-06:00",
       "commit": "<sha git rev-parse HEAD>",
       "aggressive": 5,
       "config": {
         "PI_PROVIDER": "venice",
         "PI_MODEL": "...",
         "PI_THINKING": "medium",
         "TALOS_AGGRESSIVE": "5",
         "TALOS_CAMPAIGN_BUDGET_TOKENS": "45000000",
         "TALOS_CAMPAIGN_BUDGET_USD": "0",
         "TALOS_PROOF_GATE": "enforce",
         "TALOS_ROOT_SVC_GATE": "enforce",
         "TALOS_RECON_GATE": "enforce"
       }
     }
     ```
     (Las 9 claves de `config` en ese orden exacto de diccionario.)
   - Constante `CONFIG_KEYS = ("PI_PROVIDER", "PI_MODEL", "PI_THINKING", "TALOS_AGGRESSIVE", "TALOS_CAMPAIGN_BUDGET_TOKENS", "TALOS_CAMPAIGN_BUDGET_USD", "TALOS_PROOF_GATE", "TALOS_ROOT_SVC_GATE", "TALOS_RECON_GATE")` exportada.
   - `def check_v1_config(campaign: Path, environ: Mapping[str, str], repo_root: Path | None = None) -> dict: ...`
     - `repo_root` default: `Path(__file__).resolve().parent.parent` (para tests inyectar el repo temporal git).
     - Retorno: `{"ok": bool, "errors": list[str], "fresh_start": bool, "commit": str, "config": dict[str, str], "aggressive": int}`.
     - Construir `config` = `{k: str(environ.get(k, "")) for k in CONFIG_KEYS}`. Construir `aggressive` = entero de `config["TALOS_AGGRESSIVE"]` (`try int` except → `0`, valor inválido añade error `TALOS_AGGRESSIVE inválido para V1`).
     - Errores de configuración (se acumulan todos, no cortar en el primero):
       - `TALOS_PROOF_GATE != "enforce"` → error
       - `TALOS_ROOT_SVC_GATE != "enforce"` → error
       - `TALOS_RECON_GATE != "enforce"` → error
       - `TALOS_RECON_AUTO != "safe"` → error
       - `TALOS_SCOPE_AUTOPROMOTE != "safe"` → error
       - `TALOS_YOLO != "1"` (también aceptar string `"1"` únicamente — en `run.sh` se exporta `0` o `1`, así que exigir `"1"` es exacto) → error `V1 requiere --yolo (TALOS_YOLO=1)`
       - Presupuesto: parsear `tok = int(float(config["TALOS_CAMPAIGN_BUDGET_TOKENS"] or 0))` y `usd = float(config["TALOS_CAMPAIGN_BUDGET_USD"] or 0)` con `try/except (ValueError, TypeError)` → ambos 0 ante error; si `tok <= 0` y `usd <= 0` → error `V1 exige presupuesto de campaña > 0 (TALOS_CAMPAIGN_BUDGET_TOKENS o TALOS_CAMPAIGN_BUDGET_USD)`.
       - `TALOS_PLANNER_WORKER`: debe estar desactivado para V1 oficial según plan (`0` o ausente/vacío; si vale `1`/`true`/`on` → error `V1 oficial requiere planner/worker desactivado`). (Documentar en README en C-25.)
     - Determinar `fresh_start = not (campaign / "logs" / "v1-run.json").is_file()`.
     - Si `fresh_start`:
       - Leer tablas con `campaign_lib.read_table` (si alguna falta o `TableError` → añadir a `errors` y usar `rows=[]` para seguir acumulando errores sin traceback):
         - `HINTS.md` debe tener 0 filas → si no, error.
         - `INTENTS.md` debe tener 0 filas → si no, error `campaña no fresca: ya hay intenciones`.
         - `FACTS.md`: permitir `len(rows) == 0` o (`len(rows) == 1` y `rows[0][0] == "F-001"`); otro caso → error `campaña no fresca: FACTS.md ya tiene hechos previos`.
         - En `loot/`: si existe algún archivo `*.txt` con `is_file()` y tamaño `> 0` → error `loot/ ya contiene flags o txt previos`.
         - `STATE.md` `read_state` `STATUS` debe empezar por `RUNNING` → si no, error.
       - Git en `repo_root` (helper interno `_git(repo_root, *args)` con `subprocess.run(["git", "-C", str(repo_root), *args], capture_output=True, text=True, timeout=10)`):
         - `commit`: `rev-parse HEAD` (`check=False`); si `returncode != 0` o salida vacía → `errors.append("V1 requiere repo git con commit")` y `commit = ""`.
         - `status --porcelain`: si `returncode != 0` o `stdout.strip() != ""` → `errors.append("V1 formal requiere working tree git limpio (commit pendientes antes de iniciar)")`. (`OSError` o `subprocess.TimeoutExpired` → capturar y añadir a `errors`.)
     - Si **no** `fresh_start` (reanudación con sello existente):
       - Leer `old = json.loads(...)` (`try/except` → si JSON corrupto, añadir error `logs/v1-run.json corrupto` y no comparar más). Si es dict:
         - Para cada `k` en `CONFIG_KEYS`: `old_val = str((old.get("config") or {}).get(k, ""))`; si `old_val != config[k]` → `errors.append(f"config V1 cambió en reanudación: {k} (antes {old_val}, ahora {config[k]})")` (regla 4 del plan V1: solo reinicios con la misma configuración).
         - `commit = str(old.get("commit") or "")` para mantener el commit original en el sello/métricas; `aggressive = int(old.get("aggressive", aggressive) or aggressive)` (protegido con try).
     - `ok = (len(errors) == 0)`. Retornar el dict.
   - `def write_v1_marker(campaign: Path, result: dict, environ: Mapping[str, str]) -> None: ...`
     - Si `not result.get("ok")` → no hacer nada.
     - Si `not result.get("fresh_start")` y `logs/v1-run.json` ya existe → no hacer nada (preservar sello original).
     - Escribir con `campaign_lib.write_text_atomic` el JSON con `started_at = datetime.now().astimezone().isoformat(timespec="seconds")`, `commit = result["commit"]`, `aggressive = result["aggressive"]`, `config = result["config"]` (indent=2, `ensure_ascii=False`, newline final).
   - `main() -> int` (`argparse`):
     - Posicional `campaign`, flag `--write` (`store_true`).
     - `campaign` no existe o no directorio → `stderr`, `return 2`.
     - `result = check_v1_config(campaign, os.environ)`; si `args.write` → `write_v1_marker(campaign, result, os.environ)` (proteger `write_v1_marker` con `try/except OSError` → error en lista `result["errors"]` y `ok=False`).
     - Para cada error en `result["errors"]`: imprimir `f"ERROR: {err}"` a `stderr`. Si `ok` imprimir `"V1 PREFLIGHT OK"` a `stdout`. Retornar `0` si `ok` si no `1`.
3. **Manejo de errores:**
   - `subprocess` git ausente / sin permisos / timeout → error agregado a `errors` (exit 1, fail-closed en primera corrida V1; nunca traceback).
   - Tablas ausentes o mal formadas → error en `errors` (exit 1), nunca crash.
   - No reintentos de red ni git. No modifica `STATE.md`, `TARGET.md` ni `HINTS.md`.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_v1_preflight.py' -v`
   - `python3 -m py_compile scripts/v1_preflight.py`
   - Tests (con fixtures de campaña creadas vía plantillas `new-target.sh` en `tempfile` y `repo_root` temporal con `git init` + commit inicial limpio — configurar `git -c user.email=... -c user.name=... commit` para no depender del gitconfig global del host):
     (a) env V1 válida + fresh campaign → `ok=True`, `write_v1_marker` crea `logs/v1-run.json`;
     (b) `budget` en 0/0 → `ok=False` (exit CLI 1);
     (c) sin `TALOS_YOLO=1` o con `proof_gate=warn` → `ok=False`;
     (d) `HINTS.md` con 1 fila o `INTENTS.md` con 1 fila o archivo sucio en git temporal (`dirty`) → `fresh_start` `ok=False`;
     (e) segunda llamada simulando reanudación con `PI_MODEL` distinto → `ok=False` (`config V1 cambió`), y con misma `config` (aunque ya haya `INTENTS` y `FACTS` nuevos de la propia corrida) → `ok=True`.
5. **Restricciones:**
   - NO usar el git real de TALOS dentro de `tests/test_v1_preflight.py` (siempre pasar `repo_root` temporal en tests). La CLI `main()` sí usa el `repo_root` real del repo (porque en producción valida el harness real).
   - NO correr `proof_gate.evaluate` sobre hechos en el preflight de arranque (en fresh start aún no hay hechos de exploit; el `proof_gate` corre en el loop y en `close_check`).

---

### C-19 — Integración `--v1` en `run.sh` y `talos`, con `--help` actualizado

1. **Archivo exacto a crear o modificar:**
   - Modificar: `scripts/run.sh` (bucle de opciones, `usage()`, bloque `--yolo`, append `CONFIG_VARS`, defaults/exports, y preflight previo a `--dry-run`). Ejecutar después de C-15 y C-17.
   - Modificar: `scripts/talos` (cabecera, `usage()`, bucle `case`). Ejecutar después de C-16.
   - Crear (tests): `tests/test_run_v1.py`
2. **Cambios exactos:**
   - `scripts/run.sh`:
     - Añadir línea nueva junto a los `CONFIG_VARS+=(...)` previos: `CONFIG_VARS+=(TALOS_PROFILE)` (así `harness.env` también puede fijarla si se desea, y caller env gana).
     - Default tras bloque de defaults de C-15: `TALOS_PROFILE="${TALOS_PROFILE:-standard}"` y exportarla (`export TALOS_PROFILE`).
     - `usage()`:
       - Añadir línea de uso: `  run.sh --v1 --yolo --aggressive 5 <IP> [nombre]  perfil formal V1 (gates enforce + presupuesto obligatorio)`
       - Añadir en descripción de opciones/variables: `--v1: activa perfil V1 (equivale a TALOS_PROFILE=v1). Exige --yolo y TALOS_CAMPAIGN_BUDGET_TOKENS o TALOS_CAMPAIGN_BUDGET_USD > 0; fuerza TALOS_PROOF_GATE=enforce, TALOS_ROOT_SVC_GATE=enforce, TALOS_RECON_GATE=enforce, TALOS_RECON_AUTO=safe y TALOS_SCOPE_AUTOPROMOTE=safe, y verifica campaña fresca (o reanudación de la misma config V1), 0 pistas humanas y git limpio. Planner/worker queda en su default off.`
     - En bucle `while [ $# -gt 0 ]` añadir: `--v1) TALOS_PROFILE=v1; shift ;;`. (Añadir `--v1` **solo** como ese nombre exacto.)
     - En bloque posterior al parseo de flags (junto a `if [ "$YOLO" -eq 1 ] ...` líneas ~266–275): si `[ "$TALOS_PROFILE" = "v1" ]` → asignar y exportar:
       - `TALOS_PROOF_GATE=enforce`
       - `TALOS_ROOT_SVC_GATE=enforce`
       - `TALOS_RECON_GATE=enforce`
       - `TALOS_RECON_AUTO=safe`
       - `TALOS_SCOPE_AUTOPROMOTE=safe`
       - Nota de orden: ubicar este `if` **después** de los `if [ "$YOLO" -eq 1 ]` que asignan `TALOS_SCOPE_AUTOPROMOTE`/`TALOS_RECON_AUTO` para que `safe` de V1 quede aplicado limpio y los `export` posteriores exporten los valores nuevos. Si `TALOS_PROFILE` viene por env (`TALOS_PROFILE=v1` sin `--v1` flag), aplica igual el mismo bloque.
     - Llamada a `v1_preflight.py`: ubicar **antes** de `if [ "$DRY_RUN" -eq 1 ]` (línea ~442) y después de toda la configuración de entorno, pero también antes de escribir bloque inicial de `RUNMETA` de `DRY_RUN=0` (para que un preflight fallido salga limpio con exit 2 sin gastar tokens ni escribir cabecera RUNMETA de corrida inválida — ubicarla justo antes de `if [ "$DRY_RUN" -eq 0 ]; then` que empieza en línea ~412, pero tras la resolución de `campaign` y tras la resolución del perfil `--aggressive` de C-15 para que `TALOS_AGGRESSIVE` ya tenga su valor efectivo en `environ`):
       - Si `[ "$TALOS_PROFILE" = "v1" ]`:
         - Construir `V1_ARGS=("$campaign")`; si `[ "$DRY_RUN" -eq 0 ]` → `V1_ARGS+=(--write)` (`if` explícito).
         - Ejecutar `python3 "$REPO_ROOT/scripts/v1_preflight.py" "${V1_ARGS[@]}"`. Si rc != 0 → `echo "ERROR: preflight V1 falló (ver líneas ERROR anteriores)" >&2; exit 2`.
       - Añadir en salida `--dry-run` línea `echo "profile=$TALOS_PROFILE"`, y en `RUNMETA` (dentro del bloque `DRY_RUN=0`) línea `printf '%s | profile=%s\n' "$(date -Is)" "$TALOS_PROFILE" >> "$RUNMETA"`.
   - `scripts/talos`:
     - Cabecera y `usage()`:
       - Añadir en `uso:` línea `talos --v1 --YOLO --ip <IP> --name <nombre>   corrida formal V1 sin pistas (exige presupuesto env)` y en `flags:` línea `  --v1               perfil formal V1 (fuerza gates enforce y preflight; requiere --YOLO y presupuesto tokens/usd > 0)`.
     - En bucle `while [ $# -gt 0 ]` añadir: `--v1) MODE_ARGS+=(--v1); shift ;;` (pasa `--v1` a `run.sh` en `MODE_ARGS`, que lo parsea igual antes de los posicionales IP/nombre). Usar `MODE_ARGS+=(--v1)` es limpio y no requiere `export` extra.
   - Verificar que `--help` de `run.sh` y de `talos` ya incluyen **ambas** `--aggressive` (de C-15/C-16) y `--v1` (de C-19).
3. **Manejo de errores:**
   - `--v1` sin `--yolo`/`--YOLO` → `TALOS_YOLO` sigue `"0"` → `v1_preflight` falla (`TALOS_YOLO != "1"`), `run.sh` imprime error y sale con `exit 2` antes de cualquier llamada a Pi.
   - `--v1` con presupuesto `0`/`0` → preflight exit 1 → `run.sh` exit `2`.
   - `--v1 --dry-run` corre preflight **sin** `--write` → valida config y frescura y git limpio, imprime `V1 PREFLIGHT OK` y **no** crea `logs/v1-run.json` (se puede repetir el dry-run sin ensuciar la frescura).
   - Al lanzar la corrida real (`DRY_RUN=0`) se pasa `--write` y se crea el sello `logs/v1-run.json` solo si todo pasa. En reanudaciones posteriores con `--v1` (`run.sh` resume o `talos --v1 --name ...`), `fresh_start=False` y `v1_preflight` exige la misma `config` y ya no exige `INTENTS` vacíos.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_run_v1.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_v1_preflight.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_talos_cli.py' -v`
   - `bash -n scripts/run.sh scripts/talos`
   - `shellcheck -S error scripts/run.sh scripts/talos`
   - `make lint`
   - Tests en `test_run_v1.py` (repo copiado sin `harness.env` a temp, `git init` + `git add` + `git commit` limpio en la **copia** temporal del repo con `git -c user.name=t -c user.email=t@t commit` — notar que `run.sh` usa `git -C "$REPO_ROOT" status --porcelain` para `RUNMETA` y `v1_preflight` usa `Path(__file__).parent.parent` que apunta a la copia temporal del repo, así ambos ven git limpio):
     (a) `bash scripts/run.sh --help` contiene `--v1` y `--aggressive`; `bash scripts/talos --help` contiene `--v1` y `--aggressive`.
     (b) `--v1 --yolo --dry-run` con env `TALOS_CAMPAIGN_BUDGET_TOKENS=45000000` → exit 0, stdout contiene `profile=v1`, `proof_gate=enforce`, `root_svc_gate=enforce`, y **no** se creó `logs/v1-run.json`.
     (c) `--v1 --yolo` **sin** `--dry-run` (con `PI_BIN` fake como en `test_run_env.py` y `MAX_ITERS=0`? `MAX_ITERS=0` haría saltar el `for` sin llamar a Pi — pero línea 1013 chequea `"$i" -gt "$MAX_ITERS"` con `i` sin definir bajo `set -u`? No usar `MAX_ITERS=0`; usar `MAX_ITERS=1` con fake Pi que solo duerme/sale 0 sin mutar estado o usa `STOP` — mejor testar corrida real solo a nivel de preflight llamando `v1_preflight.py --write` en C-18, y en `run.sh` para probar creación del sello con fake Pi usar `MAX_ITERS=1` y fake Pi que crea archivo `STOP` en la carpeta de campaña para terminar limpio en la primera iteración sin estado raro). Verificar que existe `logs/v1-run.json` tras correr `--v1 --yolo` real con fake Pi OK.
     (d) `--v1` sin `--yolo` (aunque `--dry-run` y con presupuesto) → exit 2.
     (e) `--v1 --yolo` sin presupuesto → exit 2.
     (f) `talos --v1 --YOLO --ip ... --aggressive 5 --dry-run` con presupuesto → exit 0 y `profile=v1`.
5. **Restricciones:**
   - NO cambiar `TALOS_PLANNER_WORKER` ni `TALOS_BASH_SANDBOX` dentro de `--v1` (deben quedar en su default `0`/`off`; `v1_preflight` rechaza planner=1).
   - NO tocar `scripts/close_check.py` ni `scripts/proof_gate.py`: `run.sh` exporta `TALOS_PROOF_GATE=enforce` y eso ya hace que `close_check.py` y `proof_gate.py` apliquen enforce en toda la corrida V1.
   - NO modificar el chequeo global `make verify` ni `harness.env` real.

---

### C-20 — Playbook `x11-pivot.md` validado y enlazado en el catálogo

1. **Archivo exacto a crear o modificar:**
   - Crear: `framework/playbooks/x11-pivot.md`
   - Modificar: `framework/playbooks/README.md` (solo línea nueva bajo `## Índice`)
   - Crear (tests): `tests/test_playbooks.py`
2. **Contenido/esquema exacto de `x11-pivot.md`:**
   - Título inicial: `# Playbook — Pivot por servidor X11 local sin autenticación`
   - Párrafo introductorio corto (2–3 líneas): patrón genérico de laboratorio Linux donde un usuario de servicio (p. ej. usuario de base de datos o web sin shell interactivo) alcanza un display X11 local abierto que pertenece a otro usuario con más privilegios/grupos. Material validado en caja HTB en 2026-12. Sin IPs reales ni nombres de máquina de HTB ni flags.
   - Secciones en este orden exacto (exigidas por formato fijo de `playbooks/README.md`):
     - `## Huella` — bullets de detección (1 llamada script en target): sockets `/tmp/.X11-unix/X*` y permisos `777`; `ps -eo user,pid,args` buscando `Xorg`/`X`/`xinit`/`openbox`/window managers y procesos de sesión del usuario objetivo; prueba de conexión X11 sin cookie (setup reply success o herramienta `xdpyinfo`/`xwininfo -root` con `DISPLAY=:N` sin `XAUTHORITY` — anotar que `-nolisten tcp` solo bloquea TCP, no socket Unix local); identificar grupos del dueño de la sesión con `id <usuario>` y si escribe archivos consumidos por root.
     - `## Rutas` — bullets: `/tmp/.X11-unix/X<n>`, variable `DISPLAY=:<n>`, `~/.config/openbox/menu.xml` del usuario de la sesión (si es legible) para conocer la etiqueta exacta del ítem de terminal y su comando (o menús de aplicaciones equivalentes), binarios candidatos a verificar con `command -v` (`xterm`, `x-terminal-emulator`, `lxterm`, `urxvt`), y helpers disponibles en el sistema (`python3` con `ctypes` libX11/libXtst si no están `xdotool`/`wmctrl` — comprobar con `command -v` antes de asumirlos instalados).
     - `## Vectores probados (validado en caja HTB, 2026-12)` — tabla markdown con header exacto `| vector | resultado | evidencia |` y filas genéricas (sin rutas de una única box como nombres fijos — usar `/opt/<app>/data/...` o descripción):
       1. Conexión X11 sin auth desde usuario servicio → setup reply success y acceso a ventanas del servidor (`evidencia`: salida de script de setup X11 en `notes/`).
       2. Leer configuración de menú Openbox del usuario objetivo (`menu.xml`) y sesión gráfica activa → identifica comando real de terminal (`x-terminal-emulator` / `xterm`) sin adivinar (`notes/`).
       3. Iconizar ventana fullscreen (`XIconifyWindow` o cambio de estado EWMH `_NET_WM_STATE_HIDDEN` según corresponda al WM) + apertura de root-menu de Openbox en escritorio raíz + clic/tecleo sobre ítem de terminal con XTEST → lanza terminal ejecutándose con el `uid` del usuario de la sesión (`id` impreso en terminal / archivo de salida).
       4. Inyectar comando en la terminal vía XTEST tecleando un comando corto que decodifica base64 a fichero `.py` y lo ejecuta (payload completo en archivo, no stdin compartido) → ejecución fiable de script largo con comillas/SUID sin corrupción por stdin.
       5. Como usuario de grupo escritor, escribir input del trigger root (`.path` `PathModified`) con inyección eval controlada (`VAR=$(comando);<campo_esperado>`) → servicio oneshot root crea bash SUID y lectura de flags (referenciar patrón genérico `.path`/oneshot y orden correcto de comandos SUID).
   - `## Privesc conocida` — explicación del patrón de elevación en 4 pasos: (1) identificar trigger root que lee archivo/variable (`systemctl list-unit-files`/`list-units` de tipo `.path`/`.timer` y lectura de `ExecStart` y scripts); (2) leer script root buscando `eval`, expansión sin validar o concatenación shell; (3) determinar a qué usuario/grupo pertenece el archivo y si nuestro usuario actual puede escribirlo o necesitamos pivotar a la sesión X11 de un usuario del grupo; (4) payload que deja prueba de efecto independiente (SUID bash + `stat` + ejecución con `-p -c id` mostrando `euid=0`), recordando `PROOF:` y `close_check`.
   - `## Gotchas` — exactamente estos 5 bloques explicados con detalle operativo suficiente para no volver a tropezar:
     1. **stdin compartido (`python3 -` prohibido dentro de shell/PTY):** al lanzar `sh -c "python3 - ..."` o teclear en una terminal interactiva, tanto el shell como `python3 -` leen del mismo stdin y python consume líneas del script o del siguiente comando. Solución validada: codificar el script en base64 en una línea (`python3 -c "import base64;open('/tmp/p.py','wb').write(base64.b64decode('...'))"`) o transferir por canal RCE previo y ejecutarlo como `python3 /tmp/p.py arg1 arg2` con argumentos, nunca leyendo código por stdin.
     2. **`translate_coords` y coordenadas:** documentar que la función Xlib recibe ventana origen y ventana destino (`XTranslateCoordinates(display, w, root, x, y, &rx, &ry, &child)` convierte punto relativo a `w` en coordenadas de `root`); invertir `w` y `root` produce offsets equivocados. Recomendación: obtener geometría de ventanas con `xwininfo -root -tree` y trabajar con coordenadas raíz absolutas (`rx, ry`) comprobadas antes del clic XTEST, e iconificar/ocultar antes la ventana fullscreen que tapa el escritorio.
     3. **`chown` limpia `chmod 4755`:** en Linux, `chown` sobre un ejecutable elimina los bits set-user-ID/set-group-ID. Orden correcto validado: `rm -f /tmp/<suid> && cp /bin/bash /tmp/<suid> && chown root:root /tmp/<suid> && chmod 4755 /tmp/<suid>`. Verificación independiente obligatoria: `stat -c '%A %U:%G' /tmp/<suid>` debe mostrar `-rwsr-xr-x root:root` y `/tmp/<suid> -p -c id` debe mostrar `euid=0` (sin `-p` bash puede dropear privilegios).
     4. **Fullscreen y menú Openbox:** Firefox/kiosk en fullscreen puede quedar por encima del root-menu; iconificar primero (`XIconifyWindow` sobre la ventana toplevel o EWMH `_NET_WM_STATE` con cliente message a root `_NET_WM_STATE` / `_NET_ACTIVE_WINDOW` según WM) y hacer clic sobre el fondo del escritorio raíz (sin ventana encima) para abrir root-menu; preferir atajos de teclado del WM o navegación del menú leído de `menu.xml` si las coordenadas del menú varían.
     5. **Espera y re-disparo del trigger `.path`:** `systemd.path` (`PathModified=`) reacciona a eventos de modificación/cierre de escritura sobre el archivo. Tras escribir el contenido malicioso en el archivo real (no solo en un temporal que luego no reemplace limpio), esperar con polling acotado (p. ej. hasta 20–30 s, chequeando cada 1 s la existencia del binario SUID o artefacto esperado, sin reescribir en bucle rápido que retrase o solape la lectura del oneshot). Si falla el primer intento por sintaxis del payload, corregir y reescribir asegurando cambio real de contenido/mtime.
**Enlace en `framework/playbooks/README.md` (parte del punto 2):** bajo `## Índice`, al final de la lista existente, añadir exactamente:
   `- [x11-pivot.md](x11-pivot.md) — pivot por X11 local sin auth (XTEST/EWMH, Openbox, gotchas stdin/coordenadas/SUID)`
3. **Manejo de errores:** N/A (archivos Markdown), garantizado por test estructural.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_playbooks.py' -v`
   - Tests de `test_playbooks.py`:
     (a) `x11-pivot.md` contiene las 5 cabeceras exactas (`## Huella`, `## Rutas`, `## Vectores probados (validado en caja HTB, 2026-12)`, `## Privesc conocida`, `## Gotchas`) en ese orden en el texto y la tabla de vectores tiene al menos 4 filas de datos;
     (b) `framework/playbooks/README.md` contiene `[x11-pivot.md](x11-pivot.md)`;
     (c) test anti-overfitting (sin literales que disparen el sanitizador): `x11-pivot.md` no matchea la regex `r"\b10\.129\.\d+\.\d+\b"` ni la regex `r"\b[0-9a-fA-F]{32}\b"`, y no contiene el string `dutybound` (case-insensitive).
5. **Restricciones:**
   - NO modificar otros playbooks ni `metodologia.md` en este contrato.
   - NO incluir valores de flags, IPs del target ni nombres reales de rutas específicas como pasos fijos obligatorios (usar placeholders `<...>` para que no se convierta en un script de copiar/pegar de una sola caja).

---

### C-21 — `packagekit.md`: precondiciones de sesión logind y tope de intentos

1. **Archivo exacto a crear o modificar:**
   - Modificar: `framework/playbooks/packagekit.md`
   - Crear (tests): `tests/test_packagekit_playbook.py`
2. **Contenido exacto a añadir:**
   - Insertar nueva sección `## Precondiciones y presupuesto de intentos` **inmediatamente antes** de la línea `## Vectores probados (validado en caja HTB, 2026-12)`. Texto (mantener formato Markdown limpio del archivo, sin mencionar nombres/IPs de boxes):
     - Párrafo de contexto: CVE-2026-41651 (P2TR) es real y el flujo `SIMULATE` + `NONE` en la misma conexión D-Bus está validado, pero su éxito depende de precondiciones de entorno (polkit, backend de paquetes y contexto de sesión del usuario que invoca). No asumir que estar en la versión vulnerable basta para que `postinst` corra como root.
     - Sub-bloque `Chequeo previo en 1 llamada (antes de armar el payload)` con bullets de comandos concretos a ejecutar en target:
       - `id` (usuario y grupos actuales) y `echo "${XDG_SESSION_ID:-sin-xdg}"` + `loginctl list-sessions --no-legend` (y `loginctl show-session <id> -p Type -p Active -p Class` para la sesión del usuario actual si existe). Nota: un proceso de servicio como `postgres`/`www-data` lanzado por systemd suele no tener sesión logind interactiva/local (`Class=user`/`Type=x11`/`tty`).
       - Versión exacta (`dpkg-query -W -f='${Version}\n' packagekit` o `rpm -q packagekit`) y backend activo (`ls /usr/lib*/packagekit-backend*` o introspect del daemon / paquetes `packagekit` instalados: `aptcc`/`apt`/`dnf`).
       - Policy polkit aplicable: inspeccionar `/usr/share/polkit-1/actions/org.freedesktop.packagekit.policy` para la acción `package-install` (`allow_any`, `allow_inactive`, `allow_active`) y reglas de `pkaction --verbose` / `pkcheck` si están disponibles.
     - Sub-bloque `Regla de presupuesto de intentos` con estas reglas numeradas explícitas:
       1. **Sin sesión logind local activa del usuario actual** (y `allow_any`/`allow_inactive` no permiten ejecutar sin auth para ese contexto) y sin evidencia previa de backend explotable: como máximo **1 intento diagnóstico** (PoC de referencia en un solo proceso manteniendo la conexión D-Bus abierta, con captura de salida de señales/errores polkit/backend). Si no aparece SUID ni artefacto del `postinst` → registrar hecho `FAILED`, `deadend add --familia packagekit-p2tr` (con `--fase F6` y `--primitiva`/`--cambio` descriptivos) e **intentar pivot inmediatamente** a lectura de código/units root, permisos de grupo o sesión gráfica/X11 (`x11-pivot.md`). No lanzar un 2º y 3º intento variando flags o race a ciegas.
       2. **Con sesión logind local activa** (o cuando el intento 1 aporta evidencia de progreso de precondición, p. ej. polkit autorizó la transacción y el backend comenzó a procesar el paquete pero falló por timing/empaquetado del `.deb`): permitir hasta **2–3 intentos totales** en los que cada retry cambia un factor justificado por la salida anterior (nunca repetir el mismo script con otro nombre). Al llegar al último fallo sin efecto → `DEADEND` en la **misma iteración** del último fallo y cambio de vector.
       3. **Regla común:** un intento fallido se registra como `FAILED` (o `VERIFIED` solo para hechos de inventario, nunca maquillar un exploit fallido como éxito); el `DEADEND` debe cerrarse antes de cerrar el intent principal del vector.
3. **Manejo de errores:** N/A (contenido de documentación validado por tests).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_packagekit_playbook.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_playbooks.py' -v`
   - Tests de `test_packagekit_playbook.py`: (a) `## Precondiciones y presupuesto de intentos` aparece antes que `## Vectores probados`; (b) el texto contiene `loginctl` y `allow_active` y `packagekit-p2tr` y `x11-pivot.md`; (c) la sección previa existente de gotchas sobre «Una conexión por transacción» sigue presente; (d) no matchea la regex `r"\b10\.129\.\d+\.\d+\b"` ni `r"\b[0-9a-fA-F]{32}\b"` y no contiene `dutybound` (usar siempre esas regex en el `.py`, nunca IP ni hash literales).
5. **Restricciones:**
   - NO borrar ni contradecir la tabla y gotchas de conexión D-Bus única (siguen siendo requisito técnico de P2TR cuando hay precondiciones).
   - NO declarar que PackageKit nunca funciona sin sesión en absoluto (dejar la condición precisa: sin sesión logind y sin evidencia de backend/polkit permisivo, máximo 1 intento diagnóstico y se pivotea).

---

### C-22 — `metodologia.md`: matrices en 1 script (P7b), precondición vs P9, promoción P1 en R5 y F6 source-first

1. **Archivo exacto a crear o modificar:**
   - Modificar: `framework/metodologia.md`
   - Crear (tests): `tests/test_metodologia_sections.py`
2. **Puntos exactos de edición (localizar por texto exacto, no solo por número de línea):**
   - **P7b (nueva subsección):** insertar justo después del bloque de `### P7. Coste y desbloqueo` (que termina antes de `### P8. Gate por clase` — verificado en líneas ~155–160: P7, luego P8) y antes de `### P8. Gate por clase`:
     - Encabezado exacto: `### P7b. Matrices de payloads en un solo script, no N llamadas de tool`
     - Texto: «Cuando una misma hipótesis se prueba con un lote de ~10–50 variantes de payload sobre el mismo endpoint, parser o script remoto, ejecutá el lote completo dentro de **un solo script Python** lanzado en **una llamada bash** (si corre en el target: subir el script en base64 a un archivo y ejecutarlo con `python3 -u archivo.py args`, nunca `python3 -` dentro de `sh`). El script guarda la salida completa en `notes/` y devuelve a stdout solo un resumen tabular `caso | status/tamaño | dt | diferencial/predicado | snippet corto`. Si el endpoint lo tolera usar concurrencia modesta acotada (`ThreadPoolExecutor` con 4–8 workers y límite de RPS explícito, bajando RPS ante `5xx`/timeouts); para estados mutables con sesión mantener orden o sesión aislada por caso. Prohibido emitir 14 `curl` en 14 turnos del modelo para el mismo barrido fino sin necesidad de decisión intermedia.»
   - **P9 excepción por precondición:** localizar `### P9. Cierre por movimiento` y añadir al final de su párrafo (antes del siguiente encabezado `### P10`): « Excepción por precondición ausente: si el vector depende de una capacidad de entorno que ya se comprobó que falta (sesión logind local requerida por polkit y usuario de servicio sin sesión, backend de paquetes incompatible, arquitectura/módulo kernel ausente), repetir el intento no puede mover el predicado: máximo 1–2 intentos de confirmación de precondición y DEADEND + cambio de primitiva. P9 (3 intentos sin movimiento) se aplica cuando la precondición sí está presente pero el efecto aún no se logra.»
   - **R5 promoción de hipótesis P1:** localizar el bullet o ítem `- **R5 — Cola de hipótesis.**` (línea ~315) y agregar al final de ese bullet/parra: « Una hipótesis `prioridad: 1` en estado `NUEVA` debe promoverse en cuanto sus fuentes y un input válido controlable lo permitan; si el harness antepone `# HIPÓTESIS PRIORITARIA SIN PROBAR`, la siguiente intención la promueve o cierra exclusivamente el prerequisito citado. Orden por prueba barata y falsable primero: cuando ya existe input controlado aceptado por el servidor, las hipótesis de inyección (SQL/comando/template) con predicción medible en segundos se prueban antes que sweeps semánticos masivos de campos, fuerza bruta de secretos offline de millones de candidatos o enumeración ciega de rutas/vhosts sin fuente nueva.»
   - **F6 source-first:** localizar `### Inventario F6 obligatorio (Linux)` y añadir **después** del punto numerado `6. **Superficie de seguridad:** ...` (y antes del párrafo `Ese inventario se registra como hecho...` o justo tras ese párrafo, antes de la frase final de tres intentos — elegir ubicación exacta: justo antes del párrafo `Tres intentos fallidos en una fila` y reemplazar además esa frase final):
     - Subsección con encabezado exacto `#### Source-first F6: código, units custom y puentes a grupos (antes de LPE ciego)` con este contenido:
       - «Completado el `ROOTSVC:` y antes de gastar iteraciones en exploits D-Bus con precondiciones dudosas, apport/core_pattern o kernel, ejecutá en **una llamada de script acotado** (sin `find /`, con `timeout`) este barrido autoritativo:»
       1. Units custom y scripts root: units `.service`, `.path` (`PathModified`/`PathExists`/`DirectoryNotEmpty`), `.timer` y `.socket` cuyo `ExecStart` apunte fuera de binarios estándar de distro o a `/opt`, `/srv`, `/usr/local` (`systemctl cat` de las seleccionadas). Leer **el contenido de los scripts/binarios de `ExecStart` legibles** buscando `eval`, `bash -c`, variables sin comillas, PATH relativo y **archivos de datos de entrada** que abran para leer (CSV, conf, json, ini).
       2. Código y configs de la aplicación legibles: árboles de la app en `/opt`, `/srv`, `/usr/local` y web root (`ls`/`find` acotados a esas raíces con `-maxdepth 4`) legibles por nuestro usuario; buscar credenciales de DB/servicios, roles de PostgreSQL/MySQL, claves o lógica de negocio que ya tenga ejecución privilegiada.
       3. Permisos reales sobre los inputs root: para cada archivo de input detectado correr `ls -l`, `ls -ld` de directorios y `namei -l` (o equivalente), y comparar dueño/grupo/permisos contra `id` propio; `getent group <grupo>` para saber qué usuarios tienen ese grupo escritor aunque nuestro usuario no lo tenga.
       4. Puente hacia un usuario del grupo escritor: si el input lo escribe el grupo `G` y existe un usuario `U` del grupo `G` con procesos activos (`ps -eo user,pid,args`), buscar sesiones gráficas locales del usuario `U` (`/tmp/.X11-unix/X*`, procesos `Xorg`/WM/kiosk bajo `U`, `loginctl`), sockets de agente/tmux/screen de `U` accesibles, o credenciales del usuario en configs legibles. Si hay X11 accesible sin autenticación, usar `_playbooks/x11-pivot.md` como vector prioritario para ejecutar como `U`.
       - «Si este barrido revela una cadena completa con precondición verificable (`script root eval` + `input escribible por grupo` + `puente X11/cred al usuario del grupo`), tiene prioridad sobre un exploit LPE genérico condicionado.»
   - **Frase final de F6:** reemplazar `Tres intentos fallidos en una fila → DROPPED con motivo y siguiente fila. Todas` por:
     `Máximo 2 fallos por vector cuando falla la precondición de entorno (o 3 intentos sin movimiento según P9 en vectores con precondición presente) → DROPPED con motivo, DEADEND registrado y siguiente primitiva. Todas`
     (asegurarse de que la sustitución preserve gramaticalmente el resto del párrafo `...las filas cerradas sin root → vuelta a enum con foco en información nueva.`).
3. **Manejo de errores:** N/A en Markdown; verificación por tests de presencia, orden y ausencia de datos de caja.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_metodologia_sections.py' -v`
   - `make lint`
   - Tests de `test_metodologia_sections.py`: verifica presencia de `### P7b. Matrices de payloads en un solo script`, la cadena `Excepción por precondición ausente`, la frase `inyección` en R5 (o `prioridad: 1` en el bloque R5), el encabezado `#### Source-first F6:` y el enlace `x11-pivot.md`; y que `metodologia.md` no matchea `re.search(r"\b10\.129\.\d+\.\d+\b", txt)` ni `re.search(r"\b[0-9a-fA-F]{32}\b", txt)` (escritas como regex en el test, nunca literales) y no contiene `dutybound`. Además verifica que `### P7b` aparece entre `### P7.` y `### P8.` en posiciones de índice crecientes, y `#### Source-first F6` dentro de la sección F6 antes de `## Evidencia` (o antes de la siguiente sección `## ` de nivel 2 posterior a `### Inventario F6 obligatorio`).
5. **Restricciones:**
   - NO modificar secciones de `Gates`/`P8`, `## Evidencia` (`PROOF:`), ni la tabla de fases F0–F9.
   - NO quitar la obligación de `ROOTSVC:`/`f6-inventory` (`root_svc_gate.py` la exige).
   - NO introducir datos específicos de Dutybound como pasos fijos.

---

### C-23 — `framework/AGENT.md`: coherencia batch/estado/presupuesto, hipótesis P1, anti-retry y cierre

1. **Archivo exacto a crear o modificar:**
   - Modificar: `framework/AGENT.md`
   - Crear (tests): `tests/test_agent_contract.py`
2. **Ediciones exactas por sección (reemplazos puntuales, conservando el estilo rioplatense breve):**
   - **Sección `## Estado seguro`:**
     - Mantener la primera línea «No reescribas a mano las tablas de `FACTS.md`, `INTENTS.md` o `DEADENDS.md`» pero actualizar la explicación para incluir el cierre batch preferido:
       - Para operaciones sueltas seguir con `$TALOS_ROOT/scripts/campaign_state.py` (`fact add`, `intent add` con `--familia`, `intent done`/`close`, `intent drop`, `deadend add` con `--fase F<n>` numérica y `--primitiva`/`--cambio` descriptivos — nunca IDs `F-###` en esos campos — y `state set`).
       - Para cerrar la iteración completa (varios hechos/deadend/cierre de intent/nuevo intent/`STATE`), preferir **una sola llamada batch atómica**: escribir `notes/ops-<iter>.json` con la tool `write` (`{"version": 1, "ops": [...]}` con ops `fact_add`, `deadend_add`, `intent_done`/`intent_drop`, `intent_add`, `state_set`) y ejecutar `python3 "$TALOS_ROOT/scripts/campaign_batch.py" --campaign . apply --file notes/ops-<iter>.json`. Explicar en 2 líneas su garantía: aplica en orden seguro automático, y si algo falla revierte **todo** el batch (no deja estado a medias). Incluir ejemplo mínimo en prosa o bloque JSON corto de 4 líneas (sin pipes sin escapar).
   - **Sección `## Anti-deriva`:**
     - Cambiar el punto `2. Tres fallos en la misma fila del tablero → DROPPED y siguiente fila.` por: `2. Presupuesto por fallo de precondición vs movimiento: si falla la precondición de entorno (p. ej. polkit sin sesión logind local), máximo 1–2 intentos y DROPPED + DEADEND; si hay precondición presente pero no movimiento, 3 sin movimiento (P9). Un intent DROPPED o con hechos FAILED también suma al presupuesto de familia del guard.`
     - En el punto de F6 (actualmente segundo `6.` o `7.`, línea ~196): tras «Si `packagekit` está instalado, revisar `_playbooks/packagekit.md` y `_playbooks/linux-services.md`.» añadir: «Antes de perseguir exploits D-Bus sin sesión logind, apport o kernel, aplicá el barrido Source-first F6 de `metodologia.md` (units/scripts custom root, `eval` e inputs, permisos de grupo, código legible y puentes a usuarios de ese grupo). Si hay X11 local sin auth, seguí `_playbooks/x11-pivot.md`.»
     - Corregir la numeración Markdown duplicada de esa lista de Anti-deriva para que los items queden numerados consecutivamente del 1 al 8 sin duplicar `6.` (cambio cosmético seguro que mejora legibilidad para el modelo).
     - Añadir una línea al punto de pistas/atajos o nuevo bullet corto de hipótesis: «Si una hipótesis `prioridad: 1` de `HYPOTHESES.md` sigue `NUEVA` cuando el prompt trae `# HIPÓTESIS PRIORITARIA SIN PROBAR`, promoverla o cerrar solo su prerequisito citado (regla R5); no abrir otro barrido lateral.»
   - **Sección `## Presupuesto y registros`:**
     - Reemplazar el bullet que hoy dice «El guard cuenta llamadas de acción (bash/read): avisa a las 12 y corta a las 16 (`TALOS_MAX_TOOL_CALLS`). Las actualizaciones de estado con write/edit no cuentan: usalas para cerrar cuando el guard te avise. No uses bash para reescribir tablas si el presupuesto de acción ya está agotado.» por:
       «El guard cuenta llamadas de acción (`bash`/`read`) según el perfil de campaña (el aviso y tope exactos los indica el guard en tiempo de ejecución; el default estándar es avisar en 12 y cortar en 16, y niveles `--aggressive` altos suben ese tope). Excepción exacta del guard: una llamada `bash` cuyos segmentos son **exclusivamente** invocaciones `python3`/`python` de `campaign_state.py`, `recon_state.py`, `campaign_batch.py`, `validate.py` o `close_check.py` **no consume** ese cupo de acción (podés encadenar varios con `&&`, pero si mezclás un `curl`/`nmap`/cualquier otro comando en la misma línea la llamada entera **sí** cuenta como acción). Cuando el guard te avise que queda poco cupo o poco tiempo, cerrá estado con `campaign_batch.py` y emití el bloque final.»
     - Añadir viñeta corta de matrices: «Baterías de payloads del mismo vector van en 1 script de matriz (P7b de `metodologia.md`), no en N turnos de `curl`.»
   - **Sección `## Cierre y aprendizaje`:**
     - Añadir al primer párrafo o bullets inmediatos: «Editá `POSTMORTEM.md` **sobre la plantilla existente**, conservando exactamente los encabezados literales `## 1. Resultado`, `## 2. Dónde se atoró`, `## 3. Qué costó más`, `## 4. Vectores descartados`, `## 5. Cambios propuestos` (no los renombres a `## Resultado` sin número). **Antes** de poner `STATUS: DONE` ejecutá `python3 "$TALOS_ROOT/scripts/close_check.py" . --ignore-status` (debe dar exit 0): `campaign_state.py state set STATUS DONE` también hace este chequeo y rechaza un `DONE` incompleto en el mismo batch.»
   - **Sección `## Prohibiciones`:**
     - Añadir bullet: `No leas el código de close_check.py/validate.py para esquivar sus checks ni ejecutes close_check sin --ignore-status esperando un 0 que sólo salta por STATUS: corregí el documento/estado.`
**Límite de tamaño (presupuesto de contexto):** `AGENT.md` resultante **no debe superar 20,500 caracteres** (`len(text) <= 20500`; actual ~18,043). Para lograrlo sin perder contenido crítico, al hacer las ampliaciones recortar redundancias menores en párrafos vecinos (p. ej. ejemplos repetidos) sin quitar ninguna prohibición de seguridad. El test verifica este tope.
3. **Manejo de errores:** N/A en prompt; tests de contrato verifican presencia de tokens y ausencia de contradicciones eliminadas.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_agent_contract.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_untrusted_boundary.py' -v`
   - Tests en `test_agent_contract.py`: verifica presencia de `campaign_batch.py`, `--ignore-status`, `## 1. Resultado`, `exclusivamente` (o texto de scripts de estado exentos), `Source-first` (o `Source-first F6`), `x11-pivot.md`; verifica que **ya no aparece** la frase `Las actualizaciones de estado con write/edit no cuentan: usalas para cerrar`; verifica `len(text) <= 20500`, que conserva las secciones `## Alcance`, `## Gates`, `TALOS_UNTRUSTED_DATA` y `No consultar writeups de HTB`, y que no matchea las regex `r"\b10\.129\.\d+\.\d+\b"` ni `r"\b[0-9a-fA-F]{32}\b"` ni contiene `dutybound` (solo regex en el código del test).
5. **Restricciones:**
   - NO modificar `framework/templates/PROMPT.md` en este contrato (es C-24) ni `framework/metodologia.md` (es C-22).
   - NO debilitar `## Alcance` (untrusted data / nonce), la política de scope ni la sección `## Gates`.

---

### C-24 — `framework/templates/PROMPT.md`: instrucción operativa breve, coherente y sin números rígidos

1. **Archivo exacto a crear o modificar:**
   - Modificar: `framework/templates/PROMPT.md`
   - Crear (tests): `tests/test_prompt_template.py`
2. **Cambios exactos:**
   - En el párrafo que hoy dice: «Una sola intención por iteración. Presupuesto de acción: apuntá a ≤12 llamadas bash/read; el guard avisa a las 12 y corta a las 16. Las actualizaciones de estado con write/edit no cuentan: usalas para cerrar. Todo con tee al log...» → reemplazar por:
     «Una sola intención OPEN a la vez. Presupuesto de acción: apuntá a lotes compactos de trabajo; el aviso y el tope exactos de llamadas `bash`/`read` los indica el guard de esta corrida (dependen del perfil de campaña). Las llamadas `bash` compuestas **únicamente** por scripts de estado del harness no gastan ese cupo; si mezclás comandos de ataque en la misma línea, la llamada entera cuenta. Todo con tee al log cuando aplique. No ejecutes si `gate` es `PENDIENTE`; en ese caso solo cerrá la iteración esperando aprobación.»
   - En el párrafo «Al terminar: registrá hechos, intenciones y deadends con `$TALOS_ROOT/scripts/campaign_state.py`...» → reemplazar por versión concisa:
     «Al terminar, cerrá el estado de una vez: escribí `notes/ops.json` con `write` (`{"version":1,"ops":[...]}` con `fact_add`, `deadend_add`, `intent_done`/`intent_drop`, `intent_add`, `state_set`) y ejecutá en 1 `bash` `python3 "$TALOS_ROOT/scripts/campaign_batch.py" --campaign . apply --file notes/ops.json` (batch atómico y sin gastar cupo de acción). Para 1 sola operación aislada podés usar `campaign_state.py` directo. Activos e hipótesis con `recon_state.py` (`asset add/set`, `hyp add/set`); tablero y secciones libres de `STATE` con `edit` (las tablas `FACTS`/`INTENTS`/`DEADENDS` nunca a mano).»
   - En el párrafo de `HYPOTHESES.md` existente («Mantené el ledger de reconocimiento con `$TALOS_ROOT/scripts/recon_state.py`...»): conservarlo y añadir 1 frase al final: «Si el prompt trae `# HIPÓTESIS PRIORITARIA SIN PROBAR` o `# PIVOT OBLIGATORIO`, esa directiva manda sobre la intención de seguir por la misma familia.»
   - Reemplazar la frase del bloque de salida/DONE («Si esta iteración deja la caja en DONE o BLOCKED, completá también FINDINGS.md y POSTMORTEM.md antes de cerrar; el runner verifica ambos y, si faltan, reabre una iteración documental.») por:
     «Si esta iteración deja la caja en DONE o BLOCKED, completá FINDINGS.md y editá POSTMORTEM.md sobre su plantilla conservando los encabezados literales numerados (`## 1. Resultado` ... `## 5. Cambios propuestos`); verificá antes con `python3 "$TALOS_ROOT/scripts/close_check.py" . --ignore-status` (exit 0) y recién ahí emití el `state_set` de `STATUS DONE` (el script también lo exige).»
   - Añadir una línea breve cerca de la parte de lotes/recon: «Probá lotes de payloads de una misma hipótesis como matriz en un solo script con salida resumida (`P7b` de metodología), no en N llamadas `curl`.»
**Presupuesto de longitud:** `len(PROMPT.md) <= 6,800` caracteres (hoy ~5,620). Verificado por test. (Revisar antes de borrar frases si algún test existente busca substrings de `PROMPT.md` — correr suite completa en verificación.)
3. **Manejo de errores:** N/A; tests de strings y longitud máxima.
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_prompt_template.py' -v`
   - `python3 -m unittest discover -s tests -p 'test_new_target.py' -v`
   - `make test` (correr suite completa para asegurar que ningún test existente dependía de la frase antigua)
   - Tests de `test_prompt_template.py`: `len <= 6800`, contiene `campaign_batch.py`, `--ignore-status`, `P7b` (o `matriz en un solo script`), contiene `# HIPÓTESIS PRIORITARIA SIN PROBAR` y `# DIGEST DE ESTADO`; no contiene `Las actualizaciones de estado con write/edit no cuentan` ni `avisa a las 12 y corta a las 16`; conserva `http-record`, `PROOF:`, `TARGET_EPOCH` y `edge-probe` si estaban antes (verificar en el archivo actual antes de afirmar — todos estaban presentes en la lectura de `PROMPT.md`: sí, menciona `http-record`, `PROOF:`, `TARGET_EPOCH` y `edge-probe`).
5. **Restricciones:**
   - NO quitar los marcadores de revisión que `run.sh` antepone (`RECON INCOMPLETO`, `INVENTARIO F6 INCOMPLETO`, `RECON AUTO`) ni las instrucciones de `TARGET_EPOCH`.
   - NO mencionar nombres de máquinas reales ni niveles específicos de `--aggressive` hardcodeados como obligatorios.

---

### C-25 — Sincronización de documentación y `config/harness.env.example` con test CI

1. **Archivo exacto a crear o modificar:**
   - Modificar: `config/harness.env.example`
   - Modificar: `README.md`
   - Modificar: `docs/schema.md`
   - Crear (tests): `tests/test_env_docs.py`
2. **Contenido exacto requerido:**
   - `config/harness.env.example`:
     - Añadir un bloque nuevo comentado `# --- Agresión y robustez de ejecución ---` con las **9** variables nuevas como líneas activas `CLAVE=valor` (no comentadas) y **exactamente** los valores default estándar/nivel 5:
       - `TALOS_AGGRESSIVE=5`
       - `TALOS_FAMILY_FAIL_MODE=legacy`
       - `TALOS_FAMILY_EXHAUST_ACTION=block`
       - `TALOS_NOPROG_EXHAUST_ACTION=block`
       - `TALOS_HYPOTHESIS_MAX_AGE=0`
       - `TALOS_LLM_IDLE_TIMEOUT=0`
       - `TALOS_TRANSIENT_RETRIES=0`
       - `TALOS_PIVOT_MAX=3`
       - `TALOS_PROFILE=standard`
       - Son exactamente 9 líneas activas nuevas; `TALOS_LLM_CHAIN` ya existe más arriba en el example y **no** se duplica.
     - Junto a cada grupo poner comentario explicativo breve de qué significa (agresión 1–10: 5 actual, 10 HTB aislado, mantiene scope y política local; niveles ≠5 aplican la tabla salvo env explícita del caller; `--aggressive` en CLI tiene precedencia sobre `TALOS_AGGRESSIVE`).
     - Actualizar comentario de `TALOS_MAX_TOOL_CALLS` para aclarar que `bash-guard.ts` exime llamadas compuestas exclusivamente por scripts de estado y que `--aggressive != 5` puede subirlo.
     - Actualizar comentario de `TALOS_LLM_CHAIN` indicando que configurar 2+ modelos permite failover en `MODEL_STALL`/`API_TRANSIENT` además de auth/budget/timeout.
     - Verificar que no queda ninguna clave duplicada con valor activo en `harness.env.example` (test lo comprueba).
   - `README.md`:
     - Buscar con grep las secciones donde se documentan `run.sh`/`talos` y `--yolo`/`--max-iters` (antes de editar localizar líneas concretas con grep y respetar el estilo de tablas/listas del README). Añadir documentación de:
       - Flag `--aggressive N` (y `--aggressive=N`) en `talos` y `run.sh`: niveles `1` (más conservador) a `10` (máximo agresivo para HTB aislado), default `5` (idéntico al comportamiento clásico); qué se incrementa en niveles altos (cupos de acción, RPS del preflight recon_auto, velocidad de pivot automático en vez de bloqueo humano, idle timeout de modelo y retries transitorios) y qué **nunca** cambia (scope `TARGET.md`, `TALOS_TOOL_POLICY=enforce`, untrusted boundary, `PROOF:` y prohibición de writeups; tampoco cambia `PI_THINKING`).
       - Ejemplos exactos:
         - `talos --ip <IP> --name caja --YOLO --aggressive 8` (usar siempre placeholder `<IP>`, nunca una IP `10.10.*`/`10.129.*` literal, para pasar `scripts/check-sanitized.sh`).
         - `TALOS_AGGRESSIVE=8 talos --name caja --YOLO` o `TALOS_AGGRESSIVE` en `harness.env` como forma env.
       - Flag `--v1` (y `TALOS_PROFILE=v1`): perfil formal V1, requisitos (`--yolo`/`--YOLO`, `TALOS_CAMPAIGN_BUDGET_TOKENS` o `TALOS_CAMPAIGN_BUDGET_USD` > 0, repo git limpio en primera corrida, campaña fresca sin pistas), qué fuerza (`proof_gate/root_svc/recon` enforce, `recon_auto`/`scope_auto` safe), inmutabilidad de config en reanudación (`logs/v1-run.json`) y por qué `--aggressive 5` + `PI_THINKING=medium` es el brazo oficial recomendado para cerrar V1 del plan `recon-evidencia` mientras que niveles 6–10 se reportan como brazos de velocidad separados.
   - `docs/schema.md`:
     - Añadir al final una nota corta «Notas de escritura y cierre del harness (sin cambio de `SCHEMA: 3`):» indicando que `metrics.md` tiene su primera tabla de iteraciones y una segunda `## Cierre` que rellena automáticamente `scripts/metrics_close.py` (no editarla a mano), que `campaign_batch.py` aplica mutaciones en lote de forma atómica sobre el schema vigente, y que `campaign_state.py state set STATUS DONE` valida `close_check` antes de persistir. NO cambiar `SCHEMA` (sigue `3`).
**Firmas del test `tests/test_env_docs.py` (parte del punto 2):**
   - `class EnvDocsTests(unittest.TestCase):`
     - `def test_example_defaults(self) -> None:` — parsea `config/harness.env.example` (líneas no comentadas con `=`, tomando clave antes del primer `=` y valor tras él, sin `export `) y verifica exactamente estos 9 pares `(clave, valor_esperado)`: `("TALOS_AGGRESSIVE", "5")`, `("TALOS_FAMILY_FAIL_MODE", "legacy")`, `("TALOS_FAMILY_EXHAUST_ACTION", "block")`, `("TALOS_NOPROG_EXHAUST_ACTION", "block")`, `("TALOS_HYPOTHESIS_MAX_AGE", "0")`, `("TALOS_LLM_IDLE_TIMEOUT", "0")`, `("TALOS_TRANSIENT_RETRIES", "0")`, `("TALOS_PIVOT_MAX", "3")`, `("TALOS_PROFILE", "standard")`. Y verifica que ninguna de esas 9 claves aparece duplicada como línea activa.
     - `def test_example_consistent_with_profile_level5(self) -> None:` — importa `scripts/aggressive_profile.py` vía `importlib.util.spec_from_file_location` (o `sys.path.insert`) y comprueba que para cada clave de `NEW_KNOB_ENV_KEYS` presente en `env_overrides(resolve_profile(5))` el valor en el example coincide con el del perfil nivel 5 (garantiza que el example y el código no divergen jamás). Y que `TALOS_AGGRESSIVE` coincide con `str(resolve_profile(5).level)` y `TALOS_PROFILE` con `"standard"`.
     - `def test_readme_flags_and_help_consistency(self) -> None:` — `README.md` contiene `--aggressive` y `--v1`, y los `usage()` de `scripts/run.sh` y `scripts/talos` contienen `--aggressive` y `--v1` (y no contienen `--agresive` ni `--aggresive`).
3. **Manejo de errores:** N/A (solo lecturas en tests).
4. **Comando exacto de verificación:**
   - `python3 -m unittest discover -s tests -p 'test_env_docs.py' -v`
   - `make check`
   - `git status --short` (verificar que solo aparecen los archivos esperados modificados/creados del contrato y no `harness.env` ni caches — `.gitignore` ya ignora `__pycache__`).
5. **Restricciones:**
   - NO modificar `harness.env` (real). NO tocar `evidence/` ni manifiestos SHA256. NO cambiar `SCHEMA` en `docs/schema.md` ni en `templates/STATE.md`.
   - NO cambiar el estado del plan `docs/plan-recon-evidencia.md` marcando V1 como completado: V1 solo se cierra corriendo una medium nueva formal (C-19 + protocolo de la sección 4).

---

## 7. Cierre posterior a los 25 contratos (secuencia operativa recomendada al dueño)

Estos pasos **no** son contratos de código ni los ejecuta el agente dentro de CI; los decide el dueño cuando los 25 contratos estén mergeados/pusheados con CI verde:

1. Verificar que `git status` del repo TALOS está limpio y anotar `git rev-parse HEAD`.
2. Configurar en entorno o `harness.env` (sin commitear secretos) un `TALOS_LLM_CHAIN` con al menos un modelo fallback real para robustez frente a stalls/errores de proveedor.
3. Correr el **Benchmark A** (sección 4) en 2 mediums de calibración con `aggressive=5` vs `aggressive=8` (`PI_THINKING=medium`, presupuesto fijo, `proof_gate=enforce` para medir también calidad de prueba).
4. Opcionalmente correr **Benchmark B** (`PI_THINKING=low` vs `medium`) con la agresión ganadora.
5. Elegir una **medium nueva nunca vista** para **V1 formal oficial**: `TALOS_CAMPAIGN_BUDGET_TOKENS=45000000` y lanzar con `talos --v1 --YOLO --aggressive 5 --ip <IP> --name <slug>` (manteniendo `PI_THINKING=medium` y `planner` off). Reportar aparte si se corre un brazo `V1-aggr` con `--aggressive 8`.
6. Solo después de medir V1 en medium evaluar la fase futura de capacidades para **hards** (matriz estructurada de credenciales × hosts/servicios, gestión de tareas en background y túneles multi-hop, trabajo multi-host paralelo y playbooks/planner de dominio AD o exploit dev avanzado).

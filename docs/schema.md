# Esquema de campaña (SCHEMA 3)

Todos los archivos viven en la carpeta de una caja. `STATE.md` declara
`SCHEMA: 3`. Las tablas son markdown; una celda que contenga `|` se escribe como
`\|`. El validador es `scripts/validate.py`. Las campañas históricas SCHEMA 2
(INTENTS sin `familia`, DEADENDS sin `familia`) siguen validando; para usar el
guard de familias hay que migrarlas con `scripts/migrate_campaign.py`.

## STATE.md

`KEY: value` en la cabecera, antes del primer `##`. Claves obligatorias:
`TARGET`, `PHASE`, `AUTONOMY`, `STATUS`. `SCHEMA` debe ser `3` (se acepta `2`
legacy). `TARGET_EPOCH` es la época del objetivo (el runner la mantiene en
`logs/target-epochs.json`; cuando cambia la IP de `TARGET.md`, los hechos e
intenciones anteriores quedan no utilizables y hay que re-baseline desde F1).
Secciones recomendadas: `## CAPS`, `## SESSIONS`, `## TUNNELS`,
`## GATE_APROBADO`, `## LAST CMDS`.

Valores de `STATUS`: `RUNNING`, `BLOCKED` (con pregunta/motivo en `NEXT`/`BLOCKERS`),
`DONE`.

## TARGET.md

Bullets `- Clave: valor`. Se usan:

- `IP` — objetivo único; el validador lo toma como única IP de alcance.
- `Hostname`, `VHOSTS`, `ALLOWED_IPS`, `ATTACKER_IP` — opcionales.
- `ALLOWED_HOSTS` — opcional; hosts externos permitidos por el guard, uno o
  varios separados por coma, con motivo entre paréntesis:
  `- ALLOWED_HOSTS: docs.example (documentación del producto)`. Atacante,
  loopback y una allowlist corta (Exploit-DB, NVD/CVE, GitHub) están permitidos
  sin declararlos y se registran con motivo.
- `AUTONOMY` — `low` / `mid` / `high` (afecta criterio de gates en la metodología).

## SCOPE.md

Propuestas de vhosts descubiertos. Lo crea `new-target.sh` desde la plantilla
y lo escribe `scripts/scope.py`.

| columna | contenido |
| --- | --- |
| ID | `S-###` |
| host | hostname normalizado |
| estado | `PENDIENTE` / `AUTO_APROBADO` / `APROBADO` / `RECHAZADO` |
| fuente | `edge-probe`, `cert-san`, `http-header`, `dns`, `manual`, … |
| evidencia | ruta dentro de la campaña que contiene el host |
| motivo | por qué se aprueba, queda pendiente o se rechaza |
| fecha | timestamp ISO |

`AUTO_APROBADO` sólo ocurre con `TALOS_YOLO=1` y
`TALOS_SCOPE_AUTOPROMOTE=safe`. Un host se auto-aprueba si es un hostname
válido, está anclado a un dominio de `TARGET.md` o resuelve **sólo** a IPs del
alcance, y la evidencia lo contiene. Se agrega a `ALLOWED_HOSTS` con un motivo
sin comas; no se agregan IPs, redes, wildcards ni dominios externos. El guard
bloquea `write`/`edit` directos de `VHOSTS`/`ALLOWED_HOSTS` y la aprobación
manual desde el agente; el humano usa `scripts/scope.py approve` o
`talos scope approve`.

## logs/recon

El preflight `scripts/recon_pass.py` deja:

- `seen.json`: claves de base/plantilla ya probadas con el `catalog_hash`
  vigente; evita repetir el mismo barrido en cada iteración;
- `latest.json`: resumen de la última pasada (`bases_*`, `ssrf_*`, `outliers`,
  `scope_auto_added`, records y errores);
- `ssrf.jsonl`: plantillas `talos-ssrf-template` registradas por
  `edge-probe --register-ssrf`;
- `auto/<direct|via>-.../record.json`: artefactos de `edge-probe` de la pasada;
- `logs/RECON_AUTO.md`: revisión que el runner antepone al prompt una vez.

El pass sólo usa GET/HEAD sobre el catálogo, no crea hechos ni intenciones y no
es un escaneo de puertos. Los hechos `CTRL:` de los outliers los registra el
agente.

## Gate F6 (servicios root/D-Bus)

En F6/F7 y en el cierre DONE, `scripts/root_svc_gate.py` exige un hecho
`VERIFIED` con `ROOTSVC: packages=<n> units=<n> dbus=<n>` y un artefacto de
`tools/f6-inventory` que contenga `== F6 INVENTORY ==`, `== PACKAGES ==`,
`== SYSTEMD ==` y `== DBUS ==`. El modo se controla con
`TALOS_ROOT_SVC_GATE=auto|warn|enforce|off`; `auto` usa `enforce` con
`ASSETS.md` y `warn` en legacy. En `enforce`, F7 se revierte a F6 y un `DONE`
sin inventario se reabre a `RUNNING`/F6. No exige un CVE ni un daemon concreto.
`tools/f6-inventory` añade al final secciones informativas
`== SYSTEMD PROPERTIES ==` y `== F6 CANDIDATES ==`; los gates siguen exigiendo
solo las cuatro originales. `FINDING private-tmp` documenta `PrivateTmp=yes`.

## Gate de prueba de efecto (`PROOF:`)

Un hecho `VERIFIED` que afirma acceso, foothold, root/SYSTEM o flag incluye
`PROOF:` en `hecho`, por ejemplo:

```text
PROOF: efecto=uid=0; check=id vía shell; second=flag root por md5
```

`scripts/proof_gate.py` revisa F5–F9/DONE: el artefacto debe existir y no
estar vacío; si es `notes/evidence/E-####/record.json`, debe pasar
`scripts/evidence.py verify`. Exige un PROOF de foothold y otro de root/flag
cuando el objetivo los pide. `TALOS_PROOF_GATE=warn` por defecto; `enforce`
reabre DONE y revierte F7 a F6 sin prueba. `close_check.py` aplica el gate en
enforce. El gate no prueba que el exploit haya ocurrido; verifica que la
prueba declarada exista, sea verificable y esté revisada por un humano/agente.

## FACTS.md

| columna | contenido |
| --- | --- |
| ID | `F-###` (o `F-GATE-###`) |
| tag | `VERIFIED` / `FAILED` / `PROVISIONAL` / `GATE_APROBADO` / `GATE_PENDIENTE` |
| hecho | observación corta |
| comando | comando exacto o `—` |
| artefacto | ruta a loot/logs/TARGET; varias rutas separadas por coma o punto y coma; obligatoria salvo tags de gate |
| ts | fecha ISO o fecha-hora |
| padre | intención (o hecho) que lo produjo, o `—` |

Reglas: IDs únicos; un hecho es inmutable (se corrige con otro hecho). Solo
`VERIFIED`, `FAILED` y `GATE_APROBADO` sirven como fuente. `PROVISIONAL` no
habilita ejecución. El validador comprueba la aciclicidad cuando la intención
cita un hecho cuyo padre es otra intención.

## INTENTS.md

| columna | contenido |
| --- | --- |
| ID | `I-###` (se admite `I-CLOSE`) |
| estado | `OPEN` / `DONE` / `DROPPED` |
| sources | lista de `F-###` separada por comas/espacios; admite rango `F-002..F-012` |
| accion | descripción corta |
| cmd | comando exacto (obligatorio en OPEN) |
| effect | predicado de efecto + comando de comprobación (obligatorio en OPEN) |
| gate | `no` \| `PENDIENTE:<clase>` \| `APROBADO:F-GATE-###` |
| alineacion | qué acerca al objetivo |
| creada | timestamp |
| familia | etiqueta estable de la primitiva; obligatoria en OPEN del SCHEMA 3 |

Reglas: **una sola OPEN** por campaña; las fuentes deben existir y no ser
`PROVISIONAL`; una fuente con padre `I-###` debe ser de una intención anterior;
`APROBADO:` exige un hecho `F-GATE-*` con tag `GATE_APROBADO`; el `cmd`/`effect`
de una OPEN no puede citar IPs fuera de `TARGET.md` ni hosts `.htb` fuera del
objetivo. Una intención cerrada no se reabre. Cada intención OPEN declara una
`familia`; el runner cuenta intentos `DONE` sin hecho `VERIFIED` hijo por
familia y bloquea al llegar a `TALOS_FAMILY_FAILS` (default 5). Cambiar el rango
de puertos o vhost del mismo barrido no crea una familia nueva.

## DEADENDS.md

| ID | primitiva | params_hash | motivo | fase | fecha | cambio | familia |
| --- | --- | --- | --- | --- | --- | --- | --- |

Se indexa por `(primitiva, params_hash)`. Una variante debe declarar `cambio`.
`familia` agrupa variantes del mismo barrido para el presupuesto de intentos.

## ASSETS.md

Inventario de activos y cobertura. Opcional en campañas legacy; si existe, el
validador lo exige estructuralmente. Lo escribe `scripts/recon_state.py`.

| columna | contenido |
| --- | --- |
| ID | `A-###` |
| tipo | `host`, `port`, `service`, `vhost`, `path`, `api`, `auth`, `cred`, `tunnel`, `share`, `cert`, `subdomain`, `endpoint`, `url`, `ssrf` |
| valor | IP, puerto, URL, nombre, etc. |
| padre | `A-###` o `—` |
| origen | herramienta/fuente (`nmap`, `curl`, `js`, `cert`, `manual`, …) |
| evidencia | ruta a artefacto en `logs/`/`notes/` |
| cobertura | `SIN_PROBAR` \| `EN_CURSO` \| `CUBIERTO` \| `DESCARTADO` |
| hechos | uno o más `F-###`; deben existir |
| motivo | por qué queda pendiente; obligatorio al cerrar F2 con `SIN_PROBAR`/`EN_CURSO` (`—` si no aplica) |

Reglas: IDs únicos; `(tipo, valor, padre)` no se repite (se normaliza a
minúsculas el valor de hosts/vhosts/services/certs); el padre debe existir y no
hay ciclos. Cada activo cita al menos un hecho existente. `SIN_PROBAR` no
significa “no hay vuln”, sino “existe el activo y falta probarlo”.
Los encabezados legacy de 8 columnas (sin `motivo`) siguen validando y
`recon_state.py` los actualiza al primer `asset add/set`.

## HYPOTHESES.md

Cola de hipótesis. No ejecuta nada; una hipótesis se promueve a una intención
OPEN cuando toca probarla.

| columna | contenido |
| --- | --- |
| ID | `H-###` |
| activos | lista de `A-###` separada por comas/espacios (admite rango `A-001..A-005`) |
| fuentes | lista de `F-###` separada por comas/espacios |
| hipotesis | qué se cree y por qué |
| prediccion | qué resultado la confirmaría o refutaría |
| prioridad | entero ≥ 0; orden según P7 |
| estado | `NUEVA` \| `EN_PRUEBA` \| `DESCARTADA` \| `PROMOVIDA:I-###` |

Reglas: activos y fuentes deben existir; una hipótesis con `PROMOVIDA:I-###`
debe citar una intención existente.

## CREDENTIALS.md

Ledger de credenciales por referencia; el único script que debe escribirla es
`scripts/credentials.py`. Nunca guarda el secreto en claro: la columna
`secreto_ref` apunta a `loot/secrets/C-###` (directorio `0700`, archivos
`0600`, apertura con `O_NOFOLLOW`). `validate.py` la valida estructuralmente
solo cuando existe.

| columna | contenido |
| --- | --- |
| ID | `C-###` |
| tipo | `password` \| `hash` \| `ssh_key` \| `token` \| `cookie` |
| principal | usuario/identidad usada |
| secreto_ref | referencia a `loot/secrets/C-###` (sin el valor) |
| origen | hecho o hallazgo que la produjo |
| verificado_en | servicio/contexto donde se probó |
| pendiente | servicio pendiente o `—` |
| estado | `ACTIVA` \| `AGOTADA` \| `REVOCADA` |

## Gate de recon (F1/F2)

`scripts/recon_gate.py` controla **cobertura**, no forma. `validate.py` sigue
siendo el árbitro de tablas, IDs, referencias y gates; el gate de recon lee el
mismo estado y los archivos de la caja. Sólo aplica en F1/F2/F3 y a campañas
con `ASSETS.md`; una campaña legacy sin ledger no se bloquea.

Lo que exige:

- F1: evidencia de top-100/top-1000 (comando, artefacto o `notes/nmap-top*`),
  un activo `port` para cada puerto abierto de los artefactos y `-p-`
  ejecutado o documentado como pendiente en `NEXT`/`BLOCKERS`;
- F2: cada `service` no `DESCARTADO` con `VER:` + versión y `CVE-####-####` o
  `sin CVE conocido`; cada servicio HTTP con `BASE:`; un hecho VERIFIED con
  `CTRL:` y un artefacto `edge-probe` cuyo `catalog_hash` sea el vigente si hay
  HTTP/API/vhost; cada activo `ssrf` con un `CTRL:` de `edge-probe --via` para
  su endpoint; cada `SIN_PROBAR`/`EN_CURSO` con `motivo`;
- `BLOCKED`: además, si quedan pendientes debe existir al menos un activo
  `CUBIERTO`/`DESCARTADO`.

El runner lo ejecuta al final de cada iteración en F1/F2/F3 y, si hay
hallazgos, escribe `logs/RECON_REVIEW.md` (`# RECON INCOMPLETO`) y lo antepone
al prompt siguiente. En modo `enforce` (default, `TALOS_RECON_GATE`) revierte
un salto prematuro a F3 a F2 o F1 y reabre `DONE`/`BLOCKED` a `RUNNING`
(salvo bloqueos del harness como presupuesto/API/guards); en `warn` sólo
informa y en `off` no corre. Todo el estado se recalcula de los
archivos: el gate no mantiene métricas propias. Códigos: `0` completo/no
aplicable, `10` avisos, `11` bloqueos.

## metrics.md

Primera tabla (una fila por iteración):

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |

Después, `## Cierre` con la tabla de cierre (tiempo a foothold/root, llamadas
totales, llamadas por hecho, rechazos, DROPPED, flags). También separa el
tiempo a root del hecho y del artefacto de prueba, y cuenta los hechos sin
filas de gate por separado. Las filas históricas pueden usar `—`; el hook de
`analyze.py` escribe los valores reales de las campañas nuevas.

## FINDINGS.md / BOARD-*.md

Libres: tabla de hallazgos + `## Cadena`, y tableros de privesc Linux/Windows.
No son validados estructuralmente.

## POSTMORTEM.md / ANALYSIS.md

`POSTMORTEM.md` se completa al cerrar (DONE/BLOCKED): dónde se atoró, qué costó
más, DEADENDS y cambios propuestos. `ANALYSIS.md` lo genera `scripts/analyze.py`
y no debe editarse a mano. `logs/pi-*.jsonl` guarda el stream crudo de Pi (privado;
no se publica); con failover puede haber `pi-*-iterN-attemptM.jsonl` por intento.
Ninguno de estos archivos es validado por `validate.py`;
`scripts/close_check.py` controla al cerrar que FINDINGS tenga filas y `## Cadena`
y que POSTMORTEM no conserve placeholders de esqueleto.

## logs/budget.json y logs/spend.jsonl

`logs/budget.json` lo escribe `run.sh` al iniciar cada corrida:
`max_tokens`, `max_usd`, `warn_pct` y `updated_at`. `0` en un límite lo
desactiva; `warn_pct` va de 0 a 100.

`logs/spend.jsonl` es append-only: una línea JSON por iteración correcta o, con
failover, por intento, con `ts`, `iter`, `provider`, `model`, tokens de
entrada/salida/cache, `total_tokens`, `cost_usd`, `rc`, `rejected`, `timed_out`,
`seconds` y `raw_file`. Con más de un intento o un fallo se agregan `attempt`,
`attempt_total` y `failover_reason`; el campo `role` puede ser `planner`,
`worker`, `stagnation_review`, `branch` o vacío. Los logs
históricos `logs/pi-*.jsonl` se importan una vez al configurar el presupuesto,
si todavía no estaban en el ledger. `total_tokens` suma entrada + salida +
cache read + cache write. `scripts/campaign_budget.py check` devuelve 0
(OK/OFF), 10 (WARN) o 11 (BLOCK). Ninguno de estos archivos lo valida
`validate.py`; los usan `run.sh`, `context_digest.py` y `analyze.py`.

## Archivos de control en logs/ (no editar a mano)

- `quarantine.json`: entradas con `sha256`, `paths`, `reason`, `ts`.
- `AUTO_CHECKPOINT.json`: `kind="incomplete_checkpoint"`; nunca prueba objetivo
  ni flag.
- `cred-attempts.json`: marcas de anti-lockout por `(principal, service)`.
- `tool-caps.json`: detección cacheada de herramientas opcionales.
- `model-alloy.json`: `version`, `seed` y `choices` por iteración.
- `TARGET_HEALTH.json`: `state` (`HEALTHY|DEGRADED|UNKNOWN`), `reasons`,
  `checked` y `ts`.
- `gate-reopen-state.json`: `version:1` y `by_key` con contadores de
  reaperturas estériles.
- `clean-room-ultimo.json`: último retest clean-room y su veredicto.
- `branches/<batch_id>/`: subcarpetas `B-##` aisladas con tablas de rama,
  `branch-result.json`, `merge.json`, `plan.json`, `batch-summary.json` y
  `merge-report.json`.
- `mode-profile.json`: `mode` (`standard|ctf`), `source` y `updated`; guarda
  el modo local de la campaña para reanudaciones. La variable pública
  `TALOS_MODE` acepta `standard|ctf` (default `standard`) y nunca se activa en
  el ejemplo de `harness.env.example`.
- `DECOY_ALERTS.json`: `version` (1), `checked_bundles`, `alerts` (máx. 12) y
  `updated`; cada alerta lleva `kind` (`catch_all_200|generic_success_only|`
  `tarpit_suspected|server_flap`), `severity`, `origin`, `evidence_ids`,
  `fact_ids` y `summary` ya saneado. Lo escribe `decoy_guard.py`; el digest lo
  lee sin recalcular.
- `ad-policy.json`: `version` (1), `policy` (`lockout_threshold`,
  `lockout_duration_s`, `lockout_observation_window_s`, `manual_unlock`,
  `no_lockout_configured`, límites recomendados), `meta` y `saved_ts`.
  `cred-test.jsonl` agrega `manual_unlock_block`,
  `manual_unlock_override_usado` y `lockout_limits` cuando aplica.
- `pyexec-daemon.json`: `pid`, `pgid`, `starttime`, `job_id`, `sock_path`,
  `rt_dir`, `worker_pid` y `created_ts`; el socket Unix `0600` vive en un
  directorio temporal corto `0700` que se borra al parar el daemon. `py_exec`
  no añade filas a `spend.jsonl` (no invoca a Pi; el turno bash ya se contó).

## logs/jobs/<job_id>.json

Registro escrito solo por `scripts/jobs.py` (bajo `logs/jobs/.registry.lock`):
`version` (1), `job_id`, `name` (sanitizado), `argv`, `pid`, `pgid`,
`starttime` (campo 22 de `/proc/<pid>/stat`), `intent_id`, `keep`, `ports`,
`created_ts`, `deadline_ts`, `stopped_ts`, `stop_reason`, `status`
(`starting|running|stopped|exited`) y `healthy`. La salida de cada job va a
`logs/jobs/<job_id>.log`; `job_live_pids` exige coincidencia de `starttime` y
tag `TALOS_JOB_ID` antes de señalar un grupo/proceso.

## logs/tool-policy.log

Una línea por decisión de la política de `bash-guard.ts`:

```text
timestamp | WARN|BLOCK|ALLOW | destructive|scope | detalle | mode=enforce|warn | cwd=... | cmd="..."
```

El comando se trunca y se serializa con JSON; el archivo es privado de la
campaña. En `enforce`, `BLOCK | scope` aparece cuando una herramienta de red
nombra un host literal fuera de alcance; en `warn`, el mismo caso es
`WARN | scope`. `BLOCK | destructive` aparece en `enforce` y `WARN | destructive`
en `warn`. `ALLOW | scope` registra una excepción permitida (atacante, loopback,
`ALLOWED_HOSTS` o fuente de descarga) con `reason=...`, una vez por host/motivo.
Los avisos de scope no reemplazan el gate de intención.

## notes/evidence/E-####

Expediente local de un request HTTP, creado por `tools/http-record` (wrapper
de `curl`; no es un proxy MITM). El directorio contiene:

- `record.json`: una entrada HAR 1.2 (`log.version=1.2`) con `_talos` (ID, tag,
  nota, base, vhost, catálogo opcional, `artifacts` y `hashes`).
- `request.trace`: salida `curl --trace-ascii` del intercambio.
- `request.body`: cuerpo exacto, sólo si hubo cuerpo.
- `response.headers` y `response.body`: bytes exactos de la respuesta.
- `curl.stderr`: diagnóstico de curl.

`_talos.artifacts` mapea cada artefacto a su nombre relativo y
`_talos.hashes` guarda el SHA256. `scripts/evidence.py verify <campaña>`
recalcula ambos; `index` genera `EVIDENCE.md` y
`export-har --redact` exporta una HAR sanitizada sin modificar los crudos.
Los expedientes pueden contener credenciales de la caja: no se versionan y no
se publican sin pasar por la exportación redactada. Un hecho que los use cita
`notes/evidence/E-####/record.json` en su artefacto.

## Códigos de salida de validate.py

- `0` — válido (puede haber avisos históricos).
- `1` — intención inválida o registro malformado.
- `2` — hay una intención OPEN con gate `PENDIENTE:<clase>`; el loop para y pide
  aprobación humana.

`--strict` convierte los avisos en errores. `--stats` imprime conteos JSON.

## Notas de escritura y cierre del harness (sin cambio de `SCHEMA: 3`)

- `metrics.md` conserva su primera tabla de métricas por iteración y una segunda
  sección `## Cierre` que rellena automáticamente `scripts/metrics_close.py`
  (vía `analyze.py`); no editar esa tabla a mano.
- `scripts/campaign_batch.py` aplica mutaciones en lote de forma atómica sobre el
  schema vigente (`FACTS`/`INTENTS`/`DEADENDS`/`STATE`), con orden seguro y
  rollback completo si una operación falla.
- `campaign_state.py state set STATUS DONE` valida `close_check` antes de
  persistir el cierre; un `DONE` con documentación incompleta se rechaza.
- `analyze.py` separa las llamadas `bash`/`read` en ejecutadas, bloqueadas por
  el guard y exentas de estado; `effective_action_calls` es la métrica de
  acción real y `state_only_calls` las bash de estado exentas.
- La columna `llamadas` de `metrics.md` proviene del summary de `pi_runner` e
  incluye intentos bloqueados; `ANALYSIS.md` ya descuenta bloqueos y exentas.
- `logs/pi-*.jsonl` asocia cada `tool_execution_start` con su `end` por
  `toolCallId`; un `end` bloqueado por el guard no suma tiempo ni errores.

## Resumen de `proof_check.py` (`notes/verify/*.json`)

- Campos: `schema_version` (1), `tool` (`proof_check.py`), `subcommand`
  (`ssti|timing|lfi`), `ts`, `target` (`url`, `method`, `param`), `verdict`
  (`CONFIRMED|INCONCLUSIVE|REFUTED`), `reason`, `metrics`, `proof_rule`
  (parámetros machine-checkable) y `observations`.
- Cada observación: `role` (`baseline|proof|ctrl|short|long`), `label`,
  `evidence_id`, `evidence_dir`, `record_sha256`, `body_sha256`, `status`,
  `elapsed_ms`, `matched`, `sent_value` y `excerpt`.
- `verify_summary_file(summary, campaign)` verifica cada bundle E1 con
  `verify_record`, comprueba hashes de `record.json`/`response.body`, confirma
  que `sent_value` viajó en el request y **recalcula** el veredicto desde los
  bodies reales; un `verdict` editado a mano no pasa.
- `TALOS_PROOF_GATE=strict` (opt-in) exige coherencia semántica de `PROOF:`
  (root/flag/XSS/proof_check) y `## Superficie no probada` en `FINDINGS.md`;
  `TALOS_PROOF_RETEST=1` re-ejecuta un spec `.clean-room.json`.
- `logs/clean-room-ultimo.json` y `logs/clean-room.jsonl` guardan el último
  retest (veredicto `reproduced`/`not_reproduced`/`invalid_spec`).
- `logs/TARGET_HEALTH.json` guarda `state` (`HEALTHY|DEGRADED|UNKNOWN`),
  `reasons`, `checked` y `ts` de la última sonda TCP/HTTP.
- `logs/gate-reopen-state.json` (`version:1`, `by_key`) cuenta reaperturas
  estériles por firma de review y su último conteo de `VERIFIED`.
- `logs/branches/<batch_id>/` guarda `plan.json`, `batch-summary.json`, una
  carpeta `B-xx/` por rama aislando sus tablas/artefactos, y `merge-report.json`.
- `branch_merge.py` importa solo hechos `VERIFIED` con artefactos locales
  copiados a `notes/branches/<batch>/<rama>/...`, crea/cierra sus propias
  intenciones canónicas, registra `DEADENDS` nuevos y nunca copia `STATUS`/`PHASE`.

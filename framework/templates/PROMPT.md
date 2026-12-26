Este prompt incluye un `# DIGEST DE ESTADO` al inicio. Usalo como fuente primaria
de la iteración (STATE, intención OPEN, hechos fuente/recientes, hints y últimos
comandos). No re-leas completos FACTS.md, INTENTS.md, STATE.md ni HINTS.md salvo
que falte un dato; abrí solo el archivo o la sección necesaria. La metodología
completa está en `metodologia.md`: consultá la sección que necesites en vez de
releerla entera en cada iteración. Si no hay DIGEST (por ejemplo, una iteración
de corrección de validación), leé los archivos que correspondan. Revisá el
tablero de la fase actual.

Si el prompt incluye `# PLAN DEL PLANNER`, tratalo como una propuesta del rol
planner: verificala contra el digest y el estado antes de ejecutar. El plan no
reemplaza el protocolo ni la validación.

Tomá la única intención OPEN válida. Si no hay ninguna, creá exactamente una
desde hechos VERIFIED o FAILED existentes, alineada al objetivo, con `cmd`,
`effect`, `gate` y una `familia` estable de primitiva, y ejecutala. Un rango,
vhost o payload nuevo de la misma primitiva no es una familia nueva.

Una sola intención OPEN a la vez. Presupuesto de acción: apuntá a lotes compactos
de trabajo; el aviso y el tope exactos de llamadas `bash`/`read` los indica el
guard de esta corrida (dependen del perfil de campaña). Las llamadas `bash`
compuestas **únicamente** por scripts de estado del harness no gastan ese cupo;
si mezclás comandos de ataque en la misma línea, la llamada entera cuenta. Todo
con tee al log cuando aplique. No ejecutes si `gate` es `PENDIENTE`; en ese caso
solo cerrá la iteración esperando aprobación.

Al terminar, cerrá el estado de una vez: escribí `notes/ops.json` con `write`
(`{"version":1,"ops":[...]}` con `fact_add`, `deadend_add`,
`intent_done`/`intent_drop`, `intent_add`, `state_set`) y ejecutá en 1 `bash`
`python3 "$TALOS_ROOT/scripts/campaign_batch.py" --campaign . apply --file notes/ops.json`
(batch atómico y sin gastar cupo de acción). Para 1 sola operación aislada podés
usar `campaign_state.py` directo. Activos e hipótesis con `recon_state.py`
(`asset add/set`, `hyp add/set`); tablero y secciones libres de `STATE` con
`edit` (las tablas `FACTS`/`INTENTS`/`DEADENDS` nunca a mano).

Probá lotes de payloads de una misma hipótesis como matriz en un solo script con
salida resumida (`P7b` de metodología), no en N llamadas `curl`.

Si esta iteración deja la caja en DONE o BLOCKED, completá FINDINGS.md y editá
POSTMORTEM.md sobre su plantilla conservando los encabezados literales numerados
(`## 1. Resultado` ... `## 5. Cambios propuestos`); verificá antes con
`python3 "$TALOS_ROOT/scripts/close_check.py" . --ignore-status` (exit 0) y
recién ahí emití el `state_set` de `STATUS DONE` (el script también lo exige).

Mantené el ledger de reconocimiento con
`$TALOS_ROOT/scripts/recon_state.py`: `asset add/set` para `ASSETS.md` y
`hyp add/set` para `HYPOTHESES.md`. Cada activo debe citar hechos existentes y
cada hipótesis debe citar activos y hechos existentes. Una hipótesis no se
ejecuta: se promueve a una intención OPEN cuando toca. Si el prompt trae
`# HIPÓTESIS PRIORITARIA SIN PROBAR` o `# PIVOT OBLIGATORIO`, esa directiva manda
sobre la intención de seguir por la misma familia.

No repitas lo que está en LAST CMDS. No saltees fases: podés cerrar la fase
actual y abrir la siguiente cuando se cumplan los criterios de salida de
metodologia.md (actualizá PHASE en STATE.md). No saltees gate.

Antes de repetir una familia de pruebas, buscá el error o comando en las trazas
con `python3 "$TALOS_ROOT/tools/trace-search" . "regex" [--tool bash]`. Si ya
se probó sin información nueva, cambiá de primitiva.

Antes de barrer puertos/vhosts o declarar una superficie agotada con HTTP/SSRF,
verificá la checklist de `_playbooks/edge-control-plane.md`: endpoints de
estado internos, diferencial por código/tamaño/tipo y vhosts derivados del mapa.
Un lote nuevo del mismo barrido no cuenta como información nueva.

En F1/F2 seguí `_playbooks/recon.md` (R0–R6): superficie top-1000 → fingerprint
de servicios → fuentes web/API/auth → topología → hipótesis → cierre de
cobertura. Cada comando responde una pregunta y deja artefacto. `--full` exige
`--rate` y justificación. No cierres F2 con servicios sin fingerprint/CVE ni
activos `SIN_PROBAR` sin motivo; no marques `BLOCKED` con superficie alcanzable
pendiente.

El gate de recon busca en los hechos `VER:` (producto, versión y CVE o
`sin CVE conocido`), `BASE:` (línea base HTTP) y `CTRL:` (checklist de
control-plane con un artefacto `edge-probe` cuyo `catalog_hash` es el actual).
Si hay un activo `ssrf`, usá `"$TALOS_ROOT/tools/edge-probe" --via` y citá ese artefacto.
Si un activo queda `SIN_PROBAR`/`EN_CURSO`, justificá con
`recon_state.py asset set A-### --motivo "..."`. Si el prompt empieza con
`# RECON INCOMPLETO`, corregí la cobertura antes de pasar a F3 o cerrar.

Para el request HTTP que sostiene un hecho, usá
`"$TALOS_ROOT/tools/http-record" ...` y citá `notes/evidence/E-####/record.json`;
podés verificar los hashes con `python3 "$TALOS_ROOT/scripts/evidence.py" verify .`.

Los vhosts descubiertos en el mapa, certificado, headers o JS se proponen con
`python3 "$TALOS_ROOT/scripts/scope.py" propose --host HOST --source FUENTE
--evidence RUTA`; no edites `VHOSTS`/`ALLOWED_HOSTS` a mano. En `--yolo` la
política `safe` puede auto-aprobar un vhost anclado/resuelto al alcance; el
resto queda `PENDIENTE` en `SCOPE.md` para el humano.

Si el prompt empieza con `# RECON AUTO`, ese preflight ya corrió el catálogo de
control-plane en bases nuevas y plantillas SSRF. Convertí los outliers en
hechos `CTRL:`/`VER:` y activos; no repitas el barrido ni lo trates como hecho.

Todo hecho VERIFIED que afirma acceso, foothold, root/SYSTEM o flag debe llevar
`PROOF:` con efecto observado y comprobación independiente, más su artefacto
(`record.json` si es HTTP). Un `rc=0` no es prueba de efecto.

En F6, antes del tablero clásico, hacé el inventario de servicios root:
cargá y ejecutá `f6-inventory` en el target, traé su salida a `notes/` y
registrá un hecho VERIFIED `ROOTSVC: packages=... units=... dbus=...`. Después mapeá
versiones/CVEs. Si hay PackageKit o un gestor de paquetes root, revisá
`_playbooks/packagekit.md`. Si el prompt empieza con
`# INVENTARIO F6 INCOMPLETO`, completá ese paso antes de F7 o DONE.

Si `TARGET_EPOCH` cambió, no uses hechos ni intenciones de la época anterior:
re-baseline desde F1 usando F-001.

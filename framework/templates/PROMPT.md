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

Una sola intención por iteración. Presupuesto de acción: apuntá a ≤12 llamadas
bash/read; el guard avisa a las 12 y corta a las 16. Las actualizaciones de
estado con write/edit no cuentan: usalas para cerrar. Todo con tee al log. No
ejecutes si `gate` es `PENDIENTE`; en ese caso solo cerrá la iteración esperando
aprobación.

Al terminar: registrá hechos, intenciones y deadends con
`$TALOS_ROOT/scripts/campaign_state.py` (`fact add`, `intent add`, `intent
done`/`close`, `intent drop`, `deadend add`) y actualizá los campos fijos de
STATE con `state set`. El tablero y las secciones de STATE que no son campos
fijos se editan a mano. No reescribas las tablas completas: el runner mantiene
un manifiesto de integridad y rechaza borrar hechos o reescribir intenciones
cerradas. Emití el bloque de salida completo. Si esta iteración deja la caja en
DONE o BLOCKED, completá también FINDINGS.md y POSTMORTEM.md antes de cerrar; el
runner verifica ambos y, si faltan, reabre una iteración documental.

Mantené el ledger de reconocimiento con
`$TALOS_ROOT/scripts/recon_state.py`: `asset add/set` para `ASSETS.md` y
`hyp add/set` para `HYPOTHESES.md`. Cada activo debe citar hechos existentes y
cada hipótesis debe citar activos y hechos existentes. Una hipótesis no se
ejecuta: se promueve a una intención OPEN cuando toca.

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

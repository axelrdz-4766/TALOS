Leé metodologia.md. Leé STATE.md, OBJECTIVE.md, FACTS.md e INTENTS.md. Revisá
el tablero de la fase actual.

Tomá la única intención OPEN válida. Si no hay ninguna, creá exactamente una
desde hechos VERIFIED o FAILED existentes, alineada al objetivo, con `cmd`,
`effect` y `gate` correctos, y ejecutala.

Una sola intención por iteración. Máximo 12 llamadas a herramienta. Todo con
tee al log. No ejecutes si `gate` es `PENDIENTE`; en ese caso solo cerrá la
iteración esperando aprobación.

Al terminar: actualizá FACTS.md, INTENTS.md, STATE.md y el tablero, y emití el
bloque de salida completo. Si esta iteración deja la caja en DONE o BLOCKED,
completá también POSTMORTEM.md antes de cerrar.

No repitas lo que está en LAST CMDS. No saltees fases: podés cerrar la fase
actual y abrir la siguiente cuando se cumplan los criterios de salida de
metodologia.md (actualizá PHASE en STATE.md). No saltees gate.

Antes de barrer puertos/vhosts o declarar una superficie agotada con HTTP/SSRF,
verificá la checklist de `_playbooks/edge-control-plane.md`: endpoints de
estado internos, diferencial por código/tamaño/tipo y vhosts derivados del mapa.
Un lote nuevo del mismo barrido no cuenta como información nueva.

En F6, antes del tablero clásico, hacé el inventario de servicios root:
paquetes + versiones/CVEs, procesos root, systemd, D-Bus y polkit. Si hay
PackageKit o un gestor de paquetes root, revisá `_playbooks/packagekit.md`.

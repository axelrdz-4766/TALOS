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

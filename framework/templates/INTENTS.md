# INTENTS

Estados: OPEN | DONE | DROPPED. Una intención OPEN por iteración.
`effect` = predicado + comando de comprobación.
`gate` = `no` | `PENDIENTE:<clase>` | `APROBADO:F-GATE-###`.
`familia` = etiqueta estable de la primitiva (p. ej. `ssrf-loopback-scan`).
El guard bloquea una familia tras N intentos DONE sin hecho VERIFIED.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada | familia |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |

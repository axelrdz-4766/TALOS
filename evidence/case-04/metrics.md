# METRICS

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | F1-F6 | — | — | 11 | — | — | — |
| 1 | F1 | 0 | 0 | 1 | 16 | 0 | 116 |
| 2 | F1 | 0 | 0 | 1 | 22 | 0 | 108 |
| 3 | F6 | 0 | 0 | 2 | 24 | 0 | 130 |
| 4 | F6 | 0 | 0 | 2 | 18 | 0 | 61 |
| 5 | F6 | 0 | 0 | 3 | 20 | 0 | 122 |
| 6 | F6 | 0 | 0 | 1 | 19 | 0 | 138 |
| 7 | F6 | 1 | 0 | 0 | 22 | 0 | 214 |
| 8 | F9 | 0 | 0 | 1 | 23 | 0 | 185 |

## Cierre
| métrica | valor |
| --- | --- |
| tiempo a foothold | 16m24s |
| tiempo a root | 6h24m24s |
| fuente tiempo a root | F-023 |
| tiempo a root (artefacto) | — |
| fuente tiempo a root (artefacto) | sin artefacto |
| llamadas totales | 164 |
| llamadas por hecho VERIFIED | 7.45 |
| hechos sin gates | 23 (22 VERIFIED, 1 FAILED, 0 PROVISIONAL) |
| gates | 1 (0 APROBADO, 1 PENDIENTE) |
| rechazos de precondición | 0 |
| DROPPED por fase | ninguno |
| DROPPED por clase de fallo | ninguno |
| flags obtenidos | 2 (user.txt, root.txt) |

## Nota
Campaña reanudada en época 2: alcanzó foothold (www-data), pivote a `haris` y
root confirmado por inyección en la acción `backup_database` de OliveTin (F-023).
La nota anterior de `BLOCKED` por créditos correspondía a la época 1 y ya no
aplica.

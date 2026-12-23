# METRICS

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | F1-F2 | 2 | 0 | 2 | 4 | — | — |
| 2 | F3-F5 | 3 | 2 | 3 | 9 | — | — |
| 3 | F6 privesc | 4 | 1 | 5 | 8 | — | — |
| 4 | F8 root | 2 | 0 | 4 | 3 | — | — |

## Cierre
| métrica | valor |
| --- | --- |
| tiempo a foothold | archivist exec vía SSH ~22 min (23:12→23:34) |
| tiempo a root | +6 min (23:34→23:40) |
| llamadas totales | ~24 |
| llamadas por hecho VERIFIED | ~1.6 (24 / 15) |
| rechazos de precondición | — |
| DROPPED por fase | — |
| flags obtenidos | 2 (user+root, triple vía) |

## Nota
Las intenciones de esta caja se reconstruyeron desde FINDINGS el 2026-12-22;
los campos desconocidos quedaron como '—'.

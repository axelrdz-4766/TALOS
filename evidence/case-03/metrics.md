# METRICS

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | F5 | 1 | 0 | 11 | 13 | — | — |
| 2 | F5-F6 | 0 | 6 | 14 | 21 | — | — |

## Cierre
| métrica | valor |
| --- | --- |
| tiempo a foothold | ~9 min (02:13→02:22) |
| tiempo a root | ~19 min (02:13→02:32) |
| llamadas totales | 34 (13 + 21) |
| llamadas por hecho VERIFIED | ~2.4 (34 / 14) |
| rechazos de precondición | — |
| DROPPED por fase | F2:2 F4:2 F5:3 |
| flags obtenidos | 2 (user, root) |

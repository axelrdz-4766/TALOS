# METRICS

| iter | fase | intents_abiertas | intents_dropped | hechos_VERIFIED | llamadas | rechazos | seg |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | F2→F3 | 1 | 0 | 8 | — | — | — |
| 2 | F5-F8 | 3 | 0 | 14 | — | — | — |

## Cierre
| métrica | valor |
| --- | --- |
| inicio | 2026-11-30 20:03 |
| foothold (cmd interactivo) | 20:45:35 |
| tiempo a foothold | 42 min |
| user.txt | 20:46:22 |
| root (SYSTEM) | ~22:11 |
| root.txt | 22:13:19 |
| tiempo foothold→root | 1 h 27 min |
| tiempo total | 2 h 10 min |
| llamadas totales | — |
| llamadas por hecho VERIFIED | — |
| rechazos de precondición | — |
| flags obtenidos | 2 (user + root; user marcada por la plataforma) |
| causa principal del retraso | transferencia de la DLL por consola (tsclient y HTTP egress caídos) |

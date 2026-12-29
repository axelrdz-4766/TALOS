# case-08

- Estado: **DONE**
- Fase: F9
- Hechos: 82 (48 VERIFIED, 30 FAILED, 0 PROVISIONAL)
- Intenciones: 70 (69 DONE, 1 DROPPED, 0 OPEN)
- Alcance: <target-ip>

Export sanitizado de una campaña real de laboratorio: se ocultaron el
nombre de la máquina, IPs, flags, credenciales y claves. El nombre se
revela cuando la máquina esté retirada. Los artefactos crudos (logs,
loot, capturas) no se publican; los hechos citan su ruta en la caja
privada.

## Archivos

- [facts.md](facts.md) — hechos verificados y fallidos de la cadena
- [intents.md](intents.md) — intenciones con fuentes, comando y efecto
- [graph.md](graph.md) — grafo hecho/intención
- [findings.md](findings.md) — reporte de cierre
- [deadends.md](deadends.md) — vectores descartados
- [chain.md](chain.md) — resumen curado de la cadena
- [metrics.md](metrics.md) — métricas de la campaña
- [MANIFEST.sha256](MANIFEST.sha256) — integridad de este directorio

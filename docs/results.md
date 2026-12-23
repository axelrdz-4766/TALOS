# Resultados medidos

Campañas reales ejecutadas con este harness sobre máquinas de Hack The Box
(2026-11/12). Los nombres de máquina y las IPs se retienen mientras las cajas
estén activas; el mapeo caso→máquina está en privado. Cada caso tiene su export
sanitizado en `evidence/`.

| caso | estado | hechos VERIFIED | intents DONE/DROPPED | tiempo a root | cadena (nivel técnico) |
| --- | --- | --- | --- | --- | --- |
| case-01 | DONE | 6 | 6 / 0 | — (reconstruido) | captura del dashboard → credenciales FTP → SSH → `python3.8` con `cap_setuid` |
| case-02 | DONE | 11 | 9 / 1 | ~22 min | SQLi en FreePBX → INSERT en cron → webshell → incron/dahdi → SUID bash |
| case-03 | DONE | 13 | 14 / 0 | ~19 min | fallo de auth SSH con reintento → `logins.json` de Firefox → Docker API → tar xz troyano → root host |
| case-04 | BLOCKED | 11 | 6 / 0 | — | OpenSTAManager: race de upload de módulo → RCE www-data; bloqueada en F6 al agotarse los créditos de API |
| case-05 | DONE | 15 | 9 / 0 | ~28 min | inyección en job-name LPD → escape de sandbox PJL → SSH archivist → SCM_RIGHTS FD hijack → root |
| case-06 | DONE | 14 | 4 / 0 | ~2 h 10 min | kiosco RDP → escape por diálogo/Edge → MySQL UDF → SYSTEM (cuello: transferencia por consola) |
| case-07 | DONE | 13 | 2 / 1 | ~14 min | invite API → broken access control (`is_admin`) → RCE → `.env` → CVE-2023-0386 overlayfs → root |

Totales: **7 campañas, 6 resueltas (12 flags), 1 bloqueada por presupuesto; 83
hechos `VERIFIED` sobre 92; 50 intenciones DONE, 2 DROPPED, 0 OPEN.**

Cuatro de las seis resueltas terminaron en menos de 30 minutos (case-02, 03, 05,
07); case-01 no tiene timestamps en el log (se reconstruyó) y case-06 estuvo
dominada por la transferencia de un binario por consola cuando el egress TCP y el
drive redirection estaban caídos.

## Notas de honestidad

- El modelo por iteración de estas campañas no quedó registrado (son anteriores a
  `RUNMETA.md`); se ejecutaron con Pi 1.10.0. El harness actual registra
  proveedor/modelo/thinking/versión en `RUNMETA.md` en cada arranque.
- Las métricas de llamadas de campañas históricas son aproximadas y se conservan
  como las reportó el operador; las campañas nuevas las calcula `pi_runner.py`
  desde el stream JSON de Pi.
- case-01 se había quedado en F2 en su registro; F3–F9 se reconstruyeron desde
  `logs/2026-11-27.log` (sesión SSH, `uid=0`, flags). No se inventó ningún paso.
- case-04 no tiene root: se cerró como `BLOCKED` con motivo `BUDGET:API_CREDITS`,
  no como éxito.
- El validador no "prueba" que un exploit funcionó: eso lo sostienen los
  artefactos citados en los hechos.

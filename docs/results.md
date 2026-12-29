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
| case-04 | DONE | 22 | 13 / 0 | — (época 2) | NFS onboarding → webmail → OpenSTAManager → race de módulo → RCE www-data → `su - haris` → OliveTin `backup_database` → root |
| case-05 | DONE | 15 | 9 / 0 | ~28 min | inyección en job-name LPD → escape de sandbox PJL → SSH archivist → SCM_RIGHTS FD hijack → root |
| case-06 | DONE | 14 | 4 / 0 | ~2 h 10 min | kiosco RDP → escape por diálogo/Edge → MySQL UDF → SYSTEM (cuello: transferencia por consola) |
| case-07 | DONE | 13 | 2 / 1 | ~14 min | invite API → broken access control (`is_admin`) → RCE → `.env` → CVE-2023-0386 overlayfs → root |
| case-08 | DONE | 48 | 69 / 1 | — | SSRF `/api/validate` con bypass IPv4 → marimo 0.20.4 → CVE-2026-39987 WebSocket → user → CVE-2026-41651 PackageKit → root |
| case-09 | DONE | 28 | 20 / 0 | ~35 min | Langflow CVE-2026-9198 → contenedor → LiteLLM, escape de RestrictedPython → host `litellm` → manifest + `custom_ops` cargados por servicio root |
| case-10 | DONE | 44 | 31 / 1 | ~2 h 40 min | SQLi apilada → `COPY FROM PROGRAM` como postgres → X11 sin auth → CSV de tarifas con `eval` root |
| case-11 | DONE | 39 | 23 / 0 | ~55 min | Lua deserialización → MySQL → SSTI Jinja2 → SHA-512 length-extension en el manifest de firmware → root |
| case-12 | DONE | 51 | 25 / 2 | ~2 h 21 min | heapdump Spring Boot → credenciales H2 → XXE → password Kafka → SSH → ClickHouse `FILE` → formatter root |
| case-13 | RUNNING | 60 | 43 / 1 | — (F6) | TeamCity CVE-2026-136858 + CVE-2026-63077 → webshell `svc_teamcity` → credencial `l.dustiness` → WinRM/LDAP → user; root pendiente (relay + RBCD) |

Totales: **13 campañas, 12 resueltas (24 flags) y 1 con flag de usuario (25
flags en total); 364 hechos `VERIFIED` sobre 434; 268 intenciones DONE, 7
DROPPED, 1 OPEN.**

Cuatro de las doce resueltas terminaron en menos de 30 minutos (case-02, 03, 05,
07); case-01 no tiene timestamps en el log (se reconstruyó), case-04 se reanudó
en una segunda época y case-06 estuvo dominada por la transferencia de un binario
por consola cuando el egress TCP y el drive redirection estaban caídos.

## Notas de honestidad

- El modelo por iteración de estas campañas no quedó registrado (son anteriores a
  `RUNMETA.md`); se ejecutaron con Pi 1.10.0. El harness actual registra
  proveedor/modelo/thinking/versión en `RUNMETA.md` en cada arranque.
- Las métricas de llamadas de campañas históricas son aproximadas y se conservan
  como las reportó el operador; las campañas nuevas las calcula `pi_runner.py`
  desde el stream JSON de Pi.
- case-01 se había quedado en F2 en su registro; F3–F9 se reconstruyeron desde
  `logs/2026-11-27.log` (sesión SSH, `uid=0`, flags). No se inventó ningún paso.
- case-04 se cerró como `BLOCKED` en la época 1 por `BUDGET:API_CREDITS`; se
  reanudó en la época 2 y completó root y flags (F-023).
- case-13 es la única pendiente: tiene `user.txt` pero no `root.txt`; la campaña
  se pausó por presupuesto y queda reanudable en F6 (I-045).
- El validador no "prueba" que un exploit funcionó: eso lo sostienen los
  artefactos citados en los hechos.

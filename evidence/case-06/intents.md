# INTENTS

Estados: OPEN | DONE | DROPPED. Una por iteración.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-004,F-007 | sesión RDP... (ver arriba) | xfreerdp3 | sound | no | F5 | 2026-11-30 |
| I-002 | DONE | F-008 | escape kiosco via power-off + error dialog + Edge Ctrl+O cmd.exe | ver notes/recipe-kiosk-escape.md | consola en target | no | F5 | 2026-11-30 |
| I-003 | DONE | F-010,F-011,F-012 | subir DLL UDF y registrar sys_eval | ver notes/recipe-mysql-udf.md | whoami = SYSTEM | no | F6 | 2026-11-30 |
| I-004 | DONE | F-013 | leer root.txt con sys_eval | select sys_eval('type ...') | flag | no | F8 | 2026-11-30 |

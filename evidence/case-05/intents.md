# INTENTS

Estados: OPEN | DONE | DROPPED. Una por iteración.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-001 | recon de superficie web y descarga de fuente | recon-fast + /download/archive | F-002 | — | F1-F2 | 2026-12-08 |
| I-002 | DONE | F-001,F-002 | leer server.py y encontrar inyección en job-name LPD | lectura notes/pkg/server.py | F-003 | — | F2-F3 | 2026-12-08 |
| I-003 | DONE | F-003 | explotar LPD e intentar canales de salida | lpd_inject.py; bind/HTTP exfil | F-004,F-005 | — | F4 | 2026-12-08 |
| I-004 | DONE | F-005 | canal one-shot (binder) y enum como lp | binder.py/bcli.py; enum uid=7 | F-006,F-007,F-008 | — | F4-F5 | 2026-12-08 |
| I-005 | DONE | F-007,F-008 | análisis del daemon, jetdirect y sandbox PJL | lectura de /usr/bin; FSDIRLIST/FSUPLOAD/FSDOWNLOAD | F-009,F-010,F-011 | — | F5 | 2026-12-08 |
| I-006 | DONE | F-010,F-011 | plantar authorized_keys como archivist vía PJL | FSDOWNLOAD ../.ssh/authorized_keys; ssh ed25519 | F-012 | — | F5 | 2026-12-08 |
| I-007 | DONE | F-012 | envenenar log, conectar mgmt.sock y cosechar FD | recvmsg SCM_RIGHTS; su root | F-013,F-014,F-015 | — | F5-F6 | 2026-12-08 |
| I-008 | DONE | F-015 | leer y catalogar flags con doble vía | cat/od/md5 de user.txt y root.txt | F-016,F-017 | — | F8 | 2026-12-08 |
| I-009 | DONE | F-016,F-017 | cierre de campaña | FINDINGS.md | completitud | — | F9 | 2026-12-08 |

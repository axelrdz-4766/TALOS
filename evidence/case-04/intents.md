# INTENTS

Estados: OPEN | DONE | DROPPED. Una por iteración.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-001 | recon de servicios y enumeración NFS | recon-fast.sh; showmount -e; lectura de /srv/nfs/onboarding | F-002 | — | F1-F2 | 2026-12-08 |
| I-002 | DONE | F-002 | reutilizar credenciales de onboarding en IMAP/Roundcube | IMAPS/roundcube con credenciales KEVIN | F-003,F-004 | — | F4 | 2026-12-08 |
| I-003 | DONE | F-004 | login admin OpenSTAManager y mapear upload de módulos | login + acciones.php?id_module=6&op=upload | F-005 | — | F4 | 2026-12-08 |
| I-004 | DONE | F-005 | upload_modules race → módulo PHP → RCE www-data | carrera de upload de componente; webshell modules/qashellmod/ws.php | F-006,F-012 | — | F4-F5 | 2026-12-08 |
| I-005 | DONE | F-006 | post-exploit www-data: MySQL, DSN, home, OliveTin | volcado MySQL; lectura de roundcube/config; ss; ls /home | F-007,F-008,F-009,F-010 | — | F5 | 2026-12-08 |
| I-006 | DONE | F-007 | intento de crack bcrypt de haris | john/hashcat (sin GPU accleration) | F-011 | — | F6 | 2026-12-08 |

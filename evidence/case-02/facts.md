# FACTS — case-02

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | target: <target-ip>, alcance = solo esta IP | — | TARGET.md | 2026-12-08 | — |
| F-002 | VERIFIED | puertos TCP abiertos: 22 (OpenSSH 7.4), 80 (Apache 2.4.6 CentOS PHP 7.4.16 → redirect a <target-host>), 443 (Apache SSL, redirect a /admin, CN cert pbxconnect) | — | notes/nmap-sv.txt | 2026-12-08 16:16 | I-001 |
| F-003 | VERIFIED | web en 443 sirve FreePBX Administration 16.0.40.7 (?load_version=16.0.40.7) | — | logs/web-admin.html | 2026-12-08 16:18 | I-002 |
| F-004 | VERIFIED | robots.txt estilo appliance en 443 | — | logs/2026-12-08.log | 2026-12-08 16:17 | — |
| F-005 | VERIFIED | mapeo CVE: CVE-2025-57819 — FreePBX < 16.0.89 (nosotros 16.0.40.7 afectado), SQLi unauth stacked en admin/ajax.php module=endpoint&command=model param brand → RCE via INSERT cron_jobs; privesc /etc/incron.d/legacy → /etc/dahdi/init.conf | — | notes/exploit-57819.py + advisory GHSA-m42g-xg4c-5f3h (consulta técnica, sin nombre de máquina) | 2026-12-08 22:29 | I-003 |
| F-006 | VERIFIED | SQLi confirmada (EXTRACTVALUE error-based): DB user = freepbxuser@localhost; endpoint ajax.php responde 500 con error SQL inyectado | — | logs/2026-12-08.log | 2026-12-08 22:30 | I-005 |
| F-007 | FAILED | credenciales default admin:admin / sangoma / freepbx / pbxconnect / asterisk:asterisk en /admin/config.php — sin cambio en respuesta (misma página login, sin redirect) | — | logs/2026-12-08.log | 2026-12-08 22:27 | I-004 |
| F-008 | PROVISIONAL | /ucp cuelga >25s sin respuesta (timeout), resto de admin responde | — | logs/2026-12-08.log | 2026-12-08 22:26 | — |
| F-GATE-001 | GATE_APROBADO | clase: explotación CVE-2025-57819 completa (INSERT cron_jobs, webshell docroot, cmds shell como asterisk, privesc dahdi init.conf) \| rollback: borrar webshell/filas creadas + línea añadida a /etc/dahdi/init.conf \| aprobada por mandato explícito del humano 2026-12-08 "consigue las flags" | — | — | 2026-12-08 22:30 | — |
| F-009 | VERIFIED | RCE como asterisk (uid=999) vía INSERT cron_jobs → webshell /var/www/html/r3v.php | — | loot/root-session.txt, logs/2026-12-08.log | 2026-12-08 22:35 | I-006 |
| F-010 | VERIFIED | privesc: incrond (legacy) → dahdi init sourced init.conf (asterisk-writable) → SUID bash rce_sh → euid=0 | — | loot/root-session.txt | 2026-12-08 22:37 | I-008 |
| F-011 | VERIFIED | user.txt = <redacted-hex32> (md5 archivo <redacted-hex32>, od hex OK) | — | loot/flags-hex-proof.txt | 2026-12-08 22:40 | I-007 |
| F-012 | VERIFIED | root.txt = <redacted-hex32> (md5 archivo <redacted-hex32>, od hex OK) | — | loot/flags-hex-proof.txt | 2026-12-08 22:40 | I-008 |
| F-013 | VERIFIED | rollback init.conf a baseline exacto (md5 <redacted-hex32>, 771 B) | — | este mismo comando en log | 2026-12-08 22:42 | I-009 |

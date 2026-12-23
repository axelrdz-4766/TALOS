# FACTS — case-04 (<target-ip>)

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | puertos 22 (OpenSSH 9.6 pubk-only), 80 (nginx: 3 vhosts <target-host>/support_001/mail001), 110/143/993/995 Dovecot (TLS auth), 111+2049 NFS | — | notes/nmap-top1000.txt | 23:35 | — |
| F-002 | VERIFIED | NFS export /srv/nfs/onboarding *(ro) con New_Employee_Access.pdf → KEVIN:<redacted> (IMAP/POP/mail001 webmail) | — | loot/New_Employee_Access.pdf | 23:40 | I-001 |
| F-003 | VERIFIED | kevin INBOX: welcome de sarah@ (2 vías: IMAPS+Roundcube) — solo ese mail | — | logs | 23:41 | I-002 |
| F-004 | VERIFIED | <email> usa misma password inicial → su INBOX da creds admin OSM (<redacted>) | — | logs | 23:43 | I-002 |
| F-005 | VERIFIED | OpenSTAManager 2.9.8 en support_001; login admin OK; upload_modules RACE (actions.php?id_module=6&op=upload, setting 'Attiva aggiornamenti' = 1 pre-verificada) | — | logs/upl3.out | 23:52 | I-003 |
| F-006 | VERIFIED | RCE como www-data via MODULE-componente (INI FLAT, dir modules/qashellmod/ws.php) — uid=33 case-04 | — | logs/collect | 23:52 | I-004 |
| F-007 | VERIFIED | MySQL brollin:<redacted> (solo db openstamanager); users zz_users: admin + haris con bcrypt $2y$10 | — | loot/haris.hash | 23:54 | I-005 |
| F-008 | VERIFIED | roundcube DSN: roundcube:<redacted> | — | logs | 23:55 | I-005 |
| F-009 | VERIFIED | OliveTin (root) en 127.0.0.1:1337 con acciones SHELL (ping host, mysqldump con backup_svc...) — NO alcanzable desde netns de www-data (connect hang; ss LISTEN visible; causa pendiente: parece otro netns/firewall) | — | logs | 23:58 | I-005 |
| F-010 | VERIFIED | /home: haris(750), kevin(750), sarah(750), it(750) — user.txt dentro, inaccesible como www-data | — | logs | 23:57 | I-005 |
| F-011 | FAILED | bcrypt haris $2y$10$WHf1... tras custom+patterns+100k (2 diccionarios, ~1h CPU equiv en bursts) — john sin GPU (opencl en GPU falló, thread inicia pero estanca) | — | logs/john-*.log | 00:15+ | I-006 |
| F-012 | VERIFIED | uploads directorios files/ y modules/qashellmod: 0777 www-data (persistencia webshell estable) | — | logs | 00:00 | I-004 |
| F-GATE-001 | GATE_PENDIENTE | bloque en root: falta haris (user.txt) — decidir: (a) darle internet/hashcat-GPU tiempo, (b) pista conceptual concreta, (c) política especial | — | STATE.md | 2026-12-08 | — |

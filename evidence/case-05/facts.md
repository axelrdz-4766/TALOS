# FACTS — case-05 (<target-ip>)

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | target <target-ip>; puertos 22 (OpenSSH 10.0p2 Ubuntu), 80 (nginx 1.28 Flask detrás), 1515 (LPD custom) | — | notes/nmap-*.txt | 2026-12-08 23:12 | — |
| F-002 | VERIFIED | web "Intake Portal / Document Archiving Service v1.02"; pista RFC 1179 (LPD), cola archive_intake; zip /download/archive contiene FUENTE server.py (LPD 1515) | — | logs/root.html, notes/pkg/server.py | 23:12 | I-001 |
| F-003 | VERIFIED | server.py: job-name de línea "J" a subprocess.Popen(shell=True) SIN sanitizar → RCE lp | — | notes/pkg/server.py | 23:13 | I-002 |
| F-004 | FAILED | exfil por HTTP POST/curl/writeback-webroot (4 intentos, todo silencioso) — resolver con canal alterno | — | logs/exfil-*, readback | 23:14-23:16 | I-003 |
| F-005 | VERIFIED | inject J with base64 decode + python3 BIND 9999 WORKS: RCE probado (contraste cnx TCP live) | — | logs/bind-shell-out | 23:18 | I-003 |
| F-006 | FAILED | shell interactiva bind 9999 ciega (bug mio dup2): puerto abre pero bash sin stdio | — | code inspection local dup2(c.fileno())*3 equivocado | 23:20 | I-004 |
| F-007 | VERIFIED | BINDER uno-shot py (recibe CMD con \0, ejecuta, devuelve stdout+stderr, muere) sirve: 9911 liza y contesta | — | notes/binder.py, logs/collect9911.txt | 23:24 | I-004 |
| F-008 | VERIFIED | somos uid=7(lp) homе /var/spool/lpd; ~ 750; NO sudo binario; cron.daily lprng STANDARD benigno | — | enum1/enum2 | 23:25 | I-004 |
| F-009 | VERIFIED | usługа papework-daemon (ROOT): monitorea logs/commands.log triggers PJL FSQUERY/FSUPLOAD/FSDOWNLOAD; mgmt.sock /run/case-05 (root:archivist 660); respuesta CLEAN → SIGNATURE sha256(secret); si MALICIO — zipfile a /root/quarantine + SCM_RIGHTS adjunta FDs commands.log + /etc/case-05/admin_pins.conf al peer | — | /usr/bin/case-05-daemon | 23:27 | I-005 |
| F-010 | VERIFIED | jetdirect.py (ARCHIVIST) en 9100 SOLO LOOPBACK — pseudo impresora HP con PJL FS: FSDIRLIST/FSQUERY/FSUPLOAD/FSDOWNLOAD; _translate = normpath(root+clean) sin exclusiones → atraviesa../../ hasta / | — | logs/jet-poke.txt + FSUPLOAD jetdirect.py | 23:29 | I-005 |
| F-011 | VERIFIED | jerarquia PJL root=printer dir: ../=HOME archivist; ../../../=/ — FSUPLOAD respeta permisos UNIX del user archivist (root denegado FILEERROR=1) | — | logs/jet2/jet3/jet4 | 23:30 | I-005 |
| F-012 | VERIFIED | FSDOWNLOAD = WRITE como archivist: authorized_keys planted ../.ssh (dir existía, 0B) → SSH ed25519 FUNCIONA (uid=1000 grupo 1000) | — | logs/ssh-plant.txt + ssh sess | 23:34 | I-006 |
| F-013 | VERIFIED | trigger lockdown disparado por nuestro propio PJL spam previo; respuestas alternando ALERT/SYSTEM_CLEAN; en ALERT manda FD por recvmsg anciliar | — | mgmt probes | 23:36 | I-007 |
| F-014 | VERIFIED | cosecha anciliar recvmsg: FD ADMIN PASSWORD泄漏 <redacted> | — | telnet mgmt FD attack | 23:38 | I-007 |
| F-015 | VERIFIED | su root con esa password → uid=0 shell | — | ssh exec | 23:40 | I-007 |
| F-016 | VERIFIED | user.txt=<redacted-hex32> (md5 archivo <redacted-hex32>, doble vía via PJL 2 path distintos) | — | loot/user.txt logs/jet4 | 23:35 | I-008 |
| F-017 | VERIFIED | root.txt=<redacted-hex32> (md5 archivo <redacted-hex32>, od hex exact) | — | loot/root.txt | 23:41 | I-008 |

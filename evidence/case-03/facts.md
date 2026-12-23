# FACTS

Inmutable. Se corrige con hecho nuevo, no editando.

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | target y alcance definidos | — | TARGET.md | 2026-11-28 | — |
| F-002 | VERIFIED | 22/tcp ssh, 80/tcp http abiertos | nmap -p- | loot/nmap-all.nmap | 2026-11-27 20:19:46 | I-001 |
| F-003 | VERIFIED | OpenSSH 10.6; nginx 1.24.0 Ubuntu; http 401 Basic realm=Zentara | nmap -sCV | loot/nmap-svc.nmap | 2026-11-27 20:19:46 | I-002 |
| F-004 | VERIFIED | rutas inexistentes dan 404 Flask sin auth; rutas definidas dan 401/0 | curl | logs/2026-11-27.log | 2026-11-27 20:19:46 | I-003 |
| F-005 | FAILED | 12 creds default en Basic: todas 401 | curl -u loop | logs/2026-11-27.log | 2026-11-27 20:19:46 | I-005 |
| F-006 | VERIFIED | CVE-2026-123158: alpine abre en 2do intento paramiko, uid=1000, host 7f906e0ee8ec, /.dockerenv | notes/sshole_paramiko.py | logs/2026-11-27.log | 2026-11-27 20:19:46 | I-010 |
| F-007 | VERIFIED | logins.json encType0: bob:<redacted>; key4.db exfil | cat login.json/base64 key4.db | loot/key4.db, loot/creds.txt | 2026-11-27 20:19:46 | I-010 |
| F-008 | VERIFIED | SSH bob uid=1001, user flag <redacted-hex32> | sshpass ssh | loot/user.txt | 2026-11-27 20:19:46 | I-011 |
| F-009 | VERIFIED | web 200 con bob; /docs: PUT /v1/deploy reenvia a PUT /containers/<c>/archive | curl /docs | loot/web/docs.html | 2026-11-27 20:19:46 | I-012 |
| F-010 | VERIFIED | Docker 29.5.0 expuesto en /status (<29.5.1 -> CVE-2026-41567) | curl /status | loot/web/status.html | 2026-11-27 20:19:46 | I-012 |
| F-011 | VERIFIED | xz troyano estatico + plant.tar + trigger.tar.xzlistos | gcc -static, tar, xz | notes/plant.tar, notes/trigger.tar.xz | 2026-11-27 20:19:46 | I-013 |
| F-012 | VERIFIED | shell root host: uid=0, hostname case-03, root.txt <redacted-hex32> | bash via socket xz | logs/2026-11-27.log L562-569 | 2026-11-27 20:38:12 | I-016 |
| F-013 | VERIFIED | persistencia: clave en /root/.ssh host y ~/.ssh; SUID /tmp/.rootshell host | tar --owner, deploy | loot/id_dt, loot/root.txt | 2026-11-27 20:38:12 | I-016 |
| F-014 | VERIFIED | canal sin inbound: ssh -R 4445 + relay busybox nc 4446 en contenedor; xz conecta a <target-ip>:4446 | tmux ssh -R | logs/2026-11-27.log L559 | 2026-11-27 20:38:12 | I-015 |

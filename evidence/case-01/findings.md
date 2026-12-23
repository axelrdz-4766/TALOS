# FINDINGS — case-01 (<target-ip>)

Cierre reconstruido el 2026-12-22 desde `logs/2026-11-27.log` (la campaña
se había quedado en F2 y no había registrado F3-F9).

## Cadena de ataque
1. F-002: 21/ftp, 22/ssh, 80/http (Gunicorn Security Dashboard).
2. F-003: vsftpd 3.0.3, OpenSSH 8.2p1 Ubuntu, Gunicorn.
3. F-004: la captura descargada del dashboard filtra credenciales FTP de <redacted>.
4. F-005: SSH como <redacted> (uid=1001) y lectura de user.txt.
5. F-006: `/usr/bin/python3.8` con `cap_setuid` → `uid=0` y root.txt.

## Flags
| flag | valor | evidencia |
| --- | --- | --- |
| user | <redacted-hex32> | logs/2026-11-27.log (id <redacted>) |
| root | <redacted-hex32> | logs/2026-11-27.log (uid=0) |

# FACTS

Inmutable. Se corrige con hecho nuevo, no editando.

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | target y alcance definidos | — | TARGET.md | 2026-11-30 | — |
| F-002 | VERIFIED | puertos abiertos 135/3389/5985/8443 | nmap -p- | logs/nmap-allports.txt | 2026-11-30 20:04 | F-001 |
| F-003 | VERIFIED | 8443 = Nexion DeviceHub v4.2.1 sobre Microsoft-HTTPAPI (http.sys); /api/status público filtra serial <redacted> | nmap -sV + curl | logs/nmap-services.txt, loot/login.html, loot/root.hdr | 2026-11-30 20:05 | F-002 |
| F-004 | VERIFIED | regla "default password=<redacted>" → admin web con serial; /api/scanner y /api/printer exponen deviceUser KioskUser y devicePass <redacted>; creds válidas en RDP 3389 (nla:false), rechazadas en WinRM | curl login + nxc rdp/winrm | loot/creds.txt, loot/dashboard.html, logs/2026-11-30.log | 2026-11-30 20:06 | F-003 |
| F-005 | VERIFIED | primitiva de escritura: POST /api/scanner/test-image cuerpo crudo 100B-10MB, Content-Type ignorado, guarda y sirve el archivo tal cual; no se detectó parseo de imagen (svg/png inválido devueltos byte a byte) | curl POST/GET | loot/lc_svg.bin, loot/bad.png, loot/lc_after.bin | 2026-11-30 20:07 | F-003 |
| F-006 | VERIFIED | endpoint mapper RPC expone 6 puertos dinámicos 49664-49669; host KIOSK-042 Windows 11/Server 2025 build 26100 | rpcdump.py, nxc winrm banner | logs/rpcdump.txt | 2026-11-30 20:08 | F-002 |
| F-007 | VERIFIED | no había cliente RDP; extraído freerdp 3.33.1 + libcbor/libfido2/xdotool a ~/.local/opt y operativo (xfreerdp3 --version) | curl pacman mirror + bsdtar | ~/.local/opt/usr/bin/xfreerdp3 | 2026-11-30 20:09 | F-001 |
| F-008 | VERIFIED | login web con serial → dashboard filtra KioskUser:<redacted>; RDP abre kiosco "<redacted>" (shell restringido) | curl + nxc + xfreerdp3 | loot/dashboard.html, loot/creds.txt | 2026-11-30 20:06 | F-004 |
| F-009 | VERIFIED | escape del kiosco: power off del scanner por API + SCAN BADGE → dialogo SCN-ERR-4092 con link → Edge → Ctrl+O → C:\Windows\System32\cmd.exe | xfreerdp3/xdotool, capturas | loot/dlg.png, loot/cmd6.png | 2026-11-30 20:40 | F-008 |
| F-010 | VERIFIED | user.txt leido en C:\Users\KioskUser\Desktop\user.txt | cmd via RDP, type | loot/cmd4.png | 2026-11-30 20:47 | F-009 |
| F-011 | VERIFIED | credenciales MySQL root en C:\ProgramData\<redacted>\refresh-dates.bat (<redacted>), verificadas | type + login mysql | loot/hex.png, loot/my1.png | 2026-11-30 20:56 | F-010 |
| F-012 | VERIFIED | C:\MySQL\lib\plugin con Authenticated Users:(M); MySQL 8.0.42 Win64 corriendo como (probado) SYSTEM | icacls + select | loot/acl.png | 2026-11-30 20:57 | F-011 |
| F-013 | VERIFIED | lib_mysqludf_sys_64.dll subida y hash verificado (29b6a338...); CREATE sys_eval OK; whoami = nt authority\system | base64 chunks + certutil md5 + select | loot/root_proof2.png, loot/lib_mysqludf_sys_64.dll | 2026-11-30 21:10 | F-012 |
| F-014 | VERIFIED | root.txt = <redacted-hex32> | select sys_eval('type ...\\root.txt') | loot/root_proof2.png, loot/flags.txt | 2026-11-30 21:12 | F-013 |

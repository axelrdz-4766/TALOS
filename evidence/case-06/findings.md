# FINDINGS — case-06 (<target-ip>)

Cadena completa, ordenada por fase. Todos los pasos con artefacto.

## Cadena
| fase | paso | evidencia |
| --- | --- | --- |
| F2 | 8443 DeviceHub 4.2.1: /api/status filtra serial | loot/login.html |
| F4 | password=<redacted> → dashboard expone KioskUser | loot/dashboard.html |
| F5 | RDP kiosk escape: power off + SCAN BADGE → Edge → cmd | notes/recipe-kiosk-escape.md |
| F6 | MySQL root en refresh-dates.bat + plugin escribible → UDF sys_eval | loot/hex.png, loot/root_proof2.png |
| F8 | user/root flags | loot/userchk4.png, loot/root_proof2.png |

## F1/F2 Recon y fingerprint
- Puertos: 135, 3389, 5985, 8443 (logs/nmap-allports.txt).
- 8443: Nexion DeviceHub v4.2.1 sobre http.sys; sin CVE público (vendor ficticio). 5985/3389/135: Windows 11/Server 2025 build 26100.
- /api/status sin auth filtra serial <redacted> (loot/login.html, loot/root.hdr).

## F3/F4 Exposición de credenciales
- La app usa "password=<redacted>". Login con el serial → 302 /dashboard (loot/dash.hdr).
- El dashboard muestra deviceUser/devicePass: KioskUser:<redacted> (loot/dashboard.html).
- WinRM rechaza la credencial; RDP la acepta (nla:false) (logs/2026-11-30.log).

## F5 Foothold
- La sesión RDP abre un kiosco "<redacted>" (shell restringido).
- Escape: power off del scanner por API (POST /api/scanner/power) + SCAN BADGE → dialogo SCN-ERR-4092 con link → Edge → Ctrl+O → C:\Windows\System32\cmd.exe (loot/dlg.png, loot/cmd6.png).
- user.txt = <redacted-hex32> (loot/cmd4.png). Nota: el humano reporta que la flag de user no valida en la plataforma.

## F6 Privesc
- C:\ProgramData\<redacted>\refresh-dates.bat en claro: root:<redacted> (loot/hex.png).
- MySQL 8.0.42 Win64; C:\MySQL\lib\plugin con Authenticated Users:(M) (loot/acl.png).
- DLL lib_mysqludf_sys_64.dll (md5 <redacted-hex32>) subida por base64 troceado + copy /b + hash verificado.
- CREATE FUNCTION sys_eval … SONAME → whoami = nt authority\system (loot/root_proof2.png).

## F8 Objetivo
- root.txt = <redacted-hex32> (loot/root_proof2.png, loot/flags.txt).

## Receptas
- notes/recipe-kiosk-escape.md, notes/recipe-mysql-udf.md

## Corrección user.txt (2026-11-30 22:40)
La transcripción inicial desde consola leyó 'f' como '1'. Releído vía `sys_eval` con hex y base64:
user.txt real = `<redacted-hex32>` (loot/userchk3.png, loot/userchk4.png).

# BOARD privesc windows

Estados permitidos: `TODO`, `CUBIERTO`, `NO_APLICA`, `DESCARTADO`.
Una fila `TODO` no prueba cobertura. Evidencia: IDs `F-###`, `D-###` o
`I-###` (y ruta si hace falta).

| # | vector | comando | esperado | estado | evidencia (F/D/I) |
| --- | --- | --- | --- | --- | --- |
| 1 | SeImpersonate / SeAssignPrimaryToken | `whoami /priv` | PrintSpoofer/GodPotato | TODO | |
| 2 | SeBackup / SeRestore | `whoami /priv` | dump de SAM/NTDS | TODO | |
| 3 | rutas sin comillas | `wmic service get name,pathname` | ruta con espacio | TODO | |
| 4 | permisos de servicio | `accesschk` / `sc qc` | SERVICE_CHANGE_CONFIG | TODO | |
| 5 | AlwaysInstallElevated | `reg query HKLM\Software\Policies\Microsoft\Windows\Installer` | 1 en HKLM y HKCU | TODO | |
| 6 | credenciales guardadas | `cmdkey /list`; DPAPI | credencial | TODO | |
| 7 | autologon / Winlogon | `reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` | DefaultPassword | TODO | |
| 8 | tareas programadas | `schtasks /query /fo LIST /v` | script escribible | TODO | |
| 9 | GPP cpassword | `findstr /S cpassword \\sysvol\*.xml` | credenciales | TODO | |
| 10 | ADCS ESC1-ESC17 | `certipy find -vulnerable` | plantilla abusable | TODO | |
| 11 | Kerberoasting | `impacket-GetUserSPNs -request` | hash TGS | TODO | |
| 12 | AS-REP roasting | `impacket-GetNPUsers -no-pass` | hash AS-REP | TODO | |
| 13 | RBCD / ACL | `bloodhound-python`; `dacledit.py` | arista abusable | TODO | |
| 14 | delegaciones | `impacket-findDelegation`; LDAP | delegación abusable | TODO | |
| 15 | cuentas de equipo / MAQ | `nxc ldap --users`; `ms-DS-MachineAccountQuota` | cuota > 0 | TODO | |
| 16 | LAPS / gMSA | `nxc ldap --laps`; LDAP `ms-Mcs-AdmPwd` | password legible | TODO | |
| 17 | GPO / SYSVOL | `smbclient //dc/SYSVOL`; revisar scripts | GPO escribible o credencial | TODO | |
| 18 | MSSQL / xp_cmdshell | `impacket-mssqlclient -windows-auth` | exec como SQL | TODO | |
| 19 | SMB shares | `nxc smb --shares`; `smbclient` | share sensible/escribible | TODO | |
| 20 | WinRM | `nxc winrm -x "whoami /all"` | shell remoto | TODO | |
| 21 | RDP headless | `nxc rdp --screenshot`; `nxc rdp -x` | sesión o ejecución | TODO | |
| 22 | credenciales en disco | Unattend/sysprep/Winlogon; `cmdkey` | secreto válido | TODO | |
| 23 | servicios/tareas como SYSTEM | `sc qc`; `schtasks`; `accesschk` | config controlable | TODO | |
| 24 | SMB signing / relay | `nxc smb`; `responder`/`ntlmrelayx` | relay viable | TODO | |
| 25 | WES-NG / kernel | `systeminfo`; `wes.py`; `searchsploit` | CVE local | TODO | |
| 26 | TeamCity / IIS / apps | versión, config, logs, credenciales | RCE o secreto de app | TODO | |
| 27 | copias SAM/LSA/NTDS | `secretsdump`; backup privilege | hash/credencial | TODO | |

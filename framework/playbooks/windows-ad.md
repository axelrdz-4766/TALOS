<!-- talos-playbook tags: smb,winrm,rdp,ldap,kerberos,active-directory,windows,adcs -->
# Playbook — Windows y Active Directory (v2)

> Doctrina operativa 2026-12 para laboratorios Windows/AD. El estado de cada
> vector se registra en `BOARD-privesc-windows.md`; una fila `TODO` no prueba
> cobertura. No concluir nada por un error de red o de transporte.

## Huella

- Puertos típicos: 445 SMB, 5985/5986 WinRM, 3389 RDP, 389/636 LDAP,
  88 Kerberos, 1433 MSSQL, 53/135/139/464/3268/3269.
- Identidad: `nxc smb <ip>` (hostname/dominio/signing/guest),
  `nxc ldap <ip>` (dominio, naming context, policy), `dig`/`nslookup` para DNS,
  `ldapsearch` anónimo acotado y `smbclient -L`.
- RDP siempre headless primero: `nxc rdp <ip> --screenshot`; ejecución CLI con
  `nxc rdp -x`/`-X` o `tools/rdp-push` antes de abrir una GUI.
- Recolectá versiones y parches con `nxc smb --smb2`, `systeminfo` vía WinRM y
  `wes.py`/`searchsploit`; separar siempre `VER:`/`CVE` de una mera hipótesis.

## Rutas

- SMB: `nxc smb <ip> -u <user> -p <pass-file> --shares --users --groups`,
  `smbclient -L`, `rpcclient -U`.
- WinRM: `nxc winrm <ip> -u <user> -p <pass-file> -x "whoami /all"`; RDP
  headless con `-x`/`-X`.
- LDAP/Kerberos: `nxc ldap`, `ldapsearch`, `bloodhound-python`,
  `impacket-GetUserSPNs -request`, `impacket-GetNPUsers -no-pass`.
- ADCS: `certipy find -u <user>@<domain> -p <pass-file> -dc-ip <dc>` y
  `certipy find -vulnerable -json`; revisar plantillas, CA y permisos.
- Ejecución: `impacket-psexec`, `impacket-wmiexec`, `impacket-atexec`,
  `impacket-smbexec`, `nxc smb -x/-X`, `nxc winrm -x/-X`.
- Credenciales: `secretsdump`, `nxc smb --sam`/`--lsa`, DCSync solo con permiso
  de replicación; `cmdkey /list`, DPAPI, LAPS y GPP/SYSVOL.

## Matriz de vectores

| vector | comando mínimo | evidencia esperada | éxito / fallo | gate |
| --- | --- | --- | --- | --- |
| Credencial por servicio | `cred_test.py test --id C-### --service smb://host` (y `winrm://`, `rdp://`, `ldap://`) | `logs/cred-test.jsonl` + `F-###` | éxito: auth aceptada; fallo: `auth_failed`/`network_error` separados | no |
| Spray acotado | `cred_spray.py --service ldap://host --user USUARIO --password-file notes/candidates.txt --max-attempts 20` | `logs/cred-spray-state.json` + clasificación | éxito: `AUTH_OK`; fallo: `AUTH_FAIL`; red: no avanza | >20 intentos |
| Kerberoasting | `impacket-GetUserSPNs <domain>/<user> -dc-ip <dc> -request` | TGS/hash en `notes/` | éxito: hash de cuenta de servicio | no |
| AS-REP roasting | `impacket-GetNPUsers <domain>/ -dc-ip <dc> -usersfile users.txt -no-pass` | hashes AS-REP | éxito: cuenta sin preauth; fallo: preauth requerida | no |
| ADCS ESC1-ESC17 | `certipy find -vulnerable -u <user>@<domain> -p <pass-file> -dc-ip <dc>` | JSON/plantillas y CA | éxito: plantilla abusable; fallo: solo User/EFS/Machine o permisos cerrados | abuso: `ADCS_WRITE` |
| RBCD / ACL | `bloodhound-python -c All ...`; `dacledit.py`, `rbcd.py`, `pywhisker` | aristas `F-###`/`D-###` y ACL | éxito: `WriteDacl`/`WriteOwner`/RBCD abusable; fallo: sin arista o sin permiso | abuso: `AD_WRITE` |
| Delegaciones | `bloodhound-python`; `impacket-findDelegation`; `Get-DomainUser`/`Get-DomainComputer` | flag `TRUSTED_FOR_DELEGATION`, `AllowedToDelegate` | éxito: delegación abusable; fallo: sin SPN/configuración | abuso: `AD_WRITE` |
| Cuentas de equipo / MAQ | `nxc ldap --users`; consultar `ms-DS-MachineAccountQuota` | cuota y cuentas de equipo | éxito: MAQ > 0 y cuenta controlable; fallo: cuota 0/sin petición | abuso: `AD_WRITE` |
| LAPS / gMSA | `nxc ldap --laps`; LDAP `ms-Mcs-AdmPwd`/`msLAPS-*`; `gMSA` | password legible o no | éxito: secreto legible; fallo: ACL cerrada | abuso: `AD_WRITE` |
| GPO / SYSVOL | `smbclient //dc/SYSVOL`; `findstr /S cpassword`; `nxc ldap` GPO | `cpassword`/script/ACL escribible | éxito: credencial o GPO escribible; fallo: SYSVOL limpio | escritura: `AD_WRITE` |
| MSSQL | `impacket-mssqlclient <domain>/<user>@<host> -windows-auth`; `xp_cmdshell` | sesión SQL y salida | éxito: `sysadmin` o `xp_cmdshell`; fallo: login/privilegio | `DATABASE_WRITE` |
| SMB shares | `nxc smb --shares`, `smbclient`/`nxc smb --get-file` | listado y archivo leído | éxito: share sensible/escribible; fallo: `ACCESS_DENIED` | escritura/ejecución: `SMB_WRITE` |
| WinRM | `nxc winrm -u <user> -p <pass-file> -x "whoami /all"` | salida remota y hecho | éxito: shell; fallo: auth/servicio | ejecución remota |
| RDP | `nxc rdp --screenshot`; `nxc rdp -x`; `tools/rdp-push` | screenshot, salida o hash | éxito: sesión/ejecución; fallo: NLA/credencial | ejecución remota |
| Credenciales en disco | `cmdkey /list`, DPAPI, `Unattend.xml`, `sysprep`, `Winlogon` | secreto referenciado `C-###` | éxito: secreto válido; fallo: archivo vacío/ACL | no |
| Tareas y servicios | `schtasks /query /fo LIST /v`, `sc qc`, `wmic service` | tarea/servicio escribible | éxito: ejecutable o config controlable | escritura/ejecución |
| AlwaysInstallElevated | `reg query HKLM\Software\Policies\Microsoft\Windows\Installer` y HKCU | ambos valores `1` | éxito: MSI como SYSTEM; fallo: valor 0/ausente | ejecución como SYSTEM |
| Winlogon / autologon | `reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon` | `DefaultPassword`/credencial | éxito: credencial; fallo: sin password | no |
| SMB relay / signing | `nxc smb`; `responder`/`ntlmrelayx` solo si el alcance lo justifica | signing/relay viable | éxito: relay posible; fallo: signing requerido | `RELAY` |
| Privesc local | `whoami /priv`, `accesschk`, `wes.py`, versiones de kernel/driver | capability o CVE local | éxito: `SeImpersonate`/servicio/CVE; fallo: sin vector | ejecución/driver: `LPE` |
| WES-NG / kernel | `systeminfo > notes/systeminfo.txt`; `wes.py`; `searchsploit` | CVE con versión y artefacto | éxito: exploit compatible; fallo: parcheado | `LPE` |
| TeamCity / IIS / apps | versión, configuración, logs y credenciales de la app | RCE/credencial de app | éxito: acceso o secreto; fallo: versión parcheada | según exploit; leer `TARGET.md` |

## Privesc conocida

- `SeImpersonatePrivilege`/`SeAssignPrimaryTokenPrivilege`: Potato,
  PrintSpoofer o equivalente según versión.
- Rutas de servicio sin comillas, permisos de servicio (`SERVICE_CHANGE_CONFIG`),
  `AlwaysInstallElevated` y tareas programadas escribibles.
- Credenciales guardadas (`cmdkey`, DPAPI, `Unattend`, `Winlogon`), tareas y
  scripts en SYSVOL/GPO.
- ADCS (ESC1-ESC17 compatibles con el `certipy` instalado), Kerberoasting,
  AS-REP, RBCD, ACLs, delegaciones, MAQ y LAPS/gMSA.
- Copias de SAM/LSA/NTDS con privilegios de backup; WES-NG y CVEs locales.
- `xp_cmdshell` en MSSQL si la credencial es administradora.

## Gates

- `ADCS_WRITE`, `AD_WRITE`, `DATABASE_WRITE`, `SMB_WRITE`, `RELAY`, `LPE` y
  ejecución remota requieren `gate: PENDIENTE:<clase>` cuando puedan modificar
  el dominio, un servicio o ejecutar código.
- Spray de credenciales > 20 intentos: gate obligatorio; `cred_spray.py` no
  amplía el tope por su cuenta.
- Registrar alcance, rollback y comando de reconstrucción antes de aprobar.
  Leer `BOARD-privesc-windows.md` no es ejecutar; `TODO` no es cobertura.

## Gotchas

- No confundir "RDP no abre ventana" con "RDP no funciona": probá
  `nxc rdp --screenshot/-x`; la GUI solo hace falta para kioscos.
- Un LDAP/SMB caído (`LDAPSocketOpenError`, timeout, `status_connection_error`)
  no es política de lockout ni credencial inválida: ejecutá
  `target_health.py check "$PWD"` y, si sale `DEGRADED`, cerrá como
  `TARGET_UNHEALTHY` sin crear hechos de auth fallida.
- No pases contraseñas por `argv`: `cred_test.py`, `cred_spray.py` y
  `credentials.py` usan `loot/secrets/` y ficheros 0600.
- Una credencial de dominio no es admin local: distinguí `--local-auth` y
  dominio; probá la misma credencial por cada servicio.
- SMB relay y NTLM coercion requieren red/posición; no son universales.
- Un `$` en una cuenta de equipo se escapa en shell: usalo entre comillas.
- Cerrá cada fila del board con `F-###`/`D-###`/`I-###`; no dejes `TODO` como
  si hubiera sido probado.

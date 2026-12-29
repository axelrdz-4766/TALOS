# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F6 | Password policy de dominio debil sin lockout (MinimumPasswordLength=0, PasswordComplexity=0, LockoutBadCount=0, MaximumPasswordAge=-1) | lectura de GptTmpl.inf via LDAP/SYSVOL (I-026) | notes/adcs_sysvol_probe-out.txt,notes/certipy-full.txt | 2026-12-28T02:04:02-06:00 | Permite spray de passwords contra Administrator sin bloqueo de cuenta |
| F6 | Foothold como case-13\\svc_teamcity via webshell JSP en TeamCity (SQL/script injection); privilegios solo SeMachineAccountPrivilege, SeChangeNotifyPrivilege | webshell JSP /shle5fn2mi.jspws | notes/svc_token_privesc.py,notes/svc_privesc2-out.txt | 2026-12-28T02:24:34-06:00 | Acceso local al DC01 como usuario de dominio no administrador |
| F6 | TeamCity almacena credenciales: case-13\\l.dustiness:<redacted> y secure:password <redacted> (descifrado) | REST API TeamCity + lectura config _trash via webshell | notes/tc_trash_probe-out.txt,notes/adm_decrypt_test-out.txt | 2026-12-28T02:50:29-06:00 | Credenciales de l.dustiness (usuario AD con Remote Management Users); zxx52 no valida para Administrator |
| F6 | Sin Unattend/sysprep XML, Winlogon sin DefaultPassword, C:\\Windows.old vacio | sonda via webshell JSP como svc_teamcity | notes/win_unattend_probe-out.txt,notes/secret_test-zxx52.txt | 2026-12-28T02:53:36-06:00 | Descarta credenciales locales expuestas para privesc |
| F6 | Target <target-ip> inalcanzable durante I-037 (todos los puertos TCP timeout, ICMP 100% loss; nxc sin salida; tun0 TX incrementa sin RX) | timeout 120 nxc ldap ...; python3 notes/admin_spray20.py | notes/admin_spray20-out.txt,notes/admin_spray20-run.txt | 2026-12-28T02:58:00-06:00 | Bloqueo de transporte impide ejecutar el spray de Administrator |

## Cadena
F-001 (target/alcance) -> F-003..F-011 (recon AD/IIS/TeamCity) -> F-024..F-034
(TeamCity 2026.1.2: CVE-2026-136858 de registro de agente y CVE-2026-63077 RCE
pre-auth -> webshell como `svc_teamcity`) -> F-036 (credencial de `l.dustiness`
en la configuracion de TeamCity -> WinRM -> `user.txt`) -> F-037..F-048
(ADCS/ACL/RBCD sin vector directo) -> F-049..F-054 (enumeracion local, secretos
de TeamCity sin Administrator y spray acotado sin hit) -> tras el reinicio:
F-055..F-061 (revalidacion, recreacion de cuentas de equipo, self-write de RBCD
y prerrequisitos de relay). I-044 DONE; I-045 OPEN.

Flags: `user.txt` obtenida con `l.dustiness`; `root.txt` no alcanzada. Cadena
pendiente: coercion autenticada de DC01$ + relay SMB->LDAPS + RBCD + S4U2Proxy.
La campana se pauso por presupuesto y es reanudable.

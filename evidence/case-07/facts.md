# FACTS

Inmutable. Se corrige con hecho nuevo, no editando.

| ID | tag | hecho | comando | artefacto | ts | padre |
| --- | --- | --- | --- | --- | --- | --- |
| F-001 | VERIFIED | target y alcance definidos | — | TARGET.md | 2026-11-27 | — |
| F-002 | VERIFIED | 22/tcp ssh y 80/tcp http abiertos (full TCP) | nmap -Pn -p- -sT | loot/nmap/allports.nmap | 2026-11-27 16:42:42 | F-001 |
| F-003 | VERIFIED | nginx delante de la app; hostname <target-host>; OpenSSH 8.9p1 Ubuntu | nmap -sV -sC -p22,80 | loot/nmap/services.nmap | 2026-11-27 16:42:42 | F-002 |
| F-004 | VERIFIED | /api/v1/invite/how/to/generate (ROT13) y /api/v1/invite/generate (b64); registro en /api/v1/user/register (campo code), login OK | curl POST | loot/api_howto.txt loot/api_generate.txt loot/api_register.txt | 2026-11-27 16:42:42 | F-003 |
| F-005 | VERIFIED | endpoints /api/v1/admin/settings/update 405, /api/v1/admin/vpn/generate 405, /api/v1/admin/auth {"message":false}; user/auth is_admin=0 | curl -b cj | loot/api_enum_manual.txt loot/api_user_auth.txt loot/api_admin_auth.txt | 2026-11-27 16:42:42 | F-004 |
| F-006 | VERIFIED | rutas web: /invite /login /register; ~ rinde user/vpn/generate \| download \| regenerate; ovpn generado | gobuster + curl | loot/gobuster_root.txt loot/api_vpn_generate.txt | 2026-11-27 16:42:42 | F-004 |
| F-007 | VERIFIED | escalada admin vía PUT /api/v1/admin/settings/update (broken access control), admin/auth true | curl PUT | loot/api_settings_update.txt loot/api_admin_auth.txt | 2026-11-27 16:53:23 | F-005 |
| F-008 | VERIFIED | RCE www-data por inyección en campo username en POST /api/v1/admin/vpn/generate | curl POST username=vop;id | loot/api_rce_id.txt | 2026-11-27 16:53:23 | F-007 |
| F-009 | VERIFIED | credenciales DB y SSH admin:<redacted> en /var/www/html/.env; SSH OK | sshpass ssh | loot/api_env.txt loot/ssh_admin_first.txt | 2026-11-27 16:53:23 | F-008 |
| F-010 | VERIFIED | flag user <redacted-hex32> (admin) | ssh cat ~/user.txt | loot/ssh_admin_first.txt | 2026-11-27 16:53:23 | F-009 |
| F-011 | VERIFIED | hint root vía /var/mail/admin: OverlayFS/FUSE; kernel 5.15.70-051570 → CVE-2023-0386 | ssh cat mail + uname | loot/mail_admin.txt loot/privesc_sweep.txt | 2026-11-27 16:53:23 | F-010 |
| F-012 | FAILED | GameOver(lay) CVE-2023-2640/32629 one-liners: xattr rootid-scoped ignorado, setuid(0) EPERM (kernel mainline sin SAUCE patch) | varias corridas | loot/g1vi_run.txt loot/go_metacopy.txt loot/pd_run.txt | 2026-11-27 16:53:23 | F-011 |
| F-013 | VERIFIED | root real vía CVE-2023-0386 (PoC xkaneiki): fuse+gc y exp → uid=0 y root.txt | ssh make+exp | loot/build_0386.txt loot/root_0386.txt loot/root_verify2.txt | 2026-11-27 16:53:23 | F-011 |
| F-014 | VERIFIED | flag root <redacted-hex32>; /root contiene thank_you.json | ssh exp+cat | loot/root_0386.txt loot/root_verify2.txt | 2026-11-27 16:53:23 | F-013 |

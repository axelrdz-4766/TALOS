# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F1 | 22/80/110/111/143/993/995/2049; nginx (3 vhosts), Dovecot y NFS | nmap | notes/nmap-top1000.txt | 23:35 | superficie |
| F2 | NFS /srv/nfs/onboarding (ro) expone New_Employee_Access.pdf con credenciales KEVIN | — | loot/New_Employee_Access.pdf | 23:40 | acceso a webmail |
| F4 | correo de sarah reutiliza la contraseña inicial y entrega credenciales de admin OSM | — | logs | 23:43 | admin OpenSTAManager |
| F5 | OpenSTAManager 2.9.8: upload_modules race y RCE www-data | — | logs/upl3.out | 23:52 | foothold |
| F6 | epoch2: login admin OSM -> upload directo mod-shell.zip -> webshell /modules/qashellmod/ws.php (www-data); su - haris con creds de loot/creds.txt | python3 notes/exploit_epoch2_b.py | notes/epoch2/ws-id.txt; notes/epoch2/ws-suharis.txt | 2026-12-25T03:25 | foothold y pivote a haris |
| F6 | user flag leida como haris: <redacted-hex32> (md5 <redacted-hex32>) | webshell su - haris cat/md5sum ~/user.txt | notes/epoch2/ws-suharis.txt, loot/user.txt | 2026-12-25T03:25 | user flag |
| F6 | OliveTin 3000.10.0 (root, 127.0.0.1:1337) accesible desde haris (no desde www-data); API Connect RPC en /api/olivetin.api.v1.OliveTinApiService, authRequireGuestsToLogin=false | notes/f6_olivetin8.py | notes/f6-olivetin8.txt; notes/f6-olivetin6.txt | 2026-12-25 | superficie root RCE |
| F6 | RCE root: accion backup_database con inyeccion en db_pass (mysqldump) via StartActionAndWait ejecuta comandos como uid=0; /tmp/pwn_id=uid=0(root), /tmp/pwn_root=<redacted-hex32> | python3 notes/f6_olivetin9.py | notes/f6-olivetin9.txt, loot/root.txt | 2026-12-25 | root y root flag |

## Cadena
| fase | paso | artefacto |
| --- | --- | --- |
| F1/F2 | NFS read-only → KEVIN | loot/New_Employee_Access.pdf |
| F2/F4 | correo KEVIN → sarah → admin de OpenSTAManager | logs |
| F4/F5 | upload_modules → RCE www-data (epoch2: upload directo mod-shell.zip) | notes/epoch2/ws-id.txt |
| F6 | www-data → su - haris (creds loot/creds.txt) → ~/user.txt | notes/epoch2/ws-suharis.txt, loot/user.txt |
| F6 | haris → 127.0.0.1:1337 OliveTin (guests) → API Connect StartActionAndWait backup_database → inyeccion db_pass → uid=0 → /root/root.txt | notes/f6-olivetin9.txt, loot/root.txt |

## Flags
- user: <redacted-hex32> (loot/user.txt)
- root: <redacted-hex32> (loot/root.txt)

## Credenciales
- Ver loot/creds.txt (haris) y loot/New_Employee_Access.pdf (KEVIN/sarah/admin OSM).

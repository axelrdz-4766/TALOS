# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F2 | Servicio web case-11: /api/saves/flapital deserializa Lua sin sandbox -> RCE www-data (uid33) | probe-lua-rce9/14 | notes/lua-rce14.txt | 2026-12-26T15:17:56-06:00 | Acceso www-data, lectura de binarios y MySQL local |
| F2 | MySQL case-11 (fsn@127.0.0.1): INSERT/UPDATE en leaderboard como fsn | probe-lua-rce15 | notes/lua-rce15.txt | 2026-12-26T15:22:12-06:00 | Escritura de filas que renderiza fs-leaderboard 9000 |
| F2 | SSTI Jinja2 en fs-leaderboard 9000 (display_name/score de leaderboard) -> RCE uid987 (fs-leaderboard) con gid fs-svcs(987) | probe-lua-rce18/19 | notes/lua-rce19.txt;notes/probe-lua-rce19.py | 2026-12-26T15:24:18-06:00 | user.txt leido: <redacted-hex32> (loot/user.txt); escritura en INCOMING |
| F2 | fw-verify (root via incron) valida manifest.signature = sha512(key+manifest).hexdigest con key de 16 bytes; jget usa rfind('{') y post_install se ejecuta como root | probe-lua-rce20 | notes/lua-rce5.txt;notes/lua-rce20.txt | 2026-12-26T16:27:09-06:00 | SHA-512 length-extension valida con keylen=16; log 'success p16.fsup' |
| F2 | incrond corre con PrivateTmp=yes: el post_install escribe en /tmp privado; salida debe ir a /var/lib/case-11 (compartido) | probe-lua-rce21 | notes/lua-rce21.txt | 2026-12-26T16:28:31-06:00 | Root confirmado: uid=0(root), flag root leida |
| F8 | ROOT: post_install pwn.sh ejecutado como uid=0 por fw-verify; /root/root.txt = <redacted-hex32> | probe-lua-rce21 | notes/lua-rce21.txt;notes/evidence-root.txt;loot/root.txt | 2026-12-26T16:28:31-06:00 | Objetivo completo: root + flags user/root |
| F6 | Inventario root/D-Bus como www-data (uid33): 409 paquetes, 114 units (19 activas), D-Bus 15 nombres (PackageKit/PolicyKit1/systemd1/logind/etc.); polkitd 126-2, packagekit 1.3.1, dbus 1.16.6, systemd 257.13, sudo 1.9.16p2, kernel 6.12.121, Docker 29.10.2, sysmon root | probe-lua-rce22 | notes/f6-inventory-20261226-153047.txt | 2026-12-26T15:30:47-06:00 | Cobertura F6 cerrada; sin CVE de privesc directo pendiente frente al vector fw-verify ya explotado |

## Cadena
1. `www-data` (uid33): RCE Lua en `/api/saves/flapital` (save server) -> lectura de `/srv/case-11`, MySQL local (`fsn:<redacted>...`) y `/tmp/fx` (manifest/firmware legitimos).
2. MySQL: INSERT en tabla `leaderboard` (permiso de `fsn`).
3. `fs-leaderboard` en 127.0.0.1:9000 renderiza `display_name` con Jinja2 (`render_template_string`) -> SSTI -> ejecucion como uid987 (gid 986/987 fs-svcs).
4. uid987: lee `~/user.txt` (flag user) y escribe en `/var/lib/case-11/updates/incoming` (775 root:fs-svcs) y lee `fw_verification.log` (660 root:fs-svcs).
5. `incron` (root) ejecuta `/usr/local/sbin/fw-verify` sobre cada `*.fsup`: valida `sha512(key||manifest)` (clave 16B) y HMAC-SHA512 de firmware, y luego ejecuta `post_install` del manifest como root.
6. Ataque: SHA-512 length-extension sobre el manifest legitimo (98B) con keylen=16 -> manifest extendido `M||glue||{"post_install": "pwn.sh"}` con firma valida; `jget` parsea desde el ultimo `{`; firmware y su firma se reutilizan sin cambios. Bundle `*.fsup` depositado en INCOMING.
7. `fw-verify` root verifica firma y lanza `pwn.sh` como uid=0. Como incron tiene `PrivateTmp=yes`, el script escribe la prueba en `/var/lib/case-11/rootproof.txt` (y logs/, incoming/), legible por uid987/www-data: `uid=0(root)` y `/root/root.txt = <redacted-hex32>`.

# FINDINGS — case-02 (<target-ip>)

Cierre: 2026-12-08. Cadena completa con IDs.

## Cadena de ataque
1. F-002: puertos 22/80/443 (Apache 2.4.6, CentOS, PHP 7.4.16).
2. F-003: FreePBX Administration 16.0.40.7 en /admin (Host <target-host>).
3. F-005: mapeo CVE → CVE-2025-57819 (FreePBX < 16.0.89, advisory GHSA-m42g-xg4c-5f3h; consulta técnica sin nombre de máquina).
4. F-006: SQLi error-based (EXTRACTVALUE) confirmada en admin/ajax.php?module=endpoint&command=model, param `brand`; leak freepbxuser@localhost. Referer obligatorio (403 sin él).
5. F-GATE-001: clase pre-aprobada (mandato humano explícito) → exploit PoC: INSERT en cron_jobs (sysadmin) planta webshell /var/www/html/r3v.php; cron corre en <60 s.
6. RCE como asterisk (uid=999) VERIFIED — logs/root-session.txt + loot/.
7. Privesc: /etc/incron.d/legacy vigila /var/spool/asterisk/sysadmin/dahdi_restart → root ejecuta dahdi init que sourcea /etc/dahdi/init.conf (asterisk-writable). Append de payload → SUID bash root-owned (/var/www/html/rce_sh) → euid=0 VERIFIED.
8. Flags extraídos con doble vía (cat + od hex + md5 de archivo, P16).

## Flags
| flag | valor | md5 del archivo | doble vía |
| --- | --- | --- | --- |
| user.txt (~/) | <redacted-hex32> | <redacted-hex32> | od hex OK |
| root.txt (/root/) | <redacted-hex32> | <redacted-hex32> | od hex OK |

## Estado dejado en el target (rollback parcial)
- RESTAURADO: /etc/dahdi/init.conf a baseline exacto (md5 <redacted-hex32>, 771 B, igual a PRE).
- QUEDA (documentado en STATE): /var/www/html/r3v.php (webshell), /var/www/html/rce_sh (SUID bash), posible fila histórica en cron_jobs, /var/www/html/.rce_root_check.
- Reconstrucción sesión: la webshell acepta GET ?cmd=<cmd>; shell root: `echo <b64-script>|base64 -d|/var/www/html/rce_sh -p`.

## Notas técnicas
- ajax.php exige Referer propio (F-004→ajax 403 "Referrer" sin él, 401 auth con él; inyección pasa igual).
- Credenciales default testeadas (F-007): sin éxito; el vector fue SQLi unauth.
- /ucp cuelga >25 s (F-008 PROVISIONAL) — no explorado.
- Trampa de ejecución remota: en rce_sh -p, `-c` solo toma un token (sh exterior parsea); solución = stdin por pipe base64.

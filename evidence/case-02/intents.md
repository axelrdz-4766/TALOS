# INTENTS — case-02

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-001 | barrido TCP completo nmap -p- | — | F-002 | no | — | — |
| I-002 | DONE | F-002 | banner/fingerprint web 80/443 + cert | — | F-003 | no | — | — |
| I-003 | DONE | F-003 | mapeo CVE inicial FreePBX 16 (searchsploit) | — | F-005 | no | — | — |
| I-004 | DROPPED | F-003 | login con credenciales default (5 combos, sin señal) | — | sin indicador de éxito; F-007 | no | — | — |
| I-005 | DONE | F-005, F-003 | confirmar SQLi lectura (EXTRACTVALUE USER()) | — | F-006 | no | — | — |
| I-006 | DONE | F-006, F-005 | CVE-2025-57819: INSERT cron_jobs → webshell → RCE asterisk | — | F-009 | APROBADO:F-GATE-001 | — | — |
| I-007 | DONE | F-009 | extraer user.txt con doble vía | — | F-011 | no | — | — |
| I-008 | DONE | F-009 | privesc dahdi init.conf → SUID bash euid=0 → root.txt doble vía | — | F-010, F-012 | no | — | — |
| I-009 | DONE | F-010 | rollback init.conf (limpieza, baseline md5) | — | F-013 | no | — | — |
| I-CLOSE | DONE | F-002,F-003,F-005,F-006,F-009,F-010,F-011,F-012,F-013 | intención de completitud: flags en loot, cadena F-002→F-012 en FINDINGS | — | FINDINGS.md cerrado | no | — | — |

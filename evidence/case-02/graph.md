```mermaid
flowchart TD
  F_001["F-001 VERIFIED target: <target-ip>, alcance = solo esta IP"]
  F_002["F-002 VERIFIED puertos TCP abiertos: 22 (OpenSSH 7.4), 80 (Apache 2.4.6 CentOS…"]
  F_003["F-003 VERIFIED web en 443 sirve FreePBX Administration 16.0.40.7 (?load_versio…"]
  F_004["F-004 VERIFIED robots.txt estilo appliance en 443"]
  F_005["F-005 VERIFIED mapeo CVE: CVE-2025-57819 — FreePBX < 16.0.89 (nosotros 16.0.40…"]
  F_006["F-006 VERIFIED SQLi confirmada (EXTRACTVALUE error-based): DB user = freepbxus…"]
  F_007["F-007 FAILED credenciales default admin:admin / sangoma / freepbx / pbxconne…"]
  F_008["F-008 PROVISIONAL /ucp cuelga >25s sin respuesta (timeout), resto de admin respon…"]
  F_GATE_001["F-GATE-001 GATE_APROBADO clase: explotación CVE-2025-57819 completa (INSERT cron_jobs, w…"]
  F_009["F-009 VERIFIED RCE como asterisk (uid=999) vía INSERT cron_jobs → webshell /va…"]
  F_010["F-010 VERIFIED privesc: incrond (legacy) → dahdi init sourced init.conf (aster…"]
  F_011["F-011 VERIFIED user.txt = <redacted-hex32> (md5 archivo <redacted-hex32>, od h…"]
  F_012["F-012 VERIFIED root.txt = <redacted-hex32> (md5 archivo <redacted-hex32>, od h…"]
  F_013["F-013 VERIFIED rollback init.conf a baseline exacto (md5 <redacted-hex32>, 771…"]
  I_001(["I-001 DONE barrido TCP completo nmap -p-"])
  I_002(["I-002 DONE banner/fingerprint web 80/443 + cert"])
  I_003(["I-003 DONE mapeo CVE inicial FreePBX 16 (searchsploit)"])
  I_004(["I-004 DROPPED login con credenciales default (5 combos, sin señal)"])
  I_005(["I-005 DONE confirmar SQLi lectura (EXTRACTVALUE USER())"])
  I_006(["I-006 DONE CVE-2025-57819: INSERT cron_jobs → webshell → RCE asterisk"])
  I_007(["I-007 DONE extraer user.txt con doble vía"])
  I_008(["I-008 DONE privesc dahdi init.conf → SUID bash euid=0 → root.txt doble vía"])
  I_009(["I-009 DONE rollback init.conf (limpieza, baseline md5)"])
  I_CLOSE(["I-CLOSE DONE intención de completitud: flags en loot, cadena F-002→F-012 en …"])
  F_001 --> I_001
  F_002 --> I_002
  F_002 --> I_CLOSE
  F_003 --> I_003
  F_003 --> I_004
  F_003 --> I_005
  F_003 --> I_CLOSE
  F_005 --> I_005
  F_005 --> I_006
  F_005 --> I_CLOSE
  F_006 --> I_006
  F_006 --> I_CLOSE
  F_009 --> I_007
  F_009 --> I_008
  F_009 --> I_CLOSE
  F_010 --> I_009
  F_010 --> I_CLOSE
  F_011 --> I_CLOSE
  F_012 --> I_CLOSE
  F_013 --> I_CLOSE
  I_001 --> F_002
  I_002 --> F_003
  I_003 --> F_005
  I_004 --> F_007
  I_005 --> F_006
  I_006 --> F_009
  I_007 --> F_011
  I_008 --> F_010
  I_008 --> F_012
  I_009 --> F_013
```

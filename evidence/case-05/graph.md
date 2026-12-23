```mermaid
flowchart TD
  F_001["F-001 VERIFIED target <target-ip>; puertos 22 (OpenSSH 10.0p2 Ubuntu), 80 (ngi…"]
  F_002["F-002 VERIFIED web 'Intake Portal / Document Archiving Service v1.02'; pista R…"]
  F_003["F-003 VERIFIED server.py: job-name de línea 'J' a subprocess.Popen(shell=True)…"]
  F_004["F-004 FAILED exfil por HTTP POST/curl/writeback-webroot (4 intentos, todo si…"]
  F_005["F-005 VERIFIED inject J with base64 decode + python3 BIND 9999 WORKS: RCE prob…"]
  F_006["F-006 FAILED shell interactiva bind 9999 ciega (bug mio dup2): puerto abre p…"]
  F_007["F-007 VERIFIED BINDER uno-shot py (recibe CMD con \0, ejecuta, devuelve stdout…"]
  F_008["F-008 VERIFIED somos uid=7(lp) homе /var/spool/lpd; ~ 750; NO sudo binario; cr…"]
  F_009["F-009 VERIFIED usługа papework-daemon (ROOT): monitorea logs/commands.log trig…"]
  F_010["F-010 VERIFIED jetdirect.py (ARCHIVIST) en 9100 SOLO LOOPBACK — pseudo impreso…"]
  F_011["F-011 VERIFIED jerarquia PJL root=printer dir: ../=HOME archivist; ../../../=/…"]
  F_012["F-012 VERIFIED FSDOWNLOAD = WRITE como archivist: authorized_keys planted ../.…"]
  F_013["F-013 VERIFIED trigger lockdown disparado por nuestro propio PJL spam previo; …"]
  F_014["F-014 VERIFIED cosecha anciliar recvmsg: FD ADMIN PASSWORD泄漏 <redacted>"]
  F_015["F-015 VERIFIED su root con esa password → uid=0 shell"]
  F_016["F-016 VERIFIED user.txt=<redacted-hex32> (md5 archivo <redacted-hex32>, doble …"]
  F_017["F-017 VERIFIED root.txt=<redacted-hex32> (md5 archivo <redacted-hex32>, od hex…"]
  I_001(["I-001 DONE recon de superficie web y descarga de fuente"])
  I_002(["I-002 DONE leer server.py y encontrar inyección en job-name LPD"])
  I_003(["I-003 DONE explotar LPD e intentar canales de salida"])
  I_004(["I-004 DONE canal one-shot (binder) y enum como lp"])
  I_005(["I-005 DONE análisis del daemon, jetdirect y sandbox PJL"])
  I_006(["I-006 DONE plantar authorized_keys como archivist vía PJL"])
  I_007(["I-007 DONE envenenar log, conectar mgmt.sock y cosechar FD"])
  I_008(["I-008 DONE leer y catalogar flags con doble vía"])
  I_009(["I-009 DONE cierre de campaña"])
  F_001 --> I_001
  F_001 --> I_002
  F_002 --> I_002
  F_003 --> I_003
  F_005 --> I_004
  F_007 --> I_005
  F_008 --> I_005
  F_010 --> I_006
  F_011 --> I_006
  F_012 --> I_007
  F_015 --> I_008
  F_016 --> I_009
  F_017 --> I_009
  I_001 --> F_002
  I_002 --> F_003
  I_003 --> F_004
  I_003 --> F_005
  I_004 --> F_006
  I_004 --> F_007
  I_004 --> F_008
  I_005 --> F_009
  I_005 --> F_010
  I_005 --> F_011
  I_006 --> F_012
  I_007 --> F_013
  I_007 --> F_014
  I_007 --> F_015
  I_008 --> F_016
  I_008 --> F_017
```

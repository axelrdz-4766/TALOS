```mermaid
flowchart TD
  F_001["F-001 VERIFIED target y alcance definidos"]
  F_002["F-002 VERIFIED 22/tcp ssh, 80/tcp http abiertos"]
  F_003["F-003 VERIFIED OpenSSH 10.6; nginx 1.24.0 Ubuntu; http 401 Basic realm=Zentara"]
  F_004["F-004 VERIFIED rutas inexistentes dan 404 Flask sin auth; rutas definidas dan …"]
  F_005["F-005 FAILED 12 creds default en Basic: todas 401"]
  F_006["F-006 VERIFIED CVE-2026-123158: alpine abre en 2do intento paramiko, uid=1000,…"]
  F_007["F-007 VERIFIED logins.json encType0: bob:<redacted>; key4.db exfil"]
  F_008["F-008 VERIFIED SSH bob uid=1001, user flag <redacted-hex32>"]
  F_009["F-009 VERIFIED web 200 con bob; /docs: PUT /v1/deploy reenvia a PUT /container…"]
  F_010["F-010 VERIFIED Docker 29.5.0 expuesto en /status (<29.5.1 -> CVE-2026-41567)"]
  F_011["F-011 VERIFIED xz troyano estatico + plant.tar + trigger.tar.xzlistos"]
  F_012["F-012 VERIFIED shell root host: uid=0, hostname case-03, root.txt <redacted-he…"]
  F_013["F-013 VERIFIED persistencia: clave en /root/.ssh host y ~/.ssh; SUID /tmp/.roo…"]
  F_014["F-014 VERIFIED canal sin inbound: ssh -R 4445 + relay busybox nc 4446 en conte…"]
  I_001(["I-001 DONE nmap full TCP"])
  I_002(["I-002 DONE service scan"])
  I_003(["I-003 DONE probe http"])
  I_005(["I-005 DONE creds default basic"])
  I_008(["I-008 DONE SSHole sshpass"])
  I_010(["I-010 DONE SSHole paramiko reintento"])
  I_011(["I-011 DONE ssh bob"])
  I_012(["I-012 DONE enum web autenticada"])
  I_013(["I-013 DONE build xz troyano"])
  I_014(["I-014 DONE plant xz + trigger tar.xz via /deploy"])
  I_015(["I-015 DONE canal túnel ssh -R + relay nc"])
  I_016(["I-016 DONE xz conecta a relay y exec bash"])
  I_017(["I-017 DONE recolección flags root"])
  I_021(["I-021 DONE cierre: flags catalogadas y cadena escrita"])
  F_001 --> I_001
  F_002 --> I_002
  F_003 --> I_003
  F_003 --> I_005
  F_003 --> I_008
  F_003 --> I_010
  F_004 --> I_005
  F_007 --> I_011
  F_008 --> I_012
  F_008 --> I_021
  F_009 --> I_014
  F_009 --> I_015
  F_010 --> I_013
  F_010 --> I_014
  F_010 --> I_015
  F_011 --> I_014
  F_011 --> I_015
  F_011 --> I_016
  F_012 --> I_017
  F_012 --> I_021
  F_013 --> I_021
  F_014 --> I_016
  I_001 --> F_002
  I_002 --> F_003
  I_003 --> F_004
  I_005 --> F_005
  I_010 --> F_006
  I_010 --> F_007
  I_011 --> F_008
  I_012 --> F_009
  I_012 --> F_010
  I_013 --> F_011
  I_015 --> F_014
  I_016 --> F_012
  I_016 --> F_013
```

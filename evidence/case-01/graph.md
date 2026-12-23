```mermaid
flowchart TD
  F_001["F-001 VERIFIED target <target-ip> (case-01) y alcance definidos"]
  F_002["F-002 VERIFIED puertos TCP abiertos: 21/ftp, 22/ssh, 80/http"]
  F_003["F-003 VERIFIED servicios: 21/ftp vsftpd 3.0.3, 22/ssh OpenSSH 8.2p1 Ubuntu, 80…"]
  F_004["F-004 VERIFIED captura pcap expone credenciales FTP <redacted>:<redacted>"]
  F_005["F-005 VERIFIED SSH como <redacted> (uid=1001); user.txt <redacted-hex32>"]
  F_006["F-006 VERIFIED /usr/bin/python3.8 tiene cap_setuid → uid=0; root.txt <redacted…"]
  I_001(["I-001 DONE barrido TCP completo del target"])
  I_002(["I-002 DONE versiones y scripts default en 21,22,80"])
  I_003(["I-003 DONE analizar dashboard /capture y pcap para credenciales FTP"])
  I_004(["I-004 DONE login SSH como <redacted> y leer user.txt"])
  I_005(["I-005 DONE privesc python3.8 cap_setuid"])
  I_006(["I-006 DONE cierre de campaña"])
  F_001 --> I_001
  F_002 --> I_002
  F_003 --> I_003
  F_004 --> I_004
  F_005 --> I_005
  F_005 --> I_006
  F_006 --> I_006
  I_001 --> F_002
  I_002 --> F_003
  I_003 --> F_004
  I_004 --> F_005
  I_005 --> F_006
```

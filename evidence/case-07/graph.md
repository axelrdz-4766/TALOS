```mermaid
flowchart TD
  F_001["F-001 VERIFIED target y alcance definidos"]
  F_002["F-002 VERIFIED 22/tcp ssh y 80/tcp http abiertos (full TCP)"]
  F_003["F-003 VERIFIED nginx delante de la app; hostname <target-host>; OpenSSH 8.9p1 …"]
  F_004["F-004 VERIFIED /api/v1/invite/how/to/generate (ROT13) y /api/v1/invite/generat…"]
  F_005["F-005 VERIFIED endpoints /api/v1/admin/settings/update 405, /api/v1/admin/vpn/…"]
  F_006["F-006 VERIFIED rutas web: /invite /login /register; ~ rinde user/vpn/generate …"]
  F_007["F-007 VERIFIED escalada admin vía PUT /api/v1/admin/settings/update (broken ac…"]
  F_008["F-008 VERIFIED RCE www-data por inyección en campo username en POST /api/v1/ad…"]
  F_009["F-009 VERIFIED credenciales DB y SSH admin:<redacted> en /var/www/html/.env; S…"]
  F_010["F-010 VERIFIED flag user <redacted-hex32> (admin)"]
  F_011["F-011 VERIFIED hint root vía /var/mail/admin: OverlayFS/FUSE; kernel 5.15.70-0…"]
  F_012["F-012 FAILED GameOver(lay) CVE-2023-2640/32629 one-liners: xattr rootid-scop…"]
  F_013["F-013 VERIFIED root real vía CVE-2023-0386 (PoC xkaneiki): fuse+gc y exp → uid…"]
  F_014["F-014 VERIFIED flag root <redacted-hex32>; /root contiene thank_you.json"]
  I_001(["I-001 DONE PUT admin/settings/update is_admin=1"])
  I_002(["I-002 DROPPED GameOver(lay) privesc"])
  I_003(["I-003 DONE CVE-2023-0386 PoC xkaneiki"])
  F_001 --> F_002
  F_002 --> F_003
  F_003 --> F_004
  F_004 --> F_005
  F_004 --> F_006
  F_005 --> F_007
  F_005 --> I_001
  F_006 --> I_001
  F_007 --> F_008
  F_008 --> F_009
  F_009 --> F_010
  F_010 --> F_011
  F_011 --> F_012
  F_011 --> F_013
  F_011 --> I_003
  F_012 --> I_002
  F_012 --> I_003
  F_013 --> F_014
```

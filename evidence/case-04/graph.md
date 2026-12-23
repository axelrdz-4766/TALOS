```mermaid
flowchart TD
  F_001["F-001 VERIFIED puertos 22 (OpenSSH 9.6 pubk-only), 80 (nginx: 3 vhosts <target…"]
  F_002["F-002 VERIFIED NFS export /srv/nfs/onboarding *(ro) con New_Employee_Access.pd…"]
  F_003["F-003 VERIFIED kevin INBOX: welcome de sarah@ (2 vías: IMAPS+Roundcube) — solo…"]
  F_004["F-004 VERIFIED <email> usa misma password inicial → su INBOX da creds admin OS…"]
  F_005["F-005 VERIFIED OpenSTAManager 2.9.8 en support_001; login admin OK; upload_mod…"]
  F_006["F-006 VERIFIED RCE como www-data via MODULE-componente (INI FLAT, dir modules/…"]
  F_007["F-007 VERIFIED MySQL brollin:<redacted> (solo db openstamanager); users zz_use…"]
  F_008["F-008 VERIFIED roundcube DSN: roundcube:<redacted>"]
  F_009["F-009 VERIFIED OliveTin (root) en 127.0.0.1:1337 con acciones SHELL (ping host…"]
  F_010["F-010 VERIFIED /home: haris(750), kevin(750), sarah(750), it(750) — user.txt d…"]
  F_011["F-011 FAILED bcrypt haris $2y$10$WHf1... tras custom+patterns+100k (2 diccio…"]
  F_012["F-012 VERIFIED uploads directorios files/ y modules/qashellmod: 0777 www-data …"]
  F_GATE_001["F-GATE-001 GATE_PENDIENTE bloque en root: falta haris (user.txt) — decidir: (a) darle int…"]
  I_001(["I-001 DONE recon de servicios y enumeración NFS"])
  I_002(["I-002 DONE reutilizar credenciales de onboarding en IMAP/Roundcube"])
  I_003(["I-003 DONE login admin OpenSTAManager y mapear upload de módulos"])
  I_004(["I-004 DONE upload_modules race → módulo PHP → RCE www-data"])
  I_005(["I-005 DONE post-exploit www-data: MySQL, DSN, home, OliveTin"])
  I_006(["I-006 DONE intento de crack bcrypt de haris"])
  F_001 --> I_001
  F_002 --> I_002
  F_004 --> I_003
  F_005 --> I_004
  F_006 --> I_005
  F_007 --> I_006
  I_001 --> F_002
  I_002 --> F_003
  I_002 --> F_004
  I_003 --> F_005
  I_004 --> F_006
  I_004 --> F_012
  I_005 --> F_007
  I_005 --> F_008
  I_005 --> F_009
  I_005 --> F_010
  I_006 --> F_011
```

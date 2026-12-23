```mermaid
flowchart TD
  F_001["F-001 VERIFIED target y alcance definidos"]
  F_002["F-002 VERIFIED puertos abiertos 135/3389/5985/8443"]
  F_003["F-003 VERIFIED 8443 = Nexion DeviceHub v4.2.1 sobre Microsoft-HTTPAPI (http.sy…"]
  F_004["F-004 VERIFIED regla 'default password=<redacted>' → admin web con serial; /ap…"]
  F_005["F-005 VERIFIED primitiva de escritura: POST /api/scanner/test-image cuerpo cru…"]
  F_006["F-006 VERIFIED endpoint mapper RPC expone 6 puertos dinámicos 49664-49669; hos…"]
  F_007["F-007 VERIFIED no había cliente RDP; extraído freerdp 3.33.1 + libcbor/libfido…"]
  F_008["F-008 VERIFIED login web con serial → dashboard filtra KioskUser:<redacted>; R…"]
  F_009["F-009 VERIFIED escape del kiosco: power off del scanner por API + SCAN BADGE →…"]
  F_010["F-010 VERIFIED user.txt leido en C:\Users\KioskUser\Desktop\user.txt"]
  F_011["F-011 VERIFIED credenciales MySQL root en C:\ProgramData\<redacted>\refresh-da…"]
  F_012["F-012 VERIFIED C:\MySQL\lib\plugin con Authenticated Users:(M); MySQL 8.0.42 W…"]
  F_013["F-013 VERIFIED lib_mysqludf_sys_64.dll subida y hash verificado (29b6a338...);…"]
  F_014["F-014 VERIFIED root.txt = <redacted-hex32>"]
  I_001(["I-001 DONE sesión RDP... (ver arriba)"])
  I_002(["I-002 DONE escape kiosco via power-off + error dialog + Edge Ctrl+O cmd.exe"])
  I_003(["I-003 DONE subir DLL UDF y registrar sys_eval"])
  I_004(["I-004 DONE leer root.txt con sys_eval"])
  F_001 --> F_002
  F_001 --> F_007
  F_002 --> F_003
  F_002 --> F_006
  F_003 --> F_004
  F_003 --> F_005
  F_004 --> F_008
  F_004 --> I_001
  F_007 --> I_001
  F_008 --> F_009
  F_008 --> I_002
  F_009 --> F_010
  F_010 --> F_011
  F_010 --> I_003
  F_011 --> F_012
  F_011 --> I_003
  F_012 --> F_013
  F_012 --> I_003
  F_013 --> F_014
  F_013 --> I_004
```

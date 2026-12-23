# FINDINGS

| fase | hallazgo | comando | artefacto | ts | impacto |
| --- | --- | --- | --- | --- | --- |
| F1 | 22 ssh, 80 http (nginx, host <target-host>) | nmap | loot/nmap/allports.nmap | 16:39 | superficie |
| F2 | invite API encadenable (ROT13+b64), registro | curl POST | loot/api_generate.txt | 16:40 | acceso |
| F4 | broken access control: PUT admin/settings/update con is_admin=1 | curl PUT | loot/api_settings_update.txt | 16:45 | escalada de rol |
| F4 | RCE: inyección en username de admin/vpn/generate | curl POST | loot/api_rce_id.txt | 16:44 | www-data |
| F5 | SSH admin con pass de .env | sshpass | loot/ssh_admin_first.txt | 16:47 | user.txt |
| F6 | CVE-2023-0386 overlayfs/fuse (kernel 5.15.70-051570 sin parchear) | ./fuse+./exp | loot/root_0386.txt | 16:53 | root |
| F8 | flags user y root capturadas | ssh | loot/ssh_admin_first.txt loot/root_0386.txt | 16:53 | objetivo cumplido |

## Cadena
F-001 → F-002/F-003 (recon) → F-004 (invite+registro) → F-007 (admin por PUT) → F-008 (RCE www-data) → F-009/F-010 (.env → SSH admin → user.txt <redacted-hex32>) → F-011 (mail hint, kernel) → F-013 (CVE-2023-0386) → F-014 (root.txt <redacted-hex32>) → G

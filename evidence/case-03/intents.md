# INTENTS

Estados: OPEN | DONE | DROPPED. Una por iteración.

| ID | estado | sources | accion | cmd | effect | gate | alineacion | creada |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| I-001 | DONE | F-001 | nmap full TCP | nmap -p- | puertos | no | recon | 2026-11-27 20:19:46 |
| I-002 | DONE | F-002 | service scan | nmap -sCV -p22,80 | versiones | no | enum | 2026-11-27 20:19:46 |
| I-003 | DONE | F-003 | probe http | curl -i / | headers | no | enum | 2026-11-27 20:19:46 |
| I-005 | DONE | F-003,F-004 | creds default basic | curl -u loop | 200 | no | acceso | 2026-11-27 20:19:46 |
| I-008 | DONE | F-003 | SSHole sshpass | sshpass 300xA | shell | no | foothold | 2026-11-27 20:19:46 |
| I-010 | DONE | F-003 | SSHole paramiko reintento | notes/sshole_paramiko.py | shell alpine | no | foothold | 2026-11-27 20:19:46 |
| I-011 | DONE | F-007 | ssh bob | sshpass | user flag | no | objetivo | 2026-11-27 20:19:46 |
| I-012 | DONE | F-008 | enum web autenticada | curl /docs /status | version docker | no | privesc | 2026-11-27 20:19:46 |
| I-013 | DONE | F-010 | build xz troyano | gcc -static | binario | no | privesc | 2026-11-27 20:19:46 |
| I-014 | DONE | F-009,F-010,F-011 | plant xz + trigger tar.xz via /deploy | curl -u bob /deploy -F archive | shell root host | no | objetivo | 2026-11-27 20:19:46 |
| I-015 | DONE | F-009,F-010,F-011 | canal túnel ssh -R + relay nc | ssh -R, nc -lk -e | llegada al listener | no | shell | 2026-11-27 20:38:12 |
| I-016 | DONE | F-014,F-011 | xz conecta a relay y exec bash | xz v8 static | shell root | no | objetivo | 2026-11-27 20:38:12 |
| I-017 | DONE | F-012 | recolección flags root | cat /root/root.txt | flag | no | objetivo | 2026-11-27 20:38:12 |
| I-021 | DONE | F-012,F-013,F-008 | cierre: flags catalogadas y cadena escrita | FINDINGS.md | completitud | no | objetivo | 2026-11-27 20:38:19 |
